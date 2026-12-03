// AWS Chatbot: an XAA requesting app that authenticates users via Okta OIDC, then uses
// Cross App Access to get an AWS MCP Server token on the user's behalf.
import express, { type NextFunction, type Request, type Response } from 'express';
import session from 'express-session';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as oidc from 'openid-client';
import { cfg } from './config.js';
import { listAwsTools, McpAuthError, runAgent, type ChatMessage, type ToolInfo } from './agent.js';
import { agentSigningKey, oktaTokenEndpoint, performAwsXaa, AwsXaaError, type AwsMcpAccess, type TraceStep } from './xaa.js';

declare module 'express-session' {
  interface SessionData {
    login?: { verifier: string; state: string; nonce: string };
    idToken?: string;
    refreshToken?: string;
    user?: { sub: string; name?: string; email?: string };
    awsMcp?: AwsMcpAccess;
    tools?: ToolInfo[];
    history?: ChatMessage[];
    lastTrace?: TraceStep[];
  }
}

// ---- Okta OIDC client -----------------------------------------------------------------------
const oktaConfig = await (async () => {
  const tokenEndpoint = await oktaTokenEndpoint();
  const auth =
    cfg.okta.authMethod === 'private_key_jwt'
      ? oidc.PrivateKeyJwt({ key: await agentSigningKey(), kid: cfg.okta.privateJwk!.kid }, {
          [oidc.modifyAssertion]: (_h, payload) => {
            payload.aud = tokenEndpoint;
          },
        })
      : undefined;
  const insecure = cfg.okta.issuer.startsWith('http://');
  return oidc.discovery(
    new URL(cfg.okta.issuer),
    cfg.okta.clientId,
    cfg.okta.clientSecret,
    auth,
    insecure ? { execute: [oidc.allowInsecureRequests] } : undefined,
  );
})();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use(
  session({
    name: `aws-chatbot.${cfg.port}.sid`,
    secret: cfg.sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', secure: cfg.baseUrl.startsWith('https://'), maxAge: 8 * 3600_000 },
  }),
);

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

const requireLogin = (req: Request, res: Response, next: NextFunction) =>
  req.session.idToken ? next() : void res.status(401).json({ error: 'not_authenticated' });

// ---- login / logout -------------------------------------------------------------------------
app.get('/login', async (req, res, next) => {
  try {
    const verifier = oidc.randomPKCECodeVerifier();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    req.session.login = { verifier, state, nonce };
    const url = oidc.buildAuthorizationUrl(oktaConfig, {
      redirect_uri: `${cfg.baseUrl}/callback`,
      scope: 'openid profile email offline_access',
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    req.session.save(() => res.redirect(url.href));
  } catch (e) {
    next(e);
  }
});

app.get('/callback', async (req, res) => {
  const login = req.session.login;
  if (!login) return void res.status(400).send('Login session missing or expired. <a href="/login">Try again</a>.');
  try {
    const tokens = await oidc.authorizationCodeGrant(oktaConfig, new URL(`${cfg.baseUrl}${req.originalUrl}`), {
      pkceCodeVerifier: login.verifier,
      expectedState: login.state,
      expectedNonce: login.nonce,
      idTokenExpected: true,
    });
    const claims = tokens.claims()!;
    req.session.regenerate((err) => {
      if (err) return void res.status(500).send('Session error');
      req.session.idToken = tokens.id_token;
      req.session.refreshToken = tokens.refresh_token;
      req.session.user = { sub: claims.sub, name: claims.name as string | undefined, email: claims.email as string | undefined };
      req.session.history = [];
      req.session.save(() => res.redirect('/'));
    });
  } catch (e) {
    console.error('Login failed', e);
    res.status(400).send(`Sign-in failed: ${esc((e as Error).message)}. <a href="/login">Try again</a>.`);
  }
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie(`aws-chatbot.${cfg.port}.sid`);
    res.redirect('/');
  });
});

// ---- XAA helpers ----------------------------------------------------------------------------
const refreshInflight = new Map<string, Promise<unknown>>();
async function withRefreshLock<T>(sessionID: string, fn: () => Promise<T>): Promise<T> {
  const pending = refreshInflight.get(sessionID);
  if (pending) await pending.catch(() => {});
  const run = fn();
  refreshInflight.set(sessionID, run);
  try {
    return await run;
  } finally {
    if (refreshInflight.get(sessionID) === run) refreshInflight.delete(sessionID);
  }
}

async function ensureAwsMcpAccess(req: Request, trace: TraceStep[], force = false): Promise<AwsMcpAccess> {
  const cached = req.session.awsMcp;
  if (!force && cached && cached.expiresAt - Date.now() > 60_000) {
    trace.push({ step: 0, title: 'Reused cached AWS MCP access token', status: 'skipped', detail: `valid for another ${Math.round((cached.expiresAt - Date.now()) / 1000)}s` });
    return cached;
  }
  return withRefreshLock(req.sessionID, async () => {
    const fresh = req.session.awsMcp;
    if (!force && fresh && fresh.expiresAt - Date.now() > 60_000) {
      trace.push({ step: 0, title: 'Reused cached AWS MCP access token', status: 'skipped', detail: `valid for another ${Math.round((fresh.expiresAt - Date.now()) / 1000)}s` });
      return fresh;
    }
    const tokens = { idToken: req.session.idToken!, refreshToken: req.session.refreshToken };
    const access = await performAwsXaa(tokens, trace);
    req.session.refreshToken = tokens.refreshToken;
    req.session.lastTrace = [...trace];
    req.session.awsMcp = access;
    req.session.tools = await listAwsTools(access.accessToken);
    return access;
  });
}

const errorBody = (e: unknown) =>
  e instanceof AwsXaaError
    ? { error: e.code, message: e.message, step: e.step }
    : { error: 'agent_error', message: (e as Error).message };

const errorStatus = (e: unknown) =>
  e instanceof AwsXaaError && (e.code === 'id_token_expired' || (e.code === 'invalid_grant' && e.step === 2)) ? 401 : 502;

// ---- API ------------------------------------------------------------------------------------
app.get('/api/me', (req, res) => {
  res.set('X-Aws-Chatbot', '1');
  const s = req.session;
  res.json({
    authenticated: Boolean(s.idToken),
    user: s.user,
    awsMcp: s.awsMcp ? { scope: s.awsMcp.scope, expiresAt: s.awsMcp.expiresAt } : null,
    tools: s.tools ?? [],
    trace: s.lastTrace ?? [],
    model: cfg.llm.model,
    mcpUrl: cfg.awsMcp.url,
    llmConfigured: cfg.llm.configured,
  });
});

app.post('/api/xaa/connect', requireLogin, async (req, res) => {
  const trace: TraceStep[] = [];
  try {
    const access = await ensureAwsMcpAccess(req, trace, true);
    res.json({ trace, scope: access.scope, expiresAt: access.expiresAt, tools: req.session.tools ?? [] });
  } catch (e) {
    res.status(errorStatus(e)).json({ ...errorBody(e), trace });
  }
});

app.post('/api/chat', requireLogin, async (req, res) => {
  const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
  if (!message || message.length > 4000) return void res.status(400).json({ error: 'invalid_message' });
  const trace: TraceStep[] = [];
  const history = req.session.history ?? [];
  const userLabel = req.session.user?.email ?? req.session.user?.name ?? req.session.user?.sub ?? 'the signed-in user';

  try {
    let access = await ensureAwsMcpAccess(req, trace);
    let out;
    try {
      out = await runAgent({ accessToken: access.accessToken, userLabel, history, message });
    } catch (e) {
      if (!(e instanceof McpAuthError)) throw e;
      access = await ensureAwsMcpAccess(req, trace, true);
      out = await runAgent({ accessToken: access.accessToken, userLabel, history, message });
    }
    req.session.history = [...history, { role: 'user' as const, content: message }, { role: 'assistant' as const, content: out.reply }].slice(-30);
    req.session.tools = out.tools;
    res.json({ reply: out.reply, toolCalls: out.toolCalls, trace, scope: access.scope, tools: out.tools, expiresAt: access.expiresAt });
  } catch (e) {
    console.error('chat error:', (e as Error).message);
    res.status(errorStatus(e)).json({ ...errorBody(e), trace });
  }
});

app.post('/api/chat/reset', requireLogin, (req, res) => {
  req.session.history = [];
  res.json({ ok: true });
});

app.use(express.static(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../public')));

const server = app.listen(cfg.port, () => {
  console.log(`AWS Chatbot on ${cfg.baseUrl}`);
  console.log(`  Okta issuer  : ${cfg.okta.issuer}  (client ${cfg.okta.clientId}, ${cfg.okta.authMethod})`);
  console.log(`  AWS MCP URL  : ${cfg.awsMcp.url}`);
  console.log(`  Auth issuer  : ${cfg.awsMcp.authIssuer || '(auto-discovered from resource metadata)'}`);
  console.log(`  Agent cid    : ${cfg.awsMcp.agentClientId || '(none — no client_id sent)'}`);
  console.log(`  LLM          : ${cfg.llm.model}${cfg.llm.configured ? '' : '  (ANTHROPIC_API_KEY / BEDROCK_API_KEY not set!)'}${process.env.ANTHROPIC_BASE_URL ? `  via ${process.env.ANTHROPIC_BASE_URL}` : ''}`);
});
server.on('error', (e: NodeJS.ErrnoException) => {
  if (e.code === 'EADDRINUSE') {
    console.error(`Port ${cfg.port} is already in use. Change AWS_CHATBOT_PORT and AWS_CHATBOT_BASE_URL.`);
    process.exit(1);
  }
  throw e;
});
