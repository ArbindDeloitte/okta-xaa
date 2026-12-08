// Agent app (Kong-fronted variant): the same XAA *requesting app* as packages/agent -- users sign in with
// Okta (OIDC + PKCE), the agent then uses Cross App Access to get a Retail Portal token on the user's
// behalf, and chats with Claude. The one difference: the final MCP tool call is sent to Kong Gateway's
// passthrough route for the Retail Portal, not to the portal directly, so Kong can validate the token and
// enforce which tools this token's scopes may call.
import express, { type NextFunction, type Request, type Response } from 'express';
import session from 'express-session';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as oidc from 'openid-client';
import { decodeJwt } from 'jose';
import { cfg, isProfileId, type ProfileId } from './config.js';
import { listRetailTools, lockedTools, McpAuthError, pingLlm, runAgent, type ChatMessage, type ToolInfo } from './agent.js';
import { CHECKS, runPreflight } from './preflight.js';
import { buildExchange } from './capture.js';
import { tokensFor } from './tokens.js';
import { applySelection, asLabel, authServerList, mcpUrlOf, oktaAsAvailable, oktaRefusalAdvice, runProfile, selectionError, targetOf } from './selection.js';
import { agentSigningKey, oktaTokenEndpoint, performXaa, XaaError, type RetailAccess, type TraceStep, type XaaTarget } from './xaa.js';
import { addHop, clearRuns, finishRun, getRun, listRuns, liveTrace, startRun, stepsSince, subscribe, tally, withRun } from './trace.js';

declare module 'express-session' {
  interface SessionData {
    login?: { verifier: string; state: string; nonce: string };
    idToken?: string;
    refreshToken?: string;
    user?: { sub: string; name?: string; email?: string };
    retail?: RetailAccess;
    profile?: ProfileId;
    tallySince?: number;
    /** Step 1/2/3 of the last token exchange (decoded claims only), so the panel can show them after a reload */
    xaaTrace?: Omit<TraceStep, 'http'>[];
    /** which authorization server step 3 talks to; unset = Retail Auth (the original behaviour) */
    authServer?: 'retail' | 'okta';
    tools?: ToolInfo[];
    history?: ChatMessage[];
  }
}

// ---- Okta OIDC client (discovery) -----------------------------------------------------------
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
  return oidc.discovery(new URL(cfg.okta.issuer), cfg.okta.clientId, cfg.okta.clientSecret, auth, insecure ? { execute: [oidc.allowInsecureRequests] } : undefined);
})();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use(
  session({
    name: `agent-kong.${cfg.port}.sid`,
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
      scope: cfg.okta.loginScopes,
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
    res.clearCookie(`agent-kong.${cfg.port}.sid`);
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

async function ensureRetailAccess(req: Request, trace: TraceStep[], force = false): Promise<RetailAccess> {
  const cached = req.session.retail;
  if (!force && cached && cached.expiresAt - Date.now() > 60_000) {
    trace.push({ step: 0, title: 'Reused cached Retail Portal access token', status: 'skipped', detail: `valid for another ${Math.round((cached.expiresAt - Date.now()) / 1000)}s` });
    return cached;
  }
  return withRefreshLock(req.sessionID, async () => {
    const fresh = req.session.retail;
    if (!force && fresh && fresh.expiresAt - Date.now() > 60_000) {
      trace.push({ step: 0, title: 'Reused cached Retail Portal access token', status: 'skipped', detail: `valid for another ${Math.round((fresh.expiresAt - Date.now()) / 1000)}s` });
      return fresh;
    }
    const tokens = { idToken: req.session.idToken!, refreshToken: req.session.refreshToken };
    const profile = req.session.profile ?? 'full';
    const mark = trace.length;
    let access: RetailAccess;
    try {
      access = await performXaa(tokens, trace, cfg.retail.profiles[profile].scopes, targetOf(req.session));
    } finally {
      // remember Step 1/2/3 (also when the exchange failed, so the failure stays visible) for the panel that shows them
      req.session.xaaTrace = stepsSince(trace, mark);
    }
    req.session.refreshToken = tokens.refreshToken;
    req.session.retail = access;
    req.session.tools = await listRetailTools(access.accessToken, mcpUrlOf(req.session));
    return access;
  });
}

const userLabelOf = (req: Request) => req.session.user?.email ?? req.session.user?.name ?? req.session.user?.sub;

const profileList = () => Object.entries(cfg.retail.profiles).map(([id, p]) => ({ id, label: p.label, scopes: p.scopes }));

const errorBody = (e: unknown) =>
  e instanceof XaaError ? { error: e.code, message: e.message, step: e.step } : { error: 'agent_error', message: (e as Error).message };
const errorStatus = (e: unknown) => (e instanceof XaaError && (e.code === 'id_token_expired' || (e.code === 'invalid_grant' && e.step === 2)) ? 401 : 502);

// ---- API ------------------------------------------------------------------------------------
app.get('/api/me', (req, res) => {
  res.set('X-Agent-Kong', '1');
  const s = req.session;
  res.json({
    authenticated: Boolean(s.idToken),
    user: s.user,
    retail: s.retail ? { scope: s.retail.scope, role: s.retail.role, expiresAt: s.retail.expiresAt } : null,
    tools: s.tools ?? [],
    trace: s.xaaTrace ?? [],
    lockedTools: s.retail ? lockedTools(s.tools ?? []) : [],
    profile: s.profile ?? 'full',
    profiles: profileList(),
    authServer: s.authServer === 'okta' && oktaAsAvailable() ? 'okta' : 'retail',
    authServers: authServerList(),
    model: cfg.llm.model,
    agentName: cfg.agentName,
    kongMcpUrl: mcpUrlOf(s) || null,
    idTokenExpiresAt: s.idToken ? (decodeJwt(s.idToken).exp ?? 0) * 1000 : null,
    llmConfigured: cfg.llm.configured,
  });
});

// The user's own tokens, for the "Tokens" panel (copy / decode). Real credentials: only this session's, never cached, and the
// refresh token is not included. See tokens.ts.
app.get('/api/tokens', requireLogin, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(tokensFor(req.session));
});

/** Run (or re-run) the XAA exchange without chatting, to show the flow and granted tools.
 * Body: { profile: "full" | "readonly", authServer: "retail" | "okta" }. Switching either starts a fresh conversation. */
app.post('/api/xaa/connect', requireLogin, async (req, res) => {
  const bad = selectionError(req.body);
  if (bad) return void res.status(bad.status).json({ error: bad.error, message: bad.message, trace: [] });
  const { profile, authServer, historyReset } = applySelection(req.session, req.body?.profile, req.body?.authServer);
  // Every call made while handling this request is recorded as a hop of this run (see trace.ts).
  const run = startRun({ kind: 'connect', sid: req.sessionID, user: userLabelOf(req), profile: runProfile(profile, authServer), requestedScopes: cfg.retail.profiles[profile].scopes });
  await withRun(run, async () => {
    const trace = liveTrace<TraceStep>();
    try {
      const access = await ensureRetailAccess(req, trace, true);
      finishRun(run, { grantedScope: access.scope.join(' ') });
      res.json({
        trace, scope: access.scope, role: access.role, expiresAt: access.expiresAt,
        tools: req.session.tools ?? [], lockedTools: lockedTools(req.session.tools ?? []),
        profile, profileLabel: cfg.retail.profiles[profile].label, authServer, authServerLabel: asLabel(authServer), kongMcpUrl: mcpUrlOf(req.session) || null, historyReset, runId: run.id,
      });
    } catch (e) {
      finishRun(run, { error: (e as Error).message });
      const body = errorBody(e);
      // The exchange itself worked (a token was issued) but Kong refused it: with Okta's server that is expected until Kong trusts it.
      if (authServer === 'okta' && e instanceof McpAuthError) body.message += oktaRefusalAdvice(body.message, req.session.retail?.claims);
      res.status(errorStatus(e)).json({ ...body, trace, runId: run.id });
    }
  });
});

app.post('/api/chat', requireLogin, async (req, res) => {
  const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
  if (!message || message.length > 4000) return void res.status(400).json({ error: 'invalid_message' });
  const history = req.session.history ?? [];
  const userLabel = req.session.user?.email ?? req.session.user?.name ?? req.session.user?.sub ?? 'the signed-in user';
  const profile = cfg.retail.profiles[req.session.profile ?? 'full'];
  const run = startRun({ kind: 'chat', sid: req.sessionID, user: userLabelOf(req), profile: runProfile(req.session.profile ?? 'full', req.session.authServer ?? 'retail'), requestedScopes: profile.scopes, message });

  await withRun(run, async () => {
    const trace = liveTrace<TraceStep>();
    try {
      let access = await ensureRetailAccess(req, trace);
      let out;
      try {
        out = await runAgent({ accessToken: access.accessToken, userLabel, history, message, mcpUrl: mcpUrlOf(req.session) });
      } catch (e) {
        if (!(e instanceof McpAuthError)) throw e;
        access = await ensureRetailAccess(req, trace, true);
        out = await runAgent({ accessToken: access.accessToken, userLabel, history, message, mcpUrl: mcpUrlOf(req.session) });
      }
      req.session.history = [...history, { role: 'user' as const, content: message }, { role: 'assistant' as const, content: out.reply }].slice(-30);
      req.session.tools = out.tools;
      finishRun(run, { grantedScope: access.scope.join(' '), reply: out.reply });
      res.json({ reply: out.reply, toolCalls: out.toolCalls, trace, scope: access.scope, role: access.role, tools: out.tools, lockedTools: lockedTools(out.tools), expiresAt: access.expiresAt, runId: run.id });
    } catch (e) {
      console.error('chat error:', (e as Error).message);
      finishRun(run, { error: (e as Error).message });
      res.status(errorStatus(e)).json({ ...errorBody(e), trace, runId: run.id });
    }
  });
});

app.post('/api/chat/reset', requireLogin, (req, res) => {
  req.session.history = [];
  res.json({ ok: true });
});

/** Demo helper: restore the portal's sample orders/returns (un-cancel orders, drop new RMAs) and start a fresh chat, so the
 * cancel demo can be repeated. Calls the portal directly (this is demo housekeeping, not an agent tool, so it does not go
 * through Kong) and needs a write-capable token, i.e. the Full access profile. */
app.post('/api/demo/reset', requireLogin, async (req, res) => {
  if ((req.session.profile ?? 'full') !== 'full') {
    return void res.status(409).json({ error: 'needs_full_access', message: 'Switch to Full access and reconnect first. Resetting the demo data needs the orders:write scope.' });
  }
  const profile = cfg.retail.profiles[req.session.profile ?? 'full'];
  const run = startRun({ kind: 'reset', sid: req.sessionID, user: userLabelOf(req), profile: profile.label, requestedScopes: profile.scopes });
  await withRun(run, async () => {
    const trace = liveTrace<TraceStep>();
    try {
      const access = await ensureRetailAccess(req, trace);
      const url = `${new URL(cfg.retail.resource).origin}/api/demo/reset`;
      const t0 = Date.now();
      const sentHeaders = new Headers({ Authorization: `Bearer ${access.accessToken}` });
      const r = await fetch(url, { method: 'POST', headers: sentHeaders, signal: AbortSignal.timeout(10_000) });
      const rawBody = await r.text().catch(() => '');
      const body = (() => {
        try {
          return JSON.parse(rawBody) as { restored?: { orders: number; returns: number }; message?: string };
        } catch {
          return {} as { restored?: { orders: number; returns: number }; message?: string };
        }
      })();
      addHop({
        kind: 'portal', title: 'Reset demo data', ok: r.ok, status: r.status, ms: Date.now() - t0,
        info: { endpoint: `${new URL(url).host}${new URL(url).pathname}`, route: 'direct to the portal, not via Kong', ...(r.ok ? { restored: body.restored } : { 'response body': body.message }) },
        http: buildExchange({ method: 'POST', url, headers: sentHeaders }, { status: r.status, statusText: r.statusText, headers: r.headers, text: rawBody }),
      });
      if (!r.ok) {
        finishRun(run, { grantedScope: access.scope.join(' '), error: body.message ?? `Portal answered HTTP ${r.status}` });
        return void res.status(r.status === 401 || r.status === 403 ? r.status : 502).json({ error: 'reset_failed', message: body.message ?? `Portal answered HTTP ${r.status}` });
      }
      req.session.history = [];
      finishRun(run, { grantedScope: access.scope.join(' ') });
      res.json({ ok: true, restored: body.restored });
    } catch (e) {
      finishRun(run, { error: (e as Error).message });
      res.status(502).json({ error: 'reset_failed', message: (e as Error).message });
    }
  });
});

// ---- pre-flight check: is everything the demo depends on healthy? -------------------------------
// Streams its progress as Server-Sent Events (start, one `check` per update, then `done`). It is "Connect, plus verify":
// it runs a fresh Cross App Access exchange for the chosen profile, so afterwards the session is connected. The calls it
// makes are NOT recorded in the call history or the tally. See preflight.ts for what each check proves.
const preflightRunning = new Set<string>();
app.post('/api/preflight', requireLogin, async (req, res) => {
  const bad = selectionError(req.body);
  if (bad) return void res.status(bad.status).json({ error: bad.error, message: bad.message });
  if (preflightRunning.has(req.sessionID)) return void res.status(409).json({ error: 'busy', message: 'A pre-flight check is already running.' });
  preflightRunning.add(req.sessionID);
  const { profile, authServer, historyReset } = applySelection(req.session, req.body?.profile, req.body?.authServer);
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  const send = (event: string, data: unknown) => void res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  send('start', { checks: CHECKS.map((c) => ({ ...c, status: 'pending' })), profile, profileLabel: cfg.retail.profiles[profile].label });
  try {
    const summary = await runPreflight(
      {
        hasRefreshToken: Boolean(req.session.refreshToken),
        requestedScopes: cfg.retail.profiles[profile].scopes,
        authServer: authServer === 'okta' ? { kind: 'okta', issuer: cfg.oktaAs.issuer } : { kind: 'retail', issuer: cfg.retail.authIssuer },
        mcpUrl: mcpUrlOf(req.session),
        getAccess: async () => {
          const access = await ensureRetailAccess(req, [], true);
          // Okta may rotate the refresh token during the exchange: store it now, in case the browser closes the stream early
          await new Promise<void>((resolve) => req.session.save(() => resolve()));
          return access;
        },
        pingLlm,
      },
      (r) => send('check', r),
    );
    send('done', { ...summary, profile, profileLabel: cfg.retail.profiles[profile].label, authServer, authServerLabel: asLabel(authServer), historyReset });
  } catch (e) {
    send('error', { message: (e as Error).message });
  } finally {
    preflightRunning.delete(req.sessionID);
    res.end();
  }
});

// ---- call history: live stream + stored runs (in memory, signed-in users only) ------------------
// /api/runs/stream?all=1 streams every session's runs (used by /view); without all=1 only this session's.
app.get('/api/runs/stream', requireLogin, (req, res) => subscribe(res, req.sessionID, req.query.all === '1'));
// ?mine=1 = only this session's runs (the main page's polling fallback when a proxy holds the stream back)
app.get('/api/runs', requireLogin, (req, res) => res.json({ runs: listRuns(req.query.mine === '1' ? req.sessionID : undefined) }));
// Running tally of this session's tool calls through Kong (made / allowed / blocked / failed); the counter can be restarted.
app.get('/api/tally', requireLogin, (req, res) => res.json(tally(req.sessionID, req.session.tallySince ?? 0)));
app.post('/api/tally/reset', requireLogin, (req, res) => {
  req.session.tallySince = Date.now();
  res.json(tally(req.sessionID, req.session.tallySince));
});
app.post('/api/runs/clear', requireLogin, (_req, res) => {
  clearRuns();
  res.json({ ok: true });
});
app.get('/api/runs/:id', requireLogin, (req, res) => {
  const run = getRun(String(req.params.id));
  run ? res.json(run) : res.status(404).json({ error: 'not_found' });
});
const publicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../public');
app.get('/view', (_req, res) => res.sendFile(path.join(publicDir, 'view.html')));

app.use(express.static(publicDir));

/** Warn if another program answers on this port (different processes can each hold one on Windows). */
async function selfCheck() {
  for (const host of ['127.0.0.1', '[::1]']) {
    try {
      const r = await fetch(`http://${host}:${cfg.port}/api/me`, { signal: AbortSignal.timeout(3000) });
      if (r.headers.get('x-agent-kong') !== '1') {
        console.warn(`\n!! Port ${cfg.port} is shared with ANOTHER program: http://${host}:${cfg.port} answered HTTP ${r.status}, not this app. Change AGENT_KONG_PORT and AGENT_KONG_BASE_URL (and the redirect URI in Okta).\n`);
      }
    } catch {
      /* that address family isn't bound here; fine */
    }
  }
}

const server = app.listen(cfg.port, () => {
  void selfCheck();
  console.log(`Agent (via Kong) app on ${cfg.baseUrl}`);
  console.log(`  Okta issuer   : ${cfg.okta.issuer}  (client ${cfg.okta.clientId}, ${cfg.okta.authMethod} -- same identity as packages/agent)`);
  console.log(`  Retail AS     : ${cfg.retail.authIssuer}`);
  console.log(`  Kong MCP route: ${cfg.kong.mcpUrl || '(not set! set KONG_RETAIL_MCP_URL once the Konnect MCP server entity exists)'}`);
  if (cfg.kong.oktaMcpUrl) console.log(`  Okta MCP route: ${cfg.kong.oktaMcpUrl}  (used when Okta's authorization server is chosen${oktaAsAvailable() ? '' : '; but no Okta issuer is configured, so it is unused'})`);
  console.log(`  Sign-in scopes: ${cfg.okta.loginScopes}`);
  for (const [id, p] of Object.entries(cfg.retail.profiles)) console.log(`  Profile ${id.padEnd(8)}: ${p.scopes.join(' ')}`);
  if (process.env.AGENT_KONG_SCOPES) console.warn('  (AGENT_KONG_SCOPES is no longer used; set AGENT_KONG_FULL_SCOPES / AGENT_KONG_READONLY_SCOPES, or pick a profile in the UI)');
  console.log(`  LLM           : ${cfg.llm.model}${cfg.llm.viaKong ? `  via Kong AI Gateway ${cfg.llm.viaKong}` : `${cfg.llm.configured ? '' : '  (ANTHROPIC_API_KEY / BEDROCK_API_KEY not set!)'}${process.env.ANTHROPIC_BASE_URL ? `  via ${process.env.ANTHROPIC_BASE_URL}` : ''}`}`);
  console.log(`  Add this app's redirect URI to the Okta agent app (client ${cfg.okta.clientId}): ${cfg.baseUrl}/callback`);
});
server.on('error', (e: NodeJS.ErrnoException) => {
  if (e.code === 'EADDRINUSE') {
    console.error(`Port ${cfg.port} is already in use. Change AGENT_KONG_PORT and AGENT_KONG_BASE_URL.`);
    process.exit(1);
  }
  throw e;
});
