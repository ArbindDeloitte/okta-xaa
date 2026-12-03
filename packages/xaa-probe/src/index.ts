// Standalone, throwaway diagnostic: does the authorization server behind a connection (e.g. the one the Okta MCP
// Bridge uses, "HPE order portal Bridge") accept an ID-JAG directly, the same way retail-auth does for Direct XAA?
// Deliberately a SEPARATE app from packages/agent and packages/agent-bridge -- no shared code, no shared session,
// no risk to either of those already-working apps. Signs in and authenticates AS the main Ops Agent's own Okta
// identity (AGENT_CLIENT_ID + its private key): proven working end-to-end all session for Direct XAA, and the
// only auth method that identity is actually registered with. That DOES need one new, additive resource
// connection in Okta first: Retail Ops Agent -> Authorization server -> whatever XAA_PROBE_TARGET_ISSUER is.
import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import session from 'express-session';
import * as oidc from 'openid-client';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { cfg, missingConfig } from './config.js';
import { performProbe, ProbeError, type TraceStep } from './xaa.js';

const missing = missingConfig();
if (missing.length) {
  console.error('The XAA probe needs these settings in .env:\n  ' + missing.join('\n  '));
  process.exit(1);
}

declare module 'express-session' {
  interface SessionData {
    login?: { verifier: string; state: string; nonce: string };
    subject?: { idToken: string; refreshToken?: string };
    user?: { sub?: string; email?: string };
    lastRun?: { ok: boolean; trace: TraceStep[]; mcp?: { ok: boolean; detail: string } };
  }
}

// ---- Okta OIDC client, signing in directly (no relay) ------------------------------------------------------
let signingKeyImported: Promise<CryptoKey> | undefined;
async function agentSigningKey(): Promise<CryptoKey> {
  const jwk = cfg.privateJwk;
  if (!jwk) throw new Error('No private key configured');
  signingKeyImported ??= crypto.webcrypto.subtle.importKey('jwk', jwk as crypto.webcrypto.JsonWebKey, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']);
  return signingKeyImported;
}

const oktaConfig = await (async () => {
  const r = await fetch(`${cfg.oktaIssuer}/.well-known/openid-configuration`);
  const tokenEndpoint = ((await r.json()) as { token_endpoint: string }).token_endpoint;
  const auth = oidc.PrivateKeyJwt({ key: await agentSigningKey(), kid: cfg.privateJwk?.kid }, {
    [oidc.modifyAssertion]: (_h, payload) => {
      payload.aud = tokenEndpoint;
    },
  });
  return oidc.discovery(new URL(cfg.oktaIssuer), cfg.clientId, undefined, auth);
})();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(
  session({
    name: `xaa-probe.${cfg.port}.sid`,
    secret: cfg.sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', secure: cfg.baseUrl.startsWith('https://'), maxAge: 2 * 3600_000 },
  }),
);

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

app.get('/login', async (req, res, next) => {
  try {
    const verifier = oidc.randomPKCECodeVerifier();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    req.session.login = { verifier, state, nonce };
    const url = oidc.buildAuthorizationUrl(oktaConfig, {
      redirect_uri: `${cfg.baseUrl}/callback`,
      scope: `openid profile email${cfg.subjectToken === 'refresh_token' ? ' offline_access' : ''}`,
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
  if (!login) return void res.status(400).send(page('Expired', '<h1>Login session missing or expired</h1><p><a href="/login">Try again</a>.</p>'));
  try {
    const tokens = await oidc.authorizationCodeGrant(oktaConfig, new URL(`${cfg.baseUrl}${req.originalUrl}`), {
      pkceCodeVerifier: login.verifier,
      expectedState: login.state,
      expectedNonce: login.nonce,
      idTokenExpected: true,
    });
    const claims = tokens.claims()!;
    const idToken = tokens.id_token;
    if (!idToken) throw new Error('Okta did not return an id_token');
    req.session.regenerate((err) => {
      if (err) return void res.status(500).send('Session error');
      req.session.subject = { idToken, refreshToken: tokens.refresh_token };
      req.session.user = { sub: claims.sub, email: claims.email as string | undefined };
      req.session.save(() => res.redirect('/'));
    });
  } catch (e) {
    res.status(400).send(page('Sign-in failed', `<h1>Sign-in failed</h1><p>${esc((e as Error).message)}</p><p><a href="/login">Try again</a>.</p>`));
  }
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie(`xaa-probe.${cfg.port}.sid`);
    res.redirect('/');
  });
});

app.post('/run', async (req: Request, res: Response) => {
  if (!req.session.subject) return void res.redirect('/login');
  const trace: TraceStep[] = [];
  let ok = true;
  let mcp: { ok: boolean; detail: string } | undefined;
  try {
    const access = await performProbe(req.session.subject, trace);
    if (cfg.mcpUrl) {
      const t0 = Date.now();
      try {
        const client = new Client({ name: 'xaa-probe', version: '1.0.0' });
        await client.connect(new StreamableHTTPClientTransport(new URL(cfg.mcpUrl), { requestInit: { headers: { Authorization: `Bearer ${access.accessToken}` } } }));
        const r = await client.callTool({ name: 'list_orders', arguments: { limit: 5 } });
        const text = (r.content as { text?: string }[]).map((c) => c.text ?? '').join('');
        mcp = { ok: !r.isError, detail: `list_orders (${Date.now() - t0}ms): ${text.slice(0, 500)}` };
        await client.close();
      } catch (e) {
        mcp = { ok: false, detail: `Could not call the portal with this token: ${(e as Error).message}` };
      }
    }
  } catch (e) {
    ok = false;
    if (!(e instanceof ProbeError)) console.error(e);
  }
  req.session.lastRun = { ok, trace, mcp };
  req.session.save(() => res.redirect('/'));
});

function renderStep(s: TraceStep): string {
  const color = s.status === 'ok' ? '#027a56' : '#b42318';
  const bg = s.status === 'ok' ? '#e2f6ef' : '#fde8e8';
  const details = s.data ? `<details><summary>details</summary><pre>${esc(JSON.stringify(s.data, null, 2))}</pre></details>` : '';
  return `<div style="border-left:3px solid ${color};background:${bg};padding:10px 14px;border-radius:6px;margin:10px 0">
    <strong>Step ${s.step}: ${esc(s.title)}</strong>${s.ms !== undefined ? ` <span style="color:#889">(${s.ms}ms)</span>` : ''}<br>
    <span>${esc(s.detail ?? '')}</span>${details}
  </div>`;
}

function page(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>
  body{font:15px system-ui,sans-serif;background:#f4f5f7;margin:0;padding:24px}
  main{background:#fff;max-width:860px;margin:0 auto;padding:28px;border-radius:10px;box-shadow:0 2px 12px #0002}
  h1{font-size:20px;margin:0 0 10px}.mark{background:#01a982;color:#fff;font-weight:700;padding:2px 8px;border-radius:4px;margin-right:6px}
  .muted{color:#667}code,pre{background:#eef0f3;border-radius:4px}code{padding:1px 5px}pre{white-space:pre-wrap;word-break:break-all;padding:10px;font-size:12.5px}
  button,.btn{font:inherit;padding:9px 18px;border-radius:6px;border:1px solid #01a982;background:#01a982;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
  .verdict{font-size:16px;font-weight:700;padding:14px 16px;border-radius:8px;margin:14px 0}
  details summary{cursor:pointer;color:#027a56}
</style></head><body><main>${body}</main></body></html>`;
}

app.get('/', (req, res) => {
  if (!req.session.subject) {
    res.send(page('XAA probe', `
      <h1><span class="mark">PROBE</span>Direct ID-JAG test</h1>
      <p class="muted">Standalone test: does <code>${esc(cfg.targetIssuer)}</code> accept an ID-JAG directly over RFC 7523 jwt-bearer, with no self-hosted server (like retail-auth) involved?</p>
      <p>Signs in as the main Ops Agent's own identity (<code>${esc(cfg.clientId)}</code>), which needs an enabled resource connection to that server (Authorization server type) to succeed.</p>
      <p><a class="btn" href="/login">Sign in with Okta</a></p>`));
    return;
  }
  const run = req.session.lastRun;
  const verdict = run
    ? run.ok
      ? `<div class="verdict" style="background:#e2f6ef;color:#027a56">✅ ${esc(cfg.targetIssuer)} DOES accept the ID-JAG directly.</div>`
      : `<div class="verdict" style="background:#fde8e8;color:#b42318">❌ ${esc(cfg.targetIssuer)} does NOT accept the ID-JAG directly (see the failing step below).</div>`
    : '';
  const steps = run ? run.trace.map(renderStep).join('') : '';
  const mcpBlock = run?.mcp
    ? `<div class="verdict" style="background:${run.mcp.ok ? '#e2f6ef' : '#fde8e8'};color:${run.mcp.ok ? '#027a56' : '#b42318'};font-size:14px;font-weight:400">${run.mcp.ok ? '✅' : '❌'} Real portal call with the resulting token: ${esc(run.mcp.detail)}</div>`
    : '';
  res.send(page('XAA probe', `
    <h1><span class="mark">PROBE</span>Direct ID-JAG test</h1>
    <p class="muted">Signed in as ${esc(req.session.user?.email ?? req.session.user?.sub ?? '(unknown)')}. <a href="/logout">Sign out</a></p>
    <form method="post" action="/run"><button type="submit">Run probe against ${esc(cfg.targetIssuer)}</button></form>
    ${verdict}${mcpBlock}${steps}`));
});

app.listen(cfg.port, () => {
  console.log(`XAA probe on ${cfg.baseUrl}`);
  console.log(`  Testing       : ${cfg.targetIssuer || '!! set XAA_PROBE_TARGET_ISSUER'}`);
  console.log(`  Signs in as   : ${cfg.clientId} (the main Ops Agent's own identity) directly at ${cfg.oktaIssuer}`);
  console.log(`  !! Needs: (1) ${cfg.baseUrl}/callback added to that app's Sign-in redirect URIs in Okta`);
  console.log(`            (2) a resource connection from that AI agent to the authorization server under test`);
  console.log(`  Open ${cfg.baseUrl} to run it.`);
});
