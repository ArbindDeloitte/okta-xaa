// Pre-flight check: confirms every component the demo depends on is healthy, so a dead one is found BEFORE the client is
// watching. Nothing here changes data, and none of these calls is recorded in the call history or the tally.
//
// What each check proves (and how, since this app cannot reach OPA directly: it only listens on the Kong box):
//   okta           Okta's discovery document answers.
//   okta-session   the signed-in session has the refresh token Cross App Access needs.
//   exchange       a FRESH Okta -> ID-JAG -> Retail access-token exchange works (also gives the token for the checks below).
//   retail-auth    the Retail authorization server and its signing keys (JWKS) answer.
//   portal         the Retail Portal answers (its public resource metadata).
//   kong           Kong's MCP route is up and demands a token (no token -> 401).
//   kong-token     Kong's auth strategy accepts the token the Retail auth server just issued.
//   opa            OPA is deciding: a tools/call for a tool that does not exist is refused by the policy ("not known to this
//                  policy"). That refusal can only come from OPA, and the call is never forwarded to the portal.
//   kong-upstream  Kong forwards an allowed call (initialize) to the portal (catches Strip path / Preserve host mistakes).
//   llm            the model answers through the gateway (a real one-token request).
import { cfg } from './config.js';
import type { RetailAccess } from './xaa.js';
import { audienceOf } from './tokens.js';

export type CheckId = 'okta' | 'okta-session' | 'exchange' | 'retail-auth' | 'portal' | 'kong' | 'kong-token' | 'opa' | 'kong-upstream' | 'llm';
export type Status = 'pending' | 'running' | 'pass' | 'warn' | 'fail' | 'skip';
export type CheckResult = { id: CheckId; group: string; name: string; status: Status; ms?: number; detail?: string; hint?: string };
export type Summary = { pass: number; warn: number; fail: number; skip: number; ms: number; ready: boolean; verdict: string };

export const CHECKS: Omit<CheckResult, 'status'>[] = [
  { id: 'okta', group: 'Okta', name: 'Okta is reachable' },
  { id: 'okta-session', group: 'Okta', name: 'Your sign-in can be exchanged (refresh token present)' },
  { id: 'exchange', group: 'Okta', name: 'Cross App Access exchange (Okta to Retail Auth)' },
  { id: 'retail-auth', group: 'Retail Auth', name: 'Authorization server and its signing keys' },
  { id: 'portal', group: 'Portal', name: 'Retail Portal is up' },
  { id: 'kong', group: 'Kong', name: 'MCP route is up and demands a token' },
  { id: 'kong-token', group: 'Kong', name: 'Kong accepts the access token' },
  { id: 'opa', group: 'OPA', name: 'OPA policy is deciding' },
  { id: 'kong-upstream', group: 'Kong', name: 'Kong forwards allowed calls to the portal' },
  { id: 'llm', group: 'LLM route', name: 'Model answers through the gateway' },
];

export type Deps = {
  hasRefreshToken: boolean;
  requestedScopes: string[];
  /** Fresh Cross App Access exchange for the signed-in user (throws with a readable message on failure). */
  getAccess: () => Promise<RetailAccess>;
  /** A real one-token request to the model through the same client the agent uses. */
  pingLlm: () => Promise<{ model: string }>;
  /** The authorization server this session exchanges with (default: Retail Auth, as before). Okta's own server is checked via its metadata. */
  authServer?: { kind: 'retail' | 'okta'; issuer: string };
  /** Kong's MCP route for this session (default: KONG_RETAIL_MCP_URL) */
  mcpUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
};

type Outcome = Pick<CheckResult, 'status' | 'detail' | 'hint'>;

const PROBE_TOOL = '__preflight_probe__';

function hostOf(url: string) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/** Turn a network-level failure into something a person can act on. */
export function netProblem(e: unknown, url: string): { detail: string; hint: string } {
  const err = e as { name?: string; message?: string; cause?: { code?: string; message?: string } };
  const code = err.cause?.code ?? '';
  const host = hostOf(url);
  if (err.name === 'TimeoutError' || err.name === 'AbortError' || /TIMEOUT|ETIMEDOUT/.test(code)) {
    return { detail: `no answer from ${host} (timed out)`, hint: 'Usually a security group or firewall blocking this machine, or the host is down. Check the inbound rule for this machine’s IP.' };
  }
  if (code === 'ECONNREFUSED') return { detail: `${host} refused the connection`, hint: 'Nothing is listening on that port. Is the service (or container) running?' };
  if (code === 'ENOTFOUND') return { detail: `${host} does not resolve`, hint: 'DNS lookup failed. Check the hostname in .env.' };
  if (/CERT|TLS|SSL/.test(code)) return { detail: `${host}: TLS problem (${code})`, hint: 'The certificate is not valid for this host name, or the proxy is not serving TLS.' };
  return { detail: `${host}: ${err.cause?.message ?? err.message ?? 'request failed'}`, hint: 'Check the URL, and that the service is running and reachable from here.' };
}

type Reply = { status: number; ms: number; text: string; headers: Headers };

async function call(f: typeof fetch, url: string, init: RequestInit, timeoutMs: number): Promise<Reply> {
  const t0 = Date.now();
  const res = await f(url, { ...init, signal: AbortSignal.timeout(timeoutMs), redirect: 'manual' });
  const text = await res.text().catch(() => '');
  return { status: res.status, ms: Date.now() - t0, text, headers: res.headers };
}

const json = (text: string): any => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

/** Body of an MCP reply: plain JSON, or the data line of an event stream. */
function rpcBody(text: string): any {
  const direct = json(text);
  if (direct) return direct;
  const line = text.split('\n').find((l) => l.startsWith('data:'));
  return line ? json(line.slice(5).trim()) : undefined;
}

const rpc = (method: string, params?: unknown) => JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
const mcpHeaders = (token?: string): Record<string, string> => ({
  'Content-Type': 'application/json',
  Accept: 'application/json, text/event-stream',
  ...(token ? { Authorization: `Bearer ${token}` } : {}),
});
const INIT = rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'preflight', version: '1' } });

const messageOf = (text: string) => String(json(text)?.message ?? text).slice(0, 200);

export function verdictOf(results: CheckResult[], ms: number): Summary {
  const count = (s: Status) => results.filter((r) => r.status === s).length;
  const fail = count('fail');
  const warn = count('warn');
  const verdict = fail
    ? `NOT ready: ${fail} check${fail === 1 ? '' : 's'} failed`
    : warn
      ? `Ready, with ${warn} warning${warn === 1 ? '' : 's'}`
      : 'All checks passed. Ready for the demo';
  return { pass: count('pass'), warn, fail, skip: count('skip'), ms, ready: fail === 0, verdict };
}

export async function runPreflight(deps: Deps, onUpdate: (r: CheckResult) => void): Promise<Summary> {
  const f = deps.fetch ?? fetch;
  const timeout = deps.timeoutMs ?? 8000;
  const t00 = Date.now();
  const results = new Map<CheckId, CheckResult>(CHECKS.map((c) => [c.id, { ...c, status: 'pending' as Status }]));
  const set = (id: CheckId, patch: Partial<CheckResult>) => {
    const next = { ...results.get(id)!, ...patch };
    results.set(id, next);
    onUpdate(next);
  };
  /** Run one check: shows it as running, times it, and turns a thrown network error into a failure with a hint. */
  const run = async (id: CheckId, url: string, fn: () => Promise<Outcome>) => {
    set(id, { status: 'running' });
    const t0 = Date.now();
    try {
      set(id, { ...(await fn()), ms: Date.now() - t0 });
    } catch (e) {
      set(id, { status: 'fail', ...netProblem(e, url), ms: Date.now() - t0 });
    }
  };

  const mcpUrl = deps.mcpUrl ?? cfg.kong.mcpUrl; // this session's Kong route (the Okta route when one is configured and chosen)
  const portalOrigin = new URL(cfg.retail.resource).origin;
  const resourcePath = new URL(cfg.retail.resource).pathname.replace(/\/+$/, '');

  // ---- checks that need nothing but the network: all at once ---------------------------------------
  const independent: Promise<void>[] = [
    run('okta', `${cfg.okta.issuer}/.well-known/openid-configuration`, async () => {
      const r = await call(f, `${cfg.okta.issuer}/.well-known/openid-configuration`, {}, timeout);
      return r.status === 200 && json(r.text)?.token_endpoint
        ? { status: 'pass', detail: `${hostOf(cfg.okta.issuer)} answers` }
        : { status: 'fail', detail: `HTTP ${r.status} from ${hostOf(cfg.okta.issuer)}`, hint: 'Check OKTA_ISSUER in .env (the org URL, no trailing path).' };
    }),

    (async () => {
      set('okta-session', { status: 'running' });
      const needs = cfg.okta.subjectToken === 'refresh_token';
      set('okta-session', needs && !deps.hasRefreshToken
        ? { status: 'fail', ms: 0, detail: 'this sign-in has no refresh token', hint: 'Sign out and sign in again. The Okta app must have the Refresh Token grant enabled.' }
        : { status: 'pass', ms: 0, detail: needs ? 'refresh token present' : 'using the ID token' });
    })(),

    (async () => {
      // Which server is checked follows the session's choice: Retail Auth (default, exactly as before) or Okta's own custom server
      const as = deps.authServer ?? { kind: 'retail' as const, issuer: cfg.retail.authIssuer };
      const isOkta = as.kind === 'okta';
      const metaUrl = `${as.issuer}/.well-known/oauth-authorization-server`;
      if (isOkta) set('retail-auth', { group: 'Okta AS', name: 'Okta authorization server and its signing keys' });
      await run('retail-auth', metaUrl, async () => {
        const meta = await call(f, metaUrl, {}, timeout);
        const metaJson = json(meta.text);
        if (meta.status !== 200 || !metaJson?.token_endpoint) {
          return {
            status: 'fail', detail: `metadata: HTTP ${meta.status}`,
            hint: isOkta ? 'Check the Okta authorization server issuer (AGENT_KONG_OKTA_AS_ISSUER or XAA_PROBE_TARGET_ISSUER).' : 'Is retail-auth running, and does RETAIL_AUTH_ISSUER match its public URL (auth.<host>)?',
          };
        }
        // Okta publishes its keys at the metadata's jwks_uri; Retail Auth serves /jwks.json (kept as it was)
        const keysUrl = isOkta ? String(metaJson.jwks_uri ?? `${as.issuer}/v1/keys`) : `${as.issuer}/jwks.json`;
        const keys = await call(f, keysUrl, {}, timeout);
        return keys.status === 200 && Array.isArray(json(keys.text)?.keys)
          ? { status: 'pass', detail: `${hostOf(as.issuer)}: metadata and ${json(keys.text).keys.length} signing key(s)` }
          : { status: 'fail', detail: `signing keys: HTTP ${keys.status}`, hint: 'Kong validates tokens against this JWKS, so it must be reachable.' };
      });
    })(),

    run('portal', `${portalOrigin}/.well-known/oauth-protected-resource${resourcePath}`, async () => {
      const r = await call(f, `${portalOrigin}/.well-known/oauth-protected-resource${resourcePath}`, {}, timeout);
      const body = json(r.text);
      if (r.status !== 200 || !body?.resource) {
        return { status: 'fail', detail: `HTTP ${r.status} from ${hostOf(portalOrigin)}`, hint: 'Is the portal running, and is Caddy routing portal.<host> to it?' };
      }
      return body.resource === cfg.retail.resource
        ? { status: 'pass', detail: `${hostOf(portalOrigin)} answers; resource ${body.resource}` }
        : { status: 'warn', detail: `portal says resource ${body.resource}, this app asks for ${cfg.retail.resource}`, hint: 'The token audience must equal the portal’s resource, or the portal will reject tokens.' };
    }),

    run('kong', mcpUrl || 'KONG_RETAIL_MCP_URL', async () => {
      if (!mcpUrl) return { status: 'fail', detail: 'KONG_RETAIL_MCP_URL is not set', hint: 'Put Kong’s MCP route URL in .env (http://<kong-host>:8000/mcp).' };
      const r = await call(f, mcpUrl, { method: 'POST', headers: mcpHeaders(), body: INIT }, timeout);
      if (r.status === 401) return { status: 'pass', detail: `${hostOf(mcpUrl)} answers 401 without a token (auth strategy enforced)` };
      if (r.status === 404) return { status: 'fail', detail: 'Kong answered 404: no route at this path', hint: 'In Konnect the MCP server needs base path /mcp, with Strip path OFF.' };
      if (r.status < 400) return { status: 'warn', detail: `Kong answered ${r.status} WITHOUT a token`, hint: 'The auth strategy is not enforced on this MCP server: anyone could call the tools. Attach the OpenID Connect strategy.' };
      return { status: 'fail', detail: `Kong answered HTTP ${r.status} without a token`, hint: `Expected 401. Kong said: ${messageOf(r.text)}` };
    }),

    run('llm', cfg.llm.viaKong || 'LLM', async () => {
      const t0 = Date.now();
      try {
        const out = await deps.pingLlm();
        return { status: 'pass', detail: `${out.model} answered in ${Date.now() - t0} ms${cfg.llm.viaKong ? ` via ${hostOf(cfg.llm.viaKong)}` : ''}` };
      } catch (e) {
        const status = (e as { status?: number }).status;
        const msg = ((e as Error).message ?? '').slice(0, 160);
        if (status === 401 || status === 403) return { status: 'fail', detail: `rejected (HTTP ${status})`, hint: 'The model API key is missing, wrong or expired. Behind Kong, check the provider key in Konnect (the Bedrock API key); otherwise the key in .env.' };
        if (status === 404) return { status: 'fail', detail: 'route not found (HTTP 404)', hint: 'The base URL should end in /ai (the SDK adds /v1/messages).' };
        if (status === 400) return { status: 'fail', detail: `request rejected (HTTP 400): ${msg}`, hint: 'The model must be the alias in Kong (claude-haiku), not the record name or the Bedrock id.' };
        if (status === 429) return { status: 'warn', detail: 'throttled (HTTP 429)', hint: 'The provider is rate-limiting. Wait a moment before the demo.' };
        if (status && status >= 500) return { status: 'fail', detail: `gateway error (HTTP ${status})`, hint: 'Kong could not reach the model. Usual causes: wrong model alias, provider endpoint, or the key.' };
        throw e; // network-level: reported with the generic hint
      }
    }),
  ];

  // ---- the token exchange, then the checks that need its token -----------------------------------
  const withToken = (async () => {
    set('exchange', { status: 'running' });
    const t0 = Date.now();
    let access: RetailAccess | undefined;
    try {
      access = await deps.getAccess();
      const missing = deps.requestedScopes.filter((s) => !access!.scope.includes(s));
      set('exchange', missing.length
        ? { status: 'warn', ms: Date.now() - t0, detail: `granted ${access.scope.join(' ')}`, hint: `Okta or the Retail auth server did not grant: ${missing.join(' ')}. The demo will behave as if those scopes were not requested.` }
        : { status: 'pass', ms: Date.now() - t0, detail: `granted ${access.scope.join(' ')}${access.role ? ` (role ${access.role})` : ''}` });
    } catch (e) {
      set('exchange', { status: 'fail', ms: Date.now() - t0, detail: ((e as Error).message ?? 'exchange failed').slice(0, 220), hint: 'Check the XAA connection in Okta (agent to Retail Portal), the user’s assignment to both apps, and that retail-auth is up.' });
    }
    if (!access) {
      for (const id of ['kong-token', 'opa', 'kong-upstream'] as CheckId[]) set(id, { status: 'skip', detail: 'needs an access token (the exchange failed)' });
      return;
    }
    if (!mcpUrl) {
      for (const id of ['kong-token', 'opa', 'kong-upstream'] as CheckId[]) set(id, { status: 'skip', detail: 'KONG_RETAIL_MCP_URL is not set' });
      return;
    }
    const token = access.accessToken;
    const aud = audienceOf(access.claims); // what the strategy's "Audience required" has to equal

    // one denied call answers two questions: did Kong accept the token, and is OPA deciding?
    const probe = (async () => {
      set('kong-token', { status: 'running' });
      set('opa', { status: 'running' });
      const t0p = Date.now();
      try {
        const r = await call(f, mcpUrl, { method: 'POST', headers: mcpHeaders(token), body: rpc('tools/call', { name: PROBE_TOOL, arguments: {} }) }, timeout);
        const ms = Date.now() - t0p;
        if (r.status === 401) {
          set('kong-token', { status: 'fail', ms, detail: `Kong rejected the token (401): ${messageOf(r.text)}`, hint: deps.authServer?.kind === 'okta'
            ? mcpUrl !== cfg.kong.mcpUrl
              ? 'Kong refused the token Okta’s authorization server just issued, at the separate Okta MCP route (AGENT_KONG_OKTA_MCP_URL). Check that route’s auth strategy: its issuer must be Okta’s authorization server and its required audience must equal this token’s aud (decode the token in the Tokens panel).'
              : 'Kong refused the token Okta’s authorization server just issued. The default route’s auth strategy trusts only the Retail Auth issuer: create a separate MCP server in Konnect whose strategy trusts Okta’s authorization server (issuer and audience) as an identity provider in Konnect, and set AGENT_KONG_OKTA_MCP_URL to its URL, or switch back to the custom authorization server.'
            : 'Kong’s auth strategy refused a token the Retail auth server just issued. Check the strategy’s issuer, its required audience (the portal /mcp URL) and that Kong can fetch the JWKS.' });
          set('opa', { status: 'skip', ms, detail: 'Kong rejected the token before asking OPA' });
          return;
        }
        set('kong-token', { status: 'pass', ms, detail: 'token accepted by the auth strategy' });
        const msg = messageOf(r.text);
        if (r.status === 403 && /Refused by policy/i.test(r.text)) {
          set('opa', { status: 'pass', ms, detail: `policy answered: “${msg}”` });
        } else if (r.status === 403) {
          set('opa', { status: 'warn', ms, detail: `refused, but not by the OPA policy: “${msg}”`, hint: `Kong answered 403, but not with the OPA policy’s own wording (“Refused by policy: …”), so a Kong rule answered first. Most likely the auth strategy’s Audience required does not equal this token’s aud, which is: ${aud}. Otherwise a scope or group required by the strategy, or a tool ACL, answered first: remove it, or the OPA scope policy is not the one deciding.` });
        } else if (r.status >= 500) {
          set('opa', { status: 'fail', ms, detail: `Kong answered ${r.status}: ${msg}`, hint: 'Kong could not get a decision from OPA and fails closed. On the Kong box: sudo docker ps (is the opa container up?), then curl http://172.17.0.1:8181/health. The policy must point at host 172.17.0.1, port 8181.' });
        } else {
          set('opa', { status: 'fail', ms, detail: `a call for a tool that does not exist was NOT refused (HTTP ${r.status})`, hint: 'The request reached the portal, so no policy decided it. Attach the retail-opa-scope policy to the MCP server in Konnect.' });
        }
      } catch (e) {
        const n = netProblem(e, mcpUrl);
        set('kong-token', { status: 'fail', ms: Date.now() - t0p, ...n });
        set('opa', { status: 'skip', ms: Date.now() - t0p, detail: 'Kong was not reachable' });
      }
    })();

    const upstream = run('kong-upstream', mcpUrl, async () => {
      const r = await call(f, mcpUrl, { method: 'POST', headers: mcpHeaders(token), body: INIT }, timeout);
      const body = rpcBody(r.text);
      const up = r.headers.get('x-kong-upstream-latency');
      if (r.status === 200 && body?.result?.serverInfo) {
        return { status: 'pass', detail: `initialize answered by ${body.result.serverInfo.name ?? 'the portal'}${up ? ` (upstream ${up} ms)` : ''}` };
      }
      if (r.status === 401 || r.status === 403) return { status: 'fail', detail: `Kong refused initialize (HTTP ${r.status}): ${messageOf(r.text)}`, hint: `initialize is allowed for any identified agent, so this points at the auth strategy or a stray ACL/policy rule.${r.status === 403 ? ` A plain 403 “Forbidden” usually means the strategy’s Audience required does not equal this token’s aud, which is: ${aud}.` : ''}` };
      if (r.status === 502 || r.status === 503 || r.status === 504) {
        return { status: 'fail', detail: `Kong could not reach the portal (HTTP ${r.status})`, hint: 'Check the MCP server’s upstream URL (bare https://portal.<host>), Base path /mcp, Strip path OFF, Preserve host OFF.' };
      }
      return { status: 'fail', detail: `unexpected answer (HTTP ${r.status}): ${messageOf(r.text)}`, hint: 'Kong reached something, but it did not answer like the portal’s MCP endpoint.' };
    });

    await Promise.all([probe, upstream]);
  })();

  await Promise.all([...independent, withToken]);
  const ordered = CHECKS.map((c) => results.get(c.id)!);
  return verdictOf(ordered, Date.now() - t00);
}
