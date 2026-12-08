// Cross App Access (XAA) client flow -- identical mechanics to packages/agent/src/xaa.ts, same identity,
// same Retail authorization server. The only thing this app does differently is WHERE it sends the final
// MCP call with the resulting access token (see config.ts `kong.mcpUrl` and agent.ts `connectMcp`).
//
//   1. Token Exchange (RFC 8693) at the ENTERPRISE IdP (Okta): trade the user's ID token for an
//      ID-JAG scoped to the Retail authorization server.
//   2. JWT Bearer grant (RFC 7523) at the RETAIL authorization server: trade the ID-JAG for an
//      access token for the Retail Portal. No browser redirect, no consent screen.
import crypto from 'node:crypto';
import { decodeJwt, decodeProtectedHeader, SignJWT } from 'jose';
import { cfg } from './config.js';
import { buildExchange, type HttpExchange } from './capture.js';

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
const ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';
const REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token';
const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

export type TraceStep = {
  step: number;
  title: string;
  status: 'ok' | 'error' | 'skipped';
  ms?: number;
  detail?: string;
  data?: unknown;
  /** the exact request and response of this step's HTTP call (secrets masked, see capture.ts) */
  http?: HttpExchange;
  /** set on step 3 when it ran against Okta's own authorization server (left unset for Retail Auth) */
  authServer?: 'okta';
};

export class XaaError extends Error {
  constructor(message: string, public code: string, public step: number) {
    super(message);
  }
}

/** Which authorization server step 3 talks to: Retail Auth (the default) or Okta's own custom authorization server. */
export type XaaTarget = { kind: 'retail' } | { kind: 'okta'; issuer: string; audience?: string };

export type RetailAccess = {
  /** which authorization server issued the access token */
  authServer?: 'retail' | 'okta';
  accessToken: string;
  /** The ID-JAG (identity assertion) Okta issued in step 2: the "XAA token". Kept so the demo can show and copy it. */
  idJag?: string;
  scope: string[];
  role?: string;
  expiresAt: number;
  claims: Record<string, unknown>;
};

// ---- endpoint discovery (cached) ------------------------------------------------------------
const cache: { oktaToken?: string; retailToken?: string } = {};

export async function oktaTokenEndpoint(): Promise<string> {
  if (!cache.oktaToken) {
    const r = await fetch(`${cfg.okta.issuer}/.well-known/openid-configuration`);
    if (!r.ok) throw new Error(`Okta discovery failed (HTTP ${r.status}) for ${cfg.okta.issuer}`);
    cache.oktaToken = ((await r.json()) as { token_endpoint: string }).token_endpoint;
  }
  return cache.oktaToken;
}

const oktaAsTokenEndpoints = new Map<string, string>();

/** Token endpoint of an Okta custom authorization server, from its public metadata (cached per issuer). */
async function oktaAsTokenEndpoint(issuer: string): Promise<string> {
  const known = oktaAsTokenEndpoints.get(issuer);
  if (known) return known;
  const url = `${issuer}/.well-known/oauth-authorization-server`;
  const r = await fetch(url, { signal: AbortSignal.timeout(10_000) });
  const type = r.headers.get('content-type') ?? '';
  const meta = type.includes('json') ? ((await r.json().catch(() => ({}))) as { token_endpoint?: string }) : undefined;
  if (!r.ok || !meta?.token_endpoint) {
    throw new Error(`${url} returned HTTP ${r.status} (${type || 'no content type'}) instead of OAuth metadata. Check AGENT_KONG_OKTA_AS_ISSUER / XAA_PROBE_TARGET_ISSUER.`);
  }
  oktaAsTokenEndpoints.set(issuer, meta.token_endpoint);
  return meta.token_endpoint;
}

async function retailTokenEndpoint(): Promise<string> {
  if (!cache.retailToken) {
    const url = `${cfg.retail.authIssuer}/.well-known/oauth-authorization-server`;
    const r = await fetch(url, { signal: AbortSignal.timeout(10_000) });
    const type = r.headers.get('content-type') ?? '';
    const meta = type.includes('json') ? ((await r.json().catch(() => ({}))) as { token_endpoint?: string }) : undefined;
    if (!r.ok || !meta?.token_endpoint) {
      throw new Error(
        `${url} returned HTTP ${r.status} (${type || 'no content type'}) instead of OAuth metadata. ` +
          'Is the retail-auth service running, and is another program using that port? Check RETAIL_AUTH_ISSUER / AUTH_PORT.',
      );
    }
    cache.retailToken = meta.token_endpoint;
  }
  return cache.retailToken;
}

// ---- Okta client authentication -------------------------------------------------------------
let signingKey: Promise<CryptoKey> | undefined;
export function agentSigningKey(): Promise<CryptoKey> {
  const jwk = cfg.okta.privateJwk;
  if (!jwk) throw new Error('No private key configured');
  signingKey ??= crypto.webcrypto.subtle.importKey(
    'jwk',
    jwk as crypto.webcrypto.JsonWebKey,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    true,
    ['sign'],
  );
  return signingKey;
}

export async function oktaClientAuth(tokenEndpoint: string): Promise<Record<string, string>> {
  if (cfg.okta.authMethod === 'client_secret') {
    return { client_id: cfg.okta.clientId, client_secret: cfg.okta.clientSecret! };
  }
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: 'RS256', kid: cfg.okta.privateJwk!.kid })
    .setIssuer(cfg.okta.clientId)
    .setSubject(cfg.okta.clientId)
    .setAudience(tokenEndpoint)
    .setJti(crypto.randomUUID())
    .setIssuedAt()
    .setExpirationTime('60s')
    .sign(await agentSigningKey());
  return { client_id: cfg.okta.clientId, client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: assertion };
}

async function postForm(url: string, body: Record<string, string | undefined>) {
  const form = new URLSearchParams();
  for (const [k, v] of Object.entries(body)) if (v !== undefined) form.set(k, v);
  const headers = new Headers({ 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' });
  const sent = { method: 'POST', url, headers, body: form };
  let res: Response;
  try {
    res = await fetch(url, { method: 'POST', headers, body: form });
  } catch (e) {
    // keep what was sent, so the failed attempt can still be inspected (the caller reads `exchange` off the error)
    throw Object.assign(e as Error, { exchange: buildExchange(sent, undefined, (e as Error).message) });
  }
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    const type = res.headers.get('content-type') ?? 'unknown type';
    json = {
      error: 'invalid_response',
      error_description: `HTTP ${res.status} (${type}), not a JSON OAuth response${type.includes('html') ? ': another program may be answering at that URL' : `: ${text.slice(0, 200)}`}`,
    };
  }
  const exchange = buildExchange(sent, { status: res.status, statusText: res.statusText, headers: res.headers, text });
  return { ok: res.ok, status: res.status, json, exchange };
}

const exchangeOf = (e: unknown) => (e as { exchange?: HttpExchange }).exchange;

export function rejectedScopes(description: string): string[] {
  const m = /\[([^\]]*)\]/.exec(description);
  return m ? m[1].split(/[\s,]+/).filter(Boolean) : [];
}

const hint = (code: string | undefined, step: 2 | 3) => {
  if (step === 2) {
    switch (code) {
      case 'invalid_target':
      case 'invalid_resource':
        return 'Okta compares `audience` with the Retail Portal app\'s Issuer URL (its XAA card) and `resource` with the connection\'s Resource indicator, and needs an ENABLED connection from this agent to that app. Check all three match what was sent.';
      case 'unauthorized_client':
      case 'access_denied':
        return 'Okta policy denied this agent for this user. Check the XAA connection between the agent and the Retail Portal app, and that the user is assigned to both apps.';
      case 'invalid_client':
        return 'Okta rejected the agent\'s client authentication (client secret / private key JWT).';
      case 'invalid_scope':
        return 'A requested scope is not allowed on the Okta XAA connection.';
      case 'invalid_grant':
        return 'The refresh token / ID token was rejected (expired, revoked, or issued to a different client). Sign in again.';
      case 'unsupported_grant_type':
        return 'Token exchange / XAA is not enabled for the agent app in Okta.';
    }
  }
  return undefined;
};

/** Run the full XAA flow for the signed-in user. Appends human-readable steps to `trace`. */
export async function performXaa(
  tokens: { idToken: string; refreshToken?: string },
  trace: TraceStep[],
  requestedScopes: string[],
  target: XaaTarget = { kind: 'retail' },
): Promise<RetailAccess> {
  const { idToken } = tokens;
  const toOkta = target.kind === 'okta';
  // who the ID-JAG is for (step 2) and what is exchanged for the access token (step 3) depends on the chosen server
  const jagAudience = toOkta ? target.issuer : cfg.retail.authIssuer;
  const jagResource = toOkta ? target.audience || undefined : cfg.okta.sendResource ? cfg.retail.resource : undefined;
  const asName = toOkta ? 'Okta authorization server' : 'Retail authorization server';
  const asTag: { authServer?: 'okta' } = toOkta ? { authServer: 'okta' } : {};
  const useRefresh = cfg.okta.subjectToken === 'refresh_token';
  if (useRefresh && !tokens.refreshToken) {
    trace.push({ step: 1, title: 'User refresh token', status: 'error', detail: 'Okta did not return a refresh token at sign-in' });
    throw new XaaError(
      'Okta did not issue a refresh token. Enable the "Refresh Token" grant on the agent\'s app in Okta (and sign in again), or set XAA_SUBJECT_TOKEN=id_token.',
      'no_refresh_token',
      1,
    );
  }
  const idClaims = decodeJwt(idToken);
  if (!useRefresh && idClaims.exp && idClaims.exp * 1000 < Date.now()) {
    trace.push({ step: 1, title: 'User ID token', status: 'error', detail: 'ID token expired' });
    throw new XaaError('Your Okta session has expired. Please sign in again.', 'id_token_expired', 1);
  }
  trace.push({
    step: 1,
    title: useRefresh ? 'User session (refresh token + ID token from Okta login)' : 'User ID token (from Okta login)',
    status: 'ok',
    detail: `sub=${idClaims.sub}${idClaims.email ? ` · ${idClaims.email}` : ''}`,
    data: { header: decodeProtectedHeader(idToken), claims: idClaims },
  });

  let idJag: string;
  const t2 = Date.now();
  const t2Title = useRefresh ? 'Okta: refresh token → ID-JAG' : 'Okta: ID token → ID-JAG';
  let scopes = [...requestedScopes];
  const sent = {
    audience: jagAudience,
    resource: jagResource ?? '(not sent)',
    scope: scopes.join(' '),
    subject_token_type: useRefresh ? REFRESH_TOKEN : ID_TOKEN,
    client_id: cfg.okta.clientId,
  };
  try {
    const endpoint = await oktaTokenEndpoint();
    const exchange = async (wanted: string[]) =>
      postForm(endpoint, {
        grant_type: TOKEN_EXCHANGE,
        requested_token_type: ID_JAG,
        subject_token: useRefresh ? tokens.refreshToken : idToken,
        subject_token_type: useRefresh ? REFRESH_TOKEN : ID_TOKEN,
        audience: jagAudience,
        resource: jagResource,
        scope: wanted.join(' '),
        ...(await oktaClientAuth(endpoint)),
      });
    let r = await exchange(scopes);
    if (!r.ok && r.json.error === 'invalid_scope') {
      const rejected = rejectedScopes(String(r.json.error_description ?? ''));
      const kept = scopes.filter((s) => !rejected.includes(s));
      if (rejected.length && kept.length) {
        trace.push({ step: 0, title: 'Okta narrowed the scopes on this connection', status: 'skipped', detail: `Not allowed: ${rejected.join(' ')}. Retrying with: ${kept.join(' ')}`, http: r.exchange });
        scopes = kept;
        sent.scope = kept.join(' ');
        r = await exchange(kept);
      }
    }
    if (!r.ok) {
      const msg = `${r.json.error ?? 'error'}: ${r.json.error_description ?? `HTTP ${r.status}`}`;
      trace.push({ step: 2, title: t2Title, status: 'error', ms: Date.now() - t2, detail: msg, data: { hint: hint(r.json.error, 2), sent_to_okta: sent, response: r.json }, http: r.exchange });
      throw new XaaError(`Okta refused the cross-app token exchange (${msg}). ${hint(r.json.error, 2) ?? ''} [sent audience=${sent.audience} resource=${sent.resource}]`.trim(), r.json.error ?? 'okta_error', 2);
    }
    if (r.json.issued_token_type !== ID_JAG || typeof r.json.access_token !== 'string') {
      trace.push({ step: 2, title: t2Title, status: 'error', ms: Date.now() - t2, detail: `unexpected response (issued_token_type=${r.json.issued_token_type})`, http: r.exchange });
      throw new XaaError(`Unexpected response from Okta (issued_token_type=${r.json.issued_token_type})`, 'bad_okta_response', 2);
    }
    idJag = r.json.access_token;
    if (useRefresh && typeof r.json.refresh_token === 'string' && r.json.refresh_token) {
      tokens.refreshToken = r.json.refresh_token;
    }
    const jagClaims = decodeJwt(idJag);
    trace.push({
      step: 2,
      title: `${t2Title} (identity assertion)`,
      status: 'ok',
      ms: Date.now() - t2,
      detail: `granted scope: ${jagClaims.scope ?? '(none)'}`,
      data: { header: decodeProtectedHeader(idJag), claims: jagClaims },
      http: r.exchange,
    });
  } catch (e) {
    if (e instanceof XaaError) throw e;
    trace.push({ step: 2, title: t2Title, status: 'error', ms: Date.now() - t2, detail: (e as Error).message, http: exchangeOf(e) });
    throw new XaaError(`Could not reach Okta: ${(e as Error).message}`, 'okta_unreachable', 2);
  }

  const t3 = Date.now();
  try {
    // Retail Auth: client_id + client_secret in the body (as before). Okta's authorization server: private_key_jwt, like the probe.
    const endpoint = toOkta ? await oktaAsTokenEndpoint(target.issuer) : await retailTokenEndpoint();
    const r = await postForm(
      endpoint,
      toOkta
        ? { grant_type: JWT_BEARER, assertion: idJag, scope: scopes.join(' '), ...(await oktaClientAuth(endpoint)) }
        : { grant_type: JWT_BEARER, assertion: idJag, scope: scopes.join(' '), client_id: cfg.retail.clientId, client_secret: cfg.retail.clientSecret },
    );
    if (!r.ok) {
      const msg = `${r.json.error ?? 'error'}: ${r.json.error_description ?? `HTTP ${r.status}`}`;
      trace.push({ step: 3, title: toOkta ? 'Okta AS: ID-JAG → access token' : 'Retail AS: ID-JAG → access token', status: 'error', ms: Date.now() - t3, detail: msg, http: r.exchange, ...asTag });
      throw new XaaError(
        `The ${asName} rejected the ID-JAG (${msg})${toOkta ? '. This Okta authorization server does not accept ID-JAGs for this agent: the agent app needs an enabled XAA connection (Authorization server type) to it' : ''}`,
        r.json.error ?? (toOkta ? 'okta_as_error' : 'retail_as_error'),
        3,
      );
    }
    const claims = decodeJwt(r.json.access_token);
    // Okta-issued tokens carry their scopes as an `scp` array; Retail Auth's as a `scope` string (also in the token response)
    const grantedScope = String(r.json.scope ?? (Array.isArray(claims.scp) ? (claims.scp as string[]).join(' ') : ''));
    trace.push({
      step: 3,
      title: `${asName}: ID-JAG → access token`,
      status: 'ok',
      ms: Date.now() - t3,
      detail: `scope: ${grantedScope}${r.json.role ? ` · user role: ${r.json.role}` : ''} · expires in ${r.json.expires_in}s`,
      data: { header: decodeProtectedHeader(r.json.access_token), claims },
      http: r.exchange,
      ...asTag,
    });
    return {
      authServer: toOkta ? 'okta' : 'retail',
      accessToken: r.json.access_token,
      idJag,
      scope: grantedScope.split(/\s+/).filter(Boolean),
      role: typeof r.json.role === 'string' ? r.json.role : undefined,
      expiresAt: Date.now() + Number(r.json.expires_in ?? 300) * 1000,
      claims: claims as Record<string, unknown>,
    };
  } catch (e) {
    if (e instanceof XaaError) throw e;
    trace.push({ step: 3, title: toOkta ? 'Okta AS: ID-JAG → access token' : 'Retail AS: ID-JAG → access token', status: 'error', ms: Date.now() - t3, detail: (e as Error).message, http: exchangeOf(e), ...asTag });
    throw new XaaError(`Could not reach the ${asName}: ${(e as Error).message}`, toOkta ? 'okta_as_unreachable' : 'retail_as_unreachable', 3);
  }
}
