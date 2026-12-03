// The same two-step Cross App Access dance as packages/agent/src/xaa.ts, reimplemented standalone (not imported)
// so this probe has zero code coupling to the real apps it is testing against:
//
//   1. Token Exchange (RFC 8693) at the Okta ORG authorization server: trade the signed-in user's subject token
//      for an ID-JAG scoped to cfg.targetIssuer.
//   2. JWT Bearer grant (RFC 7523) at cfg.targetIssuer itself: trade the ID-JAG for an access token. If this
//      succeeds, that authorization server accepts ID-JAGs directly -- no self-hosted server (like retail-auth)
//      is involved anywhere in this path.
//
// Client authentication at both steps is private_key_jwt, using the SAME key the main Ops Agent already uses for
// Direct XAA (see packages/agent/src/xaa.ts -> oktaClientAuth) -- proven working, and the only auth method this
// identity is actually registered with in Okta.
import crypto from 'node:crypto';
import { decodeJwt, decodeProtectedHeader, SignJWT } from 'jose';
import { cfg } from './config.js';

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
const ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';
const REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token';
const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

export type TraceStep = { step: number; title: string; status: 'ok' | 'error'; ms?: number; detail?: string; data?: unknown };
export class ProbeError extends Error {
  constructor(message: string, public code: string, public step: number) {
    super(message);
  }
}

let signingKey: Promise<CryptoKey> | undefined;
function agentSigningKey(): Promise<CryptoKey> {
  const jwk = cfg.privateJwk;
  if (!jwk) throw new Error('No private key configured');
  signingKey ??= crypto.webcrypto.subtle.importKey('jwk', jwk as crypto.webcrypto.JsonWebKey, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']);
  return signingKey;
}

/** private_key_jwt client authentication: a fresh, short-lived signed assertion per token endpoint (the `aud`). */
async function clientAuth(tokenEndpoint: string): Promise<Record<string, string>> {
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: 'RS256', ...(cfg.privateJwk?.kid ? { kid: cfg.privateJwk.kid } : {}) })
    .setIssuer(cfg.clientId)
    .setSubject(cfg.clientId)
    .setAudience(tokenEndpoint)
    .setJti(crypto.randomUUID())
    .setIssuedAt()
    .setExpirationTime('60s')
    .sign(await agentSigningKey());
  return { client_id: cfg.clientId, client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: assertion };
}

async function postForm(url: string, body: Record<string, string | undefined>) {
  const form = new URLSearchParams();
  for (const [k, v] of Object.entries(body)) if (v !== undefined) form.set(k, v);
  const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: form });
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    const type = res.headers.get('content-type') ?? 'unknown type';
    json = { error: 'invalid_response', error_description: `HTTP ${res.status} (${type}): ${text.slice(0, 200)}` };
  }
  return { ok: res.ok, status: res.status, json };
}

async function discoverTokenEndpoint(issuer: string, metadataPath: string): Promise<string> {
  const url = `${issuer}${metadataPath}`;
  const r = await fetch(url, { signal: AbortSignal.timeout(10_000) });
  const type = r.headers.get('content-type') ?? '';
  const meta = type.includes('json') ? ((await r.json().catch(() => ({}))) as { token_endpoint?: string }) : undefined;
  if (!r.ok || !meta?.token_endpoint) {
    throw new Error(`${url} returned HTTP ${r.status} (${type || 'no content type'}) instead of OAuth metadata.`);
  }
  return meta.token_endpoint;
}

export type ProbeAccess = { accessToken: string; scope: string[]; expiresIn: number; claims: Record<string, unknown> };

/** Run the full probe for the signed-in user. Appends human-readable steps to `trace`. */
export async function performProbe(subject: { idToken: string; refreshToken?: string }, trace: TraceStep[]): Promise<ProbeAccess> {
  const useRefresh = cfg.subjectToken === 'refresh_token';
  if (useRefresh && !subject.refreshToken) {
    throw new ProbeError('No refresh token in this session. Sign out and in again, or set XAA_PROBE_SUBJECT_TOKEN=id_token.', 'no_refresh_token', 1);
  }
  const idClaims = decodeJwt(subject.idToken);
  trace.push({ step: 1, title: 'User session (signed in as the main Ops Agent)', status: 'ok', detail: `sub=${idClaims.sub}${idClaims.email ? ` · ${idClaims.email}` : ''}`, data: { claims: idClaims } });

  // Step 2: Okta org AS token exchange -> ID-JAG, audience = the authorization server under test.
  const t2 = Date.now();
  let idJag: string;
  const sent = { audience: cfg.targetIssuer, resource: cfg.targetAudience || '(not sent)', scope: cfg.scopes.join(' '), client_id: cfg.clientId };
  try {
    const endpoint = await discoverTokenEndpoint(cfg.oktaIssuer, '/.well-known/openid-configuration');
    const r = await postForm(endpoint, {
      grant_type: TOKEN_EXCHANGE,
      requested_token_type: ID_JAG,
      subject_token: useRefresh ? subject.refreshToken : subject.idToken,
      subject_token_type: useRefresh ? REFRESH_TOKEN : ID_TOKEN,
      audience: cfg.targetIssuer,
      resource: cfg.targetAudience || undefined,
      scope: cfg.scopes.join(' '),
      ...(await clientAuth(endpoint)),
    });
    if (!r.ok) {
      const msg = `${r.json.error ?? 'error'}: ${r.json.error_description ?? `HTTP ${r.status}`}`;
      trace.push({ step: 2, title: 'Okta org AS: subject token → ID-JAG', status: 'error', ms: Date.now() - t2, detail: msg, data: { sent_to_okta: sent, response: r.json } });
      throw new ProbeError(`Okta refused the token exchange (${msg}). [sent audience=${sent.audience} resource=${sent.resource}]`, r.json.error ?? 'okta_error', 2);
    }
    if (r.json.issued_token_type !== ID_JAG || typeof r.json.access_token !== 'string') {
      throw new ProbeError(`Unexpected response from Okta (issued_token_type=${r.json.issued_token_type})`, 'bad_okta_response', 2);
    }
    idJag = r.json.access_token;
    const jagClaims = decodeJwt(idJag);
    trace.push({ step: 2, title: 'Okta org AS: subject token → ID-JAG', status: 'ok', ms: Date.now() - t2, detail: `granted scope: ${jagClaims.scope ?? '(none)'}`, data: { sent_to_okta: sent, header: decodeProtectedHeader(idJag), claims: jagClaims } });
  } catch (e) {
    if (e instanceof ProbeError) throw e;
    trace.push({ step: 2, title: 'Okta org AS: subject token → ID-JAG', status: 'error', ms: Date.now() - t2, detail: (e as Error).message });
    throw new ProbeError(`Could not reach Okta: ${(e as Error).message}`, 'okta_unreachable', 2);
  }

  // Step 3: present the ID-JAG directly to cfg.targetIssuer -- the whole point of this probe.
  const t3 = Date.now();
  try {
    const endpoint = await discoverTokenEndpoint(cfg.targetIssuer, '/.well-known/oauth-authorization-server');
    const r = await postForm(endpoint, { grant_type: JWT_BEARER, assertion: idJag, scope: cfg.scopes.join(' '), ...(await clientAuth(endpoint)) });
    if (!r.ok) {
      const msg = `${r.json.error ?? 'error'}: ${r.json.error_description ?? `HTTP ${r.status}`}`;
      trace.push({ step: 3, title: `${cfg.targetIssuer}: ID-JAG → access token`, status: 'error', ms: Date.now() - t3, detail: msg, data: { endpoint, response: r.json } });
      throw new ProbeError(`${cfg.targetIssuer} rejected the ID-JAG directly (${msg}). This authorization server does NOT accept ID-JAGs the way retail-auth does.`, r.json.error ?? 'target_as_error', 3);
    }
    const claims = decodeJwt(r.json.access_token);
    trace.push({ step: 3, title: `${cfg.targetIssuer}: ID-JAG → access token`, status: 'ok', ms: Date.now() - t3, detail: `scope: ${r.json.scope} · expires in ${r.json.expires_in}s. This authorization server DOES accept the ID-JAG directly.`, data: { endpoint, header: decodeProtectedHeader(r.json.access_token), claims } });
    return { accessToken: r.json.access_token, scope: String(r.json.scope ?? '').split(/\s+/).filter(Boolean), expiresIn: Number(r.json.expires_in ?? 300), claims: claims as Record<string, unknown> };
  } catch (e) {
    if (e instanceof ProbeError) throw e;
    trace.push({ step: 3, title: `${cfg.targetIssuer}: ID-JAG → access token`, status: 'error', ms: Date.now() - t3, detail: (e as Error).message });
    throw new ProbeError(`Could not reach ${cfg.targetIssuer}: ${(e as Error).message}`, 'target_as_unreachable', 3);
  }
}
