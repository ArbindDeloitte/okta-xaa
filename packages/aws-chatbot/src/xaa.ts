// Cross App Access for the AWS MCP Server.
//
//   1. Discover the AWS MCP auth server from the resource's protected-resource metadata.
//   2. Token Exchange (RFC 8693) at Okta: trade the user's ID/refresh token for an ID-JAG
//      scoped to the AWS MCP authorization server.
//   3. JWT Bearer grant (RFC 7523) at the AWS MCP auth server: trade the ID-JAG for an
//      access token usable against the AWS MCP Server.
import crypto from 'node:crypto';
import { decodeJwt, decodeProtectedHeader, SignJWT } from 'jose';
import { cfg } from './config.js';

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
};

export class AwsXaaError extends Error {
  constructor(message: string, public code: string, public step: number) {
    super(message);
  }
}

export type AwsMcpAccess = {
  accessToken: string;
  expiresAt: number;
  scope: string[];
};

// ---- endpoint discovery (cached) ------------------------------------------------------------
const cache: { oktaToken?: string; awsMcpAuthServer?: { issuerUrl: string; tokenEndpoint: string } } = {};

export async function oktaTokenEndpoint(): Promise<string> {
  if (!cache.oktaToken) {
    const r = await fetch(`${cfg.okta.issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`Okta discovery failed (HTTP ${r.status}) for ${cfg.okta.issuer}`);
    cache.oktaToken = ((await r.json()) as { token_endpoint: string }).token_endpoint;
  }
  return cache.oktaToken;
}

export async function discoverAwsMcpAuthServer(): Promise<{ issuerUrl: string; tokenEndpoint: string }> {
  if (cache.awsMcpAuthServer) return cache.awsMcpAuthServer;

  // If the issuer is explicitly configured, skip discovery of the resource metadata.
  let issuerUrl = cfg.awsMcp.authIssuer;
  if (!issuerUrl) {
    // Discover from RFC 9728 protected-resource metadata.
    const resourceUrl = new URL(cfg.awsMcp.url);
    const metaUrl = `${resourceUrl.origin}/.well-known/oauth-protected-resource${resourceUrl.pathname}`;
    const r = await fetch(metaUrl, { signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`Resource metadata fetch failed (HTTP ${r.status}) at ${metaUrl}`);
    const meta = (await r.json()) as { authorization_servers?: string[] };
    if (!meta.authorization_servers?.length) throw new Error(`No authorization_servers in resource metadata at ${metaUrl}`);
    issuerUrl = meta.authorization_servers[0].replace(/\/+$/, '');
  }

  // Discover the token endpoint from the auth server.
  const asMetaUrl = `${issuerUrl}/.well-known/oauth-authorization-server`;
  const r2 = await fetch(asMetaUrl, { signal: AbortSignal.timeout(10_000) });
  if (!r2.ok) throw new Error(`Auth server metadata fetch failed (HTTP ${r2.status}) at ${asMetaUrl}`);
  const asMeta = (await r2.json()) as { token_endpoint?: string };
  if (!asMeta.token_endpoint) throw new Error(`No token_endpoint in auth server metadata at ${asMetaUrl}`);

  cache.awsMcpAuthServer = { issuerUrl, tokenEndpoint: asMeta.token_endpoint };
  return cache.awsMcpAuthServer;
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
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: form,
  });
  const text = await res.text();
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text);
  } catch {
    const type = res.headers.get('content-type') ?? 'unknown type';
    json = {
      error: 'invalid_response',
      error_description: `HTTP ${res.status} (${type}), not a JSON OAuth response${type.includes('html') ? ': another program may be answering at that URL' : `: ${text.slice(0, 200)}`}`,
    };
  }
  return { ok: res.ok, status: res.status, json };
}

/** Run the full XAA flow for the signed-in user, targeting AWS MCP. */
export async function performAwsXaa(tokens: { idToken: string; refreshToken?: string }, trace: TraceStep[]): Promise<AwsMcpAccess> {
  const { idToken } = tokens;
  const useRefresh = cfg.okta.subjectToken === 'refresh_token';

  if (useRefresh && !tokens.refreshToken) {
    trace.push({ step: 1, title: 'User refresh token', status: 'error', detail: 'Okta did not return a refresh token at sign-in' });
    throw new AwsXaaError(
      'Okta did not issue a refresh token. Enable the "Refresh Token" grant on the agent\'s Okta app (and sign in again), or set AWS_XAA_SUBJECT_TOKEN=id_token.',
      'no_refresh_token',
      1,
    );
  }

  // Step 1: user identity
  const idClaims = decodeJwt(idToken);
  if (!useRefresh && idClaims.exp && idClaims.exp * 1000 < Date.now()) {
    trace.push({ step: 1, title: 'User ID token', status: 'error', detail: 'ID token expired' });
    throw new AwsXaaError('Your Okta session has expired. Please sign in again.', 'id_token_expired', 1);
  }
  trace.push({
    step: 1,
    title: useRefresh ? 'User session (refresh token + ID token from Okta login)' : 'User ID token (from Okta login)',
    status: 'ok',
    detail: `sub=${idClaims.sub}${idClaims.email ? ` · ${idClaims.email}` : ''}`,
    data: { header: decodeProtectedHeader(idToken), claims: idClaims },
  });

  // Discover the AWS MCP auth server before the exchange.
  let awsAuth: { issuerUrl: string; tokenEndpoint: string };
  try {
    awsAuth = await discoverAwsMcpAuthServer();
  } catch (e) {
    trace.push({ step: 1, title: 'AWS MCP auth server discovery', status: 'error', detail: (e as Error).message });
    throw new AwsXaaError(`Could not discover the AWS MCP authorization server: ${(e as Error).message}`, 'discovery_failed', 1);
  }

  // Step 2: Okta token exchange → ID-JAG
  let idJag: string;
  const t2 = Date.now();
  const t2Title = useRefresh ? 'Okta: refresh token → ID-JAG' : 'Okta: ID token → ID-JAG';
  const scopes = cfg.awsMcp.scopes.length ? cfg.awsMcp.scopes : undefined;

  try {
    const endpoint = await oktaTokenEndpoint();
    const r = await postForm(endpoint, {
      grant_type: TOKEN_EXCHANGE,
      requested_token_type: ID_JAG,
      subject_token: useRefresh ? tokens.refreshToken : idToken,
      subject_token_type: useRefresh ? REFRESH_TOKEN : ID_TOKEN,
      audience: awsAuth.issuerUrl,
      resource: cfg.okta.sendResource ? cfg.awsMcp.url : undefined,
      scope: scopes?.join(' '),
      ...(await oktaClientAuth(endpoint)),
    });

    if (!r.ok) {
      const msg = `${r.json.error ?? 'error'}: ${r.json.error_description ?? `HTTP ${r.status}`}`;
      trace.push({ step: 2, title: t2Title, status: 'error', ms: Date.now() - t2, detail: msg, data: { response: r.json } });
      throw new AwsXaaError(`Okta refused the cross-app token exchange (${msg})`, String(r.json.error ?? 'okta_error'), 2);
    }
    if (r.json.issued_token_type !== ID_JAG || typeof r.json.access_token !== 'string') {
      throw new AwsXaaError(`Unexpected response from Okta (issued_token_type=${r.json.issued_token_type})`, 'bad_okta_response', 2);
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
    });
  } catch (e) {
    if (e instanceof AwsXaaError) throw e;
    trace.push({ step: 2, title: t2Title, status: 'error', ms: Date.now() - t2, detail: (e as Error).message });
    throw new AwsXaaError(`Could not reach Okta: ${(e as Error).message}`, 'okta_unreachable', 2);
  }

  // Step 3: AWS MCP auth server jwt-bearer grant → access token
  const t3 = Date.now();
  try {
    const r = await postForm(awsAuth.tokenEndpoint, {
      grant_type: JWT_BEARER,
      assertion: idJag,
      scope: scopes?.join(' '),
      client_id: cfg.awsMcp.agentClientId || undefined,
    });
    if (!r.ok) {
      const msg = `${r.json.error ?? 'error'}: ${r.json.error_description ?? `HTTP ${r.status}`}`;
      trace.push({ step: 3, title: 'AWS MCP AS: ID-JAG → access token', status: 'error', ms: Date.now() - t3, detail: msg });
      throw new AwsXaaError(`The AWS MCP authorization server rejected the ID-JAG (${msg})`, String(r.json.error ?? 'aws_as_error'), 3);
    }
    // The AWS access token may not be a standard JWT, so decoding it is best-effort and never fails the exchange.
    let decoded: unknown = { note: 'Access token is opaque or not a standard JWT; not decoded.' };
    try {
      decoded = { header: decodeProtectedHeader(r.json.access_token as string), claims: decodeJwt(r.json.access_token as string) };
    } catch {
      /* keep the note above */
    }
    trace.push({
      step: 3,
      title: 'AWS MCP authorization server: ID-JAG → access token',
      status: 'ok',
      ms: Date.now() - t3,
      detail: `scope: ${r.json.scope ?? '(none)'} · expires in ${r.json.expires_in ?? '?'}s`,
      data: decoded,
    });
    return {
      accessToken: r.json.access_token as string,
      scope: String(r.json.scope ?? '').split(/\s+/).filter(Boolean),
      expiresAt: Date.now() + Number(r.json.expires_in ?? 300) * 1000,
    };
  } catch (e) {
    if (e instanceof AwsXaaError) throw e;
    trace.push({ step: 3, title: 'AWS MCP AS: ID-JAG → access token', status: 'error', ms: Date.now() - t3, detail: (e as Error).message });
    throw new AwsXaaError(`Could not reach the AWS MCP authorization server: ${(e as Error).message}`, 'aws_as_unreachable', 3);
  }
}
