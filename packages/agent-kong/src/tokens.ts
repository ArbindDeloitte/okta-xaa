// What the "Tokens" panel shows: the signed-in user's own ID token, the XAA token (the ID-JAG Okta issued in the token
// exchange) and the Retail Portal access token, each with its decoded header and claims, so a demo can show (and copy) exactly
// what is exchanged. These are real credentials, so:
//   - they are only ever returned to the session that owns them (GET /api/tokens, signed-in users only, never cached),
//   - the REFRESH token is deliberately NOT included: it is long-lived and far more powerful than these three, and nothing in
//     the demo needs it,
//   - they are never written to the call history (see capture.ts: that masks them).
import { decodeJwt, decodeProtectedHeader } from 'jose';

export type TokenView = {
  value: string;
  header: Record<string, unknown> | null;
  claims: Record<string, unknown> | null;
  /** epoch ms, from the exp claim */
  expiresAt: number | null;
};

export type TokensView = { idToken: TokenView | null; xaaToken: TokenView | null; accessToken: TokenView | null };

export function describeToken(value: string | undefined): TokenView | null {
  if (!value) return null;
  try {
    const claims = decodeJwt(value) as Record<string, unknown>;
    return {
      value,
      header: decodeProtectedHeader(value) as Record<string, unknown>,
      claims,
      expiresAt: typeof claims.exp === 'number' ? claims.exp * 1000 : null,
    };
  } catch {
    // not a JWT (an opaque token): still copyable, just not decodable
    return { value, header: null, claims: null, expiresAt: null };
  }
}

export function tokensFor(session: { idToken?: string; retail?: { accessToken?: string; idJag?: string } }): TokensView {
  return {
    idToken: describeToken(session.idToken),
    xaaToken: describeToken(session.retail?.idJag),
    accessToken: describeToken(session.retail?.accessToken),
  };
}

/** The token's `aud` claim as text (a list is joined with " | "), for messages that tell you what Kong's "Audience required" must equal. */
export function audienceOf(claims: Record<string, unknown> | undefined): string {
  const aud = claims?.aud;
  if (Array.isArray(aud)) return aud.join(' | ');
  return typeof aud === 'string' && aud ? aud : '(no aud claim)';
}
