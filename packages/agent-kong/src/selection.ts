// What a browser session has chosen for the token exchange, and where that sends step 3:
//   access profile  : Full access / Read-only (which scopes are asked for)
//   authorization server : "retail" = the custom Retail Auth server (the default, and the only behaviour before this option existed)
//                          "okta"   = Okta's own custom authorization server, the one packages/xaa-probe tests
// Anything not chosen stays as it was, and a session that has never chosen behaves exactly as it always did (Retail Auth).
import { cfg, isProfileId, type ProfileId } from './config.js';
import type { XaaTarget } from './xaa.js';
import { audienceOf } from './tokens.js';

export type AuthServerId = 'retail' | 'okta';
export const isAuthServerId = (v: unknown): v is AuthServerId => v === 'retail' || v === 'okta';

/** Okta's server is only offered when its issuer is configured (XAA_PROBE_TARGET_ISSUER / AGENT_KONG_OKTA_AS_ISSUER). */
export const oktaAsAvailable = () => Boolean(cfg.oktaAs.issuer);

export type Selection = { profile?: ProfileId; authServer?: AuthServerId; history?: unknown[] };

/** Where step 3 of the exchange goes for this session. Unset, or Okta's server not configured, means Retail Auth. */
export const targetOf = (s: Pick<Selection, 'authServer'>): XaaTarget =>
  s.authServer === 'okta' && oktaAsAvailable() ? { kind: 'okta', issuer: cfg.oktaAs.issuer, audience: cfg.oktaAs.audience || undefined } : { kind: 'retail' };

/**
 * Kong's MCP route for this session. Okta-issued tokens use their own route when one is configured (AGENT_KONG_OKTA_MCP_URL: a
 * separate Kong MCP server whose auth strategy trusts Okta's authorization server); everything else, including an unset session
 * and Okta mode with no separate route configured, uses the default route exactly as before.
 */
export const mcpUrlOf = (s: Pick<Selection, 'authServer'>): string => (s.authServer === 'okta' && oktaAsAvailable() && cfg.kong.oktaMcpUrl ? cfg.kong.oktaMcpUrl : cfg.kong.mcpUrl);

export const asLabel = (id: AuthServerId) => (id === 'okta' ? 'Okta authorization server' : 'Custom authorization server');

/** Shown in the call history: the access profile, plus the server when it is not the default one. */
export const runProfile = (profile: ProfileId, authServer: AuthServerId) => cfg.retail.profiles[profile].label + (authServer === 'okta' ? ' · Okta AS' : '');

/** Validates the `profile` / `authServer` a request asks for. Returns an error, or undefined when both are fine (or absent). */
export function selectionError(body: { profile?: unknown; authServer?: unknown } | undefined): { status: number; error: string; message: string } | undefined {
  if (body?.profile !== undefined && !isProfileId(body.profile)) return { status: 400, error: 'invalid_profile', message: 'Unknown access profile' };
  if (body?.authServer !== undefined && !isAuthServerId(body.authServer)) return { status: 400, error: 'invalid_auth_server', message: 'Unknown authorization server' };
  if (body?.authServer === 'okta' && !oktaAsAvailable()) {
    return { status: 400, error: 'okta_as_not_configured', message: 'Okta’s authorization server is not configured. Set XAA_PROBE_TARGET_ISSUER (or AGENT_KONG_OKTA_AS_ISSUER) in .env and restart.' };
  }
  return undefined;
}

/**
 * Applies the chosen profile and authorization server to the session (a choice left out keeps the current one). Changing either
 * starts a fresh conversation, because the token the chat uses changes.
 */
export function applySelection(session: Selection, wantedProfile: ProfileId | undefined, wantedAs: AuthServerId | undefined): { profile: ProfileId; authServer: AuthServerId; historyReset: boolean } {
  const previousProfile = session.profile ?? 'full';
  const previousAs = session.authServer ?? 'retail';
  const profile: ProfileId = wantedProfile ?? previousProfile;
  const authServer: AuthServerId = wantedAs ?? previousAs;
  session.profile = profile;
  session.authServer = authServer;
  const historyReset = profile !== previousProfile || authServer !== previousAs;
  if (historyReset) session.history = [];
  return { profile, authServer, historyReset };
}

/** The two choices for the sidebar. */
export function authServerList() {
  const hostPath = (u: string) => {
    try {
      const p = new URL(u);
      return p.host + p.pathname.replace(/\/$/, '');
    } catch {
      return u;
    }
  };
  return [
    { id: 'retail' as const, label: asLabel('retail'), detail: `Retail Auth · ${hostPath(cfg.retail.authIssuer)}`, available: true, reason: undefined as string | undefined, mcpUrl: mcpUrlOf({ authServer: 'retail' }) },
    {
      id: 'okta' as const,
      label: asLabel('okta'),
      detail: oktaAsAvailable() ? `as used by xaa-probe · ${hostPath(cfg.oktaAs.issuer)}` : 'not configured',
      available: oktaAsAvailable(),
      reason: oktaAsAvailable() ? undefined : 'Set XAA_PROBE_TARGET_ISSUER (or AGENT_KONG_OKTA_AS_ISSUER) in .env, then restart.',
      mcpUrl: mcpUrlOf({ authServer: 'okta' }),
    },
  ];
}

/**
 * What to tell the user when Kong refuses a token that Okta's authorization server issued (appended to the error from Connect).
 *   403 "Forbidden": Kong accepted the signature and issuer but a rule refused it, and it is not OPA (whose refusals read
 *                    "Refused by policy: ..."). The usual cause is the strategy's "Audience required" not equal to the token's aud.
 *   otherwise (401): Kong does not trust this issuer on that route at all.
 */
export function oktaRefusalAdvice(message: string, claims: Record<string, unknown> | undefined): string {
  if (/forbidden/i.test(message)) {
    return ` \u2014 Kong accepted this token\u2019s signature and issuer but refused it (403 Forbidden, which is not OPA\u2019s \u201cRefused by policy\u201d message). Most likely the auth strategy\u2019s Audience required does not equal this token\u2019s aud, which is: ${audienceOf(claims)}. Also check that the strategy requires no scopes or groups and that the route has no ACL.`;
  }
  return cfg.kong.oktaMcpUrl
    ? ' \u2014 The Okta authorization server issued the token, but Kong refused it at the Okta MCP route (AGENT_KONG_OKTA_MCP_URL). Check that route\u2019s auth strategy: its issuer must be Okta\u2019s authorization server and its required audience must equal this token\u2019s aud (decode it in the Tokens panel).'
    : ' \u2014 The Okta authorization server issued the token, but Kong\u2019s auth strategy refused it. The default route trusts only the Retail Auth issuer: create a separate MCP server in Konnect whose auth strategy trusts Okta\u2019s authorization server, and set AGENT_KONG_OKTA_MCP_URL to its URL.';
}
