// Settings for the standalone XAA probe. Everything lives in the shared .env at the repo root.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { env, trimSlash } from './env.js';

const port = Number(env('XAA_PROBE_PORT', '3500'));
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

function loadPrivateJwk(): (JsonWebKey & { kid?: string }) | undefined {
  const file = path.resolve(repoRoot, env('AGENT_PRIVATE_KEY_FILE', '.keys/agent-private.jwk.json'));
  if (!fs.existsSync(file)) return undefined;
  const jwk = JSON.parse(fs.readFileSync(file, 'utf8')) as JsonWebKey & { kid?: string };
  const kidOverride = process.env.AGENT_KEY_ID?.trim();
  if (kidOverride) jwk.kid = kidOverride;
  return jwk;
}

export const cfg = {
  port,
  baseUrl: trimSlash(env('XAA_PROBE_BASE_URL', `http://localhost:${port}`)),
  sessionSecret: env('SESSION_SECRET', 'dev-only-change-me'),

  /** The enterprise IdP (same Okta org as everything else in this project). Signs in here directly -- no relay. */
  oktaIssuer: trimSlash(env('OKTA_ISSUER')),

  /**
   * Which Okta-registered identity this probe signs in and authenticates AS. Reuses the main Ops Agent's OWN
   * identity (AGENT_CLIENT_ID + its private key) rather than registering a new one: private_key_jwt against
   * OKTA_ISSUER is already proven working end-to-end (Direct XAA uses it all session). The Bridge's own identity
   * was tried first and rejected (its BRIDGE_CLIENT_SECRET is a Bridge-specific "Client Secret Proxy" value, not
   * the real secret the org token endpoint expects -- not something to fix by touching that live app's secret).
   * This DOES need its own new, additive resource connection in Okta: Retail Ops Agent -> Authorization server ->
   * whatever XAA_PROBE_TARGET_ISSUER points at (the main agent has no connection to it yet).
   */
  clientId: env('AGENT_CLIENT_ID'),
  privateJwk: loadPrivateJwk(),

  /** The authorization server to test: accepts an ID-JAG directly, bypassing retail-auth entirely. */
  targetIssuer: trimSlash(env('XAA_PROBE_TARGET_ISSUER', '')),
  /** RFC 8707 resource indicator / audience for that server (its "Default Audience" in Okta). Optional. */
  targetAudience: env('XAA_PROBE_AUDIENCE', ''),

  scopes: env('XAA_PROBE_SCOPES', 'products:read inventory:read orders:read customers:read orders:write returns:read returns:write')
    .split(/\s+/)
    .filter(Boolean),

  /** What the probe exchanges for the ID-JAG: id_token (no extra grant needed) | refresh_token (needs offline_access). */
  subjectToken: ((v) => (v === 'refresh_token' ? 'refresh_token' : 'id_token'))(env('XAA_PROBE_SUBJECT_TOKEN', 'id_token')),

  /** Optional: after minting the access token, try one real MCP call against the live portal with it. */
  mcpUrl: env('RETAIL_MCP_URL', ''),
};

/** Settings that must be present before the probe can start, with what each one is. */
export function missingConfig(): string[] {
  const need: [string, string][] = [
    ['OKTA_ISSUER', 'the enterprise IdP'],
    ['AGENT_CLIENT_ID', "the main Ops Agent's client id -- this probe signs in and authenticates as it"],
    ['XAA_PROBE_TARGET_ISSUER', "the authorization server to test, e.g. the one behind the Bridge's resource connection"],
  ];
  const missing = need.filter(([k]) => !process.env[k]?.trim()).map(([k, what]) => `${k}  (${what})`);
  if (!cfg.privateJwk) missing.push(`${path.resolve(repoRoot, env('AGENT_PRIVATE_KEY_FILE', '.keys/agent-private.jwk.json'))}  (the agent's private key; run "npm run gen:key")`);
  return missing;
}
