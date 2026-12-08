import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { env, trimSlash } from './env.js';

// AWS's own name for a Bedrock API key; treat it as BEDROCK_API_KEY so either spelling works.
if (!process.env.BEDROCK_API_KEY?.trim() && process.env.AWS_BEARER_TOKEN_BEDROCK?.trim()) {
  process.env.BEDROCK_API_KEY = process.env.AWS_BEARER_TOKEN_BEDROCK.trim();
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

const port = Number(env('AGENT_KONG_PORT', '3700'));

// Optional: send this app's LLM calls through the Kong AI Gateway (which holds the real Bedrock key) instead of
// straight to Bedrock. The Anthropic SDK reads these two variables when its client is first created, so they are set
// here, at import time. Empty AGENT_KONG_LLM_BASE_URL = unchanged (direct to ANTHROPIC_BASE_URL / Bedrock).
const llmBaseUrl = trimSlash(env('AGENT_KONG_LLM_BASE_URL', ''));
if (llmBaseUrl) {
  process.env.ANTHROPIC_BASE_URL = llmBaseUrl;
  process.env.ANTHROPIC_API_KEY = env('AGENT_KONG_LLM_API_KEY', 'held-by-the-kong-gateway');
}

// Same Okta identity as packages/agent (the Ops Agent): this app performs the IDENTICAL Direct XAA
// exchange (AGENT_CLIENT_ID, same signing key, same Retail authorization server). The only difference
// from the Ops Agent is the very last step -- the actual MCP tool call goes through Kong Gateway
// instead of straight to the Retail Portal. Add this app's own /callback as an extra Sign-in redirect
// URI on that SAME Okta app (its client id is AGENT_CLIENT_ID below).
const authMethod = env('AGENT_AUTH_METHOD', 'private_key_jwt');
if (authMethod !== 'client_secret' && authMethod !== 'private_key_jwt') {
  throw new Error('AGENT_AUTH_METHOD must be "client_secret" or "private_key_jwt"');
}

function loadPrivateJwk(): (JsonWebKey & { kid?: string }) | undefined {
  if (authMethod !== 'private_key_jwt') return undefined;
  const file = path.resolve(repoRoot, env('AGENT_PRIVATE_KEY_FILE', '.keys/agent-private.jwk.json'));
  if (!fs.existsSync(file)) {
    throw new Error(`AGENT_AUTH_METHOD=private_key_jwt but ${file} does not exist. Run "npm run gen:key".`);
  }
  const jwk = JSON.parse(fs.readFileSync(file, 'utf8')) as JsonWebKey & { kid?: string };
  const kidOverride = process.env.AGENT_KEY_ID?.trim();
  if (kidOverride) jwk.kid = kidOverride;
  return jwk;
}

export const cfg = {
  agentName: env('AGENT_KONG_NAME', 'Ops Agent (via Kong)'),
  port,
  baseUrl: trimSlash(env('AGENT_KONG_BASE_URL', `http://localhost:${port}`)),
  sessionSecret: env('SESSION_SECRET', 'dev-only-change-me'),

  okta: {
    issuer: trimSlash(env('OKTA_ISSUER')),
    // Scopes requested at sign-in. `groups` makes Okta add the user's groups to the ID token (the "Groups claim filter" on the
    // app's Sign On tab decides which). `offline_access` gives the refresh token Cross App Access needs. If Okta rejects a scope
    // (invalid_scope at sign-in), remove it here, e.g. AGENT_KONG_LOGIN_SCOPES="openid profile email offline_access".
    loginScopes: ((): string => {
      const v = env('AGENT_KONG_LOGIN_SCOPES', 'openid profile email offline_access groups').split(/\s+/).filter(Boolean);
      if (!v.includes('openid')) throw new Error('AGENT_KONG_LOGIN_SCOPES must include "openid"');
      return [...new Set(v)].join(' ');
    })(),
    clientId: env('AGENT_CLIENT_ID'),
    clientSecret: authMethod === 'client_secret' ? env('AGENT_CLIENT_SECRET') : undefined,
    authMethod: authMethod as 'client_secret' | 'private_key_jwt',
    privateJwk: loadPrivateJwk(),
    sendResource: env('XAA_SEND_RESOURCE', 'true') === 'true',
    subjectToken: ((): 'refresh_token' | 'id_token' => {
      const v = env('XAA_SUBJECT_TOKEN', 'refresh_token');
      if (v !== 'refresh_token' && v !== 'id_token') throw new Error('XAA_SUBJECT_TOKEN must be "refresh_token" or "id_token"');
      return v;
    })(),
  },

  // The OTHER authorization server a session can target: Okta's own custom authorization server, the one packages/xaa-probe
  // tests (the ID-JAG is presented to it directly over RFC 7523, with private_key_jwt, instead of to Retail Auth). It reuses the
  // probe's settings, so there is nothing new to configure; an unset issuer just leaves the option disabled in the UI.
  oktaAs: {
    issuer: trimSlash(env('AGENT_KONG_OKTA_AS_ISSUER', env('XAA_PROBE_TARGET_ISSUER', ''))),
    /** RFC 8707 resource / audience for that server (its "Default Audience" in Okta). Optional. */
    audience: env('AGENT_KONG_OKTA_AS_AUDIENCE', env('XAA_PROBE_AUDIENCE', '')),
  },

  // The XAA target is still the Retail authorization server / Retail Portal -- unchanged from packages/agent.
  // This is what the ID-JAG audience and the minted access token's `aud` claim are about, regardless of which
  // URL the MCP call itself is actually sent to (see `kong` below).
  retail: {
    // AGENT_KONG_RETAIL_* let this app target the deployed retail-auth/portal (EC2) while the shared RETAIL_* values
    // keep pointing at whatever the other local apps use. On EC2 itself leave them unset.
    authIssuer: trimSlash(env('AGENT_KONG_RETAIL_AUTH_ISSUER', env('RETAIL_AUTH_ISSUER', 'http://localhost:5001'))),
    resource: trimSlash(env('AGENT_KONG_RETAIL_RESOURCE', env('RETAIL_RESOURCE', 'http://localhost:3001'))),
    clientId: env('RETAIL_AGENT_CLIENT_ID', 'agent-at-retail'),
    clientSecret: env('RETAIL_AGENT_CLIENT_SECRET', 'change-me-retail-secret'),
    // Two access profiles the user picks in the UI before connecting. The scopes are what this app asks Okta for;
    // Okta's XAA connection and the retail auth server may narrow them further.
    //   full     : everything (defaults to RETAIL_SCOPES, same as the Ops Agent)
    //   readonly : orders:read + products:read, used to demo Kong/OPA refusing cancel_order
    profiles: {
      full: {
        label: 'Full access',
        scopes: env(
          'AGENT_KONG_FULL_SCOPES',
          env('RETAIL_SCOPES', 'products:read inventory:read orders:read customers:read orders:write returns:read returns:write'),
        )
          .split(/\s+/)
          .filter(Boolean),
      },
      readonly: {
        label: 'Read-only',
        scopes: env('AGENT_KONG_READONLY_SCOPES', 'orders:read products:read').split(/\s+/).filter(Boolean),
      },
    },
  },

  // Where the MCP tool call itself is actually sent: Kong Gateway's passthrough route for the Retail Portal
  // MCP server (an "AI MCP Server" entity in Konnect, upstream = the same retail-portal /mcp). Kong validates
  // the access token (an OpenID Connect auth strategy, issuer = RETAIL_AUTH_ISSUER -- the same issuer the
  // token's own `iss` claim carries) and applies tool-level authorization (scope-based ACL / OPA) before
  // forwarding. retail-portal itself is unchanged and unaware Kong is in front of it.
  kong: {
    mcpUrl: trimSlash(env('KONG_RETAIL_MCP_URL', '')),
    // Optional: a SEPARATE Kong MCP server (a replica of the Retail one) whose auth strategy trusts Okta's own authorization server.
    // Used only when the session chose Okta's server; unset = Okta-issued tokens go to the same route as everything else.
    oktaMcpUrl: trimSlash(env('AGENT_KONG_OKTA_MCP_URL', '')),
  },

  llm: {
    viaKong: llmBaseUrl,
    // Behind Kong the model field must be the model's ALIAS in Kong (e.g. claude-haiku), not the Bedrock model id.
    model: llmBaseUrl
      ? env('AGENT_KONG_LLM_MODEL', 'claude-haiku')
      : env('AGENT_MODEL_ID', env('ANTHROPIC_MODEL', 'claude-opus-5-5')),
    configured: Boolean(process.env.ANTHROPIC_API_KEY?.trim() || process.env.ANTHROPIC_AUTH_TOKEN?.trim() || process.env.BEDROCK_API_KEY?.trim()),
    maxToolRounds: Number(env('AGENT_KONG_MAX_TOOL_ROUNDS', '8')),
    // Demo: also offer the model the portal's full tool catalog (src/catalog.ts), so a read-only token's agent still
    // tries cancel_order and Kong's policy visibly refuses it. Set to false to offer only what the portal lists.
    advertiseAllTools: env('AGENT_KONG_ADVERTISE_ALL_TOOLS', 'true') !== 'false',
  },
};

export type ProfileId = keyof typeof cfg.retail.profiles;
export const isProfileId = (v: unknown): v is ProfileId => typeof v === 'string' && Object.hasOwn(cfg.retail.profiles, v);
