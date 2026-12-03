import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { env, trimSlash } from './env.js';

// AWS's own name for a Bedrock API key; treat it as BEDROCK_API_KEY so either spelling works.
if (!process.env.BEDROCK_API_KEY?.trim() && process.env.AWS_BEARER_TOKEN_BEDROCK?.trim()) {
  process.env.BEDROCK_API_KEY = process.env.AWS_BEARER_TOKEN_BEDROCK.trim();
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

const port = Number(env('AWS_CHATBOT_PORT', '3600'));
// Every Okta-side setting here is AWS_AGENT_* / AWS_XAA_*, so this app never collides with the Ops Agent's AGENT_* / XAA_* values.
const authMethod = env('AWS_AGENT_AUTH_METHOD', 'private_key_jwt');
if (authMethod !== 'client_secret' && authMethod !== 'private_key_jwt') {
  throw new Error('AWS_AGENT_AUTH_METHOD must be "client_secret" or "private_key_jwt"');
}

function loadPrivateJwk(): (JsonWebKey & { kid?: string }) | undefined {
  if (authMethod !== 'private_key_jwt') return undefined;
  const file = path.resolve(repoRoot, env('AWS_AGENT_PRIVATE_KEY_FILE', '.keys/agent-aws-private.jwk.json'));
  if (!fs.existsSync(file)) {
    throw new Error(`AWS_AGENT_AUTH_METHOD=private_key_jwt but ${file} does not exist. Run "npm run gen:key -- --name aws".`);
  }
  const jwk = JSON.parse(fs.readFileSync(file, 'utf8')) as JsonWebKey & { kid?: string };
  const kidOverride = process.env.AWS_AGENT_KEY_ID?.trim();
  if (kidOverride) jwk.kid = kidOverride;
  return jwk;
}

export const cfg = {
  port,
  baseUrl: trimSlash(env('AWS_CHATBOT_BASE_URL', `http://localhost:${port}`)),
  sessionSecret: env('SESSION_SECRET', 'dev-only-change-me'),

  okta: {
    issuer: trimSlash(env('OKTA_ISSUER')),
    clientId: env('AWS_AGENT_CLIENT_ID'),
    clientSecret: authMethod === 'client_secret' ? env('AWS_AGENT_CLIENT_SECRET') : undefined,
    authMethod: authMethod as 'client_secret' | 'private_key_jwt',
    privateJwk: loadPrivateJwk(),
    sendResource: env('AWS_XAA_SEND_RESOURCE', 'true') === 'true',
    subjectToken: ((): 'refresh_token' | 'id_token' => {
      const v = env('AWS_XAA_SUBJECT_TOKEN', 'refresh_token');
      if (v !== 'refresh_token' && v !== 'id_token') throw new Error('AWS_XAA_SUBJECT_TOKEN must be "refresh_token" or "id_token"');
      return v;
    })(),
  },

  awsMcp: {
    url: trimSlash(env('AWS_MCP_URL', 'https://aws-mcp.us-west-2.api.aws/mcp')),
    // Auth server issuer — auto-discovered from resource metadata if empty.
    authIssuer: trimSlash(env('AWS_MCP_AUTH_ISSUER', '')),
    agentClientId: env('AWS_MCP_AGENT_CLIENT_ID', ''),
    scopes: env('AWS_MCP_SCOPES', '').split(/\s+/).filter(Boolean),
  },

  llm: {
    // AWS_AGENT_MODEL_ID overrides just this app; otherwise it shares the Ops Agent's model (AGENT_MODEL_ID, then ANTHROPIC_MODEL).
    model: env('AWS_AGENT_MODEL_ID', env('AGENT_MODEL_ID', env('ANTHROPIC_MODEL', 'claude-opus-5-5'))),
    // ANTHROPIC_BASE_URL (e.g. the Bedrock Mantle endpoint) is read from the environment by the Anthropic SDK itself.
    configured: Boolean(process.env.ANTHROPIC_API_KEY?.trim() || process.env.ANTHROPIC_AUTH_TOKEN?.trim() || process.env.BEDROCK_API_KEY?.trim()),
    maxToolRounds: Number(env('AWS_AGENT_MAX_TOOL_ROUNDS', '8')),
  },
};
