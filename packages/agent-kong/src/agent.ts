// The agent: an LLM (Claude via Anthropic/Bedrock) + an MCP client connected to the Retail Portal's MCP
// server THROUGH Kong Gateway, using the same XAA-issued access token packages/agent sends directly.
// Kong terminates the call (OIDC auth strategy validates the token; a tool ACL / OPA policy decides which
// tools this token's scopes may invoke) and only then forwards to the real retail-portal /mcp upstream.
import Anthropic from '@anthropic-ai/sdk';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { cfg } from './config.js';
import { FULL_CATALOG } from './catalog.js';
import { tracedLlmFetch, tracedMcpFetch } from './instrument.js';

export type ToolInfo = { name: string; description: string };
/** `blocked` = Kong refused the call (HTTP 403 from its policy), as opposed to the tool itself failing. */
export type ToolCall = { name: string; args: unknown; result: string; isError: boolean; ms: number; blocked?: boolean };

/** Tools the agent knows about (src/catalog.ts) that the portal did not list for this token. Empty when the demo
 * catalog is switched off. These are advertised to the model so a call can be attempted and refused by Kong. */
export function lockedTools(live: ToolInfo[]): ToolInfo[] {
  if (!cfg.llm.advertiseAllTools) return [];
  const have = new Set(live.map((t) => t.name));
  return FULL_CATALOG.filter((t) => !have.has(t.name)).map((t) => ({ name: t.name, description: t.description }));
}

/** Kong answers a policy refusal with HTTP 403 and {"message":"Refused by policy: ..."}; pull that message out. */
function kongRefusal(e: unknown): string | undefined {
  const err = e as { code?: unknown; message?: string };
  if (err?.code !== 403) return undefined;
  const raw = err.message ?? '';
  const m = /"message"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(raw);
  return m ? m[1] : raw.replace(/^Streamable HTTP error: Error POSTing to endpoint:\s*/, '') || 'Forbidden';
}
export type ChatMessage = { role: 'user' | 'assistant'; content: string };

export class McpAuthError extends Error {}

const SYSTEM_PROMPT = (user: string) => `You are the HPE Order Operations Assistant, an AI agent that helps order-desk and support staff look up sales orders and enterprise accounts, check hardware stock across distribution centres, and handle cancellations and RMAs (return merchandise authorizations) by calling tools exposed by the HPE Order Portal. All data is sample demo data.

You are acting on behalf of ${user}. Access is governed centrally in two layers: Okta Cross App Access decides which scopes this session was granted, and Kong Gateway -- which this call is routed through on its way to the portal -- separately enforces which of your tools those scopes actually unlock. A tool call can therefore fail with an authorization error at Kong even though the Okta exchange itself succeeded. Never try to work around a restriction.

Guidelines:
- Use tools to get facts; never invent order numbers, stock levels, prices or account data.
- If a tool call is denied (by Okta's scopes or by Kong's policy), explain that it's a permission limit and suggest who could approve it.
- For actions that change data (cancel_order, create_return, which files an RMA), only act when the user has clearly asked for that action and given the details; otherwise ask. After acting, report the result.
- Be concise. Use short bullet lists for multiple records. The chat window shows plain text with only **bold** and \`code\`, so do not use markdown tables or headings.`;

let anthropic: Anthropic | undefined;
const getAnthropic = () =>
  (anthropic ??= new Anthropic({
    apiKey: process.env.ANTHROPIC_API_KEY?.trim() || process.env.BEDROCK_API_KEY?.trim() || undefined,
    fetch: tracedLlmFetch(Boolean(cfg.llm.viaKong)), // records each LLM call for the live flow / history views
  }));

/** `mcpUrl` is Kong's MCP route for this session (the default one, or the separate route for Okta-issued tokens). */
async function connectMcp(accessToken: string, mcpUrl: string = cfg.kong.mcpUrl): Promise<Client> {
  if (!mcpUrl) {
    throw new Error(
      'KONG_RETAIL_MCP_URL is not set. Finish creating the "New MCP server" (Passthrough) entity in Konnect for the ' +
        'Retail Portal, point it upstream at the real retail-portal /mcp, then put its Kong-exposed URL in .env.',
    );
  }
  let lastError = '';
  for (let attempt = 1; attempt <= 3; attempt++) {
    const client = new Client({ name: 'retail-agent-kong', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
      fetch: tracedMcpFetch(true), // records each JSON-RPC request to Kong for the live flow / history views
    });
    try {
      await client.connect(transport, { timeout: 10_000 });
      return client;
    } catch (e) {
      lastError = (e as Error).message ?? String(e);
      await client.close().catch(() => {});
      if (/401|403|unauthori[sz]ed|forbidden|invalid_token/i.test(lastError)) throw new McpAuthError(lastError);
    }
  }
  throw new Error(`Cannot reach the Kong-fronted MCP route at ${mcpUrl} (3 attempts): ${lastError}`);
}

/** One real one-token request through the same client (and route) the agent uses. For the pre-flight check. */
export async function pingLlm(): Promise<{ model: string }> {
  if (!cfg.llm.configured) {
    throw Object.assign(new Error('No model API key configured (ANTHROPIC_API_KEY or BEDROCK_API_KEY)'), { status: 401 });
  }
  // no retries: a pre-flight check should report a failure quickly, not wait through backoff
  await getAnthropic().messages.create(
    { model: cfg.llm.model, max_tokens: 1, messages: [{ role: 'user', content: 'ping' }] },
    { maxRetries: 0, timeout: 20_000 },
  );
  return { model: cfg.llm.model };
}

/** List the tools Kong exposes to this token (used to show governance in the UI; a scope/ACL-restricted
 * token may see fewer tools than the portal actually has, or none at all). */
export async function listRetailTools(accessToken: string, mcpUrl?: string): Promise<ToolInfo[]> {
  const mcp = await connectMcp(accessToken, mcpUrl);
  try {
    const { tools } = await mcp.listTools();
    return tools.map((t) => ({ name: t.name, description: t.description ?? '' }));
  } finally {
    await mcp.close();
  }
}

export async function runAgent(opts: {
  accessToken: string;
  userLabel: string;
  history: ChatMessage[];
  message: string;
  /** Kong's MCP route for this session; omitted = the default route */
  mcpUrl?: string;
}): Promise<{ reply: string; toolCalls: ToolCall[]; tools: ToolInfo[] }> {
  if (!cfg.llm.configured) {
    throw new Error('ANTHROPIC_API_KEY (or BEDROCK_API_KEY) is not set. Add it to .env and restart.');
  }
  const mcp = await connectMcp(opts.accessToken, opts.mcpUrl);
  const toolCalls: ToolCall[] = [];
  try {
    const { tools: mcpTools } = await mcp.listTools();
    const toolInfos = mcpTools.map((t) => ({ name: t.name, description: t.description ?? '' }));

    const tools: Anthropic.Tool[] = mcpTools.map((t) => ({
      name: t.name,
      description: t.description ?? '',
      input_schema: t.inputSchema as Anthropic.Tool.InputSchema,
    }));
    if (cfg.llm.advertiseAllTools) {
      const have = new Set(tools.map((t) => t.name));
      for (const t of FULL_CATALOG) if (!have.has(t.name)) tools.push({ name: t.name, description: t.description, input_schema: t.input_schema });
    }

    const messages: Anthropic.MessageParam[] = [
      ...opts.history.map((m) => ({ role: m.role, content: m.content })),
      { role: 'user', content: opts.message },
    ];

    let reply = '';
    for (let round = 0; round < cfg.llm.maxToolRounds; round++) {
      const resp = await getAnthropic().messages.create({
        model: cfg.llm.model,
        max_tokens: 16000,
        system: SYSTEM_PROMPT(opts.userLabel),
        tools,
        messages,
      });

      const text = resp.content
        .filter((b): b is Anthropic.TextBlock => b.type === 'text')
        .map((b) => b.text)
        .join('\n')
        .trim();

      if (resp.stop_reason !== 'tool_use') {
        reply = resp.stop_reason === 'max_tokens' ? `${text}\n\n(Response was cut off at the length limit.)` : text;
        break;
      }

      messages.push({ role: 'assistant', content: resp.content });
      const results: Anthropic.ToolResultBlockParam[] = [];
      for (const block of resp.content) {
        if (block.type !== 'tool_use') continue;
        const t0 = Date.now();
        let resultText = '';
        let isError = false;
        let blocked = false;
        try {
          const r = await mcp.callTool({ name: block.name, arguments: block.input as Record<string, unknown> });
          resultText = (r.content as Array<{ type: string; text?: string }>).map((c) => c.text ?? '').join('\n');
          isError = Boolean(r.isError);
        } catch (e) {
          const refusal = kongRefusal(e);
          if (refusal !== undefined) {
            blocked = true;
            resultText = JSON.stringify({ error: 'blocked_by_kong', http_status: 403, message: refusal });
          } else {
            resultText = JSON.stringify({ error: 'tool_call_failed', message: (e as Error).message });
          }
          isError = true;
        }
        toolCalls.push({ name: block.name, args: block.input, result: resultText, isError, ms: Date.now() - t0, ...(blocked ? { blocked } : {}) });
        results.push({ type: 'tool_result', tool_use_id: block.id, content: resultText, is_error: isError });
      }
      messages.push({ role: 'user', content: results });
      if (round === cfg.llm.maxToolRounds - 1) {
        reply = 'I hit the tool-call limit for one request before finishing. Please narrow the question.';
      }
    }
    return { reply, toolCalls, tools: toolInfos };
  } finally {
    await mcp.close();
  }
}
