// The agent: an LLM (Claude via Anthropic/Bedrock) + an MCP client connected to the Retail Portal's MCP
// server THROUGH Kong Gateway, using the same XAA-issued access token packages/agent sends directly.
// Kong terminates the call (OIDC auth strategy validates the token; a tool ACL / OPA policy decides which
// tools this token's scopes may invoke) and only then forwards to the real retail-portal /mcp upstream.
import Anthropic from '@anthropic-ai/sdk';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { cfg } from './config.js';

export type ToolInfo = { name: string; description: string };
export type ToolCall = { name: string; args: unknown; result: string; isError: boolean; ms: number };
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
  (anthropic ??= new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY?.trim() || process.env.BEDROCK_API_KEY?.trim() || undefined }));

async function connectMcp(accessToken: string): Promise<Client> {
  if (!cfg.kong.mcpUrl) {
    throw new Error(
      'KONG_RETAIL_MCP_URL is not set. Finish creating the "New MCP server" (Passthrough) entity in Konnect for the ' +
        'Retail Portal, point it upstream at the real retail-portal /mcp, then put its Kong-exposed URL in .env.',
    );
  }
  let lastError = '';
  for (let attempt = 1; attempt <= 3; attempt++) {
    const client = new Client({ name: 'retail-agent-kong', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(cfg.kong.mcpUrl), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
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
  throw new Error(`Cannot reach the Kong-fronted MCP route at ${cfg.kong.mcpUrl} (3 attempts): ${lastError}`);
}

/** List the tools Kong exposes to this token (used to show governance in the UI; a scope/ACL-restricted
 * token may see fewer tools than the portal actually has, or none at all). */
export async function listRetailTools(accessToken: string): Promise<ToolInfo[]> {
  const mcp = await connectMcp(accessToken);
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
}): Promise<{ reply: string; toolCalls: ToolCall[]; tools: ToolInfo[] }> {
  if (!cfg.llm.configured) {
    throw new Error('ANTHROPIC_API_KEY (or BEDROCK_API_KEY) is not set. Add it to .env and restart.');
  }
  const mcp = await connectMcp(opts.accessToken);
  const toolCalls: ToolCall[] = [];
  try {
    const { tools: mcpTools } = await mcp.listTools();
    const toolInfos = mcpTools.map((t) => ({ name: t.name, description: t.description ?? '' }));

    const tools = mcpTools.map((t) => ({
      name: t.name,
      description: t.description ?? '',
      input_schema: t.inputSchema as Anthropic.Tool.InputSchema,
    }));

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
        try {
          const r = await mcp.callTool({ name: block.name, arguments: block.input as Record<string, unknown> });
          resultText = (r.content as Array<{ type: string; text?: string }>).map((c) => c.text ?? '').join('\n');
          isError = Boolean(r.isError);
        } catch (e) {
          resultText = JSON.stringify({ error: 'tool_call_failed', message: (e as Error).message });
          isError = true;
        }
        toolCalls.push({ name: block.name, args: block.input, result: resultText, isError, ms: Date.now() - t0 });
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
