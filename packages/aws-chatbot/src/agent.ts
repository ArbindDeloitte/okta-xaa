import Anthropic from '@anthropic-ai/sdk';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { cfg } from './config.js';

export type ToolInfo = { name: string; description: string };
export type ToolCall = { name: string; args: unknown; result: string; isError: boolean; ms: number };
export type ChatMessage = { role: 'user' | 'assistant'; content: string };

export class McpAuthError extends Error {}

const SYSTEM_PROMPT = (user: string) =>
  `You are an AWS Operations Assistant. You help users manage and monitor AWS services through the AWS MCP Server. You are acting on behalf of ${user}. Your access is governed by their AWS IAM permissions through Okta Cross-App Access.

Use tools to get facts; never invent resource names, ARNs, or configuration values. For destructive operations (delete, terminate, stop), confirm with the user before proceeding. If a tool is denied, explain the IAM permission that would be needed. Keep responses concise and technical. Do not use markdown tables or headings — use short bullet lists for multiple items.`;

let anthropic: Anthropic | undefined;
const getAnthropic = () =>
  (anthropic ??= new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY?.trim() || process.env.BEDROCK_API_KEY?.trim() || undefined }));

async function connectMcp(accessToken: string): Promise<Client> {
  let lastError = '';
  for (let attempt = 1; attempt <= 3; attempt++) {
    const client = new Client({ name: 'aws-chatbot', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(cfg.awsMcp.url), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
    });
    try {
      await client.connect(transport, { timeout: 10_000 });
      return client;
    } catch (e) {
      lastError = (e as Error).message ?? String(e);
      await client.close().catch(() => {});
      if (/401|unauthori[sz]ed|invalid_token/i.test(lastError)) throw new McpAuthError(lastError);
    }
  }
  throw new Error(`Cannot reach the AWS MCP server at ${cfg.awsMcp.url} (3 attempts): ${lastError}`);
}

export async function listAwsTools(accessToken: string): Promise<ToolInfo[]> {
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
