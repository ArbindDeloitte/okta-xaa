// fetch wrappers that record the calls this app sends to Kong (MCP) and to the LLM, as hops of the current run
// (see trace.ts). They only observe: the request and response go through untouched.
//
// Never recorded: the Authorization header, token text, API keys. Request bodies are summarised (JSON-RPC method, tool
// name and arguments; model name and counts), not copied.
import { addHop, currentRun } from './trace.js';
import { buildExchange } from './capture.js';

const KONG_HEADERS = ['x-kong-request-id', 'x-kong-upstream-latency', 'x-kong-proxy-latency', 'x-kong-response-latency', 'via', 'server'];

function kongHeaders(h: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of KONG_HEADERS) {
    const v = h.get(k);
    if (v) out[k] = v;
  }
  return out;
}

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}…` : s);

function asJson(body: unknown): any {
  if (typeof body !== 'string') return undefined;
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
}

function urlOf(input: Parameters<typeof fetch>[0]): URL {
  return new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
}

/** Text of an MCP tool result (the JSON-RPC `result.content[].text`), clipped. */
function mcpResultText(json: any): string | undefined {
  const content = json?.result?.content;
  if (!Array.isArray(content)) return undefined;
  return clip(content.map((c: { text?: string }) => c.text ?? '').join('\n'), 700);
}

/** fetch for the MCP client that talks to Kong's MCP route. Records each JSON-RPC POST as one hop. */
export function tracedMcpFetch(viaKong: boolean): typeof fetch {
  return async (input, init) => {
    const run = currentRun();
    const method = (init?.method ?? 'GET').toUpperCase();
    // Only the JSON-RPC POSTs matter; the optional GET event-stream probe would only add noise.
    if (!run || method !== 'POST') return fetch(input, init);

    const url = urlOf(input);
    const rpc = asJson(init?.body);
    const msg = Array.isArray(rpc) ? rpc[0] : rpc;
    const rpcMethod: string = msg?.method ?? 'request';
    const tool: string | undefined = rpcMethod === 'tools/call' ? msg?.params?.name : undefined;
    const t0 = Date.now();
    try {
      const res = await fetch(input, init);
      const ms = Date.now() - t0;
      const type = res.headers.get('content-type') ?? '';
      let text = '';
      if (!type.includes('event-stream')) text = await res.clone().text().catch(() => '');
      const json = type.includes('json') ? asJson(text) : undefined;
      const refusal = res.status >= 400 ? (asJson(text)?.message ?? clip(text, 300)) : undefined;
      addHop({
        kind: 'mcp',
        title: tool ? `tools/call ${tool}` : rpcMethod,
        ok: res.status < 400,
        status: res.status,
        ms,
        info: {
          'JSON-RPC method': rpcMethod,
          ...(tool ? { tool, arguments: msg?.params?.arguments } : {}),
          endpoint: `${url.host}${url.pathname}`,
          route: viaKong ? 'via Kong AI Gateway' : 'direct to the portal',
          ...(refusal ? { 'response body': refusal } : {}),
          ...(!refusal && tool ? { result: mcpResultText(json) } : {}),
        },
        kong: kongHeaders(res.headers),
        http: buildExchange({ method, url: url.href, headers: new Headers(init?.headers), body: init?.body }, { status: res.status, statusText: res.statusText, headers: res.headers, text, streamed: type.includes('event-stream') }),
      }, run);
      return res;
    } catch (e) {
      addHop({
        kind: 'mcp', title: tool ? `tools/call ${tool}` : rpcMethod, ok: false, ms: Date.now() - t0,
        info: { 'JSON-RPC method': rpcMethod, ...(tool ? { tool } : {}), endpoint: `${url.host}${url.pathname}`, error: (e as Error).message },
        http: buildExchange({ method, url: url.href, headers: new Headers(init?.headers), body: init?.body }, undefined, (e as Error).message),
      }, run);
      throw e;
    }
  };
}

/** fetch for the Anthropic client (Messages API), sent via Kong's AI route when configured. Records each call as one hop. */
export function tracedLlmFetch(viaKong: boolean): typeof fetch {
  return async (input, init) => {
    const run = currentRun();
    if (!run) return fetch(input, init);
    const url = urlOf(input);
    const req = asJson(init?.body);
    const call = run.hops.filter((h) => h.kind === 'llm').length + 1;
    const t0 = Date.now();
    try {
      const res = await fetch(input, init);
      const ms = Date.now() - t0;
      const text = await res.clone().text().catch(() => '');
      const json = asJson(text);
      const toolUses = Array.isArray(json?.content) ? json.content.filter((b: { type: string }) => b.type === 'tool_use').map((b: { name: string }) => b.name) : [];
      addHop({
        kind: 'llm',
        title: `LLM request #${call}`,
        ok: res.ok,
        status: res.status,
        ms,
        info: {
          model: req?.model,
          endpoint: `${url.host}${url.pathname}`,
          route: viaKong ? 'via Kong AI Gateway' : 'direct',
          'messages sent': Array.isArray(req?.messages) ? req.messages.length : undefined,
          'tools offered': Array.isArray(req?.tools) ? req.tools.length : undefined,
          ...(res.ok
            ? { 'input tokens': json?.usage?.input_tokens, 'output tokens': json?.usage?.output_tokens, 'stop reason': json?.stop_reason, 'asked to call': toolUses.length ? toolUses.join(', ') : undefined }
            : { 'response body': clip(text, 300) }),
        },
        kong: kongHeaders(res.headers),
        http: buildExchange({ method: (init?.method ?? 'POST'), url: url.href, headers: new Headers(init?.headers), body: init?.body }, { status: res.status, statusText: res.statusText, headers: res.headers, text }),
      }, run);
      return res;
    } catch (e) {
      addHop({
        kind: 'llm', title: `LLM request #${call}`, ok: false, ms: Date.now() - t0,
        info: { model: req?.model, endpoint: `${url.host}${url.pathname}`, error: (e as Error).message },
        http: buildExchange({ method: (init?.method ?? 'POST'), url: url.href, headers: new Headers(init?.headers), body: init?.body }, undefined, (e as Error).message),
      }, run);
      throw e;
    }
  };
}
