// Records the exact HTTP request that was sent and the exact response that came back, for the "View request / response"
// button on every call in the live panel and on /view.
//
// SECRETS ARE MASKED WHEN CAPTURED, so a token never reaches the history at all (not just the display):
//   headers : Authorization, Proxy-Authorization, X-Api-Key, Api-Key, Cookie, Set-Cookie
//   fields  : access_token, refresh_token, id_token, client_secret, client_assertion, assertion, subject_token,
//             actor_token, api_key, password, secret   (in JSON bodies at any depth, and in form bodies)
// A masked value reads `<redacted JWT, 903 chars>`. Everything else is stored exactly as sent / received. Set
// AGENT_KONG_SHOW_SECRETS=true to switch masking off (a demo where the real tokens should be visible); like the portal's
// PORTAL_CONSOLE_SHOW_TOKENS it is off by default and must not be left on past a demo.
//
// Bodies are cut at MAX_BODY characters. Headers the HTTP client adds on the wire (Host, Content-Length, ...) are listed
// separately as `implicit`; the others (Accept-Encoding, Connection, ...) are not visible to the app and are not shown.

export type HttpMessage = {
  headers: Record<string, string>;
  body?: string;
  /** json / form: shown formatted (JSON is pretty-printed, form fields one per line); text: as is */
  bodyType?: 'json' | 'form' | 'text' | 'binary' | 'stream' | 'empty';
  /** size of the original body in bytes */
  bodyBytes?: number;
  truncated?: boolean;
};

export type HttpExchange = {
  request: HttpMessage & { method: string; url: string; implicit: Record<string, string> };
  response?: HttpMessage & { status: number; statusText: string };
  /** set when there was no response (connection refused, timeout, ...) */
  error?: string;
  /** names of the values that were masked, so the viewer can say so */
  masked: string[];
};

const SECRET_HEADERS = new Set(['authorization', 'proxy-authorization', 'x-api-key', 'api-key', 'cookie', 'set-cookie']);
const SECRET_FIELDS = new Set(['access_token', 'refresh_token', 'id_token', 'client_secret', 'client_assertion', 'assertion', 'subject_token', 'actor_token', 'api_key', 'apikey', 'password', 'secret']);
export const MAX_BODY = 20_000;

const showSecrets = () => process.env.AGENT_KONG_SHOW_SECRETS === 'true';

const isJwt = (v: string) => /^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(v);

/**
 * Second line of defence: masking by field name only catches the fields we know about, so anything shaped like a JWT that
 * is still in a captured string (an error message that echoes a token, an unexpected field) is masked as well.
 */
const JWT_IN_TEXT = /eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g;
function sweep(text: string, maskedNames: Set<string>): string {
  return text.replace(JWT_IN_TEXT, (m) => {
    maskedNames.add('JWT-like value');
    return mask(m);
  });
}
const mask = (v: string) => `<redacted ${isJwt(v) ? 'JWT, ' : ''}${v.length} chars>`;

/** `Bearer eyJ...` -> `Bearer <redacted JWT, 903 chars>` */
export function maskAuthorization(v: string): string {
  const m = /^(Bearer|Basic|Token)\s+(.+)$/i.exec(v);
  return m ? `${m[1]} ${mask(m[2])}` : mask(v);
}

function headerRecord(h: Headers, maskedNames: Set<string>): Record<string, string> {
  const out: Record<string, string> = {};
  h.forEach((value, name) => {
    const key = name.toLowerCase();
    if (!showSecrets() && SECRET_HEADERS.has(key)) {
      out[key] = key === 'authorization' || key === 'proxy-authorization' ? maskAuthorization(value) : mask(value);
      maskedNames.add(`${key} header`);
    } else {
      out[key] = showSecrets() ? value : sweep(value, maskedNames);
    }
  });
  return out;
}

function maskDeep(value: unknown, maskedNames: Set<string>): unknown {
  if (Array.isArray(value)) return value.map((v) => maskDeep(v, maskedNames));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (typeof v === 'string' && SECRET_FIELDS.has(k.toLowerCase())) {
        out[k] = mask(v);
        maskedNames.add(k);
      } else {
        out[k] = maskDeep(v, maskedNames);
      }
    }
    return out;
  }
  return value;
}

const clip = (text: string) => (text.length > MAX_BODY ? { text: `${text.slice(0, MAX_BODY)}\n… (cut: ${text.length - MAX_BODY} more characters)`, truncated: true } : { text, truncated: false });

function bodyOf(raw: string | undefined, contentType: string, maskedNames: Set<string>): Pick<HttpMessage, 'body' | 'bodyType' | 'bodyBytes' | 'truncated'> {
  if (raw === undefined || raw === '') return { bodyType: 'empty', bodyBytes: 0 };
  const bodyBytes = Buffer.byteLength(raw);
  const secrets = !showSecrets();
  const type = contentType.toLowerCase();
  // every body is swept for stray JWTs BEFORE it is cut, so a token can never survive by sitting past the cut point
  const clip_ = (text: string) => clip(secrets ? sweep(text, maskedNames) : text);

  if (type.includes('x-www-form-urlencoded')) {
    const lines = [...new URLSearchParams(raw).entries()].map(([k, v]) => {
      if (secrets && SECRET_FIELDS.has(k.toLowerCase())) {
        maskedNames.add(k);
        return `${k}=${mask(v)}`;
      }
      return `${k}=${v}`;
    });
    return { bodyType: 'form', bodyBytes, ...(({ text, truncated }) => ({ body: text, truncated }))(clip_(lines.join('\n'))) };
  }

  if (type.includes('json') || /^\s*[{[]/.test(raw)) {
    try {
      const parsed = JSON.parse(raw);
      const shown = JSON.stringify(secrets ? maskDeep(parsed, maskedNames) : parsed, null, 2);
      return { bodyType: 'json', bodyBytes, ...(({ text, truncated }) => ({ body: text, truncated }))(clip_(shown)) };
    } catch {
      /* not JSON after all: fall through to text */
    }
  }
  return { bodyType: 'text', bodyBytes, ...(({ text, truncated }) => ({ body: text, truncated }))(clip_(raw)) };
}

/** A request body as text (strings, form params and byte arrays), or undefined when it cannot be shown. */
function textOfBody(body: unknown): { text?: string; binary?: boolean } {
  if (body === undefined || body === null) return {};
  if (typeof body === 'string') return { text: body };
  if (body instanceof URLSearchParams) return { text: body.toString() };
  if (body instanceof Uint8Array) return { text: new TextDecoder().decode(body) };
  if (body instanceof ArrayBuffer) return { text: new TextDecoder().decode(new Uint8Array(body)) };
  return { binary: true };
}

export function buildExchange(
  req: { method: string; url: string; headers: Headers; body?: unknown },
  res?: { status: number; statusText?: string; headers: Headers; text?: string; streamed?: boolean },
  error?: string,
): HttpExchange {
  const maskedNames = new Set<string>();
  const reqHeaders = headerRecord(req.headers, maskedNames);
  const { text, binary } = textOfBody(req.body);
  const url = (() => {
    try {
      return new URL(req.url);
    } catch {
      return undefined;
    }
  })();

  const implicit: Record<string, string> = {};
  if (url && !('host' in reqHeaders)) implicit.host = url.host;
  if (text !== undefined && !('content-length' in reqHeaders)) implicit['content-length'] = String(Buffer.byteLength(text));

  const request: HttpExchange['request'] = {
    method: req.method.toUpperCase(),
    url: req.url,
    headers: reqHeaders,
    implicit,
    ...(binary ? { bodyType: 'binary' as const } : bodyOf(text, reqHeaders['content-type'] ?? '', maskedNames)),
  };

  let response: HttpExchange['response'];
  if (res) {
    const resHeaders = headerRecord(res.headers, maskedNames);
    response = {
      status: res.status,
      statusText: res.statusText ?? '',
      headers: resHeaders,
      ...(res.streamed
        ? { bodyType: 'stream' as const, body: '(an event stream: not captured)' }
        : bodyOf(res.text, resHeaders['content-type'] ?? '', maskedNames)),
    };
  }
  return { request, ...(response ? { response } : {}), ...(error ? { error } : {}), masked: [...maskedNames].sort() };
}
