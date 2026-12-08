// In-memory record of every call this app makes, so the UI can draw how a request flowed (live) and /view can replay it later.
//
// A RUN is one user action: "connect" (the XAA token exchange), "chat" (one message and everything it triggered) or
// "reset" (demo housekeeping). A HOP is one observed call inside a run: a token exchange, an LLM request, an MCP request
// to Kong, a direct portal call. Only what this app can actually observe is stored; what happens INSIDE Kong (token check,
// OPA) is inferred by the viewer (public/flow.js) from Kong's response, and labelled as inferred there.
//
// Nothing secret is stored: no Authorization header, no token text, no client assertions. Token CLAIMS (scope, audience...)
// are stored because they are the point of the demo. The store is a bounded ring buffer and is lost on restart.
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import type { Response } from 'express';
import type { HttpExchange } from './capture.js';

export type HopKind = 'local' | 'xaa-okta' | 'xaa-retail' | 'llm' | 'mcp' | 'portal';

export type Hop = {
  n: number;
  /** epoch ms when the call started */
  at: number;
  ms?: number;
  kind: HopKind;
  title: string;
  ok: boolean;
  /** HTTP status when the call produced one */
  status?: number;
  /** values worth showing, in display order (already free of secrets) */
  info: Record<string, unknown>;
  /** Kong's own response headers (x-kong-*, via) */
  kong?: Record<string, string>;
  /** the exact request and response (secrets masked, see capture.ts), shown by the "View request / response" button */
  http?: HttpExchange;
};

export type RunKind = 'connect' | 'chat' | 'reset';
export type Outcome = 'running' | 'ok' | 'blocked' | 'error';

export type Run = {
  id: string;
  kind: RunKind;
  startedAt: number;
  endedAt?: number;
  ms?: number;
  user?: string;
  profile?: string;
  requestedScopes?: string[];
  grantedScope?: string;
  message?: string;
  reply?: string;
  outcome: Outcome;
  error?: string;
  hops: Hop[];
};

type StoredRun = Run & { sid: string };

const MAX_RUNS = Math.max(10, Number(process.env.AGENT_KONG_MAX_RUNS) || 200);
const MAX_HOPS = 300;
const runs: StoredRun[] = [];
const als = new AsyncLocalStorage<StoredRun>();

const strip = ({ sid: _sid, ...run }: StoredRun): Run => run;

// ---- live stream (Server-Sent Events) -------------------------------------------------------------
type Client = { res: Response; sid: string; all: boolean };
const clients = new Set<Client>();

function emit(sid: string, event: string, payload: unknown) {
  const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const c of clients) if (c.all || c.sid === sid) c.res.write(frame);
}

/** Attach an SSE response. `all` = see every session's runs (the /view page); otherwise only this session's. */
export function subscribe(res: Response, sid: string, all: boolean) {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  // `hello` lets the page tell a working stream from one a proxy is holding back (it then falls back to polling)
  res.write('retry: 3000\n\nevent: hello\ndata: {}\n\n');
  const client: Client = { res, sid, all };
  clients.add(client);
  const beat = setInterval(() => res.write(': ping\n\n'), 20_000);
  res.on('close', () => {
    clearInterval(beat);
    clients.delete(client);
  });
}

// ---- runs -----------------------------------------------------------------------------------------
export function startRun(meta: { kind: RunKind; sid: string; user?: string; profile?: string; requestedScopes?: string[]; message?: string }): StoredRun {
  const run: StoredRun = {
    id: crypto.randomBytes(5).toString('hex'),
    kind: meta.kind,
    startedAt: Date.now(),
    user: meta.user,
    profile: meta.profile,
    requestedScopes: meta.requestedScopes,
    message: meta.message,
    outcome: 'running',
    hops: [],
    sid: meta.sid,
  };
  runs.push(run);
  while (runs.length > MAX_RUNS) runs.shift();
  emit(run.sid, 'run', strip(run));
  return run;
}

export const withRun = <T>(run: StoredRun, fn: () => Promise<T>): Promise<T> => als.run(run, fn);
export const currentRun = (): StoredRun | undefined => als.getStore();

export function addHop(h: Omit<Hop, 'n' | 'at'> & { at?: number }, run: StoredRun | undefined = currentRun()): Hop | undefined {
  if (!run || run.hops.length >= MAX_HOPS) return undefined;
  const hop: Hop = { ...h, n: run.hops.length + 1, at: h.at ?? Date.now() - (h.ms ?? 0) };
  run.hops.push(hop);
  emit(run.sid, 'hop', { runId: run.id, hop });
  return hop;
}

export function finishRun(run: StoredRun, patch: { grantedScope?: string; reply?: string; error?: string } = {}) {
  Object.assign(run, patch);
  run.endedAt = Date.now();
  run.ms = run.endedAt - run.startedAt;
  run.outcome = patch.error ? 'error' : run.hops.some((h) => h.kind === 'mcp' && h.status === 403) ? 'blocked' : 'ok';
  emit(run.sid, 'end', strip(run));
}

export type RunSummary = Pick<Run, 'id' | 'kind' | 'startedAt' | 'ms' | 'user' | 'profile' | 'message' | 'outcome' | 'grantedScope'> & { hops: number; blockedTools: string[] };

/** `sid` limits the list to one browser session's runs (the main page); without it, every run (the /view page). */
export const listRuns = (sid?: string): RunSummary[] =>
  [...runs].reverse().filter((r) => sid === undefined || r.sid === sid).map((r) => ({
    id: r.id, kind: r.kind, startedAt: r.startedAt, ms: r.ms, user: r.user, profile: r.profile, message: r.message, outcome: r.outcome,
    grantedScope: r.grantedScope,
    hops: r.hops.length,
    blockedTools: r.hops.filter((h) => h.kind === 'mcp' && h.status === 403).map((h) => String(h.info.tool ?? h.info.rpcMethod ?? '')),
  }));

export type Tally = { calls: number; allowed: number; blocked: number; failed: number };

/**
 * Running tally of the agent's TOOL calls (MCP tools/call) through Kong for one browser session, derived from the stored
 * hops so it survives a page reload. `since` (epoch ms) lets the user restart the counter.
 *   allowed : Kong let it through (any status below 400; a business error such as "already cancelled" still counts)
 *   blocked : Kong's policy refused it (HTTP 403)
 *   failed  : anything else (401 token rejected, 5xx, no response)
 */
export function tally(sid: string, since = 0): Tally {
  const t: Tally = { calls: 0, allowed: 0, blocked: 0, failed: 0 };
  for (const run of runs) {
    if (run.sid !== sid) continue;
    for (const h of run.hops) {
      if (h.kind !== 'mcp' || h.info['JSON-RPC method'] !== 'tools/call' || h.at < since) continue;
      t.calls++;
      if (h.status === 403) t.blocked++;
      else if (h.status !== undefined && h.status < 400) t.allowed++;
      else t.failed++;
    }
  }
  return t;
}

export const getRun = (id: string): Run | undefined => {
  const r = runs.find((x) => x.id === id);
  return r ? strip(r) : undefined;
};

export function clearRuns() {
  runs.length = 0;
  for (const c of clients) c.res.write('event: cleared\ndata: {}\n\n');
}

// ---- XAA trace -> hops ----------------------------------------------------------------------------
type TraceStepLike = { step: number; title: string; status: 'ok' | 'error' | 'skipped'; ms?: number; detail?: string; data?: unknown; http?: HttpExchange; authServer?: 'okta' };

const pick = (o: unknown, keys: string[]) => {
  const out: Record<string, unknown> = {};
  if (o && typeof o === 'object') for (const k of keys) if ((o as Record<string, unknown>)[k] !== undefined) out[k] = (o as Record<string, unknown>)[k];
  return out;
};
const iso = (sec: unknown) => (typeof sec === 'number' ? new Date(sec * 1000).toISOString() : undefined);

/** Turn one step of performXaa's own trace into a hop (the trace already carries timing, status and the token claims). */
export function hopFromTraceStep(s: TraceStepLike, run?: StoredRun) {
  const claims = (s.data as { claims?: Record<string, unknown> } | undefined)?.claims;
  const ok = s.status !== 'error';
  const status = s.http?.response?.status;
  if (s.step === 2) {
    addHop({ kind: 'xaa-okta', title: s.title, ok, ms: s.ms, status, http: s.http, info: { result: s.detail, 'ID-JAG audience': claims?.aud, 'ID-JAG scope': claims?.scope, 'ID-JAG expires': iso(claims?.exp) } }, run);
  } else if (s.step === 3) {
    // Retail Auth tokens carry `scope` (a string) and `client_id`; Okta-issued ones carry `scp` (an array) and `cid`
    const scope = claims?.scope ?? (Array.isArray(claims?.scp) ? (claims!.scp as string[]).join(' ') : undefined);
    addHop({
      kind: 'xaa-retail', title: s.title, ok, ms: s.ms, status, http: s.http,
      info: {
        ...(s.authServer === 'okta' ? { 'authorization server': 'Okta (custom authorization server)' } : {}),
        result: s.detail,
        ...(claims ? { 'token scope': scope, 'token audience': claims.aud, issuer: claims.iss, role: claims.role, client_id: claims.client_id ?? claims.cid, expires: iso(claims.exp) } : {}),
      },
    }, run);
  } else if (s.step === 1) {
    addHop({ kind: 'local', title: s.title, ok, info: { detail: s.detail, ...pick(claims, ['email']) } }, run);
  } else {
    addHop({ kind: 'local', title: s.title, ok: s.status !== 'error', ms: s.ms, http: s.http, info: { detail: s.detail } }, run);
  }
}

/**
 * The trace steps added since `mark` (a trace length taken before the exchange), without their raw HTTP exchanges. The
 * session keeps these so the "XAA Token Exchange" panel can show Step 1/2/3 again after a reload or after a connection made
 * by the pre-flight check. They hold only decoded token claims, never token strings.
 */
export function stepsSince<T extends { http?: unknown }>(trace: T[], mark: number): Omit<T, 'http'>[] {
  return trace.slice(mark).map(({ http: _http, ...step }) => step);
}

/** A trace array that records each step as a hop the moment performXaa pushes it (so hops stay in true order). */
export function liveTrace<T extends TraceStepLike>(): T[] {
  const arr: T[] = [];
  const push = arr.push.bind(arr);
  const run = currentRun();
  arr.push = (...steps: T[]) => {
    for (const s of steps) hopFromTraceStep(s, run);
    // the raw exchange lives on the hop; the trace that is sent back to the browser does not need a second copy
    return push(...steps.map(({ http: _http, ...rest }) => rest as unknown as T));
  };
  return arr;
}
