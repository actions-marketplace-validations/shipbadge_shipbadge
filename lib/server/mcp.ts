import 'server-only';
import { CHECK_GROUPS, type CatalogCheck } from '../scanner/checkCatalog';
import { SITE_URL } from '../site';
import { scoreToGrade } from '../ui/grade';
import { allowBurst } from './burst';
import { getScannerEnv } from './env';
import { quotaKeysForRequest } from './quotaKey';

/**
 * A small remote MCP server (Streamable HTTP transport, JSON-RPC 2.0, stateless, no sessions).
 *
 * Hand-written on purpose: the server needs five methods (initialize, ping, tools/list, tools/call
 * and notifications), always answers with a plain JSON body (no SSE stream, no session state), and
 * must reuse the scan route's quota, guards and cache unchanged. The official SDK is used in the
 * interop test instead (a real client handshake), so a protocol mistake here fails CI.
 */

export const MCP_SERVER_NAME = 'deploylens';
export const MCP_SERVER_VERSION = '0.1.0';
/** Newest first. An unknown client version gets the newest. */
export const MCP_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
/** A JSON-RPC message here is tiny (a URL or a check id). */
export const MCP_MAX_BODY_BYTES = 8192;
/** The MCP burst limit is a multiple of the scan route's (ping and tools/list are cheap). */
const MCP_BURST_FACTOR = 4;

const METHODOLOGY_URL = `${SITE_URL}/methodology`;
const MAX_TOP_FINDINGS = 5;
const MAX_FIX_CHARS = 280;
const MAX_BATCH = 10;

type Id = string | number | null;
interface RpcMessage {
  jsonrpc: '2.0';
  id?: Id;
  method?: string;
  params?: unknown;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- structured tool output is arbitrary JSON
type Json = Record<string, any>;

const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

function rpcError(id: Id, code: number, message: string): Json {
  return { jsonrpc: '2.0', id, error: { code, message } };
}
function rpcResult(id: Id, result: unknown): Json {
  return { jsonrpc: '2.0', id, result };
}

export const MCP_TOOLS = [
  {
    name: 'scan_site',
    title: 'Scan a public site for exposure',
    description:
      'Run a free passive quick scan of a public website you own or may test: exposed secrets and files, security headers, cookies, TLS, and AI-readiness. Returns scores, findings with a fix for each, and the full report JSON. Limited per IP address (a few scans a day); a recent result may be returned from cache without using a scan.',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'Public site to scan, for example https://staging.your-app.example',
        },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'explain_check',
    title: 'Explain a scan check',
    description:
      'Explain one Deploylens check from the methodology: what it looks for, its severity and why it matters. Takes a check id (for example header.content-security-policy) or part of its name. Makes no request to any site.',
    inputSchema: {
      type: 'object',
      properties: {
        check: {
          type: 'string',
          description: 'Check id or a word from its name, for example "cookie" or "tls.pq"',
        },
      },
      required: ['check'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

function toolResult(text: string, structured?: Json, isError = false): Json {
  return {
    content: [{ type: 'text', text }],
    ...(structured ? { structuredContent: structured } : {}),
    isError,
  };
}

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Friendly tool-error text per scan error code. */
const ERROR_MESSAGES: Record<string, string> = {
  RATE_LIMITED:
    'Free scan limit reached for your IP address (a few scans per day). Try again tomorrow, or scan from another network.',
  RATE_LIMITED_BURST: 'Too many requests in a short time. Wait a few seconds and try again.',
  SCANNER_BUSY: 'The scanner is busy right now. Try again in a few seconds.',
  INVALID_URL:
    'That is not a URL the scanner can use. Give a public http or https address, for example https://staging.your-app.example.',
  SSRF_BLOCKED:
    'That address is blocked: the scanner only scans public sites, never private or internal addresses.',
  DNS_NOT_FOUND: 'That domain could not be resolved. Check the spelling.',
  TARGET_DENYLISTED: 'That site has opted out of scanning, so it cannot be scanned.',
  TARGET_TIMEOUT: 'The site took too long to respond. Try again later.',
  PAYLOAD_TOO_LARGE: 'The request was too large.',
};

/** A short readable summary of a successful scan response body. */
export function summarizeScan(body: Json): string {
  const r = body.report as Json;
  const s = r.summary as Json;
  const lines: string[] = [];
  lines.push(
    `Scan of ${r.meta?.scannedUrl ?? r.meta?.targetUrl}${body.cached ? ' (cached result, no scan used)' : ''}`,
  );
  lines.push(`Security score: ${s.score}/100 (grade ${scoreToGrade(Number(s.score))}).`);
  if (typeof r.aiReadiness?.score === 'number') {
    lines.push(`AI-ready score: ${r.aiReadiness.score}/100 (separate from the security score).`);
  }
  lines.push(
    `Findings: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low, ${s.info} info.`,
  );
  const findings = (Array.isArray(r.findings) ? (r.findings as Json[]) : [])
    .filter((f) => f.severity !== 'info')
    .sort((a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9));
  if (findings.length > 0) {
    lines.push(
      '',
      `Top findings (${Math.min(findings.length, MAX_TOP_FINDINGS)} of ${findings.length}):`,
    );
    findings.slice(0, MAX_TOP_FINDINGS).forEach((f, i) => {
      const fix = String(f.remediation ?? '');
      lines.push(
        `${i + 1}. [${String(f.severity).toUpperCase()}] ${f.title}`,
        `   Fix: ${fix.length > MAX_FIX_CHARS ? `${fix.slice(0, MAX_FIX_CHARS - 1)}…` : fix}`,
      );
    });
  } else {
    lines.push('', 'No findings above info level.');
  }
  lines.push('', `How scores work and what each check means: ${METHODOLOGY_URL}`);
  if (body.badge?.token)
    lines.push(`Agent-ready badge earned: ${SITE_URL}/badge/${body.badge.token}`);
  lines.push('The full report JSON is in structuredContent.');
  return lines.join('\n');
}

/** Run the scan route for this client and map its answer to a tool result. */
async function scanSite(
  args: Json,
  request: Request,
  scan: (r: Request) => Promise<Response>,
): Promise<Json> {
  const url = args.url;
  if (typeof url !== 'string' || url.trim() === '') {
    return toolResult(ERROR_MESSAGES.INVALID_URL, { error: { code: 'INVALID_URL' } }, true);
  }
  // The same route with the same client headers (so the quota is this client's) and a new body.
  const headers = new Headers(request.headers);
  headers.delete('content-length');
  headers.set('content-type', 'application/json');
  const res = await scan(
    new Request(new URL('/api/scan', request.url), {
      method: 'POST',
      headers,
      body: JSON.stringify({ url }),
    }),
  );
  let body: Json = {};
  try {
    body = (await res.json()) as Json;
  } catch {
    /* not JSON: handled below */
  }
  if (res.ok && body.success === true && isObj(body.report)) {
    return toolResult(summarizeScan(body), body);
  }
  const code = typeof body.code === 'string' ? body.code : 'SCAN_FAILED';
  const retryAfter = res.headers.get('retry-after');
  const message =
    ERROR_MESSAGES[code] ??
    (typeof body.error === 'string' ? body.error : 'The scan failed. Please try again.');
  return toolResult(
    `${message}${retryAfter ? ` (retry after ${retryAfter} s)` : ''}`,
    {
      error: {
        code,
        status: res.status,
        ...(retryAfter ? { retryAfterSeconds: Number(retryAfter) } : {}),
      },
    },
    true,
  );
}

function allChecks(): CatalogCheck[] {
  return CHECK_GROUPS.flatMap((g) => g.checks);
}

/** Exact id or name first, then id or name containing the text. */
export function findChecks(query: string): CatalogCheck[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const checks = allChecks();
  const exact = checks.filter((c) => c.id.toLowerCase() === q || c.name.toLowerCase() === q);
  if (exact.length > 0) return exact;
  return checks.filter((c) => c.id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q));
}

function explainCheck(args: Json): Json {
  const query = typeof args.check === 'string' ? args.check : '';
  const hits = findChecks(query);
  if (hits.length === 0) {
    const ids = allChecks().map((c) => c.id);
    return toolResult(
      `No check matches "${query.slice(0, 80)}". Known check ids: ${ids.join(', ')}. Full list: ${METHODOLOGY_URL}#checks`,
      { error: { code: 'CHECK_NOT_FOUND' }, ids },
      true,
    );
  }
  const shown = hits.slice(0, 5);
  const text = shown
    .map(
      (c) =>
        `${c.name} (${c.id})\nSeverity: ${c.severity}${c.deepOnly ? ' (deep scans only)' : ''}\nLooks for: ${c.looksFor}\nWhy it matters: ${c.why}\nSource: ${c.source}`,
    )
    .join('\n\n');
  const more =
    hits.length > shown.length
      ? `\n(${hits.length - shown.length} more matches; be more specific.)`
      : '';
  return toolResult(`${text}\n\nMethodology: ${METHODOLOGY_URL}#checks${more}`, { checks: shown });
}

/** One request message to its response; null for a notification (no id), which gets none. */
async function dispatch(
  msg: RpcMessage,
  request: Request,
  scan: (r: Request) => Promise<Response>,
): Promise<Json | null> {
  if (msg.id === undefined) return null;
  const id = msg.id;
  const method = String(msg.method);
  const params = isObj(msg.params) ? msg.params : {};
  switch (method) {
    case 'initialize': {
      const asked = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      return rpcResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSIONS.includes(asked) ? asked : MCP_PROTOCOL_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: MCP_SERVER_NAME, title: 'Deploylens', version: MCP_SERVER_VERSION },
        instructions: `Passive exposure scanner for public sites. scan_site is free and limited per IP address; explain_check describes a check. Only scan sites you own or may test. Methodology: ${METHODOLOGY_URL}`,
      });
    }
    case 'ping':
      return rpcResult(id, {});
    case 'tools/list':
      return rpcResult(id, { tools: MCP_TOOLS });
    case 'tools/call': {
      const name = params.name;
      const args = isObj(params.arguments) ? params.arguments : {};
      if (name === 'scan_site') {
        try {
          return rpcResult(id, await scanSite(args, request, scan));
        } catch (error) {
          console.error(
            '[mcp] scan_site failed:',
            error instanceof Error ? error.message : 'unknown',
          );
          return rpcResult(
            id,
            toolResult(
              'The scan failed unexpectedly. Please try again.',
              { error: { code: 'SCAN_FAILED' } },
              true,
            ),
          );
        }
      }
      if (name === 'explain_check') return rpcResult(id, explainCheck(args));
      return rpcError(
        id,
        -32602,
        `Unknown tool: ${typeof name === 'string' ? name.slice(0, 60) : 'none'}`,
      );
    }
    default:
      return rpcError(id, -32601, `Method not found: ${method.slice(0, 60)}`);
  }
}

function json(body: unknown, status = 200, extra?: Record<string, string>): Response {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store', ...extra } });
}

/** A JSON-RPC 2.0 request or notification (a method), or a client's response to us (ignored). */
function isMessage(m: unknown): m is RpcMessage {
  if (!isObj(m) || m.jsonrpc !== '2.0') return false;
  if ('method' in m) return typeof m.method === 'string';
  return 'id' in m && ('result' in m || 'error' in m);
}

/**
 * Handle one POST to /api/mcp. `scan` is the scan route's POST handler; `readBody` reads the body
 * with a size cap (null when over it).
 */
export async function handleMcpPost(
  request: Request,
  deps: {
    scan: (r: Request) => Promise<Response>;
    readBody: (r: Request, maxBytes: number) => Promise<string | null>;
  },
): Promise<Response> {
  // Burst limiter first, per client and kept apart from the scan route's own key.
  const env = getScannerEnv();
  const keys = quotaKeysForRequest(env.QUOTA_HMAC_KEY, request.headers);
  if (!keys) {
    return json(rpcError(null, -32000, 'The server is busy. Try again shortly.'), 503, {
      'Retry-After': '5',
    });
  }
  if (
    !allowBurst(
      `mcp|${keys.ipKey}`,
      env.SCAN_BURST_MAX * MCP_BURST_FACTOR,
      env.SCAN_BURST_WINDOW_SEC,
    )
  ) {
    return json(
      rpcError(null, -32000, 'Too many requests. Wait a few seconds and try again.'),
      429,
      { 'Retry-After': String(env.SCAN_BURST_WINDOW_SEC) },
    );
  }

  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MCP_MAX_BODY_BYTES) {
    return json(rpcError(null, -32600, 'Request body too large.'), 413);
  }
  const text = await deps.readBody(request, MCP_MAX_BODY_BYTES);
  if (text === null) return json(rpcError(null, -32600, 'Request body too large.'), 413);

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return json(rpcError(null, -32700, 'Parse error: the body is not valid JSON.'), 400);
  }

  if (Array.isArray(parsed)) {
    if (parsed.length === 0 || parsed.length > MAX_BATCH) {
      return json(
        rpcError(null, -32600, `Invalid Request: a batch holds 1 to ${MAX_BATCH} messages.`),
        400,
      );
    }
    const out: Json[] = [];
    for (const m of parsed) {
      if (!isMessage(m)) out.push(rpcError(null, -32600, 'Invalid Request.'));
      else if (m.method !== undefined) {
        const r = await dispatch(m, request, deps.scan);
        if (r) out.push(r);
      }
    }
    return out.length === 0 ? new Response(null, { status: 202 }) : json(out);
  }
  if (!isMessage(parsed)) {
    return json(rpcError(null, -32600, 'Invalid Request: expected a JSON-RPC 2.0 message.'), 400);
  }
  if (parsed.method === undefined) return new Response(null, { status: 202 });
  const result = await dispatch(parsed, request, deps.scan);
  return result ? json(result) : new Response(null, { status: 202 });
}

/** GET and DELETE: this server opens no SSE stream and keeps no session. */
export function methodNotAllowed(): Response {
  return new Response(
    JSON.stringify(rpcError(null, -32000, 'Use POST with a JSON-RPC 2.0 message.')),
    {
      status: 405,
      headers: {
        Allow: 'POST',
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
      },
    },
  );
}
