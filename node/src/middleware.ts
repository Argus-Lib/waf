import { createWaf, type Waf } from "./engine.js";
import type { Inspection, WafOptions, WafResult } from "./types.js";

/** A minimal, framework-agnostic request shape the WAF understands. */
export interface GenericRequest {
  method?: string;
  url?: string;
  query?: Record<string, unknown>;
  body?: unknown;
  headers?: Record<string, string | string[] | undefined>;
  cookies?: Record<string, unknown>;
}

function flatten(value: unknown, prefix: string, out: Inspection[], part: string): void {
  if (value == null) return;
  if (typeof value === "string") {
    out.push({ part, field: prefix, value });
  } else if (typeof value === "number" || typeof value === "boolean") {
    out.push({ part, field: prefix, value: String(value) });
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => flatten(v, `${prefix}[${i}]`, out, part));
  } else if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      flatten(v, prefix ? `${prefix}.${k}` : k, out, part);
    }
  }
}

/** Build the list of inspections from a request object. */
export function extractInspections(req: GenericRequest): Inspection[] {
  const out: Inspection[] = [];
  if (req.url) {
    // Scan the path and query too (raw form).
    const q = req.url.indexOf("?");
    out.push({ part: "path", field: "url", value: q >= 0 ? req.url.slice(0, q) : req.url });
    if (q >= 0) out.push({ part: "query", field: "raw", value: req.url.slice(q + 1) });
  }
  if (req.query) flatten(req.query, "", out, "query");
  if (req.body) flatten(req.body, "", out, "body");
  if (req.cookies) flatten(req.cookies, "", out, "cookie");
  if (req.headers) {
    for (const [k, v] of Object.entries(req.headers)) {
      if (v == null) continue;
      out.push({ part: "header", field: k, value: Array.isArray(v) ? v.join(", ") : v });
    }
  }
  return out;
}

export interface WafMiddlewareOptions extends WafOptions {
  /** Called on every request with the result (for logging/monitoring). */
  onResult?: (result: WafResult, req: GenericRequest) => void;
  /** Custom response for blocked requests. Default: 403 JSON. */
  onBlocked?: (result: WafResult) => { status: number; body: unknown };
}

/**
 * Framework-agnostic inspection: returns the WAF result for a request. The
 * caller decides how to respond. Use this if you don't want the middleware.
 */
export function inspectRequest(req: GenericRequest, options: WafMiddlewareOptions = {}): WafResult {
  const waf = getWaf(options);
  const result = waf.inspect(extractInspections(req));
  options.onResult?.(result, req);
  return result;
}

const wafCache = new WeakMap<WafMiddlewareOptions, Waf>();
function getWaf(options: WafMiddlewareOptions): Waf {
  let waf = wafCache.get(options);
  if (!waf) {
    waf = createWaf(options);
    wafCache.set(options, waf);
  }
  return waf;
}

const defaultBlocked = (result: WafResult) => ({
  status: 403,
  body: {
    error: "blocked_by_waf",
    anomalyScore: result.anomalyScore,
    rules: result.hits.map((h) => h.ruleId),
  },
});

export interface MinimalRes {
  statusCode: number;
  setHeader(name: string, value: string): void;
  end(body?: string): void;
}

/**
 * Express / Connect / raw-http compatible middleware.
 *
 * ```ts
 * app.use(argusWaf({ mode: "enforce" }));
 * ```
 */
export function argusWaf(options: WafMiddlewareOptions = {}) {
  return function wafMiddleware(
    // biome-ignore lint/suspicious/noExplicitAny: framework req is duck-typed
    req: any,
    // biome-ignore lint/suspicious/noExplicitAny: framework res is duck-typed
    res: any,
    next: (err?: unknown) => void,
  ): void {
    const generic: GenericRequest = {
      method: req.method,
      url: req.originalUrl ?? req.url,
      query: req.query,
      body: req.body,
      headers: req.headers,
      cookies: req.cookies,
    };
    const result = inspectRequest(generic, options);
    if (result.blocked) {
      const blocked = (options.onBlocked ?? defaultBlocked)(result);
      try {
        res.statusCode = blocked.status;
        res.setHeader?.("content-type", "application/json");
        res.end?.(JSON.stringify(blocked.body));
      } catch {
        /* noop */
      }
      return;
    }
    next();
  };
}

/**
 * Fastify plugin: registers a preHandler that inspects and replies 403 on block.
 *
 * ```ts
 * await app.register(argusWafFastify, { mode: "enforce" });
 * ```
 */
// biome-ignore lint/suspicious/noExplicitAny: fastify plugin without a hard dep
export async function argusWafFastify(app: any, options: WafMiddlewareOptions) {
  app.addHook("preHandler", async (request: any, reply: any) => {
    const generic: GenericRequest = {
      method: request.method,
      url: request.url,
      query: request.query as Record<string, unknown>,
      body: request.body,
      headers: request.headers as Record<string, string | string[] | undefined>,
      cookies: request.cookies as Record<string, unknown> | undefined,
    };
    const result = inspectRequest(generic, options);
    if (result.blocked) {
      const blocked = (options.onBlocked ?? defaultBlocked)(result);
      await reply.code(blocked.status).send(blocked.body);
    }
  });
}
