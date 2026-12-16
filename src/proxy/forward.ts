/**
 * Transparent reverse-proxy helpers to upstream CouchDB.
 *
 * Preserves client `Authorization` (incl. Bearer JWT) and `Cookie` so Couch
 * applies the same auth handlers couch-auth-proxy resolved against. Strips hop-by-hop
 * and spoofable proxy-auth headers. Used both for full passthrough (`forwardToCouch`)
 * and for fetch-then-filter actors (`fetchFromCouch` / `fetchUpstreamText` +
 * `toClientResponse`).
 */
import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import type { Context } from "hono";
import type { AppConfig } from "../config.js";
import {
  BodyTooLargeError,
  limitBytes,
  readResponseTextLimited,
  readTextLimited,
} from "../util/limitStream.js";
import { createLogger, isLevelEnabled } from "../util/log.js";
import { profileAsync } from "../util/profile.js";
import {
  decodeUtf8Buffer,
  httpRequestBuffered,
  httpRequestRaw,
  isNativeFetch,
  nodeStreamToWeb,
  readIncomingMessageTextLimited,
  readNodeStreamLimited,
  type HttpRequestBody,
} from "./httpClient.js";

const log = createLogger("proxy");

/** Request headers that must not be forwarded (hop-by-hop / framing). */
const HOP_BY_HOP_REQUEST = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

/** Response headers that must not be forwarded (preserves `content-length` for unmodified bodies). */
const HOP_BY_HOP_RESPONSE = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
]);

/** Spoofable Couch proxy-auth headers — stripped from clients by default. */
const STRIP_FROM_CLIENT = new Set([
  "x-auth-couchdb-username",
  "x-auth-couchdb-roles",
  "x-auth-couchdb-token",
  "forwarded",
  "x-forwarded-host",
  "x-forwarded-port",
  "x-forwarded-proto",
]);

/**
 * Small bounded passthrough responses (`<= 64 KiB`) are materialized into a
 * `Uint8Array` so `@hono/node-server`'s `responseViaCache` writes status,
 * headers, and body in a single `outgoing.end(buf)` instead of flushing
 * headers separately and pumping a `ReadableStream`.
 */
const SMALL_PASSTHROUGH_BYTES = 65_536;

type CachedUrl = {
  base: URL;
  origin: string;
  protocol: string;
  hostname: string;
  port: string;
};
let lastCouchUrlRaw: string | undefined;
let lastCouchUrlInfo: CachedUrl | undefined;

function getCouchUrlInfo(rawUrl: string): CachedUrl {
  if (rawUrl === lastCouchUrlRaw && lastCouchUrlInfo) return lastCouchUrlInfo;
  const base = new URL(rawUrl);
  const info: CachedUrl = {
    base,
    origin: base.origin,
    protocol: base.protocol,
    hostname: base.hostname,
    port: base.port,
  };
  lastCouchUrlRaw = rawUrl;
  lastCouchUrlInfo = info;
  return info;
}

function getIncomingMessage(c: Context): IncomingMessage | undefined {
  const env = c.env as { incoming?: IncomingMessage } | undefined;
  const incoming = env?.incoming;
  if (incoming && typeof incoming.on === "function" && typeof incoming.headers === "object") {
    return incoming;
  }
  return undefined;
}

/**
 * Read a request body into a UTF-8 string with a strict byte ceiling, reading
 * directly from Node's `IncomingMessage` when available to avoid creating an
 * intermediate `AbortController`, `ReadableStream`, and native `Request`.
 */
export async function readContextTextLimited(c: Context, maxBytes: number): Promise<string> {
  const incoming = getIncomingMessage(c);
  if (incoming) {
    return readIncomingMessageTextLimited(incoming, maxBytes);
  }
  return readTextLimited(c.req.raw, maxBytes);
}

/** `readContextTextLimited` + `JSON.parse`. */
export async function readContextJsonLimited<T>(c: Context, maxBytes: number): Promise<T> {
  const text = await readContextTextLimited(c, maxBytes);
  return JSON.parse(text) as T;
}

export type ForwardOptions = {
  /** Override method (used to obtain a filterable representation for HEAD). */
  method?: string;
  /** Override path (default: incoming path) */
  path?: string;
  /** Optional query string including `?` */
  query?: string;
  /** Optional body override after ACL write filtering */
  body?: ArrayBuffer | Blob | string | ReadableStream<Uint8Array> | null;
  /** Extra request headers to set/override */
  headers?: Record<string, string>;
  /** Incoming headers that must not reach Couch for this request. */
  stripRequestHeaders?: string[];
  /** Upstream response headers that must not reach the client. */
  stripResponseHeaders?: string[];
  /** When true, do not strip content-encoding (raw pipe of compressed bodies) */
  keepEncoding?: boolean;
};

/** An untrusted request path attempted to resolve outside the Couch origin. */
export class UnsafeUpstreamUrlError extends Error {
  constructor() {
    super("Upstream URL must stay on the configured CouchDB origin");
    this.name = "UnsafeUpstreamUrlError";
  }
}

function resolveUpstreamUrl(
  c: Context,
  config: AppConfig,
  options?: ForwardOptions,
): { url: URL; couch: CachedUrl } {
  const path = options?.path ?? c.req.path;
  let query: string;
  if (options?.query !== undefined) {
    query = options.query;
  } else {
    const qIdx = c.req.url.indexOf("?");
    query = qIdx >= 0 ? c.req.url.slice(qIdx) : "";
  }
  const couch = getCouchUrlInfo(config.couch.url);
  const url = new URL(path + query, couch.base);
  // WHATWG URL resolution treats `//host/path` as protocol-relative. Never let
  // an admin catch-all request forward credentials to a caller-selected host.
  if (url.origin !== couch.origin) {
    throw new UnsafeUpstreamUrlError();
  }
  return { url, couch };
}

function buildPlainUpstreamHeaders(
  c: Context,
  options?: ForwardOptions,
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  const stripList = options?.stripRequestHeaders;
  const stripRequestHeaders =
    stripList && stripList.length > 0
      ? new Set(stripList.map((header) => header.toLowerCase()))
      : null;
  const keepEncoding = options?.keepEncoding === true;
  const incoming = getIncomingMessage(c);

  if (incoming) {
    const rawHeaders = incoming.headers;
    for (const lowerKey in rawHeaders) {
      const value = rawHeaders[lowerKey];
      if (value === undefined) continue;
      if (HOP_BY_HOP_REQUEST.has(lowerKey)) continue;
      if (STRIP_FROM_CLIENT.has(lowerKey)) continue;
      if (!keepEncoding && lowerKey === "accept-encoding") continue;
      if (stripRequestHeaders?.has(lowerKey)) continue;
      out[lowerKey] = value;
    }
  } else {
    c.req.raw.headers.forEach((value, key) => {
      const lowerKey = key.toLowerCase();
      if (HOP_BY_HOP_REQUEST.has(lowerKey)) return;
      if (STRIP_FROM_CLIENT.has(lowerKey)) return;
      if (!keepEncoding && lowerKey === "accept-encoding") return;
      if (stripRequestHeaders?.has(lowerKey)) return;
      out[lowerKey] = value;
    });
  }

  if (options?.headers) {
    for (const [key, value] of Object.entries(options.headers)) {
      out[key.toLowerCase()] = value;
    }
  }
  if (options?.body !== undefined) {
    delete out["content-length"];
  }
  return out;
}

function buildNodeRequestBody(
  c: Context,
  method: string,
  options?: ForwardOptions,
): HttpRequestBody {
  if (method === "GET" || method === "HEAD") return undefined;
  if (options?.body !== undefined) {
    // Blob cannot be passed directly to node:http — callers only pass string/Buffer/Stream/null.
    return options.body as HttpRequestBody;
  }
  const incoming = getIncomingMessage(c);
  if (incoming) return incoming;
  return c.req.raw.body;
}

function rewriteSameOriginLocation(location: string, fromOrigin: string): string {
  if (!/^[a-z][a-z\d+.-]*:\/\//i.test(location)) return location;
  try {
    const parsed = new URL(location);
    if (parsed.origin === fromOrigin) {
      return `${parsed.pathname}${parsed.search}${parsed.hash}`;
    }
  } catch {
    // Preserve malformed upstream values; clients can handle them as Couch sent them.
  }
  return location;
}

function buildClientResponseFromNodeHeaders(
  status: number,
  statusText: string,
  rawHeaders: IncomingHttpHeaders,
  decoded: boolean,
  body: ReadableStream<Uint8Array> | Uint8Array | string | null,
  fromOrigin: string,
  options?: {
    keepEncoding?: boolean;
    stripHeaders?: string[];
    overrideBody?: boolean;
  },
): Response {
  const responseHeaders = new Headers();
  const stripList = options?.stripHeaders;
  const stripHeaders =
    stripList && stripList.length > 0
      ? new Set(stripList.map((header) => header.toLowerCase()))
      : null;
  const stripEncoding =
    decoded || (!options?.keepEncoding && rawHeaders["content-encoding"] != null);
  const dropContentLength = stripEncoding || options?.overrideBody === true;

  for (const lowerKey in rawHeaders) {
    const value = rawHeaders[lowerKey];
    if (value === undefined) continue;
    if (HOP_BY_HOP_RESPONSE.has(lowerKey)) continue;
    if (stripHeaders?.has(lowerKey)) continue;
    if (stripEncoding && lowerKey === "content-encoding") continue;
    if (dropContentLength && lowerKey === "content-length") continue;

    if (lowerKey === "set-cookie") {
      if (Array.isArray(value)) {
        for (let i = 0; i < value.length; i++) responseHeaders.append("set-cookie", value[i]!);
      } else {
        responseHeaders.append("set-cookie", value);
      }
      continue;
    }

    const joined = Array.isArray(value) ? value.join(", ") : value;
    if (lowerKey === "location") {
      responseHeaders.set("location", rewriteSameOriginLocation(joined, fromOrigin));
    } else {
      responseHeaders.set(lowerKey, joined);
    }
  }

  return new Response(body, {
    status,
    statusText,
    headers: responseHeaders,
  });
}

function parseEtagValue(raw: string | string[] | null | undefined): string | undefined {
  if (!raw) return undefined;
  let etag = (Array.isArray(raw) ? raw[0] : raw)?.trim();
  if (!etag) return undefined;
  if (etag.startsWith("W/")) etag = etag.slice(2);
  if (etag.length >= 2 && etag.startsWith('"') && etag.endsWith('"')) {
    etag = etag.slice(1, -1);
  }
  return etag || undefined;
}

/**
 * Proxy the request to Couch and return a client-facing Response.
 * Maps `BodyTooLargeError` to Couch-shaped 413.
 */
export async function forwardToCouch(
  c: Context,
  config: AppConfig,
  options?: ForwardOptions,
): Promise<Response> {
  try {
    if (isNativeFetch() && !(options?.body instanceof Blob)) {
      const { url, couch } = resolveUpstreamUrl(c, config, options);
      const method = options?.method ?? c.req.method;
      const headers = buildPlainUpstreamHeaders(c, options);
      const body = buildNodeRequestBody(c, method, options);

      if (isLevelEnabled("verbose")) {
        log.verbose("fetchFromCouch", {
          method,
          path: url.pathname,
          query: url.search || undefined,
          bodyOverride: options?.body !== undefined,
        });
      }

      const raw = await profileAsync("upstream", () =>
        httpRequestRaw({
          protocol: couch.protocol,
          hostname: couch.hostname,
          port: couch.port,
          path: url.pathname + url.search,
          method,
          headers,
          body,
          maxRequestBytes: config.server.maxBodyBytes,
          keepEncoding: options?.keepEncoding,
        }),
      );

      if (isLevelEnabled("debug")) {
        log.debug("upstream response", {
          method,
          path: url.pathname,
          status: raw.status,
        });
      }

      if (method === "HEAD" || raw.status === 204 || raw.status === 304) {
        raw.incoming.resume();
        return buildClientResponseFromNodeHeaders(
          raw.status,
          raw.statusText,
          raw.headers,
          raw.decoded,
          null,
          couch.origin,
          {
            keepEncoding: options?.keepEncoding,
            stripHeaders: options?.stripResponseHeaders,
          },
        );
      }

      const clHeader = raw.headers["content-length"];
      const cl = typeof clHeader === "string" ? Number(clHeader) : Number.NaN;
      if (Number.isFinite(cl) && cl >= 0 && cl <= SMALL_PASSTHROUGH_BYTES) {
        const buf = await readNodeStreamLimited(raw.stream);
        return buildClientResponseFromNodeHeaders(
          raw.status,
          raw.statusText,
          raw.headers,
          raw.decoded,
          buf,
          couch.origin,
          {
            keepEncoding: options?.keepEncoding,
            stripHeaders: options?.stripResponseHeaders,
            overrideBody: raw.decoded,
          },
        );
      }

      return buildClientResponseFromNodeHeaders(
        raw.status,
        raw.statusText,
        raw.headers,
        raw.decoded,
        nodeStreamToWeb(raw.stream),
        couch.origin,
        {
          keepEncoding: options?.keepEncoding,
          stripHeaders: options?.stripResponseHeaders,
        },
      );
    }

    const upstream = await fetchFromCouch(c, config, options);
    return toBufferedClientResponseFromCouch(upstream, config, {
      keepEncoding: options?.keepEncoding,
      stripHeaders: options?.stripResponseHeaders,
    });
  } catch (err) {
    if (err instanceof BodyTooLargeError) {
      return couchError("bad_request", "Request body too large", 413);
    }
    if (err instanceof UnsafeUpstreamUrlError) {
      return couchError("bad_request", "Invalid request path", 400);
    }
    throw err;
  }
}

export type UpstreamTextResult = {
  ok: boolean;
  status: number;
  text: string;
  toClientResponse(
    body?: string | Uint8Array | null,
    options?: { stripHeaders?: string[] },
  ): Response;
};

/**
 * Fetch an upstream response whose body will be read as text/JSON and filtered
 * (e.g., `_all_docs`, `_bulk_get`, `_bulk_docs`, `_find`, `_changes` normal/longpoll).
 * Uses pooled `node:http` directly when `fetch` is native, avoiding Undici `fetch()`
 * and `ReadableStream` allocations on every filtered request.
 */
export async function fetchUpstreamText(
  c: Context,
  config: AppConfig,
  maxResponseBytes: number,
  options?: ForwardOptions,
): Promise<UpstreamTextResult> {
  if (isNativeFetch() && !(options?.body instanceof Blob)) {
    const { url, couch } = resolveUpstreamUrl(c, config, options);
    const method = options?.method ?? c.req.method;
    const headers = buildPlainUpstreamHeaders(c, options);
    const body = buildNodeRequestBody(c, method, options);

    if (isLevelEnabled("verbose")) {
      log.verbose("fetchFromCouch", {
        method,
        path: url.pathname,
        query: url.search || undefined,
        bodyOverride: options?.body !== undefined,
      });
    }

    const raw = await profileAsync("upstream", () =>
      httpRequestBuffered({
        protocol: couch.protocol,
        hostname: couch.hostname,
        port: couch.port,
        path: url.pathname + url.search,
        method,
        headers,
        body,
        maxRequestBytes: config.server.maxBodyBytes,
        maxResponseBytes,
        keepEncoding: options?.keepEncoding,
      }),
    );

    if (isLevelEnabled("debug")) {
      log.debug("upstream response", {
        method,
        path: url.pathname,
        status: raw.status,
      });
    }

    const ok = raw.status >= 200 && raw.status < 300;
    const text = ok ? decodeUtf8Buffer(raw.body) : "";
    return {
      ok,
      status: raw.status,
      text,
      toClientResponse(overrideBody, respOpts) {
        const finalBody = overrideBody !== undefined ? overrideBody : raw.body;
        return buildClientResponseFromNodeHeaders(
          raw.status,
          raw.statusText,
          raw.headers,
          raw.decoded,
          finalBody,
          couch.origin,
          {
            keepEncoding: options?.keepEncoding,
            stripHeaders: respOpts?.stripHeaders ?? options?.stripResponseHeaders,
            overrideBody: overrideBody !== undefined || raw.decoded,
          },
        );
      },
    };
  }

  const upstream = await fetchFromCouch(c, config, options);
  const ok = upstream.ok;
  const text = ok ? await readResponseTextLimited(upstream, maxResponseBytes) : "";
  return {
    ok,
    status: upstream.status,
    text,
    toClientResponse(overrideBody, respOpts) {
      return toClientResponseFromCouch(upstream, config, {
        ...(overrideBody !== undefined ? { body: overrideBody } : {}),
        keepEncoding: options?.keepEncoding,
        stripHeaders: respOpts?.stripHeaders ?? options?.stripResponseHeaders,
      });
    },
  };
}

export type UpstreamWriteResult = {
  ok: boolean;
  status: number;
  etag: string | undefined;
  toClientResponse(): Promise<Response> | Response;
};

/**
 * Forward a write (`PUT`/`POST`/`DELETE`/`COPY`) to CouchDB, returning status
 * and unquoted `ETag` rev for optimistic ACL cache stamping without needing a
 * Web `Response` wrapper on the native `node:http` hot path.
 */
export async function fetchUpstreamWrite(
  c: Context,
  config: AppConfig,
  options?: ForwardOptions,
): Promise<UpstreamWriteResult> {
  if (isNativeFetch() && !(options?.body instanceof Blob)) {
    const { url, couch } = resolveUpstreamUrl(c, config, options);
    const method = options?.method ?? c.req.method;
    const headers = buildPlainUpstreamHeaders(c, options);
    const body = buildNodeRequestBody(c, method, options);

    if (isLevelEnabled("verbose")) {
      log.verbose("fetchFromCouch", {
        method,
        path: url.pathname,
        query: url.search || undefined,
        bodyOverride: options?.body !== undefined,
      });
    }

    const raw = await profileAsync("upstream", () =>
      httpRequestRaw({
        protocol: couch.protocol,
        hostname: couch.hostname,
        port: couch.port,
        path: url.pathname + url.search,
        method,
        headers,
        body,
        maxRequestBytes: config.server.maxBodyBytes,
        keepEncoding: options?.keepEncoding,
      }),
    );

    if (isLevelEnabled("debug")) {
      log.debug("upstream response", {
        method,
        path: url.pathname,
        status: raw.status,
      });
    }

    const ok = raw.status >= 200 && raw.status < 300;
    const etag = parseEtagValue(raw.headers["etag"]);
    return {
      ok,
      status: raw.status,
      etag,
      async toClientResponse() {
        if (method === "HEAD" || raw.status === 204 || raw.status === 304) {
          raw.incoming.resume();
          return buildClientResponseFromNodeHeaders(
            raw.status,
            raw.statusText,
            raw.headers,
            raw.decoded,
            null,
            couch.origin,
            {
              keepEncoding: options?.keepEncoding,
              stripHeaders: options?.stripResponseHeaders,
            },
          );
        }
        const clHeader = raw.headers["content-length"];
        const cl = typeof clHeader === "string" ? Number(clHeader) : Number.NaN;
        if (Number.isFinite(cl) && cl >= 0 && cl <= SMALL_PASSTHROUGH_BYTES) {
          const buf = await readNodeStreamLimited(raw.stream);
          return buildClientResponseFromNodeHeaders(
            raw.status,
            raw.statusText,
            raw.headers,
            raw.decoded,
            buf,
            couch.origin,
            {
              keepEncoding: options?.keepEncoding,
              stripHeaders: options?.stripResponseHeaders,
              overrideBody: raw.decoded,
            },
          );
        }
        return buildClientResponseFromNodeHeaders(
          raw.status,
          raw.statusText,
          raw.headers,
          raw.decoded,
          nodeStreamToWeb(raw.stream),
          couch.origin,
          {
            keepEncoding: options?.keepEncoding,
            stripHeaders: options?.stripResponseHeaders,
          },
        );
      },
    };
  }

  const upstream = await fetchFromCouch(c, config, options);
  return {
    ok: upstream.ok,
    status: upstream.status,
    etag: parseEtagValue(upstream.headers.get("etag")),
    toClientResponse() {
      return toBufferedClientResponseFromCouch(upstream, config, {
        keepEncoding: options?.keepEncoding,
        stripHeaders: options?.stripResponseHeaders,
      });
    },
  };
}

/**
 * Fetch upstream without wrapping as a client Response (for filtering).
 * Applies body size limits to streamed request bodies.
 */
export async function fetchFromCouch(
  c: Context,
  config: AppConfig,
  options?: ForwardOptions,
): Promise<Response> {
  const incoming = c.req.raw;
  const { url } = resolveUpstreamUrl(c, config, options);

  const headers = new Headers();
  const stripList = options?.stripRequestHeaders;
  const stripRequestHeaders =
    stripList && stripList.length > 0
      ? new Set(stripList.map((header) => header.toLowerCase()))
      : null;
  incoming.headers.forEach((value, key) => {
    const lowerKey = key.toLowerCase();
    if (HOP_BY_HOP_REQUEST.has(lowerKey)) return;
    if (STRIP_FROM_CLIENT.has(lowerKey)) return;
    if (stripRequestHeaders?.has(lowerKey)) return;
    headers.set(key, value);
  });
  if (options?.headers) {
    for (const [key, value] of Object.entries(options.headers)) headers.set(key, value);
  }

  const method = options?.method ?? incoming.method;
  const hasBody = method !== "GET" && method !== "HEAD";
  const bodyOverridden = options?.body !== undefined;
  let body: ArrayBuffer | Blob | string | ReadableStream<Uint8Array> | null | undefined = hasBody
    ? bodyOverridden
      ? options.body
      : incoming.body
    : undefined;

  // When ACL rewriting replaces the body, drop the client's Content-Length so
  // fetch recalculates — stale lengths truncate replication bulk payloads.
  if (bodyOverridden) {
    headers.delete("content-length");
  }

  // Bound streamed request bodies even when Content-Length is absent.
  if (body instanceof ReadableStream) {
    body = limitBytes(body, config.server.maxBodyBytes);
  }

  const init: RequestInit & { duplex?: "half" } = {
    method,
    headers,
    body,
    redirect: "manual",
  };
  if (body) init.duplex = "half";

  if (isLevelEnabled("verbose")) {
    log.verbose("fetchFromCouch", {
      method,
      path: url.pathname,
      query: url.search || undefined,
      bodyOverride: bodyOverridden,
    });
  }

  const response = await profileAsync("upstream", () => fetch(url, init));
  if (isLevelEnabled("debug")) {
    log.debug("upstream response", {
      method,
      path: url.pathname,
      status: response.status,
    });
  }
  // Return the raw upstream Response. Location rewriting belongs only in
  // toClientResponse / toClientResponseFromCouch — wrapping here and again
  // there double-attaches the body stream and can throw
  // "Response body object should not be disturbed or locked".
  return response;
}

export type ClientResponseOptions = {
  keepEncoding?: boolean;
  body?: ReadableStream<Uint8Array> | Uint8Array | string | null;
  stripHeaders?: string[];
  rewriteLocation?: { fromOrigin: string };
};

/**
 * Convert an upstream Couch Response into a client Response, materializing
 * small bounded responses into a `Uint8Array` so `@hono/node-server` writes
 * headers + body in one `outgoing.end()` call instead of streaming.
 */
export async function toBufferedClientResponseFromCouch(
  upstream: Response,
  config: AppConfig,
  options?: Omit<ClientResponseOptions, "rewriteLocation">,
): Promise<Response> {
  if (options?.body === undefined && upstream.body) {
    const clHeader = upstream.headers.get("content-length");
    if (clHeader !== null) {
      const cl = Number(clHeader);
      if (Number.isFinite(cl) && cl >= 0 && cl <= SMALL_PASSTHROUGH_BYTES) {
        const buf = new Uint8Array(await upstream.arrayBuffer());
        return toClientResponse(upstream, {
          ...options,
          body: buf,
          rewriteLocation: { fromOrigin: getCouchUrlInfo(config.couch.url).origin },
        });
      }
    }
  }
  return toClientResponse(upstream, {
    ...options,
    rewriteLocation: { fromOrigin: getCouchUrlInfo(config.couch.url).origin },
  });
}

/**
 * Convert an upstream Couch Response into a client Response, rewriting
 * absolute same-origin Location headers to path-only form so the private
 * Couch origin is never advertised.
 */
export function toClientResponseFromCouch(
  upstream: Response,
  config: AppConfig,
  options?: Omit<ClientResponseOptions, "rewriteLocation">,
): Response {
  return toClientResponse(upstream, {
    ...options,
    rewriteLocation: { fromOrigin: getCouchUrlInfo(config.couch.url).origin },
  });
}

/**
 * Convert an upstream Response into a client Response, stripping hop-by-hop
 * headers and (by default) content-encoding so Node can re-encode if needed.
 */
export function toClientResponse(upstream: Response, options?: ClientResponseOptions): Response {
  const responseHeaders = new Headers();
  const stripList = options?.stripHeaders;
  const stripHeaders =
    stripList && stripList.length > 0
      ? new Set(stripList.map((header) => header.toLowerCase()))
      : null;
  const decoded = !options?.keepEncoding && upstream.headers.has("content-encoding");
  const hasOverrideBody = options?.body !== undefined;
  upstream.headers.forEach((value, key) => {
    const lowerKey = key.toLowerCase();
    if (HOP_BY_HOP_RESPONSE.has(lowerKey)) return;
    if (stripHeaders?.has(lowerKey)) return;
    if (decoded && (lowerKey === "content-encoding" || lowerKey === "content-length")) return;
    if (lowerKey === "content-length" && hasOverrideBody) return;
    responseHeaders.set(key, value);
  });

  const location = responseHeaders.get("location");
  if (location && options?.rewriteLocation) {
    const rewritten = rewriteSameOriginLocation(location, options.rewriteLocation.fromOrigin);
    if (rewritten !== location) responseHeaders.set("location", rewritten);
  }

  const body = hasOverrideBody ? options.body : upstream.body;
  return new Response(body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

/** JSON response with Couch-friendly Content-Type. */
export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

/** Couch-shaped `{ error, reason }` error response. */
export function couchError(error: string, reason: string, status: number): Response {
  return jsonResponse({ error, reason }, status);
}
