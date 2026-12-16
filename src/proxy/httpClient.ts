/**
 * Pooled `node:http` / `node:https` upstream client for low-overhead proxying
 * and internal CouchDB admin RPCs.
 *
 * Avoids Undici Web `fetch()` per-request `Request`/`Response`/`ReadableStream`
 * allocations on the hot path while falling back to `globalThis.fetch` whenever
 * `fetch` has been stubbed (e.g., in unit tests via `vi.stubGlobal("fetch", …)`).
 */
import http, { type IncomingHttpHeaders, type IncomingMessage } from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import zlib from "node:zlib";
import { BodyTooLargeError } from "../util/limitStream.js";

const NATIVE_FETCH = globalThis.fetch;
const utf8Decoder = new TextDecoder("utf-8");

const httpAgent = new http.Agent({
  keepAlive: true,
  maxSockets: 128,
  maxFreeSockets: 64,
  keepAliveMsecs: 60_000,
});

const httpsAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 128,
  maxFreeSockets: 64,
  keepAliveMsecs: 60_000,
});

/** True when `globalThis.fetch` has not been replaced/stubbed by tests. */
export function isNativeFetch(): boolean {
  return globalThis.fetch === NATIVE_FETCH;
}

export type HttpRequestBody =
  | string
  | Uint8Array
  | Buffer
  | ArrayBuffer
  | ReadableStream<Uint8Array>
  | IncomingMessage
  | null
  | undefined;

export type RawHttpResponse = {
  status: number;
  statusText: string;
  headers: IncomingHttpHeaders;
  incoming: IncomingMessage;
  decoded: boolean;
  stream: Readable;
};

export type BufferedHttpResponse = {
  status: number;
  statusText: string;
  headers: IncomingHttpHeaders;
  decoded: boolean;
  body: Buffer | null;
};

function isIncomingMessage(body: unknown): body is IncomingMessage {
  return (
    body !== null &&
    typeof body === "object" &&
    typeof (body as IncomingMessage).on === "function" &&
    typeof (body as IncomingMessage).pipe === "function"
  );
}

function isReadableStream(body: unknown): body is ReadableStream<Uint8Array> {
  return (
    body !== null &&
    typeof body === "object" &&
    typeof (body as ReadableStream<Uint8Array>).getReader === "function"
  );
}

function maybeDecodeStream(
  res: IncomingMessage,
  keepEncoding: boolean,
): { stream: Readable; decoded: boolean } {
  if (keepEncoding) return { stream: res, decoded: false };
  const rawEnc = res.headers["content-encoding"];
  if (!rawEnc) return { stream: res, decoded: false };
  const enc = (Array.isArray(rawEnc) ? rawEnc[0] : rawEnc)?.trim().toLowerCase();
  if (!enc || enc === "identity") return { stream: res, decoded: false };
  if (enc === "gzip" || enc === "x-gzip") {
    const gunzip = zlib.createGunzip();
    res.pipe(gunzip);
    res.on("error", (err) => gunzip.destroy(err));
    return { stream: gunzip, decoded: true };
  }
  if (enc === "deflate") {
    const inflate = zlib.createInflate();
    res.pipe(inflate);
    res.on("error", (err) => inflate.destroy(err));
    return { stream: inflate, decoded: true };
  }
  if (enc === "br") {
    const brotli = zlib.createBrotliDecompress();
    res.pipe(brotli);
    res.on("error", (err) => brotli.destroy(err));
    return { stream: brotli, decoded: true };
  }
  return { stream: res, decoded: false };
}

/**
 * Send an HTTP(S) request over the keep-alive agent pool and resolve as soon
 * as upstream response headers arrive.
 */
export function httpRequestRaw(opts: {
  protocol: string;
  hostname: string;
  port: string | number | undefined;
  path: string;
  method: string;
  headers: Record<string, string | string[]>;
  body?: HttpRequestBody;
  maxRequestBytes?: number;
  keepEncoding?: boolean;
}): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const isHttps = opts.protocol === "https:";
    const mod = isHttps ? https : http;
    const agent = isHttps ? httpsAgent : httpAgent;
    const headers = opts.headers;

    let staticBuf: Buffer | undefined;
    if (typeof opts.body === "string") {
      staticBuf = Buffer.from(opts.body, "utf8");
    } else if (Buffer.isBuffer(opts.body)) {
      staticBuf = opts.body;
    } else if (opts.body instanceof Uint8Array) {
      staticBuf = Buffer.from(opts.body.buffer, opts.body.byteOffset, opts.body.byteLength);
    } else if (opts.body instanceof ArrayBuffer) {
      staticBuf = Buffer.from(opts.body);
    }

    if (staticBuf !== undefined) {
      if (opts.maxRequestBytes !== undefined && staticBuf.byteLength > opts.maxRequestBytes) {
        reject(new BodyTooLargeError(opts.maxRequestBytes));
        return;
      }
      headers["content-length"] = String(staticBuf.byteLength);
    }

    let settled = false;
    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = mod.request(
      {
        hostname: opts.hostname,
        port: opts.port || (isHttps ? 443 : 80),
        path: opts.path,
        method: opts.method,
        headers,
        agent,
      },
      (res) => {
        if (settled) {
          res.resume();
          return;
        }
        settled = true;
        const { stream, decoded } = maybeDecodeStream(res, opts.keepEncoding === true);
        resolve({
          status: res.statusCode ?? 500,
          statusText: res.statusMessage ?? "",
          headers: res.headers,
          incoming: res,
          decoded,
          stream,
        });
      },
    );

    req.on("error", fail);

    if (staticBuf !== undefined) {
      req.end(staticBuf);
      return;
    }

    if (opts.body == null) {
      req.end();
      return;
    }

    if (isIncomingMessage(opts.body)) {
      const src = opts.body;
      if (src.readableEnded) {
        req.end();
        return;
      }
      const maxBytes = opts.maxRequestBytes;
      let total = 0;
      const onData = (chunk: Buffer) => {
        total += chunk.byteLength;
        if (maxBytes !== undefined && total > maxBytes) {
          src.off("data", onData);
          src.off("end", onEnd);
          src.off("error", onErr);
          const err = new BodyTooLargeError(maxBytes);
          req.destroy(err);
          fail(err);
          return;
        }
        if (!req.write(chunk)) {
          src.pause();
          req.once("drain", () => src.resume());
        }
      };
      const onEnd = () => {
        req.end();
      };
      const onErr = (err: Error) => {
        req.destroy(err);
        fail(err);
      };
      src.on("data", onData);
      src.on("end", onEnd);
      src.on("error", onErr);
      return;
    }

    if (isReadableStream(opts.body)) {
      const reader = opts.body.getReader();
      const maxBytes = opts.maxRequestBytes;
      let total = 0;
      (async () => {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            total += value.byteLength;
            if (maxBytes !== undefined && total > maxBytes) {
              await reader.cancel().catch(() => undefined);
              const err = new BodyTooLargeError(maxBytes);
              req.destroy(err);
              fail(err);
              return;
            }
            if (!req.write(value)) {
              await new Promise<void>((resDrain) => req.once("drain", resDrain));
            }
          }
          req.end();
        } catch (err) {
          req.destroy(err instanceof Error ? err : new Error(String(err)));
          fail(err);
        } finally {
          reader.releaseLock();
        }
      })();
      return;
    }

    req.end();
  });
}

/** Collect a Node `Readable` stream into a `Buffer` with an optional byte ceiling. */
export function readNodeStreamLimited(stream: Readable, maxBytes?: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;

    const cleanup = () => {
      stream.off("data", onData);
      stream.off("end", onEnd);
      stream.off("error", onError);
    };

    const onData = (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (maxBytes !== undefined && total > maxBytes) {
        done = true;
        cleanup();
        stream.destroy();
        reject(new BodyTooLargeError(maxBytes));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (done) return;
      done = true;
      cleanup();
      if (chunks.length === 0) resolve(Buffer.alloc(0));
      else if (chunks.length === 1) resolve(chunks[0]!);
      else resolve(Buffer.concat(chunks, total));
    };

    const onError = (err: Error) => {
      if (done) return;
      done = true;
      cleanup();
      reject(err);
    };

    stream.on("data", onData);
    stream.on("end", onEnd);
    stream.on("error", onError);
  });
}

/** Read an `http.IncomingMessage` body into a UTF-8 string with a strict byte ceiling. */
export async function readIncomingMessageTextLimited(
  incoming: IncomingMessage,
  maxBytes: number,
): Promise<string> {
  if (incoming.readableEnded) return "";
  const cl = incoming.headers["content-length"];
  if (typeof cl === "string") {
    const length = Number(cl);
    if (Number.isFinite(length) && length > maxBytes) {
      throw new BodyTooLargeError(maxBytes);
    }
  }
  const buf = await readNodeStreamLimited(incoming, maxBytes);
  return buf.byteLength === 0 ? "" : utf8Decoder.decode(buf);
}

/**
 * Send an HTTP(S) request over the keep-alive agent pool and buffer the full
 * response body into a `Buffer` (enforcing `maxResponseBytes` when provided).
 */
export async function httpRequestBuffered(opts: {
  protocol: string;
  hostname: string;
  port: string | number | undefined;
  path: string;
  method: string;
  headers: Record<string, string | string[]>;
  body?: HttpRequestBody;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  keepEncoding?: boolean;
}): Promise<BufferedHttpResponse> {
  const raw = await httpRequestRaw(opts);
  if (opts.method === "HEAD" || raw.status === 204 || raw.status === 304) {
    raw.incoming.resume();
    return {
      status: raw.status,
      statusText: raw.statusText,
      headers: raw.headers,
      decoded: raw.decoded,
      body: null,
    };
  }
  if (opts.maxResponseBytes !== undefined) {
    const cl = raw.headers["content-length"];
    if (typeof cl === "string") {
      const length = Number(cl);
      if (Number.isFinite(length) && length > opts.maxResponseBytes) {
        raw.incoming.destroy();
        throw new BodyTooLargeError(opts.maxResponseBytes);
      }
    }
  }
  const body = await readNodeStreamLimited(raw.stream, opts.maxResponseBytes);
  return {
    status: raw.status,
    statusText: raw.statusText,
    headers: raw.headers,
    decoded: raw.decoded,
    body,
  };
}

/** Decode a UTF-8 Buffer into string using the shared native `TextDecoder`. */
export function decodeUtf8Buffer(buf: Buffer | null): string {
  if (!buf || buf.byteLength === 0) return "";
  return utf8Decoder.decode(buf);
}

/** Wrap a Node `Readable` stream as a Web `ReadableStream<Uint8Array>`. */
export function nodeStreamToWeb(stream: Readable): ReadableStream<Uint8Array> {
  return Readable.toWeb(stream) as unknown as ReadableStream<Uint8Array>;
}
