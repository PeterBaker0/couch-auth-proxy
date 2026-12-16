/**
 * Request/response body size limiting helpers.
 *
 * Used when Content-Length is missing or unreliable: `limitBytes` bounds
 * pass-through streams, while `readTextLimited` / `readResponseTextLimited`
 * accumulate chunks directly from the stream reader without allocating an
 * intermediate `TransformStream` or `Response`.
 */

const utf8Decoder = new TextDecoder("utf-8");

/**
 * Pass-through TransformStream that errors once more than `maxBytes` are seen.
 */
export function limitBytes(
  upstream: ReadableStream<Uint8Array>,
  maxBytes: number,
): ReadableStream<Uint8Array> {
  let count = 0;
  return upstream.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        count += chunk.byteLength;
        if (count > maxBytes) {
          controller.error(new BodyTooLargeError(maxBytes));
          return;
        }
        controller.enqueue(chunk);
      },
    }),
  );
}

/** Thrown when a request or response body exceeds the configured ceiling. */
export class BodyTooLargeError extends Error {
  constructor(public readonly maxBytes: number) {
    super(`Request body exceeds ${maxBytes} bytes`);
    this.name = "BodyTooLargeError";
  }
}

/** Read a `ReadableStream<Uint8Array>` into a UTF-8 string, enforcing a byte ceiling. */
export async function readStreamTextLimited(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new BodyTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) return "";
  if (chunks.length === 1) return utf8Decoder.decode(chunks[0]);
  return utf8Decoder.decode(Buffer.concat(chunks, total));
}

/** Read a request body into a string, enforcing a byte ceiling. */
export async function readTextLimited(req: Request, maxBytes: number): Promise<string> {
  const contentLength = req.headers.get("content-length");
  if (contentLength) {
    const length = Number(contentLength);
    if (Number.isFinite(length) && length > maxBytes) {
      throw new BodyTooLargeError(maxBytes);
    }
  }
  if (!req.body) return "";
  return readStreamTextLimited(req.body, maxBytes);
}

/** `readTextLimited` + `JSON.parse` (throws on invalid JSON). */
export async function readJsonLimited<T>(req: Request, maxBytes: number): Promise<T> {
  const text = await readTextLimited(req, maxBytes);
  return JSON.parse(text) as T;
}

/** Read an upstream Response body into a string, enforcing a byte ceiling. */
export async function readResponseTextLimited(res: Response, maxBytes: number): Promise<string> {
  const contentLength = res.headers.get("content-length");
  if (contentLength) {
    const length = Number(contentLength);
    if (Number.isFinite(length) && length > maxBytes) {
      throw new BodyTooLargeError(maxBytes);
    }
  }
  if (!res.body) return "";
  return readStreamTextLimited(res.body, maxBytes);
}
