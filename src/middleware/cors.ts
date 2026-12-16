/**
 * Lightweight CORS middleware that preserves `@hono/node-server`'s fast
 * `Response` cache path by applying headers to `c.res.headers` after
 * `await next()` rather than materializing/cloning the response via `c.header`.
 */
import { createMiddleware } from "hono/factory";
import type { AppConfig } from "../config.js";
import { couchError } from "../proxy/forward.js";
import type { AppEnv } from "./context.js";

const ALLOW_METHODS = "GET,POST,PUT,DELETE,OPTIONS,HEAD,COPY";
const ALLOW_HEADERS = [
  "Content-Type",
  "Authorization",
  "Accept",
  "Destination",
  "If-Match",
  "If-None-Match",
  "Range",
  "Content-Range",
  "X-Couch-Full-Commit",
].join(",");
const EXPOSE_HEADERS = [
  "Content-Type",
  "Content-Range",
  "Accept-Ranges",
  "Server",
  "ETag",
  "Location",
  "X-Couch-Id",
  "X-Couch-Request-ID",
  "X-Request-Id",
].join(",");
const MAX_AGE = "86400";

export function corsMiddleware(corsConfig: AppConfig["cors"], maxBodyBytes?: number) {
  const allowedOrigins = corsConfig.origins.length > 0 ? new Set(corsConfig.origins) : null;
  const allowCredentials = corsConfig.allowCredentials;

  return createMiddleware<AppEnv>(async (c, next) => {
    if (maxBodyBytes !== undefined) {
      const contentLength = c.req.header("content-length");
      if (contentLength) {
        const length = Number(contentLength);
        if (Number.isFinite(length) && length > maxBodyBytes) {
          return couchError("bad_request", "Request body too large", 413);
        }
      }
    }

    const reqOrigin = allowedOrigins ? c.req.header("origin") : undefined;
    const matchedOrigin =
      reqOrigin && allowedOrigins && allowedOrigins.has(reqOrigin) ? reqOrigin : "";

    if (c.req.method === "OPTIONS") {
      const headers = new Headers();
      if (matchedOrigin) headers.set("Access-Control-Allow-Origin", matchedOrigin);
      if (allowCredentials) headers.set("Access-Control-Allow-Credentials", "true");
      headers.set("Access-Control-Expose-Headers", EXPOSE_HEADERS);
      headers.set("Vary", "Origin");
      headers.set("Access-Control-Max-Age", MAX_AGE);
      headers.set("Access-Control-Allow-Methods", ALLOW_METHODS);
      headers.set("Access-Control-Allow-Headers", ALLOW_HEADERS);
      headers.append("Vary", "Access-Control-Request-Headers");
      return new Response(null, {
        status: 204,
        statusText: "No Content",
        headers,
      });
    }

    await next();

    const headers = c.res.headers;
    if (matchedOrigin) headers.set("Access-Control-Allow-Origin", matchedOrigin);
    if (allowCredentials) headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Access-Control-Expose-Headers", EXPOSE_HEADERS);
    headers.append("Vary", "Origin");
  });
}
