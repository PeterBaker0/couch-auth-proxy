import { describe, expect, it } from "vitest";
import { createApp, createServices } from "../../src/app.js";
import { loadConfig } from "../../src/config.js";
import {
  BodyTooLargeError,
  readResponseTextLimited,
  readTextLimited,
} from "../../src/util/limitStream.js";

describe("HTTP compatibility middleware", () => {
  it("returns 503, not a gateway error, for global overload", async () => {
    const config = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "true",
      RATE_LIMIT_MAX: "1",
      RATE_LIMIT_WINDOW_MS: "60000",
      RATE_LIMIT_IP_MAX: "100",
    });
    const app = createApp(createServices(config));

    expect((await app.request("http://localhost/_couch-auth-proxy/health")).status).toBe(200);
    const limited = await app.request("http://localhost/_couch-auth-proxy/health");
    expect(limited.status).toBe(503);
    expect(await limited.json()).toEqual({
      error: "service_unavailable",
      reason: "rate limit",
    });
  });

  it("allows Couch conditional and range headers in browser preflights", async () => {
    const config = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
      CORS_ORIGINS: "https://app.example",
    });
    const app = createApp(createServices(config));
    const res = await app.request("http://localhost/docs/doc", {
      method: "OPTIONS",
      headers: {
        Origin: "https://app.example",
        "Access-Control-Request-Method": "PUT",
        "Access-Control-Request-Headers": "if-match,range,x-couch-full-commit",
      },
    });

    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://app.example");
    const headers = res.headers.get("access-control-allow-headers")?.toLowerCase() ?? "";
    expect(headers).toContain("if-match");
    expect(headers).toContain("range");
    expect(headers).toContain("x-couch-full-commit");
  });

  it("returns an opaque 500 response for unexpected middleware failures", async () => {
    const config = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
    });
    const services = createServices(config);
    services.sessions.resolve = async () => {
      throw new Error("credential backend detail");
    };
    const app = createApp(services);

    const res = await app.request("http://localhost/_couch-auth-proxy/health", {
      headers: { Authorization: "Bearer invalid" },
    });
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({
      error: "internal_server_error",
      reason: "Internal server error",
    });
    expect(res.headers.get("x-request-id")).toBeTruthy();
  });

  it("sets CORS and X-Request-Id headers on normal responses and enforces body Content-Length limit", async () => {
    const config = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
      CORS_ORIGINS: "https://app.example",
      MAX_BODY_BYTES: "64",
    });
    const app = createApp(createServices(config));

    const ok = await app.request("http://localhost/_couch-auth-proxy/health", {
      headers: { Origin: "https://app.example" },
    });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("x-request-id")).toBeTruthy();
    expect(ok.headers.get("access-control-allow-origin")).toBe("https://app.example");
    expect(ok.headers.get("vary")).toContain("Origin");

    const tooLarge = await app.request("http://localhost/docs/doc1", {
      method: "PUT",
      headers: { "Content-Length": "1024", "Content-Type": "application/json" },
      body: "{}",
    });
    expect(tooLarge.status).toBe(413);
    expect(tooLarge.headers.get("x-request-id")).toBeTruthy();
  });

  it("enforces exact byte ceilings in readTextLimited and readResponseTextLimited", async () => {
    const reqOk = new Request("http://localhost/test", { method: "POST", body: "hello" });
    expect(await readTextLimited(reqOk, 5)).toBe("hello");

    const reqBig = new Request("http://localhost/test", { method: "POST", body: "hello!" });
    await expect(readTextLimited(reqBig, 5)).rejects.toBeInstanceOf(BodyTooLargeError);

    const resBig = new Response("123456");
    await expect(readResponseTextLimited(resBig, 5)).rejects.toBeInstanceOf(BodyTooLargeError);
  });
});
