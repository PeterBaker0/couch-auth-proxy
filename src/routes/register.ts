/**
 * Bind the declarative `ROUTES` table onto a Hono app.
 *
 * Each route's actor names are resolved to functions, composed into a chain,
 * and mounted for the HTTP method. Actors may return a `Response` (short-circuit)
 * or call `next()`. If the chain ends without a Response, the request is piped
 * to Couch.
 *
 * When an env route policy is active, a precompiled per-route gate runs before
 * the actor chain (O(1) for feature/template-only policies; regexes are
 * compiled once at startup).
 *
 * Unmapped paths are default-denied for non-admins (403 for `/_*`, else 404).
 * Admins may pipe anything unmapped.
 */
import type { Context, Hono, Next } from "hono";
import type { AppEnv } from "../middleware/context.js";
import { compileRouteGate, type CompiledAccessPolicy } from "../acl/envAccessPolicy.js";
import { ROUTES, type ActorName, type HttpMethod } from "./restmap.js";
import { actors, type Actor } from "./actors.js";
import { couchError, forwardToCouch } from "../proxy/forward.js";
import { createLogger, isLevelEnabled } from "../util/log.js";

const log = createLogger("routes");
const RESOLVED_VOID = Promise.resolve();
const noopNext: Next = () => RESOLVED_VOID;

type RouteHandler = (c: Context<AppEnv>) => Promise<Response> | Response;

/**
 * Register all restmap routes plus the default-deny catch-all.
 */
export function registerRoutes(app: Hono<AppEnv>, accessPolicy?: CompiledAccessPolicy): void {
  const routePolicyEnabled = accessPolicy?.route.enabled === true;

  for (const route of ROUTES) {
    const chain = route.actors.map((name) => resolveActor(name));
    const gate = routePolicyEnabled && accessPolicy ? compileRouteGate(accessPolicy, route) : null;
    const gated: Actor[] = gate
      ? [
          async (c, next) => {
            const principal = c.get("principal");
            if (!gate.allowed(principal, c.req.method, c.req.path)) {
              if (isLevelEnabled("debug")) {
                log.debug("route policy deny", {
                  method: c.req.method,
                  path: c.req.path,
                  user: principal.name,
                  features: route.features,
                });
              }
              return couchError("forbidden", "Endpoint not allowed.", 403);
            }
            await next();
          },
          ...chain,
        ]
      : chain;
    const handler = compose(gated);
    mount(app, route.method, route.path, handler);
  }

  // Default-deny: unmapped paths never silently pipe for non-admins.
  app.all("*", async (c) => {
    const principal = c.get("principal");
    if (principal.admin) {
      log.debug("default-deny admin pipe", { method: c.req.method, path: c.req.path });
      return forwardToCouch(c, c.get("config"));
    }
    const path = c.req.path;
    if (path.startsWith("/_") && !path.startsWith("/_couch-auth-proxy")) {
      log.debug("default-deny forbidden", {
        method: c.req.method,
        path,
        user: principal.name,
      });
      return couchError("forbidden", "Access denied.", 403);
    }
    log.debug("default-deny not_found", {
      method: c.req.method,
      path,
      user: principal.name,
    });
    return couchError("not_found", "Unsupported endpoint.", 404);
  });
}

/** Look up an actor by name; unknown names become a 500 responder. */
function resolveActor(name: ActorName): Actor {
  const actor = actors[name];
  if (!actor) {
    return async () => couchError("error", `Unknown actor: ${name}`, 500);
  }
  return actor;
}

/**
 * Compose actors into a single Hono route handler.
 * Specialized for 1-, 2-, and 3-actor chains (99%+ of routes) to avoid
 * per-request `next` closure and loop allocations.
 */
function compose(chain: Actor[]): RouteHandler {
  if (chain.length === 1) {
    const a0 = chain[0]!;
    return async (c) => {
      const r0 = await a0(c, noopNext);
      return r0 instanceof Response ? r0 : forwardToCouch(c, c.get("config"));
    };
  }
  if (chain.length === 2) {
    const a0 = chain[0]!;
    const a1 = chain[1]!;
    return async (c) => {
      const r0 = await a0(c, noopNext);
      if (r0 instanceof Response) return r0;
      const r1 = await a1(c, noopNext);
      return r1 instanceof Response ? r1 : forwardToCouch(c, c.get("config"));
    };
  }
  if (chain.length === 3) {
    const a0 = chain[0]!;
    const a1 = chain[1]!;
    const a2 = chain[2]!;
    return async (c) => {
      const r0 = await a0(c, noopNext);
      if (r0 instanceof Response) return r0;
      const r1 = await a1(c, noopNext);
      if (r1 instanceof Response) return r1;
      const r2 = await a2(c, noopNext);
      return r2 instanceof Response ? r2 : forwardToCouch(c, c.get("config"));
    };
  }
  return async (c) => {
    for (let i = 0; i < chain.length; i++) {
      const result = await chain[i]!(c, noopNext);
      if (result instanceof Response) return result;
    }
    return forwardToCouch(c, c.get("config"));
  };
}

/** Mount a composed handler on the Hono app for the given method. */
function mount(app: Hono<AppEnv>, method: HttpMethod, path: string, handler: RouteHandler): void {
  switch (method) {
    case "get":
      app.get(path, handler);
      break;
    case "post":
      app.post(path, handler);
      break;
    case "put":
      app.put(path, handler);
      break;
    case "delete":
      app.delete(path, handler);
      break;
    case "head":
      app.on("HEAD", path, handler);
      break;
    case "copy":
      app.on("COPY", path, handler);
      break;
  }
}
