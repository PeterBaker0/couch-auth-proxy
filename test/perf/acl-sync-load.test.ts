/**
 * ACL performance harness (docker compose stack).
 *
 * Simulates many concurrent PouchDB memory clients syncing through
 * couch-auth-proxy against a mixed ACL corpus, plus HTTP r/w ops.
 * Optionally compares the same HTTP workload against CouchDB directly
 * (`COUCH_DIRECT_URL`, default http://127.0.0.1:5985 with dev overlay).
 *
 * Primary success metric: ops/second (sync docs + HTTP r/w).
 *
 * Note: the proxy caches Couch `/_session` principals for
 * `SESSION_CACHE_TTL_MS` (default 5000). Direct Couch compares therefore mix
 * auth + ACL overhead, not ACL filtering alone. Set `SESSION_CACHE_TTL_MS=0`
 * on the proxy to force per-request session resolution.
 *
 * Prerequisites:
 *   docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
 *   pnpm test:perf
 *
 * Tunables (env):
 *   PERF_CLIENTS          concurrent syncing clients (default 8)
 *   PERF_SEED_DOCS        shared corpus size (default 400)
 *   PERF_ROUNDS           sync/write rounds per client (default 4)
 *   PERF_DOCS_PER_ROUND   new docs each client creates per round (default 10)
 *   PERF_HTTP_OPS         HTTP r/w ops per client in the HTTP phase (default 80)
 *   PERF_MIN_OPS_PER_SEC  soft floor for overall ops/sec (default 20)
 *   PERF_RESULTS_PATH     write JSON report (default test/perf/last-results.json)
 *   COUCH_DIRECT_URL      direct Couch for overhead compare (default http://127.0.0.1:5985)
 *
 * Profiling (optional — proxy must be started with PROFILE=true):
 *   docker compose -f docker-compose.yml -f docker-compose.dev.yml -f docker-compose.profile.yml up -d --build
 *   pnpm test:perf:profile
 * When available, each phase scrapes `/_couch-auth-proxy/profile` (auth/acl/aclMiss/upstream/filter).
 * Long-running memory stability soak (separate config): `pnpm test:perf:memory`.
 */
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import PouchDB from "pouchdb";
import memoryAdapter from "pouchdb-adapter-memory";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  PROXY,
  adminHeaders,
  authHeaders,
  createUserIfMissing,
  ensureDbOpenForDemoUsers,
  mintJwt,
  sleep,
  waitForReady,
  waitUntil,
} from "../integration/helpers.js";
import {
  LatencyTracker,
  OpCounter,
  formatRate,
  rateReport,
  timed,
  type RateReport,
} from "./metrics.js";
import { measureServerProfile, profileEndpointAvailable, type ProfileSnapshot } from "./profile.js";

PouchDB.plugin(memoryAdapter);

type Principal = {
  name: string;
  pass: string;
  roles: string[];
  jwt: string;
};

type Doc = Record<string, unknown> & { _id: string; _rev?: string };

const suiteId = Date.now().toString(36);
const DB = `perfacl-${suiteId}`;
const DIRECT_SYNC_DB = `perfacl-dirsync-${suiteId}`;

const CLIENTS = Math.max(1, Number(process.env.PERF_CLIENTS ?? 8));
const SEED_DOCS = Math.max(40, Number(process.env.PERF_SEED_DOCS ?? 400));
const ROUNDS = Math.max(1, Number(process.env.PERF_ROUNDS ?? 4));
const DOCS_PER_ROUND = Math.max(1, Number(process.env.PERF_DOCS_PER_ROUND ?? 10));
const HTTP_OPS = Math.max(10, Number(process.env.PERF_HTTP_OPS ?? 80));
const MIN_OPS_PER_SEC = Math.max(1, Number(process.env.PERF_MIN_OPS_PER_SEC ?? 20));
const DIRECT = process.env.COUCH_DIRECT_URL ?? "http://127.0.0.1:5985";
const RESULTS_PATH =
  process.env.PERF_RESULTS_PATH ??
  path.join(path.dirname(fileURLToPath(import.meta.url)), "last-results.json");

const principals: Principal[] = [];
const remotes: PouchDB.Database[] = [];
const locals: PouchDB.Database[] = [];
const reports: Record<string, RateReport | Record<string, unknown>> = {};
const profiles: Record<string, ProfileSnapshot> = {};
let profilingEnabled = false;

function memoryDb(name: string): PouchDB.Database {
  return new PouchDB(`mem-perf-${name}-${Math.random().toString(36).slice(2)}`, {
    adapter: "memory",
  });
}

function remoteWithJwt(baseUrl: string, db: string, jwt: string): PouchDB.Database {
  return new PouchDB(`${baseUrl}/${db}`, {
    skip_setup: true,
    fetch(url: string | Request, opts: RequestInit = {}) {
      const headers = new Headers(opts.headers);
      headers.set("Authorization", `Bearer ${jwt}`);
      return PouchDB.fetch(url, { ...opts, headers });
    },
  });
}

function trackLocal(name: string): PouchDB.Database {
  const db = memoryDb(name);
  locals.push(db);
  return db;
}

function trackRemote(db: PouchDB.Database): PouchDB.Database {
  remotes.push(db);
  return db;
}

function aclPattern(i: number, owner: Principal): Record<string, unknown> {
  // Mix that forces ACL filtering on every sync surface.
  switch (i % 6) {
    case 0:
      return { "acl:creator": owner.name, kind: "private" };
    case 1:
      return {
        "acl:creator": owner.name,
        "acl:r": ["u-alice", "u-bob", "u-carol", "u-dave"].filter((u) => u !== `u-${owner.name}`),
        kind: "shared-readers",
      };
    case 2:
      return { "acl:creator": owner.name, "acl:r": ["r-readers"], kind: "role-readers" };
    case 3:
      return { "acl:creator": owner.name, "acl:rw": ["u-bob", "u-carol"], kind: "writers" };
    case 4:
      return { "acl:creator": owner.name, "acl:rwd": ["u-bob"], kind: "rwd" };
    default:
      return { kind: "open", body: "any-member" };
  }
}

async function seedCorpus(
  targetDb = DB,
  baseUrl = PROXY,
  waitProxyReadable = true,
): Promise<string[]> {
  const ids: string[] = [];
  const batchSize = 50;
  for (let start = 0; start < SEED_DOCS; start += batchSize) {
    const end = Math.min(SEED_DOCS, start + batchSize);
    const docs = [];
    for (let i = start; i < end; i++) {
      const owner = principals[i % principals.length]!;
      const id = `seed-${suiteId}-${i}`;
      ids.push(id);
      docs.push({
        _id: id,
        ...aclPattern(i, owner),
        n: i,
        body: `seed-${i}`,
      });
    }
    // Use admin bulk for fast seed; ACL cache catches up via follower.
    const res = await fetch(`${baseUrl}/${targetDb}/_bulk_docs`, {
      method: "POST",
      headers: { ...adminHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ docs }),
    });
    if (!res.ok) {
      throw new Error(`seed bulk: ${res.status} ${await res.text()}`);
    }
  }

  if (waitProxyReadable) {
    // Wait until a non-admin pull surface is ready for an open doc.
    const openId = ids.find((_, i) => i % 6 === 5) ?? ids[0]!;
    await waitUntil(
      `perf seed readable ${openId}`,
      async () => {
        const res = await fetch(`${PROXY}/${targetDb}/${encodeURIComponent(openId)}`, {
          headers: authHeaders("jwt", principals[0]!.jwt),
        });
        return res.status === 200;
      },
      60_000,
    );
  }
  return ids;
}

async function httpOp(
  baseUrl: string,
  principal: Principal,
  seedIds: string[],
  i: number,
  counter: OpCounter,
  latency: LatencyTracker,
): Promise<void> {
  const headers = {
    ...authHeaders("jwt", principal.jwt),
    "Content-Type": "application/json",
  };
  const write = i % 3 === 0;
  const { ms } = await timed(async () => {
    if (write) {
      const id = `http-${principal.name}-${suiteId}-${i}-${Math.random().toString(36).slice(2, 8)}`;
      const res = await fetch(`${baseUrl}/${DB}/${encodeURIComponent(id)}`, {
        method: "PUT",
        headers,
        body: JSON.stringify({
          _id: id,
          "acl:creator": principal.name,
          kind: "http-write",
          body: `w-${i}`,
        }),
      });
      if (!res.ok) {
        counter.add({ ops: 1, errors: 1 });
        return;
      }
      counter.add({ ops: 1, docsWritten: 1 });
      return;
    }
    const id = seedIds[i % seedIds.length]!;
    const res = await fetch(`${baseUrl}/${DB}/${encodeURIComponent(id)}`, { headers });
    // 200 = allowed, 404 = ACL deny (still a completed ACL-challenging op)
    if (res.status === 200) counter.add({ ops: 1, docsRead: 1 });
    else if (res.status === 404) counter.add({ ops: 1 });
    else counter.add({ ops: 1, errors: 1 });
  });
  latency.record(ms);
}

async function runHttpPhase(
  baseUrl: string,
  seedIds: string[],
  label: string,
): Promise<RateReport> {
  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      for (let i = 0; i < HTTP_OPS; i++) {
        await httpOp(baseUrl, p, seedIds, clientIdx * HTTP_OPS + i, counter, latency);
      }
    }),
  );
  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runSyncPhase(
  baseUrl: string,
  tag: string,
  label: string,
  targetDb = DB,
): Promise<RateReport> {
  const counter = new OpCounter();
  const latency = new LatencyTracker();

  // Warm ACL path once so measured rounds are steady-state.
  {
    const warm = principals[0]!;
    const local = trackLocal(`warmup-${tag}`);
    const remote = trackRemote(remoteWithJwt(baseUrl, targetDb, warm.jwt));
    await local.replicate.from(remote);
  }

  const t0 = performance.now();
  // Reuse the demo principal set across CLIENTS workers (same ACL identities,
  // distinct Pouch local DBs) so concurrency scales with PERF_CLIENTS.
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const principal = principals[clientIdx % principals.length]!;
      const local = trackLocal(`client-${tag}-${clientIdx}`);
      const remote = trackRemote(remoteWithJwt(baseUrl, targetDb, principal.jwt));

      for (let round = 0; round < ROUNDS; round++) {
        // Pull (ACL-filtered _changes / _bulk_get)
        {
          const { value, ms } = await timed(() => local.replicate.from(remote));
          latency.record(ms);
          if (!value.ok) counter.add({ ops: 1, errors: 1 });
          else {
            counter.add({
              ops: 1,
              docsRead: value.docs_read ?? value.docs_written ?? 0,
            });
          }
        }

        // Local creates + updates (push challenges write ACL / VDU)
        const createdIds: string[] = [];
        for (let d = 0; d < DOCS_PER_ROUND; d++) {
          const id = `c${clientIdx}-${tag}-r${round}-d${d}-${suiteId}`;
          createdIds.push(id);
          await local.put({
            _id: id,
            "acl:creator": principal.name,
            "acl:r": d % 2 === 0 ? ["r-readers"] : undefined,
            kind: "client-write",
            body: `round-${round}`,
            n: d,
          });
        }
        for (const id of createdIds.slice(0, 3)) {
          const doc = (await local.get(id)) as Doc;
          doc.body = `upd-${clientIdx}-${round}`;
          await local.put(doc);
        }

        // Push
        {
          const { value, ms } = await timed(() => local.replicate.to(remote));
          latency.record(ms);
          const failures = (value.doc_write_failures ?? 0) + (value.errors?.length ?? 0);
          if (!value.ok && failures > 0) counter.add({ ops: 1, errors: 1 });
          else {
            counter.add({
              ops: 1,
              docsWritten: value.docs_written ?? 0,
            });
          }
        }

        // Bidirectional sync round
        {
          const { value, ms } = await timed(() => local.sync(remote));
          latency.record(ms);
          const pullOk = value.pull?.ok !== false;
          const pushOk = value.push?.ok !== false;
          if (!pullOk || !pushOk) counter.add({ ops: 1, errors: 1 });
          else {
            counter.add({
              ops: 1,
              docsRead: value.pull?.docs_read ?? value.pull?.docs_written ?? 0,
              docsWritten: value.push?.docs_written ?? 0,
            });
          }
        }
      }
    }),
  );

  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runBulkGetPhase(
  baseUrl: string,
  seedIds: string[],
  label: string,
): Promise<RateReport> {
  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const chunk = 25;
  const t0 = performance.now();

  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      for (let offset = 0; offset < seedIds.length; offset += chunk) {
        const docs = seedIds.slice(offset, offset + chunk).map((id) => ({ id }));
        const { value, ms } = await timed(async () => {
          const res = await fetch(`${baseUrl}/${DB}/_bulk_get`, {
            method: "POST",
            headers: {
              ...authHeaders("jwt", p.jwt),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ docs }),
          });
          if (!res.ok) return { ok: false, readable: 0, total: docs.length };
          const body = (await res.json()) as {
            results: Array<{ docs: Array<{ ok?: unknown; error?: unknown }> }>;
          };
          const readable = body.results.filter((r) => r.docs[0]?.ok).length;
          return { ok: true, readable, total: docs.length };
        });
        latency.record(ms);
        if (!value.ok) counter.add({ ops: 1, errors: 1 });
        else counter.add({ ops: 1, docsRead: value.readable });
      }
    }),
  );

  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runHttpReadPhase(
  baseUrl: string,
  seedIds: string[],
  label: string,
): Promise<RateReport> {
  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      const headers = authHeaders("jwt", p.jwt);
      for (let i = 0; i < HTTP_OPS; i++) {
        const id = seedIds[(clientIdx * HTTP_OPS + i) % seedIds.length]!;
        const { ms } = await timed(async () => {
          const res = await fetch(`${baseUrl}/${DB}/${encodeURIComponent(id)}`, { headers });
          await res.arrayBuffer();
          if (res.status === 200) counter.add({ ops: 1, docsRead: 1 });
          else if (res.status === 404) counter.add({ ops: 1 });
          else counter.add({ ops: 1, errors: 1 });
        });
        latency.record(ms);
      }
    }),
  );
  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runHttpCreatePhase(
  baseUrl: string,
  tag: string,
  label: string,
): Promise<RateReport> {
  const opsPerClient = Math.max(10, Math.floor(HTTP_OPS / 2));
  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      const headers = {
        ...authHeaders("jwt", p.jwt),
        "Content-Type": "application/json",
      };
      for (let i = 0; i < opsPerClient; i++) {
        const id = `create-${tag}-${p.name}-${clientIdx}-${i}-${suiteId}`;
        const { ms } = await timed(async () => {
          const res = await fetch(`${baseUrl}/${DB}/${encodeURIComponent(id)}`, {
            method: "PUT",
            headers,
            body: JSON.stringify({
              _id: id,
              "acl:creator": p.name,
              kind: "http-create",
              body: `c-${i}`,
            }),
          });
          await res.arrayBuffer();
          if (res.ok) counter.add({ ops: 1, docsWritten: 1 });
          else counter.add({ ops: 1, errors: 1 });
        });
        latency.record(ms);
      }
    }),
  );
  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runHttpUpdatePhase(
  baseUrl: string,
  tag: string,
  label: string,
): Promise<RateReport> {
  const opsPerClient = Math.max(10, Math.floor(HTTP_OPS / 2));
  // Pre-create one owned doc per client so every op is a warm-cache update.
  const targetDocs: Array<{ id: string; rev: string }> = [];
  for (let clientIdx = 0; clientIdx < CLIENTS; clientIdx++) {
    const p = principals[clientIdx % principals.length]!;
    const id = `upd-${tag}-${p.name}-${clientIdx}-${suiteId}`;
    const res = await fetch(`${PROXY}/${DB}/${encodeURIComponent(id)}`, {
      method: "PUT",
      headers: { ...authHeaders("jwt", p.jwt), "Content-Type": "application/json" },
      body: JSON.stringify({ _id: id, "acl:creator": p.name, kind: "http-update", n: 0 }),
    });
    const body = (await res.json()) as { rev?: string };
    targetDocs.push({ id, rev: body.rev ?? "" });
  }

  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      const headers = {
        ...authHeaders("jwt", p.jwt),
        "Content-Type": "application/json",
      };
      let { id, rev } = targetDocs[clientIdx]!;
      for (let i = 1; i <= opsPerClient; i++) {
        const { ms } = await timed(async () => {
          const res = await fetch(`${baseUrl}/${DB}/${encodeURIComponent(id)}`, {
            method: "PUT",
            headers,
            body: JSON.stringify({
              _id: id,
              _rev: rev,
              "acl:creator": p.name,
              kind: "http-update",
              n: i,
            }),
          });
          if (!res.ok) {
            await res.arrayBuffer();
            counter.add({ ops: 1, errors: 1 });
            return;
          }
          const body = (await res.json()) as { rev?: string };
          if (body.rev) rev = body.rev;
          counter.add({ ops: 1, docsWritten: 1 });
        });
        latency.record(ms);
      }
    }),
  );
  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runAllDocsPhase(baseUrl: string, label: string): Promise<RateReport> {
  const opsPerClient = Math.max(8, Math.floor(HTTP_OPS / 4));
  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      const headers = authHeaders("jwt", p.jwt);
      for (let i = 0; i < opsPerClient; i++) {
        const { ms } = await timed(async () => {
          const res = await fetch(
            `${baseUrl}/${DB}/_all_docs?limit=100&startkey=${encodeURIComponent(JSON.stringify(`seed-${suiteId}-`))}`,
            { headers },
          );
          if (!res.ok) {
            await res.arrayBuffer();
            counter.add({ ops: 1, errors: 1 });
            return;
          }
          const body = (await res.json()) as { rows?: unknown[] };
          counter.add({ ops: 1, docsRead: body.rows?.length ?? 0 });
        });
        latency.record(ms);
      }
    }),
  );
  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

async function runChangesPhase(baseUrl: string, label: string): Promise<RateReport> {
  const opsPerClient = Math.max(8, Math.floor(HTTP_OPS / 4));
  const counter = new OpCounter();
  const latency = new LatencyTracker();
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CLIENTS }, async (_, clientIdx) => {
      const p = principals[clientIdx % principals.length]!;
      const headers = authHeaders("jwt", p.jwt);
      for (let i = 0; i < opsPerClient; i++) {
        const { ms } = await timed(async () => {
          const res = await fetch(`${baseUrl}/${DB}/_changes?limit=100`, { headers });
          if (!res.ok) {
            await res.arrayBuffer();
            counter.add({ ops: 1, errors: 1 });
            return;
          }
          const body = (await res.json()) as { results?: unknown[] };
          counter.add({ ops: 1, docsRead: body.results?.length ?? 0 });
        });
        latency.record(ms);
      }
    }),
  );
  const report = rateReport(counter, latency, performance.now() - t0);
  console.log(`\n${formatRate(report, label)}\n`);
  return report;
}

function comparePair(proxy: RateReport, direct: RateReport) {
  const ratio = proxy.opsPerSec / Math.max(direct.opsPerSec, 1e-9);
  return {
    proxyOpsPerSec: proxy.opsPerSec,
    directOpsPerSec: direct.opsPerSec,
    proxyOverDirectRatio: ratio,
    overheadPct: (1 - ratio) * 100,
    proxyP50Ms: proxy.latency.p50Ms,
    directP50Ms: direct.latency.p50Ms,
    proxyMeanMs: proxy.latency.meanMs,
    directMeanMs: direct.latency.meanMs,
  };
}

async function directCouchReachable(): Promise<boolean> {
  try {
    const res = await fetch(`${DIRECT}/_up`, { headers: adminHeaders() });
    return res.ok;
  } catch {
    return false;
  }
}

describe("ACL performance harness", () => {
  let seedIds: string[] = [];

  beforeAll(async () => {
    await waitForReady();
    const users = [
      { name: "alice", pass: "alice-pass", roles: ["readers"] },
      { name: "bob", pass: "bob-pass", roles: ["writers"] },
      { name: "carol", pass: "carol-pass", roles: ["readers"] },
      { name: "dave", pass: "dave-pass", roles: [] as string[] },
    ];
    for (const u of users) {
      await createUserIfMissing(u.name, u.pass, u.roles);
      principals.push({ ...u, jwt: await mintJwt(u.name, u.roles) });
    }
    await ensureDbOpenForDemoUsers(DB);
    // Ensure dave is a named member (helpers only open alice/bob/carol by default).
    const secRes = await fetch(`${PROXY}/${DB}/_security`, { headers: adminHeaders() });
    const sec = (await secRes.json()) as {
      admins: unknown;
      members: { names: string[]; roles: string[] };
    };
    if (!sec.members.names.includes("dave")) {
      sec.members.names.push("dave");
      await fetch(`${PROXY}/${DB}/_security`, {
        method: "PUT",
        headers: { ...adminHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify(sec),
      });
    }
    seedIds = await seedCorpus();
    profilingEnabled = await profileEndpointAvailable();
    if (profilingEnabled) {
      console.log("\n(server PROFILE=true — will scrape phase timings per harness phase)\n");
    }
    // brief settle for ACL follower under large seed
    await sleep(500);
  }, 300_000);

  afterAll(async () => {
    await Promise.allSettled([...locals, ...remotes].map((db) => db.close()));
    const summary = {
      version: process.env.npm_package_version ?? "unknown",
      at: new Date().toISOString(),
      config: {
        clients: CLIENTS,
        seedDocs: SEED_DOCS,
        rounds: ROUNDS,
        docsPerRound: DOCS_PER_ROUND,
        httpOps: HTTP_OPS,
        proxy: PROXY,
        direct: DIRECT,
        db: DB,
        profiling: profilingEnabled,
      },
      reports,
      profiles: profilingEnabled ? profiles : undefined,
    };
    await mkdir(path.dirname(RESULTS_PATH), { recursive: true });
    await writeFile(RESULTS_PATH, `${JSON.stringify(summary, null, 2)}\n`, "utf8");
    console.log(`\nWrote perf results → ${RESULTS_PATH}\n`);
    await fetch(`${PROXY}/${DB}`, { method: "DELETE", headers: adminHeaders() }).catch(
      () => undefined,
    );
    await fetch(`${DIRECT}/${DIRECT_SYNC_DB}`, { method: "DELETE", headers: adminHeaders() }).catch(
      () => undefined,
    );
  });

  it("measures concurrent PouchDB sync ops/sec under ACL", async () => {
    let sync!: RateReport;
    const snap = await measureServerProfile("server profile — PouchDB sync phase", async () => {
      sync = await runSyncPhase(PROXY, "proxy", "proxy PouchDB sync load (ACL)");
    });
    if (snap) profiles.sync = snap;
    reports.sync = sync;
    expect(sync.errorRate).toBeLessThan(0.05);
    expect(sync.opsPerSec).toBeGreaterThan(0);
    expect(sync.syncDocsPerSec).toBeGreaterThan(0);
  });

  it("measures HTTP r/w ops/sec through the proxy (ACL challenged)", async () => {
    let http!: RateReport;
    const snap = await measureServerProfile("server profile — HTTP r/w phase", async () => {
      http = await runHttpPhase(PROXY, seedIds, "proxy HTTP r/w (ACL)");
    });
    if (snap) profiles.httpProxy = snap;
    reports.httpProxy = http;
    expect(http.errorRate).toBeLessThan(0.05);
    expect(http.opsPerSec).toBeGreaterThan(MIN_OPS_PER_SEC);
  });

  it("measures _bulk_get ACL filtering throughput", async () => {
    let bulk!: RateReport;
    const snap = await measureServerProfile("server profile — _bulk_get phase", async () => {
      bulk = await runBulkGetPhase(PROXY, seedIds, "proxy _bulk_get ACL filter");
    });
    if (snap) profiles.bulkGet = snap;
    reports.bulkGet = bulk;
    expect(bulk.errorRate).toBeLessThan(0.05);
    expect(bulk.opsPerSec).toBeGreaterThan(0);
  });

  it("measures isolated workload breakdown (read, create, update, _all_docs, _changes)", async () => {
    let httpRead!: RateReport;
    const snapRead = await measureServerProfile("server profile — HTTP read phase", async () => {
      httpRead = await runHttpReadPhase(PROXY, seedIds, "proxy HTTP read-only (ACL)");
    });
    if (snapRead) profiles.httpRead = snapRead;
    reports.httpReadProxy = httpRead;

    let httpCreate!: RateReport;
    const snapCreate = await measureServerProfile(
      "server profile — HTTP create phase",
      async () => {
        httpCreate = await runHttpCreatePhase(PROXY, "proxy", "proxy HTTP create-only (ACL)");
      },
    );
    if (snapCreate) profiles.httpCreate = snapCreate;
    reports.httpCreateProxy = httpCreate;

    let httpUpdate!: RateReport;
    const snapUpdate = await measureServerProfile(
      "server profile — HTTP update phase",
      async () => {
        httpUpdate = await runHttpUpdatePhase(PROXY, "proxy", "proxy HTTP update-only (ACL)");
      },
    );
    if (snapUpdate) profiles.httpUpdate = snapUpdate;
    reports.httpUpdateProxy = httpUpdate;

    let allDocs!: RateReport;
    const snapAllDocs = await measureServerProfile("server profile — _all_docs phase", async () => {
      allDocs = await runAllDocsPhase(PROXY, "proxy _all_docs (ACL)");
    });
    if (snapAllDocs) profiles.allDocs = snapAllDocs;
    reports.allDocsProxy = allDocs;

    let changes!: RateReport;
    const snapChanges = await measureServerProfile("server profile — _changes phase", async () => {
      changes = await runChangesPhase(PROXY, "proxy _changes normal (ACL)");
    });
    if (snapChanges) profiles.changes = snapChanges;
    reports.changesProxy = changes;

    expect(httpRead.errorRate).toBeLessThan(0.05);
    expect(httpCreate.errorRate).toBeLessThan(0.05);
    expect(httpUpdate.errorRate).toBeLessThan(0.05);
    expect(allDocs.errorRate).toBeLessThan(0.05);
    expect(changes.errorRate).toBeLessThan(0.05);
  });

  it("compares proxy HTTP vs direct Couch when available", async () => {
    if (!(await directCouchReachable())) {
      reports.directCompare = {
        skipped: true,
        reason: `direct Couch not reachable at ${DIRECT}`,
      };
      console.log(`\n(skip direct compare: ${DIRECT} unreachable)\n`);
      return;
    }

    // Mirror DB on direct Couch is the same DB — clients talk past the proxy.
    const directHttp = await runHttpPhase(DIRECT, seedIds, "direct Couch HTTP r/w (no proxy ACL)");
    const directRead = await runHttpReadPhase(DIRECT, seedIds, "direct Couch HTTP read-only");
    const directCreate = await runHttpCreatePhase(
      DIRECT,
      "direct",
      "direct Couch HTTP create-only",
    );
    const directUpdate = await runHttpUpdatePhase(
      DIRECT,
      "direct",
      "direct Couch HTTP update-only",
    );
    const directBulkGet = await runBulkGetPhase(DIRECT, seedIds, "direct Couch _bulk_get");
    const directAllDocs = await runAllDocsPhase(DIRECT, "direct Couch _all_docs");
    const directChanges = await runChangesPhase(DIRECT, "direct Couch _changes normal");
    // Give direct PouchDB sync its own identically-seeded DB (same SEED_DOCS count)
    // so sync comparison isn't skewed by docs written during earlier HTTP phases.
    await fetch(`${DIRECT}/${DIRECT_SYNC_DB}`, { method: "PUT", headers: adminHeaders() });
    await fetch(`${DIRECT}/${DIRECT_SYNC_DB}/_security`, {
      method: "PUT",
      headers: { ...adminHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({
        admins: { names: [], roles: ["_admin"] },
        members: { names: ["alice", "bob", "carol", "dave"], roles: ["readers", "writers"] },
      }),
    });
    await seedCorpus(DIRECT_SYNC_DB, DIRECT, false);
    const directSync = await runSyncPhase(
      DIRECT,
      "direct",
      "direct Couch PouchDB sync",
      DIRECT_SYNC_DB,
    );

    reports.httpDirect = directHttp;
    reports.httpReadDirect = directRead;
    reports.httpCreateDirect = directCreate;
    reports.httpUpdateDirect = directUpdate;
    reports.bulkGetDirect = directBulkGet;
    reports.allDocsDirect = directAllDocs;
    reports.changesDirect = directChanges;
    reports.syncDirect = directSync;

    const compare = comparePair(reports.httpProxy as RateReport, directHttp);
    const breakdown = {
      httpMixed: compare,
      httpRead: comparePair(reports.httpReadProxy as RateReport, directRead),
      httpCreate: comparePair(reports.httpCreateProxy as RateReport, directCreate),
      httpUpdate: comparePair(reports.httpUpdateProxy as RateReport, directUpdate),
      bulkGet: comparePair(reports.bulkGet as RateReport, directBulkGet),
      allDocs: comparePair(reports.allDocsProxy as RateReport, directAllDocs),
      changes: comparePair(reports.changesProxy as RateReport, directChanges),
      pouchSync: comparePair(reports.sync as RateReport, directSync),
    };
    reports.directCompare = compare;
    reports.directCompareBreakdown = breakdown;

    const tableLines = [
      "=== proxy vs direct Couch (ALL WORKLOADS) ===",
      "workload       proxy_ops/s  direct_ops/s  ratio   overhead   proxy_p50  direct_p50",
    ];
    for (const [name, c] of Object.entries(breakdown)) {
      tableLines.push(
        `${name.padEnd(14)} ${c.proxyOpsPerSec.toFixed(1).padStart(11)}  ${c.directOpsPerSec.toFixed(1).padStart(12)}  ${c.proxyOverDirectRatio.toFixed(3)}  ${`${c.overheadPct.toFixed(1)}%`.padStart(8)}   ${`${c.proxyP50Ms.toFixed(1)}ms`.padStart(9)}  ${`${c.directP50Ms.toFixed(1)}ms`.padStart(10)}`,
      );
    }
    tableLines.push("");
    console.log(tableLines.join("\n"));

    // Soft signal only: ACL proxy should not collapse to a tiny fraction of Couch.
    // Hosts vary; require at least 15% of direct throughput as a fail-closed sanity check.
    expect(compare.proxyOverDirectRatio).toBeGreaterThan(0.15);
  });

  it("prints overall baseline summary", () => {
    const sync = reports.sync as RateReport;
    const http = reports.httpProxy as RateReport;
    const bulk = reports.bulkGet as RateReport;
    const overallOps = (sync?.ops ?? 0) + (http?.ops ?? 0) + (bulk?.ops ?? 0);
    const overallSec =
      (sync?.durationSec ?? 0) + (http?.durationSec ?? 0) + (bulk?.durationSec ?? 0);
    const overallOpsPerSec = overallOps / Math.max(overallSec, 1e-9);
    const syncDocs =
      (sync?.docsRead ?? 0) +
      (sync?.docsWritten ?? 0) +
      (http?.docsRead ?? 0) +
      (http?.docsWritten ?? 0) +
      (bulk?.docsRead ?? 0);
    const summary = {
      overallOps,
      overallSec,
      overallOpsPerSec,
      syncDocsPerSec: syncDocs / Math.max(overallSec, 1e-9),
      phases: {
        syncOpsPerSec: sync?.opsPerSec,
        syncDocsPerSec: sync?.syncDocsPerSec,
        httpOpsPerSec: http?.opsPerSec,
        bulkGetOpsPerSec: bulk?.opsPerSec,
      },
    };
    reports.overall = summary;
    console.log(
      [
        "=== BASELINE SUMMARY ===",
        `clients=${CLIENTS} seed_docs=${SEED_DOCS} rounds=${ROUNDS} docs_per_round=${DOCS_PER_ROUND} http_ops=${HTTP_OPS}`,
        `overall_ops_per_sec: ${summary.overallOpsPerSec.toFixed(2)}`,
        `sync_docs_per_sec:   ${summary.syncDocsPerSec.toFixed(2)}`,
        `sync_phase_ops/s:    ${(summary.phases.syncOpsPerSec ?? 0).toFixed(2)}`,
        `http_phase_ops/s:    ${(summary.phases.httpOpsPerSec ?? 0).toFixed(2)}`,
        `bulk_get_ops/s:      ${(summary.phases.bulkGetOpsPerSec ?? 0).toFixed(2)}`,
        "",
      ].join("\n"),
    );
    expect(summary.overallOpsPerSec).toBeGreaterThan(MIN_OPS_PER_SEC);
  });
});
