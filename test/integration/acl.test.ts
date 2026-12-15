/**
 * End-to-end ACL + auth integration against docker compose.
 *
 * Prerequisites: docker compose up -d --build && pnpm test:integration
 */
import { SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { waitUntil } from "./helpers.js";

const PROXY = process.env.COUCH_AUTH_PROXY_URL ?? "http://127.0.0.1:8000";
const SECRET = process.env.JWT_HMAC_SECRET ?? "couch-auth-proxy-dev-secret";
const DB = "acldemo";

async function mintJwt(sub: string, roles: string[] = [], expiresIn = "1h") {
  const key = new TextEncoder().encode(SECRET);
  return new SignJWT({ "_couchdb.roles": roles })
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(sub)
    .setExpirationTime(expiresIn)
    .sign(key);
}

async function waitForReady(timeoutMs = 120_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${PROXY}/_couch-auth-proxy/ready`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`couch-auth-proxy not ready at ${PROXY}`);
}

function authHeaders(kind: "jwt" | "basic", tokenOrUser: string, pass?: string): HeadersInit {
  if (kind === "jwt") return { Authorization: `Bearer ${tokenOrUser}` };
  const b64 = Buffer.from(`${tokenOrUser}:${pass}`).toString("base64");
  return { Authorization: `Basic ${b64}` };
}

async function putDoc(
  id: string,
  doc: Record<string, unknown>,
  headers: HeadersInit,
): Promise<Response> {
  return fetch(`${PROXY}/${DB}/${encodeURIComponent(id)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ _id: id, ...doc }),
  });
}

async function getDoc(id: string, headers: HeadersInit): Promise<Response> {
  return fetch(`${PROXY}/${DB}/${encodeURIComponent(id)}`, { headers });
}

describe("integration ACL", () => {
  const suffix = Date.now().toString(36);
  const docId = `msg-${suffix}`;
  const childId = `comment-${suffix}`;
  let aliceJwt: string;
  let bobJwt: string;
  let carolJwt: string;

  beforeAll(async () => {
    await waitForReady();
    aliceJwt = await mintJwt("alice", ["readers"]);
    bobJwt = await mintJwt("bob", ["writers"]);
    carolJwt = await mintJwt("carol", ["readers"]);
  });

  it("JWT with empty roles claim authenticates with no role ACL grants", async () => {
    // Couch requires the roles claim key when roles_claim_path is configured;
    // an empty array means authenticated but no r-role tokens.
    const key = new TextEncoder().encode(SECRET);
    const noRoles = await new SignJWT({ "_couchdb.roles": [] })
      .setProtectedHeader({ alg: "HS256" })
      .setSubject("noroles")
      .setExpirationTime("1h")
      .sign(key);
    const res = await fetch(`${PROXY}/_session`, {
      headers: { Authorization: `Bearer ${noRoles}` },
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.userCtx.name).toBe("noroles");
    expect(body.userCtx.roles).toEqual([]);
  });

  it("cookie auth: POST /_session then read", async () => {
    const login = await fetch(`${PROXY}/_session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "alice", password: "alice-pass" }),
    });
    expect(login.status).toBe(200);
    const cookie = login.headers.getSetCookie?.()?.[0] ?? login.headers.get("set-cookie");
    expect(cookie).toBeTruthy();
    const openId = `open-${suffix}`;
    const put = await putDoc(
      openId,
      { "acl:creator": "alice", body: "hi" },
      authHeaders("jwt", aliceJwt),
    );
    expect(put.status).toBeGreaterThanOrEqual(200);
    expect(put.status).toBeLessThan(300);

    // wait briefly for ACL cache follower
    await new Promise((r) => setTimeout(r, 500));
    const read = await getDoc(openId, { Cookie: cookie!.split(";")[0]! });
    expect(read.status).toBe(200);
  });

  it("Basic auth works for alice", async () => {
    const res = await fetch(`${PROXY}/_session`, {
      headers: authHeaders("basic", "alice", "alice-pass"),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.userCtx.name).toBe("alice");
  });

  it("doc ACL: alice creates, bob reads, carol 404, bob cannot delete", async () => {
    const put = await putDoc(
      docId,
      { "acl:creator": "alice", "acl:r": ["u-bob"], body: "fence?" },
      authHeaders("jwt", aliceJwt),
    );
    expect(put.ok).toBe(true);

    // Allow changes follower / view update
    for (let i = 0; i < 20; i++) {
      const bobRead = await getDoc(docId, authHeaders("jwt", bobJwt));
      if (bobRead.status === 200) break;
      await new Promise((r) => setTimeout(r, 250));
    }

    const bobRead = await getDoc(docId, authHeaders("jwt", bobJwt));
    expect(bobRead.status).toBe(200);

    const carolRead = await getDoc(docId, authHeaders("jwt", carolJwt));
    expect(carolRead.status).toBe(404);

    const bobDel = await fetch(`${PROXY}/${DB}/${docId}`, {
      method: "DELETE",
      headers: {
        ...authHeaders("jwt", bobJwt),
        "If-Match": (await bobRead.json())._rev,
      },
    });
    expect(bobDel.status).toBe(403);

    const aliceDoc = await getDoc(docId, authHeaders("jwt", aliceJwt));
    const rev = (await aliceDoc.json())._rev;
    const aliceDel = await fetch(`${PROXY}/${DB}/${docId}`, {
      method: "DELETE",
      headers: { ...authHeaders("jwt", aliceJwt), "If-Match": rev },
    });
    // recreate for later tests — deletion proves creator can delete
    expect(aliceDel.ok).toBe(true);

    // recreate
    await putDoc(
      docId,
      { "acl:creator": "alice", "acl:r": ["u-bob"], body: "fence?" },
      authHeaders("jwt", aliceJwt),
    );
    await new Promise((r) => setTimeout(r, 500));
  });

  it("acl:inherit: child readable via parent acl:r", async () => {
    await putDoc(
      docId,
      { "acl:creator": "alice", "acl:r": ["u-bob"], body: "parent" },
      authHeaders("jwt", aliceJwt),
    );
    await putDoc(
      childId,
      { "acl:creator": "alice", "acl:inherit": docId, body: "child" },
      authHeaders("jwt", aliceJwt),
    );
    await new Promise((r) => setTimeout(r, 800));
    const bobChild = await getDoc(childId, authHeaders("jwt", bobJwt));
    expect(bobChild.status).toBe(200);
    const carolChild = await getDoc(childId, authHeaders("jwt", carolJwt));
    expect(carolChild.status).toBe(404);
  });

  describe("acl:rwd integration", () => {
    it("user token (u-bob / bare bob) and role token (r-writers) grant r/w/d including DELETE and tombstone visibility", async () => {
      for (const [label, rwd] of [
        ["prefixed", ["u-bob"]],
        ["bare", ["bob"]],
        ["role", ["r-writers"]],
      ] as const) {
        const id = `rwd-${label}-${suffix}`;
        const create = await putDoc(
          id,
          { "acl:creator": "alice", "acl:rwd": [...rwd], body: "init" },
          authHeaders("jwt", aliceJwt),
        );
        expect(create.ok, `create ${label}: ${create.status}`).toBe(true);

        await waitUntil(
          `bob reads ${id}`,
          async () => (await getDoc(id, authHeaders("jwt", bobJwt))).status === 200,
          15_000,
        );
        expect((await getDoc(id, authHeaders("jwt", carolJwt))).status).toBe(404);

        const got = (await (await getDoc(id, authHeaders("jwt", bobJwt))).json()) as Record<
          string,
          unknown
        >;
        const updated = await putDoc(
          id,
          { ...got, body: `edited-${label}` },
          authHeaders("jwt", bobJwt),
        );
        expect(updated.ok, `update ${label}: ${updated.status} ${await updated.text()}`).toBe(true);

        const afterEdit = (await (await getDoc(id, authHeaders("jwt", bobJwt))).json()) as {
          _rev: string;
          body: string;
        };
        expect(afterEdit.body).toBe(`edited-${label}`);

        const sinceRes = await fetch(`${PROXY}/${DB}/_changes?since=now&feed=normal&timeout=100`, {
          headers: authHeaders("jwt", bobJwt),
        });
        const since = ((await sinceRes.json()) as { last_seq: string }).last_seq;

        const del = await fetch(`${PROXY}/${DB}/${encodeURIComponent(id)}`, {
          method: "DELETE",
          headers: { ...authHeaders("jwt", bobJwt), "If-Match": afterEdit._rev },
        });
        expect(del.ok, `delete ${label}: ${del.status} ${await del.text()}`).toBe(true);

        // Prior reader (bob) sees tombstone on _changes; non-reader (carol) does not.
        await waitUntil(
          `bob sees tombstone ${id}`,
          async () => {
            const ch = await fetch(
              `${PROXY}/${DB}/_changes?since=${encodeURIComponent(since)}&limit=200`,
              { headers: authHeaders("jwt", bobJwt) },
            );
            if (!ch.ok) return false;
            const body = (await ch.json()) as {
              results: Array<{ id: string; deleted?: boolean }>;
            };
            return body.results.some((r) => r.id === id && r.deleted === true);
          },
          15_000,
        );

        const carolCh = await fetch(
          `${PROXY}/${DB}/_changes?since=${encodeURIComponent(since)}&limit=200`,
          { headers: authHeaders("jwt", carolJwt) },
        );
        const carolBody = (await carolCh.json()) as { results: Array<{ id: string }> };
        expect(carolBody.results.map((r) => r.id)).not.toContain(id);
      }
    });

    it("acl:rwd holder may edit acl:r, but cannot edit acl:creator, acl:rwd, acl:rw, or acl:inherit", async () => {
      const id = `rwd-vdu-${suffix}`;
      const create = await putDoc(
        id,
        {
          "acl:creator": "alice",
          "acl:rwd": ["u-bob"],
          "acl:rw": ["u-alice"],
          "acl:r": [],
          "acl:inherit": docId,
          body: "vdu-check",
        },
        authHeaders("jwt", aliceJwt),
      );
      expect(create.ok).toBe(true);
      await waitUntil(
        `bob reads ${id}`,
        async () => (await getDoc(id, authHeaders("jwt", bobJwt))).status === 200,
        15_000,
      );

      // Allowed: bob edits acl:r to grant carol read
      const cur = (await (await getDoc(id, authHeaders("jwt", bobJwt))).json()) as Record<
        string,
        unknown
      >;
      const grantCarol = await putDoc(
        id,
        { ...cur, "acl:r": ["u-carol"] },
        authHeaders("jwt", bobJwt),
      );
      expect(grantCarol.ok, `rwd edit acl:r: ${grantCarol.status}`).toBe(true);
      await waitUntil(
        `carol reads ${id}`,
        async () => (await getDoc(id, authHeaders("jwt", carolJwt))).status === 200,
        15_000,
      );

      const latest = (await (await getDoc(id, authHeaders("jwt", bobJwt))).json()) as Record<
        string,
        unknown
      >;
      for (const [label, patch] of [
        ["acl:creator", { "acl:creator": "bob" }],
        ["acl:rwd", { "acl:rwd": ["u-bob", "u-carol"] }],
        ["acl:rw", { "acl:rw": ["u-alice", "u-carol"] }],
        ["acl:inherit", { "acl:inherit": "other-parent" }],
      ] as const) {
        const res = await putDoc(id, { ...latest, ...patch }, authHeaders("jwt", bobJwt));
        expect(res.status, `rwd denied editing ${label}`).toBe(403);
      }
    });

    it("empty acl:rwd: [] disables r-* open fallback and malformed acl:rwd is rejected", async () => {
      const hiddenId = `rwd-empty-${suffix}`;
      const create = await putDoc(
        hiddenId,
        { "acl:rwd": [], body: "hidden" },
        authHeaders("jwt", aliceJwt),
      );
      expect(create.ok).toBe(true);

      // Wait for cache then verify non-admins cannot read it
      await new Promise((r) => setTimeout(r, 400));
      expect((await getDoc(hiddenId, authHeaders("jwt", bobJwt))).status).toBe(404);
      expect((await getDoc(hiddenId, authHeaders("jwt", carolJwt))).status).toBe(404);

      for (const [tag, bad] of [
        ["string", "u-bob"],
        ["empty-el", [""]],
        ["object", {}],
      ] as const) {
        const badRes = await putDoc(
          `rwd-bad-${tag}-${suffix}`,
          { "acl:creator": "alice", "acl:rwd": bad },
          authHeaders("jwt", aliceJwt),
        );
        expect(badRes.status, `malformed acl:rwd (${tag})`).toBe(403);
      }
    });

    it("acl:rwd is inherited via acl:inherit (including delete)", async () => {
      const pId = `rwd-parent-${suffix}`;
      const cId = `rwd-child-${suffix}`;
      expect(
        (
          await putDoc(
            pId,
            { "acl:creator": "alice", "acl:rwd": ["r-writers"], body: "parent" },
            authHeaders("jwt", aliceJwt),
          )
        ).ok,
      ).toBe(true);
      expect(
        (
          await putDoc(
            cId,
            { "acl:creator": "alice", "acl:inherit": pId, body: "child" },
            authHeaders("jwt", aliceJwt),
          )
        ).ok,
      ).toBe(true);

      await waitUntil(
        `bob reads inherited rwd child ${cId}`,
        async () => (await getDoc(cId, authHeaders("jwt", bobJwt))).status === 200,
        15_000,
      );
      expect((await getDoc(cId, authHeaders("jwt", carolJwt))).status).toBe(404);

      const child = (await (await getDoc(cId, authHeaders("jwt", bobJwt))).json()) as Record<
        string,
        unknown
      > & { _rev: string };
      const edit = await putDoc(
        cId,
        { ...child, body: "child-edited" },
        authHeaders("jwt", bobJwt),
      );
      expect(edit.ok).toBe(true);
      const editBody = (await edit.json()) as { rev: string };

      const del = await fetch(`${PROXY}/${DB}/${encodeURIComponent(cId)}`, {
        method: "DELETE",
        headers: { ...authHeaders("jwt", bobJwt), "If-Match": editBody.rev },
      });
      expect(del.ok, `inherited rwd delete: ${del.status} ${await del.text()}`).toBe(true);
    });
  });

  it("_all_docs strips unauthorized docs", async () => {
    await new Promise((r) => setTimeout(r, 500));
    const res = await fetch(`${PROXY}/${DB}/_all_docs?include_docs=true`, {
      headers: authHeaders("jwt", bobJwt),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    const ids = (body.rows as Array<{ id: string }>).map((r) => r.id);
    expect(ids).toContain(docId);
    // carol-only docs shouldn't appear; ensure alice-private without bob acl not listed
    // (we didn't create one exclusive — just check carol's perspective)
    const carolRes = await fetch(`${PROXY}/${DB}/_all_docs`, {
      headers: authHeaders("jwt", carolJwt),
    });
    const carolBody = await carolRes.json();
    const carolIds = (carolBody.rows as Array<{ id: string }>).map((r) => r.id);
    expect(carolIds).not.toContain(docId);
  });

  it("_find filters mango results", async () => {
    // ensure mango index exists (admin via direct path through couch-auth-proxy)
    const admin = Buffer.from("admin:password").toString("base64");
    await fetch(`${PROXY}/${DB}/_index`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${admin}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        index: { fields: ["body"] },
        name: "body-idx",
        type: "json",
      }),
    });

    const res = await fetch(`${PROXY}/${DB}/_find`, {
      method: "POST",
      headers: {
        ...authHeaders("jwt", bobJwt),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ selector: { body: { $exists: true } }, limit: 50 }),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    const ids = (body.docs as Array<{ _id: string }>).map((d) => d._id);
    expect(ids).toContain(docId);
    for (const id of ids) {
      // bob should be able to GET each returned doc
      const g = await getDoc(id, authHeaders("jwt", bobJwt));
      expect(g.status).toBe(200);
    }
  });

  it("_changes normal feed omits unread docs", async () => {
    const res = await fetch(`${PROXY}/${DB}/_changes?include_docs=true&limit=100`, {
      headers: authHeaders("jwt", carolJwt),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    const ids = (body.results as Array<{ id: string }>).map((r) => r.id);
    expect(ids).not.toContain(docId);
    // seq is opaque string in Couch 3
    if (body.last_seq != null) {
      expect(typeof body.last_seq === "string" || typeof body.last_seq === "number").toBe(true);
    }
  });

  it("_bulk_docs strips unauthorized updates", async () => {
    const res = await fetch(`${PROXY}/${DB}/_bulk_docs`, {
      method: "POST",
      headers: {
        ...authHeaders("jwt", bobJwt),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        docs: [
          { _id: docId, "acl:creator": "alice", "acl:r": ["u-bob"], body: "hacked" },
          { "acl:creator": "bob", body: "bob-new" },
        ],
      }),
    });
    expect(res.status).toBeGreaterThanOrEqual(200);
    const body = await res.json();
    expect(Array.isArray(body)).toBe(true);
    expect(body.some((r: { error?: string }) => r.error === "forbidden")).toBe(true);
  });

  it("rejects forged X-Auth-CouchDB-* headers for non-admin elevation", async () => {
    const res = await getDoc(docId, {
      ...authHeaders("jwt", carolJwt),
      "X-Auth-CouchDB-Username": "admin",
      "X-Auth-CouchDB-Roles": "_admin",
    });
    expect(res.status).toBe(404);
  });

  it("admin-only routes forbidden for alice", async () => {
    const res = await fetch(`${PROXY}/_node/_local/_config`, {
      headers: authHeaders("jwt", aliceJwt),
    });
    expect(res.status).toBe(403);
  });

  it("_list returns 501", async () => {
    const res = await fetch(`${PROXY}/${DB}/_design/acl/_list/x/acl`, {
      headers: authHeaders("jwt", aliceJwt),
    });
    expect(res.status).toBe(501);
  });

  it("default-denies unmapped DB endpoints for non-admins", async () => {
    const res = await fetch(`${PROXY}/${DB}/_purged_infos_limit`, {
      headers: authHeaders("jwt", aliceJwt),
    });
    expect(res.status).toBe(404);
    const body = await res.json();
    expect(body.error).toBe("not_found");
  });

  it("PUT Location is relative and never leaks the Couch origin", async () => {
    const headers = authHeaders("basic", "alice", "alice-pass");
    const put = await putDoc(
      `loc-probe-${suffix}`,
      { "acl:creator": "alice", hello: true },
      headers,
    );
    expect(put.status).toBe(201);
    const location = put.headers.get("location");
    expect(location).toBeTruthy();
    expect(location!).toMatch(new RegExp(`^/${DB}/loc-probe-${suffix}$`));
    expect(location!.toLowerCase()).not.toContain("couchdb");
    expect(location!).not.toMatch(/^https?:\/\//i);

    // Stress the fetchFromCouch → toClientResponse path; double-wrap races are rare.
    for (let i = 0; i < 20; i++) {
      const id = `loc-loop-${suffix}-${i}`;
      const res = await putDoc(id, { "acl:creator": "alice", n: i }, headers);
      expect(res.status, await res.text()).toBe(201);
      const loc = res.headers.get("location");
      expect(loc).toBeTruthy();
      expect(loc!).not.toMatch(/^https?:\/\//i);
      expect(loc!.toLowerCase()).not.toContain("couchdb");
      expect(loc!).toBe(`/${DB}/${id}`);
    }
  });

  it("COPY requires source read and destination write", async () => {
    const src = `copy-src-${suffix}`;
    const dst = `copy-dst-${suffix}`;
    const put = await putDoc(
      src,
      { "acl:creator": "alice", "acl:r": ["u-bob"], body: "copy-me" },
      authHeaders("jwt", aliceJwt),
    );
    expect(put.ok).toBe(true);
    await waitUntil(
      `copy source readable ${src}`,
      async () => (await getDoc(src, authHeaders("jwt", aliceJwt))).status === 200,
      15_000,
    );

    const denied = await fetch(`${PROXY}/${DB}/${src}`, {
      method: "COPY",
      headers: {
        ...authHeaders("jwt", carolJwt),
        Destination: dst,
      },
    });
    expect(denied.status).toBe(404);

    const ok = await fetch(`${PROXY}/${DB}/${src}`, {
      method: "COPY",
      headers: {
        ...authHeaders("jwt", aliceJwt),
        Destination: dst,
      },
    });
    expect(ok.status, await ok.text()).toBeLessThan(300);

    await waitUntil(
      `copy destination readable by bob ${dst}`,
      async () => (await getDoc(dst, authHeaders("jwt", bobJwt))).status === 200,
      15_000,
    );
  });

  it("view rows strip unauthorized docs", async () => {
    const res = await fetch(`${PROXY}/${DB}/_design/acl/_view/acl?limit=50`, {
      headers: authHeaders("jwt", carolJwt),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    const ids = (body.rows as Array<{ id?: string; key?: string }>).map((r) => r.id ?? r.key);
    expect(ids).not.toContain(docId);
  });

  it("continuous _changes omits unread docs", async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const seen: string[] = [];
    try {
      const res = await fetch(
        `${PROXY}/${DB}/_changes?feed=continuous&heartbeat=500&since=0&include_docs=true`,
        {
          headers: authHeaders("jwt", carolJwt),
          signal: controller.signal,
        },
      );
      expect(res.status).toBe(200);
      expect(res.body).toBeTruthy();
      const reader = res.body!.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let nl: number;
          while ((nl = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, nl).trim();
            buf = buf.slice(nl + 1);
            if (!line) continue;
            try {
              const obj = JSON.parse(line) as { id?: string };
              if (obj.id) seen.push(obj.id);
            } catch {
              // heartbeat / partial
            }
          }
          if (seen.length >= 20) break;
        }
      } catch (err) {
        if ((err as Error).name !== "AbortError") throw err;
      } finally {
        await reader.cancel().catch(() => {});
      }
    } finally {
      clearTimeout(timer);
    }
    expect(seen).not.toContain(docId);
  });
});
