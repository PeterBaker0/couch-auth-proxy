/**
 * Integration tests for configurable ACL document field names (`ACL_FIELD_ID_*`).
 *
 * Spins up a second proxy container configured with custom `ACL_FIELD_ID_*`
 * environment variables against a dedicated CouchDB database so `acldemo`
 * (using default `acl:*` fields) stays untouched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  ACL_DDOC_VERSION_REQUIRE_CREATOR,
  buildAclMapSource,
  buildValidateDocUpdateSource,
  requireCreatorForbiddenMessage,
} from "../../src/acl/ddoc.js";
import type { AclFieldNames } from "../../src/acl/fields.js";
import {
  ADMIN_PASS,
  ADMIN_USER,
  PROXY,
  authHeaders,
  ensureDbOpenForDemoUsers,
  mintJwt,
  waitForReady,
  waitUntil,
} from "./helpers.js";

const execFileAsync = promisify(execFile);

const CUSTOM_PROXY = process.env.COUCH_AUTH_ACL_FIELDS_PROXY_URL ?? "http://127.0.0.1:8003";
const CONTAINER = `couch-auth-proxy-acl-fields-${process.pid}`;
const DB = `aclfields-${process.pid}`;

const FIELDS: AclFieldNames = {
  creator: "meta:owner",
  rwd: "meta:full",
  rw: "meta:edit",
  r: "meta:view",
  inherit: "meta:parent",
};

async function docker(args: string[]): Promise<{ stdout: string; stderr: string }> {
  return execFileAsync("docker", args, { maxBuffer: 10 * 1024 * 1024 });
}

async function waitForUrlReady(url: string, timeoutMs = 120_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/_couch-auth-proxy/ready`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`acl-fields proxy not ready at ${url}`);
}

async function proxyContainerId(): Promise<string> {
  const { stdout } = await docker(["compose", "ps", "-q", "couch-auth-proxy"]);
  const id = stdout
    .trim()
    .split("\n")
    .map((s) => s.trim())
    .find(Boolean);
  if (!id) throw new Error("couch-auth-proxy container not running; start compose first");
  return id;
}

async function resolveComposeNetwork(): Promise<string> {
  const id = await proxyContainerId();
  const { stdout: nets } = await docker([
    "inspect",
    "-f",
    "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}",
    id,
  ]);
  const network = nets.trim();
  if (!network) throw new Error("could not resolve compose network for couch-auth-proxy");
  return network;
}

async function readAclDdoc(proxyBase: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${proxyBase}/${DB}/_design/acl`, {
    headers: authHeaders("basic", ADMIN_USER, ADMIN_PASS),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

async function putCustom(
  id: string,
  body: Record<string, unknown>,
  headers: Record<string, string>,
): Promise<Response> {
  return fetch(`${CUSTOM_PROXY}/${DB}/${encodeURIComponent(id)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ _id: id, ...body }),
  });
}

describe("ACL_FIELD_ID_* integration", () => {
  let aliceJwt: string;
  let bobJwt: string;
  let startedContainer = false;

  beforeAll(async () => {
    await waitForReady();
    aliceJwt = await mintJwt("alice", ["readers"]);
    bobJwt = await mintJwt("bob", ["writers"]);

    // Create DB and install default acl:* ddoc first to also exercise automatic migration.
    await ensureDbOpenForDemoUsers(DB);

    const network = await resolveComposeNetwork();
    const proxyId = await proxyContainerId();
    const { stdout: imageOut } = await docker(["inspect", "-f", "{{.Config.Image}}", proxyId]);
    const image = imageOut.trim();

    await docker(["rm", "-f", CONTAINER]).catch(() => undefined);

    await docker([
      "run",
      "-d",
      "--name",
      CONTAINER,
      "--network",
      network,
      "-p",
      "8003:8000",
      "-e",
      "HOST=0.0.0.0",
      "-e",
      "PORT=8000",
      "-e",
      "COUCH_URL=http://couchdb:5984",
      "-e",
      "COUCH_ADMIN_USER=admin",
      "-e",
      "COUCH_ADMIN_PASSWORD=password",
      "-e",
      "JWT_HMAC_SECRET=couch-auth-proxy-dev-secret",
      "-e",
      "AUTH_RESOLVE_VIA_COUCH_SESSION=true",
      "-e",
      "RATE_LIMIT_ENABLED=false",
      "-e",
      "ACL_REQUIRE_CREATOR=true",
      "-e",
      `ACL_FIELD_ID_CREATOR=${FIELDS.creator}`,
      "-e",
      `ACL_FIELD_ID_RWD=${FIELDS.rwd}`,
      "-e",
      `ACL_FIELD_ID_RW=${FIELDS.rw}`,
      "-e",
      `ACL_FIELD_ID_R=${FIELDS.r}`,
      "-e",
      `ACL_FIELD_ID_INHERIT=${FIELDS.inherit}`,
      image,
    ]);
    startedContainer = true;
    await waitForUrlReady(CUSTOM_PROXY);

    const admin = authHeaders("basic", ADMIN_USER, ADMIN_PASS);
    await waitUntil(
      `acl-fields proxy ready on ${DB}`,
      async () => {
        const touch = await fetch(`${CUSTOM_PROXY}/${DB}`, { headers: admin });
        return touch.ok;
      },
      60_000,
    );

    await waitUntil(
      "ddoc migrated to custom ACL fields",
      async () => {
        const ddoc = await readAclDdoc(CUSTOM_PROXY);
        const views = ddoc.views as { acl?: { map?: string } } | undefined;
        return (
          ddoc.version === ACL_DDOC_VERSION_REQUIRE_CREATOR &&
          Array.isArray(ddoc[FIELDS.r]) &&
          !Object.hasOwn(ddoc, "acl:r") &&
          views?.acl?.map === buildAclMapSource(FIELDS) &&
          ddoc.validate_doc_update === buildValidateDocUpdateSource(true, FIELDS)
        );
      },
      30_000,
    );
  }, 180_000);

  afterAll(async () => {
    if (startedContainer) {
      await docker(["rm", "-f", CONTAINER]).catch(() => undefined);
    }
    await fetch(`${PROXY}/${DB}`, {
      method: "DELETE",
      headers: authHeaders("basic", ADMIN_USER, ADMIN_PASS),
    }).catch(() => undefined);
  });

  it("hides _design/acl from non-admins using the configured reader field", async () => {
    const res = await fetch(`${CUSTOM_PROXY}/${DB}/_design/acl`, {
      headers: authHeaders("jwt", aliceJwt),
    });
    expect(res.status).toBe(404);
  });

  it("enforces require-creator and type validation on custom field names (and ignores default acl:creator)", async () => {
    const missing = await putCustom(
      `missing-${Date.now()}`,
      { "acl:creator": "alice", body: "wrong-field" },
      authHeaders("jwt", aliceJwt),
    );
    expect(missing.status).toBe(403);
    const missingBody = (await missing.json()) as { reason?: string };
    expect(missingBody.reason).toContain(requireCreatorForbiddenMessage(FIELDS));

    const badRwd = await putCustom(
      `bad-rwd-${Date.now()}`,
      { [FIELDS.creator]: "alice", [FIELDS.rwd]: "u-bob" },
      authHeaders("jwt", aliceJwt),
    );
    expect(badRwd.status).toBe(403);
    const badRwdBody = (await badRwd.json()) as { reason?: string };
    expect(badRwdBody.reason).toContain(`${FIELDS.rwd} must be an array of non-empty strings.`);

    const forge = await putCustom(
      `forge-${Date.now()}`,
      { [FIELDS.creator]: "alice" },
      authHeaders("jwt", bobJwt),
    );
    expect(forge.status).toBe(403);
  });

  it("enforces private creator, r, rw, rwd, and inherit ACLs end-to-end with custom fields", async () => {
    const aliceH = authHeaders("jwt", aliceJwt);
    const bobH = authHeaders("jwt", bobJwt);

    const privId = `priv-${Date.now()}`;
    expect(
      (await putCustom(privId, { [FIELDS.creator]: "alice", body: "secret" }, aliceH)).status,
    ).toBe(201);
    expect((await fetch(`${CUSTOM_PROXY}/${DB}/${privId}`, { headers: aliceH })).status).toBe(200);
    expect((await fetch(`${CUSTOM_PROXY}/${DB}/${privId}`, { headers: bobH })).status).toBe(404);

    // Parent with custom rwd for role writers, child inheriting via custom inherit field
    const parentId = `parent-${Date.now()}`;
    const childId = `child-${Date.now()}`;
    expect(
      (
        await putCustom(
          parentId,
          { [FIELDS.creator]: "alice", [FIELDS.rwd]: ["r-writers"], body: "folder" },
          aliceH,
        )
      ).status,
    ).toBe(201);
    expect(
      (
        await putCustom(
          childId,
          { [FIELDS.creator]: "alice", [FIELDS.inherit]: parentId, body: "leaf" },
          aliceH,
        )
      ).status,
    ).toBe(201);

    // Bob (role writers) can read, update, and delete the child via inherited custom rwd
    const childGet = await fetch(`${CUSTOM_PROXY}/${DB}/${childId}`, { headers: bobH });
    expect(childGet.status).toBe(200);
    const childDoc = (await childGet.json()) as Record<string, unknown> & { _rev: string };

    // Bob cannot change parent's rwd field, but CAN change parent's r field
    const parentGet = await fetch(`${CUSTOM_PROXY}/${DB}/${parentId}`, { headers: bobH });
    const parentDoc = (await parentGet.json()) as Record<string, unknown>;
    const editR = await putCustom(parentId, { ...parentDoc, [FIELDS.r]: ["u-bob"] }, bobH);
    expect(editR.status).toBe(201);

    const parentDoc2 = (await (
      await fetch(`${CUSTOM_PROXY}/${DB}/${parentId}`, { headers: bobH })
    ).json()) as Record<string, unknown>;
    const editRwdDenied = await putCustom(
      parentId,
      { ...parentDoc2, [FIELDS.rwd]: ["r-writers", "u-bob"] },
      bobH,
    );
    expect(editRwdDenied.status).toBe(403);
    expect(((await editRwdDenied.json()) as { reason?: string }).reason).toContain(
      `${FIELDS.rwd} can not be changed.`,
    );

    // Filtered _all_docs hides alice's private doc from bob but includes parent + child
    const allRes = await fetch(`${CUSTOM_PROXY}/${DB}/_all_docs`, { headers: bobH });
    expect(allRes.status).toBe(200);
    const allIds = ((await allRes.json()) as { rows: Array<{ id: string }> }).rows.map((r) => r.id);
    expect(allIds).toContain(parentId);
    expect(allIds).toContain(childId);
    expect(allIds).not.toContain(privId);

    // Bob deletes the inherited child
    const delRes = await fetch(
      `${CUSTOM_PROXY}/${DB}/${childId}?rev=${encodeURIComponent(childDoc._rev)}`,
      { method: "DELETE", headers: bobH },
    );
    expect(delRes.status).toBe(200);
  });
});
