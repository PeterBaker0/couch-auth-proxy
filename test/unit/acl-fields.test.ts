/**
 * Unit tests for configurable document ACL field names (`ACL_FIELD_ID_*`):
 * config validation, map/TS parity, VDU enforcement, ddoc migration, cache
 * recovery, and optimistic write updates.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { AclCache, type DbAclState } from "../../src/acl/cache.js";
import {
  ACL_DDOC_VERSION_DEFAULT,
  ACL_DDOC_VERSION_REQUIRE_CREATOR,
  ACL_MAP_SOURCE,
  buildAclDesignDoc,
  buildAclMapSource,
  buildValidateDocUpdateSource,
  requireCreatorForbiddenMessage,
} from "../../src/acl/ddoc.js";
import {
  DEFAULT_ACL_FIELDS,
  MAX_ACL_FIELD_NAME_LENGTH,
  RESERVED_ACL_FIELD_NAMES,
  type AclFieldNames,
} from "../../src/acl/fields.js";
import { aclRowFromDoc, resolveDocAcl } from "../../src/acl/resolve.js";
import type { AclRow } from "../../src/acl/types.js";
import { createApp, createServices } from "../../src/app.js";
import { buildPrincipal } from "../../src/auth/principal.js";
import { loadConfig } from "../../src/config.js";

const CUSTOM_FIELDS: AclFieldNames = {
  creator: "meta:owner",
  rwd: "meta:admins",
  rw: "meta:editors",
  r: "meta:viewers",
  inherit: "meta:parent",
};

const CUSTOM_ENV = {
  COUCH_URL: "http://127.0.0.1:5984",
  RATE_LIMIT_ENABLED: "false",
  ACL_FIELD_ID_CREATOR: CUSTOM_FIELDS.creator,
  ACL_FIELD_ID_RWD: CUSTOM_FIELDS.rwd,
  ACL_FIELD_ID_RW: CUSTOM_FIELDS.rw,
  ACL_FIELD_ID_R: CUSTOM_FIELDS.r,
  ACL_FIELD_ID_INHERIT: CUSTOM_FIELDS.inherit,
};

type ValidateFn = (
  next: Record<string, unknown>,
  old: Record<string, unknown> | null,
  user: { name: string; roles: string[] },
  security: Record<string, unknown>,
) => void;

function loadValidate(source: string): ValidateFn {
  return Function(`return (${source});`)() as ValidateFn;
}

function evalMap(source: string, doc: Record<string, unknown>): { key: string; value: AclRow } {
  let emitted: { key: string; value: AclRow } | undefined;
  const emit = (key: string, value: AclRow) => {
    emitted = { key, value };
  };
  const fn = Function("emit", `return (${source});`)(emit) as (d: Record<string, unknown>) => void;
  fn(doc);
  if (!emitted) throw new Error("map source did not emit a row");
  return emitted;
}

function principal(name: string, roles: string[] = []) {
  return buildPrincipal({
    ok: true,
    userCtx: { name, roles },
    info: { authenticated: "jwt" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("loadConfig ACL_FIELD_ID_* validation", () => {
  it("defaults to the acl:* field set when env vars are unset", () => {
    const config = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
    });
    expect(config.couch.aclFields).toEqual(DEFAULT_ACL_FIELDS);
  });

  it("supports partial and full overrides via ACL_FIELD_ID_* env vars", () => {
    const partial = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
      ACL_FIELD_ID_CREATOR: "createdBy",
      ACL_FIELD_ID_INHERIT: "parentId",
    });
    expect(partial.couch.aclFields).toEqual({
      creator: "createdBy",
      rwd: "acl:rwd",
      rw: "acl:rw",
      r: "acl:r",
      inherit: "parentId",
    });

    const full = loadConfig(CUSTOM_ENV);
    expect(full.couch.aclFields).toEqual(CUSTOM_FIELDS);
  });

  it("accepts diverse valid field name formats including un-namespaced CoverCouch names", () => {
    const coverCouch = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
      ACL_FIELD_ID_CREATOR: "creator",
      ACL_FIELD_ID_RWD: "rwd",
      ACL_FIELD_ID_RW: "owners",
      ACL_FIELD_ID_R: "acl",
      ACL_FIELD_ID_INHERIT: "parent",
    });
    expect(coverCouch.couch.aclFields).toEqual({
      creator: "creator",
      rwd: "rwd",
      rw: "owners",
      r: "acl",
      inherit: "parent",
    });

    const dotted = loadConfig({
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
      ACL_FIELD_ID_CREATOR: "$auth.creator",
      ACL_FIELD_ID_RWD: "@acl/rwd",
      ACL_FIELD_ID_RW: "x-acl-rw",
      ACL_FIELD_ID_R: "meta/read",
      ACL_FIELD_ID_INHERIT: "parent-doc",
    });
    expect(dotted.couch.aclFields.creator).toBe("$auth.creator");
  });

  it("rejects empty, whitespace, control-char, underscore-prefixed, oversized, and reserved field names", () => {
    const invalidValues = [
      "",
      "   ",
      " owner",
      "owner ",
      "bad\nkey",
      "bad\rkey",
      "bad\tkey",
      "bad\0key",
      "bad\u2028key",
      "bad\u2029key",
      "_creator",
      "_id",
      "__proto__",
      "a".repeat(MAX_ACL_FIELD_NAME_LENGTH + 1),
      ...RESERVED_ACL_FIELD_NAMES,
    ];

    for (const bad of invalidValues) {
      expect(
        () =>
          loadConfig({
            COUCH_URL: "http://127.0.0.1:5984",
            RATE_LIMIT_ENABLED: "false",
            ACL_FIELD_ID_CREATOR: bad,
          }),
        `expected rejection for ${JSON.stringify(bad)}`,
      ).toThrow(/ACL_FIELD_ID_CREATOR/);
    }
  });

  it("rejects duplicate field names across any pair of ACL_FIELD_ID_* variables", () => {
    expect(() =>
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_FIELD_ID_CREATOR: "shared",
        ACL_FIELD_ID_R: "shared",
      }),
    ).toThrow(/ACL_FIELD_ID_R.*ACL_FIELD_ID_CREATOR|distinct/);

    // Explicit override colliding with an unmodified default
    expect(() =>
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_FIELD_ID_CREATOR: "acl:r",
      }),
    ).toThrow(/distinct/);
  });
});

describe("custom ACL field map & aclRowFromDoc parity", () => {
  const customMapSource = buildAclMapSource(CUSTOM_FIELDS);

  it("matches buildAclMapSource identically across all custom field combinations and ignores default acl:* keys", () => {
    const corpus: Array<Record<string, unknown> & { _id: string; _rev: string }> = [
      { _id: "open", _rev: "1-open" },
      // Default acl:* fields must NOT act as grants when custom fields are configured
      {
        _id: "default-fields-ignored",
        _rev: "1-ign",
        "acl:creator": "alice",
        "acl:r": [],
        "acl:inherit": "other",
      },
      { _id: "_design/public", _rev: "1-ddoc" },
      { _id: "_design/acl", _rev: "1-acl", [CUSTOM_FIELDS.r]: [] },
      { _id: "creator-bare", _rev: "1-c1", [CUSTOM_FIELDS.creator]: "alice" },
      { _id: "creator-prefixed", _rev: "1-c2", [CUSTOM_FIELDS.creator]: "u-alice" },
      { _id: "rwd-empty", _rev: "1-rwd0", [CUSTOM_FIELDS.rwd]: [] },
      {
        _id: "full-mix",
        _rev: "2-mix",
        [CUSTOM_FIELDS.creator]: "alice",
        [CUSTOM_FIELDS.rwd]: ["bob", "u-carol", "r-admins"],
        [CUSTOM_FIELDS.rw]: ["dave", "r-writers"],
        [CUSTOM_FIELDS.r]: ["erin", "u-frank", "r-readers"],
        [CUSTOM_FIELDS.inherit]: "folder-1",
      },
      { _id: "malformed-creator", _rev: "1-mc", [CUSTOM_FIELDS.creator]: "" },
      { _id: "malformed-rwd", _rev: "1-mrwd", [CUSTOM_FIELDS.rwd]: "bob" },
      { _id: "malformed-rw", _rev: "1-mrw", [CUSTOM_FIELDS.rw]: {} },
      { _id: "malformed-r", _rev: "1-mr", [CUSTOM_FIELDS.r]: 123 },
      {
        _id: "malformed-inherit",
        _rev: "1-mi",
        [CUSTOM_FIELDS.creator]: "alice",
        [CUSTOM_FIELDS.inherit]: 99,
      },
    ];

    for (const doc of corpus) {
      const tsRow = aclRowFromDoc(doc, CUSTOM_FIELDS);
      const mapRow = evalMap(customMapSource, doc).value;
      expect(mapRow, doc._id).toEqual(tsRow);
    }

    // Confirm default-fields-ignored is treated as open (r-*) with no parent
    const ignoredRow = aclRowFromDoc(corpus[1]!, CUSTOM_FIELDS);
    expect(ignoredRow.p).toBe("");
    expect(
      resolveDocAcl({
        principal: principal("stranger"),
        docId: ignoredRow.s.toString(),
        row: ignoredRow,
      }),
    ).toEqual({ _r: true, _w: true, _d: true });

    // Confirm _design/acl hides itself under CUSTOM_FIELDS.r
    const ddocRow = aclRowFromDoc(corpus[3]!, CUSTOM_FIELDS);
    expect(
      resolveDocAcl({ principal: principal("alice"), docId: "_design/acl", row: ddocRow }),
    ).toEqual({ _r: false, _w: false, _d: false });
  });

  it("safely escapes quotes and backslashes in generated map and VDU source (no JS injection)", () => {
    const trickyFields: AclFieldNames = {
      creator: 'a"b\\creator',
      rwd: 'a"b\\rwd',
      rw: 'a"b\\rw',
      r: 'a"b\\r',
      inherit: 'a"b\\inherit',
    };
    const mapSrc = buildAclMapSource(trickyFields);
    const vduSrc = buildValidateDocUpdateSource(true, trickyFields);
    const doc = {
      _id: "tricky-1",
      _rev: "1-a",
      [trickyFields.creator]: "alice",
      [trickyFields.r]: ["u-bob"],
      [trickyFields.inherit]: "folder-1",
    };

    expect(evalMap(mapSrc, doc).value).toEqual(aclRowFromDoc(doc, trickyFields));

    const validate = loadValidate(vduSrc);
    expect(() => validate(doc, null, { name: "alice", roles: [] }, {})).not.toThrow();

    let missingCreator: unknown;
    try {
      validate({ _id: "tricky-2" }, null, { name: "alice", roles: [] }, {});
    } catch (err) {
      missingCreator = err;
    }
    expect(missingCreator).toEqual({
      forbidden: requireCreatorForbiddenMessage(trickyFields),
    });
  });
});

describe("custom ACL field VDU enforcement", () => {
  const validate = loadValidate(buildValidateDocUpdateSource(false, CUSTOM_FIELDS));
  const validateRequireCreator = loadValidate(buildValidateDocUpdateSource(true, CUSTOM_FIELDS));

  it("enforces type checks with custom field names in error messages", () => {
    for (const [doc, expected] of [
      [
        { _id: "bad-cr", [CUSTOM_FIELDS.creator]: "" },
        `${CUSTOM_FIELDS.creator} must be a non-empty string.`,
      ],
      [
        { _id: "bad-rwd", [CUSTOM_FIELDS.rwd]: "bob" },
        `${CUSTOM_FIELDS.rwd} must be an array of non-empty strings.`,
      ],
      [
        { _id: "bad-rw", [CUSTOM_FIELDS.rw]: [""] },
        `${CUSTOM_FIELDS.rw} must be an array of non-empty strings.`,
      ],
      [
        { _id: "bad-r", [CUSTOM_FIELDS.r]: [42] },
        `${CUSTOM_FIELDS.r} must be an array of non-empty strings.`,
      ],
      [
        { _id: "bad-inh", [CUSTOM_FIELDS.inherit]: 99 },
        `${CUSTOM_FIELDS.inherit} must be a string.`,
      ],
    ] as const) {
      let denied: unknown;
      try {
        validate(doc, null, { name: "bob", roles: [] }, {});
      } catch (err) {
        denied = err;
      }
      expect(denied, doc._id).toEqual({ forbidden: expected });
    }
  });

  it("enforces require-creator against the configured creator field (not acl:creator)", () => {
    let denied: unknown;
    try {
      validateRequireCreator(
        { _id: "unstamped", "acl:creator": "bob", body: "old-field" },
        null,
        { name: "bob", roles: [] },
        {},
      );
    } catch (err) {
      denied = err;
    }
    expect(denied).toEqual({
      forbidden: requireCreatorForbiddenMessage(CUSTOM_FIELDS),
    });

    expect(() =>
      validateRequireCreator(
        { _id: "stamped", [CUSTOM_FIELDS.creator]: "bob" },
        null,
        { name: "bob", roles: [] },
        {},
      ),
    ).not.toThrow();
  });

  it("enforces creator / rwd / rw / r / inherit edit rules with custom field names", () => {
    const old = {
      _id: "doc-1",
      [CUSTOM_FIELDS.creator]: "alice",
      [CUSTOM_FIELDS.rwd]: ["u-bob"],
      [CUSTOM_FIELDS.rw]: ["r-writers"],
      [CUSTOM_FIELDS.r]: ["u-carol"],
      [CUSTOM_FIELDS.inherit]: "folder-a",
    };

    // rwd holder may edit custom r
    expect(() =>
      validate(
        { ...old, [CUSTOM_FIELDS.r]: ["u-carol", "u-dave"] },
        old,
        { name: "bob", roles: [] },
        {},
      ),
    ).not.toThrow();

    // rw role holder may edit custom r
    expect(() =>
      validate(
        { ...old, [CUSTOM_FIELDS.r]: ["u-carol", "u-erin"] },
        old,
        { name: "frank", roles: ["writers"] },
        {},
      ),
    ).not.toThrow();

    // rwd holder cannot change creator, rwd, rw, inherit
    for (const [patch, expected] of [
      [{ [CUSTOM_FIELDS.creator]: "bob" }, `${CUSTOM_FIELDS.creator} can not be changed.`],
      [{ [CUSTOM_FIELDS.rwd]: ["u-bob", "u-dave"] }, `${CUSTOM_FIELDS.rwd} can not be changed.`],
      [{ [CUSTOM_FIELDS.rw]: ["r-writers", "u-dave"] }, `${CUSTOM_FIELDS.rw} can not be changed.`],
      [{ [CUSTOM_FIELDS.inherit]: "folder-b" }, `${CUSTOM_FIELDS.inherit} can not be changed.`],
    ] as const) {
      let denied: unknown;
      try {
        validate({ ...old, ...patch }, old, { name: "bob", roles: [] }, {});
      } catch (err) {
        denied = err;
      }
      expect(denied, expected).toEqual({ forbidden: expected });
    }

    // reader cannot change custom r
    let readerDenied: unknown;
    try {
      validate(
        { ...old, [CUSTOM_FIELDS.r]: ["u-carol", "u-dave"] },
        old,
        { name: "carol", roles: [] },
        {},
      );
    } catch (err) {
      readerDenied = err;
    }
    expect(readerDenied).toEqual({ forbidden: `${CUSTOM_FIELDS.r} can not be changed.` });

    // creator can edit rwd/rw/r/inherit but not creator
    expect(() =>
      validate(
        {
          ...old,
          [CUSTOM_FIELDS.rwd]: ["r-admins"],
          [CUSTOM_FIELDS.rw]: ["u-dave"],
          [CUSTOM_FIELDS.r]: [],
          [CUSTOM_FIELDS.inherit]: "folder-b",
        },
        old,
        { name: "alice", roles: [] },
        {},
      ),
    ).not.toThrow();
  });
});

describe("AclCache custom ACL fields install, migration, and recovery", () => {
  it("installs _design/acl with custom self-hiding reader field, aclFields, map, and VDU", async () => {
    const cache = new AclCache(loadConfig(CUSTOM_ENV));
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (path: string, init?: RequestInit) => {
      if (init?.method === "PUT") {
        written = JSON.parse(String(init.body)) as Record<string, unknown>;
        return new Response("{}", { status: 201 });
      }
      if (path.endsWith("/_design/acl")) return new Response("missing", { status: 404 });
      return new Response("{}", { status: 200 });
    }) as typeof cache.adminClient.fetch;

    const result = await (
      cache as unknown as { ensureAclDdoc: (db: string) => Promise<{ kind: string }> }
    ).ensureAclDdoc("customdb");

    expect(result).toEqual({ kind: "present" });
    expect(written).toBeDefined();
    expect(written![CUSTOM_FIELDS.r]).toEqual([]);
    expect(written).not.toHaveProperty("acl:r");
    expect(written!.aclFields).toEqual(CUSTOM_FIELDS);
    expect((written!.views as { acl: { map: string } }).acl.map).toBe(
      buildAclMapSource(CUSTOM_FIELDS),
    );
    expect(written!.validate_doc_update).toBe(buildValidateDocUpdateSource(false, CUSTOM_FIELDS));
  });

  it("migrates a default acl:* v3 ddoc to custom fields while preserving dbacl, restrict, readers, and custom views", async () => {
    const cache = new AclCache(loadConfig(CUSTOM_ENV));
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const defaultDdoc = buildAclDesignDoc({ requireCreator: false });
    const installed = {
      ...defaultDdoc,
      _rev: "3-default",
      "acl:r": ["u-ops"],
      dbacl: { _r: ["r-support"] },
      restrict: { "*": ["r-members"] },
      views: {
        ...defaultDdoc.views,
        by_kind: { map: "function (doc) { emit(doc.kind, 1); }" },
      },
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "docs",
      new Response(JSON.stringify(installed), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toBeDefined();
    expect(written![CUSTOM_FIELDS.r]).toEqual(["u-ops"]);
    expect(written).not.toHaveProperty("acl:r");
    expect(written!.aclFields).toEqual(CUSTOM_FIELDS);
    expect(written!.dbacl).toEqual(installed.dbacl);
    expect(written!.restrict).toEqual(installed.restrict);
    const views = written!.views as Record<string, { map: string }>;
    expect(views.by_kind).toEqual(installed.views.by_kind);
    expect(views.acl?.map).toBe(buildAclMapSource(CUSTOM_FIELDS));
    expect(written!.validate_doc_update).toBe(buildValidateDocUpdateSource(false, CUSTOM_FIELDS));
  });

  it("migrates cleanly when swapping custom field names (old r becomes new creator)", async () => {
    const swappedEnv = {
      COUCH_URL: "http://127.0.0.1:5984",
      RATE_LIMIT_ENABLED: "false",
      ACL_FIELD_ID_CREATOR: CUSTOM_FIELDS.r,
      ACL_FIELD_ID_RWD: CUSTOM_FIELDS.rwd,
      ACL_FIELD_ID_RW: CUSTOM_FIELDS.rw,
      ACL_FIELD_ID_R: CUSTOM_FIELDS.creator,
      ACL_FIELD_ID_INHERIT: CUSTOM_FIELDS.inherit,
    };
    const cache = new AclCache(loadConfig(swappedEnv));
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const installed = {
      ...buildAclDesignDoc({ fields: CUSTOM_FIELDS }),
      _rev: "5-custom",
      [CUSTOM_FIELDS.r]: ["u-ops"],
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "docs",
      new Response(JSON.stringify(installed), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toBeDefined();
    expect(written![CUSTOM_FIELDS.creator]).toEqual(["u-ops"]);
    expect(written).not.toHaveProperty(CUSTOM_FIELDS.r);
  });

  it("rewrites VDU on ACL_REQUIRE_CREATOR flip while keeping custom field names, and skips no-op rewrites", async () => {
    const cacheOn = new AclCache(
      loadConfig({
        ...CUSTOM_ENV,
        ACL_REQUIRE_CREATOR: "true",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cacheOn.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cacheOn.adminClient.fetch;

    const installedOff = {
      ...buildAclDesignDoc({ requireCreator: false, fields: CUSTOM_FIELDS }),
      _rev: "2-off",
    };

    await (
      cacheOn as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "docs",
      new Response(JSON.stringify(installedOff), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toMatchObject({
      version: ACL_DDOC_VERSION_REQUIRE_CREATOR,
      aclFields: CUSTOM_FIELDS,
      [CUSTOM_FIELDS.r]: [],
    });
    expect(written!.validate_doc_update).toBe(buildValidateDocUpdateSource(true, CUSTOM_FIELDS));

    // Second pass against already-matching ddoc must not PUT.
    const noOpFetch = vi.fn(async () => new Response("{}", { status: 201 }));
    cacheOn.adminClient.fetch = noOpFetch as typeof cacheOn.adminClient.fetch;
    await (
      cacheOn as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "docs",
      new Response(JSON.stringify({ ...written!, _rev: "3-on" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(noOpFetch).not.toHaveBeenCalled();
  });

  it("preserves custom ACL maps when only generated VDU updates for custom fields", async () => {
    const cache = new AclCache(loadConfig(CUSTOM_ENV));
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const customMap = "function (doc) { emit(doc._id, { custom: true }); }";
    const installed = {
      ...buildAclDesignDoc({ requireCreator: false }),
      _rev: "4-custom-map",
      views: { acl: { map: customMap } },
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "docs",
      new Response(JSON.stringify(installed), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toBeDefined();
    expect((written!.views as { acl: { map: string } }).acl.map).toBe(customMap);
    expect(written!.validate_doc_update).toBe(buildValidateDocUpdateSource(false, CUSTOM_FIELDS));
  });

  it("marks generatedAclMap true only when the installed map matches the configured custom fields", async () => {
    const cache = new AclCache(loadConfig(CUSTOM_ENV));
    const expectedMap = buildAclMapSource(CUSTOM_FIELDS);

    const runLoadAll = async (map: string) => {
      const state: DbAclState = {
        name: "docs",
        acl: new Map(),
        noacl: false,
        ready: false,
        followerUp: false,
      };
      cache.adminClient.json = vi.fn(async (path: string) => {
        if (path.endsWith("/_design/acl")) {
          return { ok: true as const, status: 200, body: { views: { acl: { map } } } };
        }
        if (path.endsWith("/_view/acl")) {
          return { ok: true as const, status: 200, body: { rows: [] } };
        }
        return {
          ok: true as const,
          status: 200,
          body: { results: [], last_seq: "1-seq", pending: 0 },
        };
      }) as typeof cache.adminClient.json;

      await (cache as unknown as { loadAll: (db: string, s: DbAclState) => Promise<void> }).loadAll(
        "docs",
        state,
      );
      return state;
    };

    expect((await runLoadAll(expectedMap)).generatedAclMap).toBe(true);
    expect((await runLoadAll(ACL_MAP_SOURCE)).generatedAclMap).toBe(false);
  });

  it("reconstructs lagging live docs and cold tombstones using configured custom fields", async () => {
    const cache = new AclCache(loadConfig(CUSTOM_ENV));
    const state: DbAclState = {
      name: "docs",
      acl: new Map(),
      generatedAclMap: true,
      noacl: false,
      ready: true,
      followerUp: true,
    };
    (cache as unknown as { dbs: Map<string, DbAclState> }).dbs.set("docs", state);

    cache.adminClient.json = vi.fn(
      async (path: string, init?: { query?: Record<string, string> }) => {
        if (path.endsWith("/_view/acl")) {
          return { ok: true as const, status: 200, body: { rows: [] } };
        }
        if (path.endsWith("/_all_docs")) {
          return {
            ok: true as const,
            status: 200,
            body: {
              rows: [
                { id: "live-custom", value: { rev: "1-live" } },
                { id: "dead-custom", value: { rev: "2-dead", deleted: true } },
              ],
            },
          };
        }
        if (path.endsWith("/live-custom")) {
          return {
            ok: true as const,
            status: 200,
            body: {
              _id: "live-custom",
              _rev: "1-live",
              [CUSTOM_FIELDS.creator]: "alice",
              [CUSTOM_FIELDS.rwd]: ["u-bob"],
              [CUSTOM_FIELDS.inherit]: "folder-1",
            },
          };
        }
        if (path.endsWith("/dead-custom") && init?.query?.revs === "true") {
          return {
            ok: true as const,
            status: 200,
            body: { _deleted: true, _revisions: { start: 2, ids: ["dead", "prev"] } },
          };
        }
        if (path.endsWith("/dead-custom") && init?.query?.rev === "1-prev") {
          return {
            ok: true as const,
            status: 200,
            body: {
              _id: "dead-custom",
              [CUSTOM_FIELDS.creator]: "alice",
              [CUSTOM_FIELDS.r]: ["u-carol"],
            },
          };
        }
        return { ok: false as const, status: 404, text: "missing" };
      },
    ) as typeof cache.adminClient.json;

    await cache.refreshDocs("docs", ["live-custom", "dead-custom"]);

    expect(state.acl.get("live-custom")).toEqual({
      s: "1-live",
      p: "folder-1",
      _r: { "u-alice": 1, "u-bob": 1 },
      _w: { "u-alice": 1, "u-bob": 1 },
      _d: { "u-alice": 1, "u-bob": 1 },
    });
    expect(state.acl.get("dead-custom")).toEqual({
      s: "1-prev",
      p: "",
      deleted: true,
      _r: { "u-alice": 1, "u-carol": 1 },
      _w: { "u-alice": 1 },
      _d: { "u-alice": 1 },
    });
  });

  it("upgrades pre-v3 ddoc when ACL_FIELD_ID_R is configured to 'acl'", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_FIELD_ID_CREATOR: "creator",
        ACL_FIELD_ID_RWD: "rwd",
        ACL_FIELD_ID_RW: "owners",
        ACL_FIELD_ID_R: "acl",
        ACL_FIELD_ID_INHERIT: "parent",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const preV3 = {
      _id: "_design/acl",
      _rev: "2-old",
      version: "2.3.0",
      type: "ddoc",
      acl: ["u-ops"],
      views: {
        acl: {
          map: 'function (doc) { var r = { s: doc._rev || "", p: "", _r: {}, _w: {}, _d: {} }; var rr = /^r-/, ru = /^u-/; emit(doc._id, r); }',
        },
      },
      validate_doc_update:
        'function () { throw { forbidden: "Can\'t create doc on behalf of other user." }; }',
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "legacy",
      new Response(JSON.stringify(preV3), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toMatchObject({
      version: ACL_DDOC_VERSION_DEFAULT,
      acl: ["u-ops"],
    });
  });
});

describe("optimistic write cache refresh with custom ACL fields", () => {
  it("applies custom configured ACL fields on PUT and _bulk_docs without consulting default acl:* keys", async () => {
    const config = loadConfig(CUSTOM_ENV);
    const services = createServices(config);
    const state: DbAclState = {
      name: "docs",
      acl: new Map(),
      generatedAclMap: true,
      noacl: false,
      ready: true,
      followerUp: true,
    };
    services.sessions.resolve = async () => principal("alice", ["readers"]);
    services.aclCache.requireReady = async () => state;
    services.aclCache.ensureDocs = vi.fn(async () => {});
    services.aclCache.refreshDoc = vi.fn(async () => {});
    services.aclCache.refreshDocs = vi.fn(async () => {});

    const app = createApp(services);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/_bulk_docs")) {
          return new Response(JSON.stringify([{ ok: true, id: "bulk-1", rev: "1-b1" }]), {
            status: 201,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ ok: true, id: "put-1", rev: "1-p1" }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }),
    );

    const putRes = await app.request("http://localhost/docs/put-1", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        _id: "put-1",
        [CUSTOM_FIELDS.creator]: "alice",
        [CUSTOM_FIELDS.r]: ["u-bob"],
        [CUSTOM_FIELDS.inherit]: "parent-1",
        // Default acl:rwd must be ignored when custom fields are configured
        "acl:rwd": ["u-mallory"],
      }),
    });
    expect(putRes.status).toBe(201);
    expect(services.aclCache.refreshDoc).not.toHaveBeenCalled();
    expect(state.acl.get("put-1")).toEqual({
      s: 0,
      p: "parent-1",
      _r: { "u-alice": 1, "u-bob": 1 },
      _w: { "u-alice": 1 },
      _d: { "u-alice": 1 },
    });

    const bulkRes = await app.request("http://localhost/docs/_bulk_docs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        docs: [
          {
            _id: "bulk-1",
            [CUSTOM_FIELDS.creator]: "alice",
            [CUSTOM_FIELDS.rwd]: ["r-writers"],
          },
        ],
      }),
    });
    expect(bulkRes.status).toBe(201);
    expect(services.aclCache.refreshDocs).not.toHaveBeenCalled();
    expect(state.acl.get("bulk-1")).toEqual({
      s: 0,
      p: "",
      _r: { "u-alice": 1, "r-writers": 1 },
      _w: { "u-alice": 1, "r-writers": 1 },
      _d: { "u-alice": 1, "r-writers": 1 },
    });
  });
});
