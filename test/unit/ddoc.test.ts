import { describe, expect, it, vi } from "vitest";
import { AclCache } from "../../src/acl/cache.js";
import {
  ACL_DDOC_VERSION_DEFAULT,
  ACL_DDOC_VERSION_REQUIRE_CREATOR,
  ACL_MAP_SOURCE,
  REQUIRE_CREATOR_FORBIDDEN,
  VALIDATE_DOC_UPDATE_SOURCE,
  buildAclDesignDoc,
  buildValidateDocUpdateSource,
} from "../../src/acl/ddoc.js";
import { loadConfig } from "../../src/config.js";

type ValidateFn = (
  next: Record<string, unknown>,
  old: Record<string, unknown> | null,
  user: { name: string; roles: string[] },
  security: Record<string, unknown>,
) => void;

function loadValidate(source: string): ValidateFn {
  return Function(`return (${source});`)() as ValidateFn;
}

describe("generated ACL design document", () => {
  it("uses v3 versions, self-hiding acl:r, and leaves delete auth to proxy r/w/d resolution", () => {
    const ddoc = buildAclDesignDoc();
    expect(ddoc.version).toBe(ACL_DDOC_VERSION_DEFAULT);
    expect(ddoc.version).toBe("3.0.0");
    expect(ddoc["acl:r"]).toEqual([]);
    expect(ddoc).not.toHaveProperty("acl");
    expect(ddoc.options.partitioned).toBe(false);
    expect(VALIDATE_DOC_UPDATE_SOURCE).not.toContain("You can't delete doc");
    expect(VALIDATE_DOC_UPDATE_SOURCE).toContain("acl:creator can not be changed");
    expect(VALIDATE_DOC_UPDATE_SOURCE).not.toContain(REQUIRE_CREATOR_FORBIDDEN);
    expect(buildValidateDocUpdateSource(false)).toBe(VALIDATE_DOC_UPDATE_SOURCE);
  });

  it("prevents writers from claiming acl:creator on an existing open document", () => {
    const validate = loadValidate(VALIDATE_DOC_UPDATE_SOURCE);
    const old = {
      _id: "open",
      body: "shared",
    };

    let denied: unknown;
    try {
      validate({ ...old, "acl:creator": "bob" }, old, { name: "bob", roles: [] }, {});
    } catch (err) {
      denied = err;
    }
    expect(denied).toEqual({ forbidden: "acl:creator can not be changed." });
  });

  it("lets role acl:rw holders change acl:r but not acl:rwd, acl:rw, acl:creator, or acl:inherit", () => {
    const validate = loadValidate(VALIDATE_DOC_UPDATE_SOURCE);
    const old = {
      _id: "shared",
      "acl:creator": "alice",
      "acl:rwd": ["u-dave"],
      "acl:rw": ["r-writers"],
      "acl:r": ["u-alice"],
      "acl:inherit": "folder-a",
    };
    expect(() =>
      validate(
        { ...old, "acl:r": ["u-alice", "u-carol"] },
        old,
        { name: "bob", roles: ["writers"] },
        {},
      ),
    ).not.toThrow();

    for (const [patch, expected] of [
      [{ "acl:creator": "bob" }, "acl:creator can not be changed."],
      [{ "acl:rwd": ["u-dave", "u-bob"] }, "acl:rwd can not be changed."],
      [{ "acl:rw": ["r-writers", "u-carol"] }, "acl:rw can not be changed."],
      [{ "acl:inherit": "folder-b" }, "acl:inherit can not be changed."],
    ] as const) {
      let denied: unknown;
      try {
        validate({ ...old, ...patch }, old, { name: "bob", roles: ["writers"] }, {});
      } catch (err) {
        denied = err;
      }
      expect(denied).toEqual({ forbidden: expected });
    }
  });

  it("lets acl:rwd holders (user or role) edit acl:r, but denies changing acl:creator, acl:rwd, acl:rw, or acl:inherit", () => {
    const validate = loadValidate(VALIDATE_DOC_UPDATE_SOURCE);
    const cases: Array<{
      label: string;
      rwd: string[];
      user: { name: string; roles: string[] };
    }> = [
      { label: "prefixed user", rwd: ["u-bob"], user: { name: "bob", roles: [] } },
      { label: "bare user", rwd: ["bob"], user: { name: "bob", roles: [] } },
      { label: "role token", rwd: ["r-writers"], user: { name: "bob", roles: ["writers"] } },
    ];

    for (const tc of cases) {
      const old = {
        _id: `rwd-${tc.label}`,
        "acl:creator": "alice",
        "acl:rwd": tc.rwd,
        "acl:rw": ["u-carol"],
        "acl:r": ["u-alice"],
        "acl:inherit": "folder-a",
      };

      // Allowed: edit body and acl:r
      expect(
        () =>
          validate({ ...old, body: "updated", "acl:r": ["u-alice", "u-dave"] }, old, tc.user, {}),
        tc.label,
      ).not.toThrow();

      // Allowed: delete tombstone (proxy enforces _d)
      expect(
        () => validate({ _id: old._id, _deleted: true }, old, tc.user, {}),
        `${tc.label} delete`,
      ).not.toThrow();

      // Denied: acl:creator, acl:rwd, acl:rw, acl:inherit
      for (const [patch, expected] of [
        [{ "acl:creator": "bob" }, "acl:creator can not be changed."],
        [{ "acl:rwd": [...tc.rwd, "u-dave"] }, "acl:rwd can not be changed."],
        [{ "acl:rw": ["u-carol", "u-dave"] }, "acl:rw can not be changed."],
        [{ "acl:inherit": "folder-b" }, "acl:inherit can not be changed."],
      ] as const) {
        let denied: unknown;
        try {
          validate({ ...old, ...patch }, old, tc.user, {});
        } catch (err) {
          denied = err;
        }
        expect(denied, `${tc.label} ${expected}`).toEqual({ forbidden: expected });
      }
    }
  });

  it("lets acl:creator edit acl:rwd, acl:rw, acl:r, and acl:inherit, but never change acl:creator", () => {
    const validate = loadValidate(VALIDATE_DOC_UPDATE_SOURCE);
    const old = {
      _id: "owned",
      "acl:creator": "alice",
      "acl:rwd": ["u-bob"],
      "acl:rw": ["u-carol"],
      "acl:r": ["r-readers"],
      "acl:inherit": "folder-a",
    };

    expect(() =>
      validate(
        {
          ...old,
          "acl:rwd": ["u-bob", "r-writers"],
          "acl:rw": ["u-dave"],
          "acl:r": [],
          "acl:inherit": "folder-b",
        },
        old,
        { name: "alice", roles: [] },
        {},
      ),
    ).not.toThrow();

    let denied: unknown;
    try {
      validate({ ...old, "acl:creator": "bob" }, old, { name: "alice", roles: [] }, {});
    } catch (err) {
      denied = err;
    }
    expect(denied).toEqual({ forbidden: "acl:creator can not be changed." });
  });

  it("prevents claiming creator-less documents and rejects malformed ACL metadata", () => {
    const validate = loadValidate(VALIDATE_DOC_UPDATE_SOURCE);
    const open = { _id: "open", body: "before" };

    expect(() =>
      validate({ ...open, body: "ordinary edit" }, open, { name: "bob", roles: [] }, {}),
    ).not.toThrow();
    expect(() =>
      validate({ ...open, "acl:creator": "bob" }, open, { name: "bob", roles: [] }, {}),
    ).toThrow();
    expect(() =>
      validate({ ...open, "acl:r": [] }, open, { name: "bob", roles: [] }, {}),
    ).toThrow();
    expect(() =>
      validate({ ...open, "acl:rw": [] }, open, { name: "bob", roles: [] }, {}),
    ).toThrow();
    expect(() =>
      validate({ ...open, "acl:rwd": [] }, open, { name: "bob", roles: [] }, {}),
    ).toThrow();

    // Malformed types on create
    for (const [doc, expected] of [
      [{ _id: "bad-cr", "acl:creator": "" }, "acl:creator must be a non-empty string."],
      [{ _id: "bad-cr2", "acl:creator": 123 }, "acl:creator must be a non-empty string."],
      [{ _id: "bad-rwd1", "acl:rwd": "bob" }, "acl:rwd must be an array of non-empty strings."],
      [{ _id: "bad-rwd2", "acl:rwd": null }, "acl:rwd must be an array of non-empty strings."],
      [{ _id: "bad-rwd3", "acl:rwd": [""] }, "acl:rwd must be an array of non-empty strings."],
      [{ _id: "bad-rwd4", "acl:rwd": [42] }, "acl:rwd must be an array of non-empty strings."],
      [{ _id: "bad-rw", "acl:rw": {} }, "acl:rw must be an array of non-empty strings."],
      [{ _id: "bad-r", "acl:r": "bob" }, "acl:r must be an array of non-empty strings."],
      [{ _id: "bad-inh", "acl:inherit": 99 }, "acl:inherit must be a string."],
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

  it("allows unstamped creates when ACL_REQUIRE_CREATOR is off", () => {
    const validate = loadValidate(buildValidateDocUpdateSource(false));
    expect(() =>
      validate({ _id: "open-create", body: "shared" }, null, { name: "bob", roles: [] }, {}),
    ).not.toThrow();
    expect(buildAclDesignDoc({ requireCreator: false }).version).toBe(ACL_DDOC_VERSION_DEFAULT);
    expect(buildAclDesignDoc({ requireCreator: false }).validate_doc_update).toBe(
      VALIDATE_DOC_UPDATE_SOURCE,
    );
  });

  describe("ACL_REQUIRE_CREATOR=true VDU", () => {
    const source = buildValidateDocUpdateSource(true);
    const validate = loadValidate(source);

    it("bumps ddoc version and embeds require-creator rule", () => {
      const ddoc = buildAclDesignDoc({ requireCreator: true });
      expect(ddoc.version).toBe(ACL_DDOC_VERSION_REQUIRE_CREATOR);
      expect(ddoc.version).toBe("3.1.0");
      expect(ddoc.validate_doc_update).toContain(REQUIRE_CREATOR_FORBIDDEN);
      expect(ddoc.views.acl.map).toBe(buildAclDesignDoc().views.acl.map);
    });

    it("forbids missing or empty acl:creator on non-admin creates", () => {
      let missing: unknown;
      try {
        validate({ _id: "no-creator", body: "x" }, null, { name: "bob", roles: [] }, {});
      } catch (err) {
        missing = err;
      }
      expect(missing).toEqual({ forbidden: REQUIRE_CREATOR_FORBIDDEN });

      let empty: unknown;
      try {
        validate(
          { _id: "empty-creator", "acl:creator": "", body: "x" },
          null,
          {
            name: "bob",
            roles: [],
          },
          {},
        );
      } catch (err) {
        empty = err;
      }
      // Present-but-empty hits the type check first.
      expect(empty).toEqual({ forbidden: "acl:creator must be a non-empty string." });
    });

    it("allows create with own acl:creator and rejects forge", () => {
      expect(() =>
        validate(
          { _id: "mine", "acl:creator": "bob", body: "ok" },
          null,
          { name: "bob", roles: [] },
          {},
        ),
      ).not.toThrow();
      expect(() =>
        validate(
          { _id: "mine", "acl:creator": "u-bob", body: "ok" },
          null,
          { name: "bob", roles: [] },
          {},
        ),
      ).not.toThrow();

      let forged: unknown;
      try {
        validate(
          { _id: "spoof", "acl:creator": "alice", body: "nope" },
          null,
          { name: "bob", roles: [] },
          {},
        );
      } catch (err) {
        forged = err;
      }
      expect(forged).toEqual({ forbidden: "Can't create doc on behalf of other user." });
    });

    it("exempts _design docs and _admin from require-creator", () => {
      expect(() =>
        validate({ _id: "_design/app", views: {} }, null, { name: "bob", roles: [] }, {}),
      ).not.toThrow();
      expect(() =>
        validate(
          { _id: "admin-open", body: "unstamped" },
          null,
          { name: "admin", roles: ["_admin"] },
          {},
        ),
      ).not.toThrow();
    });

    it("still enforces immutable acl:creator on updates", () => {
      const old = { _id: "owned", "acl:creator": "alice", body: "a" };
      expect(() =>
        validate({ ...old, "acl:creator": "bob" }, old, { name: "bob", roles: [] }, {}),
      ).toThrow();
      // Existing open docs remain updatable without adding acl:creator.
      const open = { _id: "open", body: "before" };
      expect(() =>
        validate({ ...open, body: "after" }, open, { name: "bob", roles: [] }, {}),
      ).not.toThrow();
    });
  });

  it("compares acl:rwd and acl:rw arrays order-insensitively without comma-collision ambiguity", () => {
    const validate = loadValidate(VALIDATE_DOC_UPDATE_SOURCE);
    const old = {
      _id: "shared",
      "acl:creator": "alice",
      "acl:rwd": ["u-bob", "u-charlie,u-dave"],
      "acl:rw": ["u-bob", "u-erin,u-frank"],
    };

    // Reordering identical elements is allowed.
    expect(() =>
      validate(
        {
          ...old,
          "acl:rwd": ["u-charlie,u-dave", "u-bob"],
          "acl:rw": ["u-erin,u-frank", "u-bob"],
        },
        old,
        { name: "bob", roles: [] },
        {},
      ),
    ).not.toThrow();

    // Comma-collision attack on acl:rw fails.
    expect(() =>
      validate(
        { ...old, "acl:rw": ["u-bob,u-erin", "u-frank"] },
        old,
        { name: "bob", roles: [] },
        {},
      ),
    ).toThrow();

    // Comma-collision attack on acl:rwd fails.
    expect(() =>
      validate(
        { ...old, "acl:rwd": ["u-bob,u-charlie", "u-dave"] },
        old,
        { name: "bob", roles: [] },
        {},
      ),
    ).toThrow();
  });

  it("upgrades pre-v3 generated ddocs to v3 without discarding bucket policy or custom views", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const preV3 = {
      _id: "_design/acl",
      _rev: "4-old",
      version: "2.3.0",
      type: "ddoc",
      acl: ["u-ops"],
      dbacl: { _r: ["r-support"] },
      restrict: { "*": ["r-members"] },
      options: { local_seq: true, partitioned: false },
      views: {
        acl: {
          map: 'function (doc) { var r = { s: doc._rev || "", p: "", _r: {}, _w: {}, _d: {} }; var rr = /^r-/, ru = /^u-/; emit(doc._id, r); }',
        },
        custom: { map: "function (doc) { emit(doc.kind, 1); }" },
      },
      validate_doc_update:
        'function () { throw { forbidden: "Can\'t create doc on behalf of other user." }; }',
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "docs",
      new Response(JSON.stringify(preV3), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toBeDefined();
    const upgraded = written!;
    expect(upgraded).toMatchObject({
      _id: "_design/acl",
      _rev: "4-old",
      version: ACL_DDOC_VERSION_DEFAULT,
      "acl:r": ["u-ops"],
      dbacl: { _r: ["r-support"] },
      restrict: { "*": ["r-members"] },
    });
    expect(upgraded).not.toHaveProperty("acl");
    const views = upgraded.views as Record<string, unknown>;
    expect(views.custom).toEqual(preV3.views.custom);
    expect((views.acl as { map: string }).map).toBe(ACL_MAP_SOURCE);
    expect(String(upgraded.validate_doc_update)).toBe(VALIDATE_DOC_UPDATE_SOURCE);
  });

  it("upgrades pre-v3 generated VDU without replacing a custom ACL map", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;
    const customMap = "function (doc) { emit(doc._id, { custom: true }); }";
    const old = {
      _id: "_design/acl",
      _rev: "4-old",
      version: "2.3.0",
      type: "ddoc",
      "acl:r": [],
      dbacl: { _r: ["r-support"] },
      views: { acl: { map: customMap } },
      validate_doc_update:
        'function (nd, od) { throw { forbidden: "Readers list can not be changed." }; }',
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "custom",
      new Response(JSON.stringify(old), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toMatchObject({
      _id: "_design/acl",
      _rev: "4-old",
      version: ACL_DDOC_VERSION_DEFAULT,
      dbacl: old.dbacl,
      views: old.views,
    });
    expect(String(written?.validate_doc_update)).toContain('has(od, "acl:creator")');
  });

  it("adds the global-view option to early v2.1 ddocs without replacing custom code", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;
    const map = "function (doc) { emit(doc._id, { custom: true }); }";
    const validate = "function (nd, od) { if (!nd.kind) throw({forbidden:'kind'}); }";
    const earlyV21 = {
      _id: "_design/acl",
      _rev: "2-early",
      version: "2.1.0",
      type: "ddoc",
      "acl:r": [],
      options: { local_seq: true },
      views: { acl: { map } },
      validate_doc_update: validate,
    };

    await (
      cache as unknown as {
        maybeMigrateStamp: (db: string, response: Response) => Promise<void>;
      }
    ).maybeMigrateStamp(
      "partitioned",
      new Response(JSON.stringify(earlyV21), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    expect(written).toBeDefined();
    const upgraded = written!;
    expect(upgraded.options).toMatchObject({ local_seq: true, partitioned: false });
    expect((upgraded.views as { acl: { map: string } }).acl.map).toBe(map);
    expect(upgraded.validate_doc_update).toBe(validate);
  });

  it("rewrites generated VDU when ACL_REQUIRE_CREATOR flips on", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_REQUIRE_CREATOR: "true",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const current = buildAclDesignDoc({ requireCreator: false });
    const installed = {
      ...current,
      _rev: "7-cur",
      stamp: 1,
      dbacl: { _r: ["r-support"] },
      views: {
        ...current.views,
        custom: { map: "function (doc) { emit(doc.kind, 1); }" },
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
    const upgraded = written!;
    expect(upgraded).toMatchObject({
      _id: "_design/acl",
      _rev: "7-cur",
      version: ACL_DDOC_VERSION_REQUIRE_CREATOR,
      "acl:r": [],
      dbacl: installed.dbacl,
    });
    expect(String(upgraded.validate_doc_update)).toContain(REQUIRE_CREATOR_FORBIDDEN);
    expect((upgraded.views as Record<string, unknown>).custom).toEqual(installed.views.custom);
  });

  it("rewrites generated VDU when ACL_REQUIRE_CREATOR flips off", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_REQUIRE_CREATOR: "false",
      }),
    );
    let written: Record<string, unknown> | undefined;
    cache.adminClient.fetch = vi.fn(async (_path: string, init?: RequestInit) => {
      written = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response("{}", { status: 201 });
    }) as typeof cache.adminClient.fetch;

    const required = buildAclDesignDoc({ requireCreator: true });
    const installed = { ...required, _rev: "8-req", stamp: 1 };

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

    expect(written).toMatchObject({
      _id: "_design/acl",
      _rev: "8-req",
      version: ACL_DDOC_VERSION_DEFAULT,
    });
    expect(String(written?.validate_doc_update)).not.toContain(REQUIRE_CREATOR_FORBIDDEN);
    expect(String(written?.validate_doc_update)).toBe(VALIDATE_DOC_UPDATE_SOURCE);
  });

  it("does not rewrite when require-creator flag already matches the VDU", async () => {
    const cache = new AclCache(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_REQUIRE_CREATOR: "true",
      }),
    );
    const fetchMock = vi.fn(async () => new Response("{}", { status: 201 }));
    cache.adminClient.fetch = fetchMock as typeof cache.adminClient.fetch;

    const installed = { ...buildAclDesignDoc({ requireCreator: true }), _rev: "9-ok" };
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
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("loadConfig ACL_REQUIRE_CREATOR", () => {
  it("defaults to false and accepts truthy env strings", () => {
    expect(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
      }).couch.aclRequireCreator,
    ).toBe(false);
    expect(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_REQUIRE_CREATOR: "true",
      }).couch.aclRequireCreator,
    ).toBe(true);
    expect(
      loadConfig({
        COUCH_URL: "http://127.0.0.1:5984",
        RATE_LIMIT_ENABLED: "false",
        ACL_REQUIRE_CREATOR: "false",
      }).couch.aclRequireCreator,
    ).toBe(false);
  });
});
