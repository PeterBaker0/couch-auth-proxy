/**
 * Unit tests for document ACL resolution (`resolveDocAcl` / `aclRowFromDoc`)
 * and exact parity with `ACL_MAP_SOURCE`.
 */
import { describe, expect, it } from "vitest";
import { ACL_MAP_SOURCE } from "../../src/acl/ddoc.js";
import { aclRowFromDoc, resolveDocAcl } from "../../src/acl/resolve.js";
import type { AclRow } from "../../src/acl/types.js";
import { buildPrincipal } from "../../src/auth/principal.js";

function principal(name: string, roles: string[] = []) {
  return buildPrincipal({
    ok: true,
    userCtx: { name, roles },
    info: { authenticated: "jwt" },
  });
}

function evalCouchMap(doc: Record<string, unknown>): { key: string; value: AclRow } {
  let emitted: { key: string; value: AclRow } | undefined;
  const emit = (key: string, value: AclRow) => {
    emitted = { key, value };
  };
  const fn = Function("emit", `return (${ACL_MAP_SOURCE});`)(emit) as (
    d: Record<string, unknown>,
  ) => void;
  fn(doc);
  if (!emitted) throw new Error("ACL_MAP_SOURCE did not emit a row");
  return emitted;
}

describe("resolveDocAcl", () => {
  it("admins always get full access", () => {
    const row = aclRowFromDoc({
      _id: "doc1",
      "acl:creator": "alice",
      "acl:r": ["u-bob"],
    });
    const flags = resolveDocAcl({
      principal: principal("anyone", ["_admin"]),
      docId: "doc1",
      row,
    });
    expect(flags).toEqual({ _r: true, _w: true, _d: true });
  });

  it("acl:creator can read/write/delete", () => {
    const row = aclRowFromDoc({ _id: "doc1", "acl:creator": "alice" });
    expect(resolveDocAcl({ principal: principal("alice"), docId: "doc1", row })).toEqual({
      _r: true,
      _w: true,
      _d: true,
    });
  });

  it("acl:r readers can read but not write/delete", () => {
    const row = aclRowFromDoc({
      _id: "doc1",
      "acl:creator": "alice",
      "acl:r": ["u-bob"],
    });
    expect(resolveDocAcl({ principal: principal("bob"), docId: "doc1", row })).toEqual({
      _r: true,
      _w: false,
      _d: false,
    });
  });

  it("acl:rw writers can read/write but not delete", () => {
    const row = aclRowFromDoc({
      _id: "doc1",
      "acl:creator": "alice",
      "acl:rw": ["u-bob"],
    });
    expect(resolveDocAcl({ principal: principal("bob"), docId: "doc1", row })).toEqual({
      _r: true,
      _w: true,
      _d: false,
    });
  });

  it("acl:rwd grants read/write/delete for user tokens (prefixed and bare) and role tokens", () => {
    const row = aclRowFromDoc({
      _id: "doc1",
      "acl:creator": "alice",
      "acl:rwd": ["u-bob", "carol", "r-writers"],
    });
    expect(resolveDocAcl({ principal: principal("bob"), docId: "doc1", row })).toEqual({
      _r: true,
      _w: true,
      _d: true,
    });
    expect(resolveDocAcl({ principal: principal("carol"), docId: "doc1", row })).toEqual({
      _r: true,
      _w: true,
      _d: true,
    });
    expect(
      resolveDocAcl({ principal: principal("dave", ["writers"]), docId: "doc1", row }),
    ).toEqual({
      _r: true,
      _w: true,
      _d: true,
    });
    expect(
      resolveDocAcl({ principal: principal("erin", ["readers"]), docId: "doc1", row }),
    ).toEqual({
      _r: false,
      _w: false,
      _d: false,
    });
  });

  it("empty acl:rwd / acl:rw / acl:r arrays count as explicit grant sources (no r-* fallback)", () => {
    for (const doc of [
      { _id: "empty-rwd", "acl:rwd": [] },
      { _id: "empty-rw", "acl:rw": [] },
      { _id: "empty-r", "acl:r": [] },
    ]) {
      const row = aclRowFromDoc(doc);
      expect(resolveDocAcl({ principal: principal("stranger"), docId: doc._id, row })).toEqual({
        _r: false,
        _w: false,
        _d: false,
      });
    }
  });

  it("inherits parent ACL via acl:inherit (most permissive wins)", () => {
    const parent = aclRowFromDoc({
      _id: "parent",
      "acl:creator": "alice",
      "acl:r": ["u-bob"],
    });
    const child = aclRowFromDoc({
      _id: "child",
      "acl:creator": "carol",
      "acl:inherit": "parent",
    });
    expect(
      resolveDocAcl({
        principal: principal("bob"),
        docId: "child",
        row: child,
        parentRow: parent,
      }),
    ).toEqual({ _r: true, _w: false, _d: false });
  });

  it("inherits parent delete grants from acl:creator and acl:rwd", () => {
    const parentByCreator = aclRowFromDoc({ _id: "parent-cr", "acl:creator": "bob" });
    const childFromCreator = aclRowFromDoc({
      _id: "child-1",
      "acl:creator": "alice",
      "acl:inherit": "parent-cr",
    });
    expect(
      resolveDocAcl({
        principal: principal("bob"),
        docId: "child-1",
        row: childFromCreator,
        parentRow: parentByCreator,
      }),
    ).toEqual({ _r: true, _w: true, _d: true });

    const parentByRwd = aclRowFromDoc({
      _id: "parent-rwd",
      "acl:creator": "alice",
      "acl:rwd": ["r-writers"],
    });
    const childFromRwd = aclRowFromDoc({
      _id: "child-2",
      "acl:creator": "alice",
      "acl:inherit": "parent-rwd",
    });
    expect(
      resolveDocAcl({
        principal: principal("bob", ["writers"]),
        docId: "child-2",
        row: childFromRwd,
        parentRow: parentByRwd,
      }),
    ).toEqual({ _r: true, _w: true, _d: true });
  });

  it("does not inherit grants from a deleted parent tombstone", () => {
    const parent = {
      ...aclRowFromDoc({ _id: "parent", "acl:creator": "bob" }),
      deleted: true as const,
    };
    const child = aclRowFromDoc({
      _id: "child",
      "acl:creator": "alice",
      "acl:inherit": "parent",
    });
    expect(
      resolveDocAcl({
        principal: principal("bob"),
        docId: "child",
        row: child,
        parentRow: parent,
      }),
    ).toEqual({ _r: false, _w: false, _d: false });
  });

  it("applies database-level delete grants", () => {
    const row = aclRowFromDoc({ _id: "doc", "acl:creator": "alice" });
    expect(
      resolveDocAcl({
        principal: principal("bob"),
        docId: "doc",
        row,
        dbacl: { _d: ["u-bob"] },
      }),
    ).toEqual({ _r: false, _w: false, _d: true });
  });

  it("treats bare dbacl grants as usernames, not role names", () => {
    const row = aclRowFromDoc({ _id: "doc", "acl:creator": "alice" });
    expect(
      resolveDocAcl({
        principal: principal("bob", ["writers"]),
        docId: "doc",
        row,
        dbacl: { _r: ["writers"] },
      })._r,
    ).toBe(false);
    expect(
      resolveDocAcl({
        principal: principal("writers"),
        docId: "doc",
        row,
        dbacl: { _r: ["writers"] },
      })._r,
    ).toBe(true);
  });

  it("open docs (no acl:creator / acl:rwd / acl:rw / acl:r) allow r-*", () => {
    const row = aclRowFromDoc({ _id: "open" });
    expect(resolveDocAcl({ principal: principal("stranger"), docId: "open", row })).toEqual({
      _r: true,
      _w: true,
      _d: true,
    });
  });
});

describe("aclRowFromDoc map parity", () => {
  it("treats a role-prefixed acl:creator as a username like the Couch map", () => {
    const doc = { _id: "doc", _rev: "1-a", "acl:creator": "r-editors" };
    const row = aclRowFromDoc(doc);
    expect(row._r).toEqual({ "u-r-editors": 1 });
    expect(row._w).toEqual({ "u-r-editors": 1 });
    expect(row._d).toEqual({ "u-r-editors": 1 });
    expect(evalCouchMap(doc).value).toEqual(row);
  });

  it("uses document revision as the freshness stamp", () => {
    const row = aclRowFromDoc({
      _id: "doc",
      _rev: "3-current",
      _local_seq: 17,
      "acl:creator": "alice",
    });
    expect(row.s).toBe("3-current");
  });

  it("fails closed when present ACL metadata has a malformed type (both TS and Couch map)", () => {
    for (const doc of [
      { _id: "bad-creator", _rev: "1-a", "acl:creator": "" },
      { _id: "bad-rwd", _rev: "1-a", "acl:rwd": "alice" },
      { _id: "bad-rwd-obj", _rev: "1-a", "acl:rwd": {} },
      { _id: "bad-rwd-empty-el", _rev: "1-a", "acl:rwd": [""] },
      { _id: "bad-rw", _rev: "1-a", "acl:rw": {} },
      { _id: "bad-r", _rev: "1-a", "acl:r": "alice" },
    ]) {
      const tsRow = aclRowFromDoc(doc);
      const mapRow = evalCouchMap(doc).value;
      expect(tsRow._r, doc._id).toEqual({});
      expect(tsRow._w, doc._id).toEqual({});
      expect(tsRow._d, doc._id).toEqual({});
      expect(mapRow, doc._id).toEqual(tsRow);
    }
  });

  it("matches ACL_MAP_SOURCE identically across all acl:* combinations", () => {
    const corpus: Array<Record<string, unknown> & { _id: string; _rev: string }> = [
      { _id: "open", _rev: "1-open" },
      { _id: "_design/public", _rev: "1-ddoc" },
      { _id: "_design/acl", _rev: "1-acl", "acl:r": [] },
      { _id: "creator-bare", _rev: "1-c1", "acl:creator": "alice" },
      { _id: "creator-prefixed", _rev: "1-c2", "acl:creator": "u-alice" },
      { _id: "rwd-empty", _rev: "1-rwd0", "acl:rwd": [] },
      {
        _id: "full-mix",
        _rev: "2-mix",
        "acl:creator": "alice",
        "acl:rwd": ["bob", "u-carol", "r-admins"],
        "acl:rw": ["dave", "r-writers"],
        "acl:r": ["erin", "u-frank", "r-readers"],
        "acl:inherit": "folder-1",
      },
      { _id: "inherit-only", _rev: "1-inh", "acl:inherit": "folder-1" },
      { _id: "bad-inherit", _rev: "1-binh", "acl:creator": "alice", "acl:inherit": 42 },
    ];

    for (const doc of corpus) {
      expect(evalCouchMap(doc).value, doc._id).toEqual(aclRowFromDoc(doc));
    }
  });
});
