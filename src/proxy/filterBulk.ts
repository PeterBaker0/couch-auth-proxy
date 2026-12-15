/**
 * ACL filtering for write/replication bulk endpoints.
 *
 * - `_bulk_docs`: strip unauthorized docs; keep parallel result slots so denied
 *   entries still appear in the client-facing array
 * - `_revs_diff` / `_missing_revs`: keep keys the principal may read **or**
 *   write/delete (push replication probes new local docs that are not yet readable)
 */
import type { Principal } from "../auth/types.js";
import type { DbAclState } from "../acl/cache.js";
import { canDelete, canWrite, flagsForDoc } from "../acl/lookup.js";
import { createLogger, isLevelEnabled } from "../util/log.js";

const log = createLogger("filter-bulk");

export type BulkDoc = {
  _id?: string;
  _deleted?: boolean;
  [k: string]: unknown;
};

export type BulkDocsBody = {
  docs: BulkDoc[];
  all_or_nothing?: boolean;
  new_edits?: boolean;
  [k: string]: unknown;
};

export type BulkFilterResult = {
  /** Docs allowed to be sent upstream */
  allowed: BulkDoc[];
  /** Parallel result slots: null = filled from Couch, or pre-filled error */
  slots: Array<Record<string, unknown> | null>;
  /** True if any doc was rejected by ACL */
  hadDenied: boolean;
  /** Body fields other than docs */
  rest: Omit<BulkDocsBody, "docs">;
};

/**
 * Filter `_bulk_docs` write set by ACL.
 * New docs (no `_id`) are allowed through (Couch assigns id; VDU enforces `acl:creator`).
 * Deletes require `_d`; updates require `_w`.
 */
export function filterBulkDocs(
  state: DbAclState,
  principal: Principal,
  body: BulkDocsBody,
  isValidId: (id: string) => boolean = () => true,
): BulkFilterResult {
  const docs = Array.isArray(body.docs) ? body.docs : [];
  const { docs: _docs, ...rest } = body;
  const allowed: BulkDoc[] = [];
  const slots: Array<Record<string, unknown> | null> = [];
  let hadDenied = false;

  for (const doc of docs) {
    if (!doc || typeof doc !== "object") {
      slots.push({ error: "error", reason: "Invalid object." });
      hadDenied = true;
      continue;
    }
    if (!Object.hasOwn(doc, "_id")) {
      allowed.push(doc);
      slots.push(null);
      continue;
    }
    if (typeof doc._id !== "string" || !doc._id) {
      slots.push({ error: "bad_request", reason: "Document id must be a non-empty string." });
      hadDenied = true;
      continue;
    }
    const permitted =
      isValidId(doc._id) &&
      (doc._deleted ? canDelete(state, principal, doc._id) : canWrite(state, principal, doc._id));
    if (permitted) {
      allowed.push(doc);
      slots.push(null);
    } else {
      slots.push({ id: doc._id, error: "forbidden", reason: "ACL" });
      hadDenied = true;
      if (isLevelEnabled("verbose")) {
        log.verbose("filterBulkDocs deny", {
          db: state.name,
          user: principal.name,
          docId: doc._id,
          action: doc._deleted ? "delete" : "write",
        });
      }
    }
  }

  if (isLevelEnabled("verbose")) {
    log.verbose("filterBulkDocs", {
      db: state.name,
      user: principal.name,
      requested: docs.length,
      allowed: allowed.length,
      hadDenied,
    });
  }

  return { allowed, slots, hadDenied, rest };
}

/**
 * Merge Couch `_bulk_docs` response into pre-sized slots.
 * Null slots are filled in order from `couchResults`.
 */
export function mergeBulkResults(
  slots: Array<Record<string, unknown> | null>,
  couchResults: Array<Record<string, unknown>>,
): Array<Record<string, unknown>> {
  const out = slots.slice();
  let couchIndex = 0;
  for (let i = 0; i < out.length; i++) {
    if (out[i] == null) {
      out[i] = couchResults[couchIndex] ?? { error: "error", reason: "missing result" };
      couchIndex += 1;
    }
  }
  return out as Array<Record<string, unknown>>;
}

/**
 * CouchDB omits successful rows from `new_edits:false` responses and returns
 * only per-document errors. Rebuild one result per allowed input by matching
 * errors by id+revision and synthesizing the omitted successes.
 */
export function normalizeBulkResults(
  allowed: BulkDoc[],
  couchResults: Array<Record<string, unknown>>,
  newEditsFalse: boolean,
): Array<Record<string, unknown>> {
  if (!newEditsFalse) return couchResults;

  const idCounts = new Map<string, number>();
  for (const doc of allowed) {
    if (typeof doc._id === "string") {
      idCounts.set(doc._id, (idCounts.get(doc._id) ?? 0) + 1);
    }
  }
  const exact = new Map<string, number[]>();
  const byId = new Map<string, number[]>();
  const withoutRev = new Map<string, number[]>();
  const unidentified: number[] = [];
  const used = new Set<number>();
  for (let index = 0; index < couchResults.length; index++) {
    const result = couchResults[index]!;
    if (typeof result.id !== "string") {
      unidentified.push(index);
      continue;
    }
    pushIndex(byId, result.id, index);
    if (typeof result.rev === "string") {
      pushIndex(exact, resultIdentity(result.id, result.rev), index);
    } else {
      pushIndex(withoutRev, result.id, index);
    }
  }

  return allowed.map((doc) => {
    const id = typeof doc._id === "string" ? doc._id : undefined;
    const rev = bulkDocRevision(doc);
    let match: number | undefined;
    if (id && rev) {
      match = takeUnused(exact.get(resultIdentity(id, rev)), used);
    }
    if (match == null && id && idCounts.get(id) === 1) {
      match = takeUnused(byId.get(id), used);
    }
    if (match == null && allowed.length === 1) {
      match = takeUnused(unidentified, used);
    }
    if (match != null) {
      used.add(match);
      return couchResults[match]!;
    }

    const ambiguous =
      id != null && (idCounts.get(id) ?? 0) > 1 && hasUnused(withoutRev.get(id), used);
    if (ambiguous) {
      return {
        id,
        rev,
        error: "unknown_error",
        reason: "Ambiguous CouchDB replication result.",
      };
    }
    return {
      ok: true,
      id,
      rev,
    };
  });
}

function resultIdentity(id: string, rev: string): string {
  return JSON.stringify([id, rev]);
}

function pushIndex(target: Map<string, number[]>, key: string, index: number): void {
  const indexes = target.get(key) ?? [];
  indexes.push(index);
  target.set(key, indexes);
}

function takeUnused(indexes: number[] | undefined, used: Set<number>): number | undefined {
  while (indexes?.length) {
    const index = indexes.pop()!;
    if (!used.has(index)) return index;
  }
  return undefined;
}

function hasUnused(indexes: number[] | undefined, used: Set<number>): boolean {
  return indexes?.some((index) => !used.has(index)) ?? false;
}

/** Revision identity accepted by Couch replication bodies. */
function bulkDocRevision(doc: BulkDoc): string | undefined {
  if (typeof doc._rev === "string") return doc._rev;
  const revisions = doc._revisions;
  if (!revisions || typeof revisions !== "object" || Array.isArray(revisions)) return undefined;
  const start = (revisions as { start?: unknown }).start;
  const ids = (revisions as { ids?: unknown }).ids;
  if (
    typeof start === "number" &&
    Number.isInteger(start) &&
    Array.isArray(ids) &&
    typeof ids[0] === "string"
  ) {
    return `${start}-${ids[0]}`;
  }
  return undefined;
}

/**
 * Filter `_revs_diff` / `_missing_revs` request keys by ACL.
 *
 * Include ids the principal may read **or** write/delete. Push replication
 * probes missing revs for new local docs (not yet readable upstream); denying
 * those keys makes PouchDB/Couch clients silently skip the push.
 */
export function filterRevsObject(
  state: DbAclState,
  principal: Principal,
  body: Record<string, unknown>,
  isValidId: (id: string) => boolean = () => true,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [id, val] of Object.entries(body)) {
    if (!isValidId(id)) continue;
    // One resolve covers read/write/delete — push probes need any of the three.
    const flags = flagsForDoc(state, principal, id);
    if (flags._r || flags._w || flags._d) {
      out[id] = val;
    }
  }
  if (isLevelEnabled("verbose")) {
    log.verbose("filterRevsObject", {
      db: state.name,
      user: principal.name,
      requested: Object.keys(body).length,
      allowed: Object.keys(out).length,
    });
  }
  return out;
}
