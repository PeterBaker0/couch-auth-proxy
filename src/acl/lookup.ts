/**
 * Synchronous ACL lookups against a ready `DbAclState`.
 *
 * Actors call these after `AclCache.requireReady` and, for ids that may be
 * absent from the in-memory map, `ensureDocRow(s)` — then use the sync helpers.
 * A missing row is fail-closed for reads (`missing-row-create-path`) so a cold
 * cache never briefly opens a doc; live `_changes` / list filters must warm
 * via `ensureDocRows` before treating that as a real deny.
 *
 * Verbose logs (`LOG_LEVEL=verbose`) explain missing-row create paths,
 * design-doc denials, and noacl/admin short-circuits.
 */
import type { Principal } from "../auth/types.js";
import { createLogger, isLevelEnabled } from "../util/log.js";
import type { AclCache, DbAclState } from "./cache.js";
import { compiledDbacl, resolveDocAcl } from "./resolve.js";
import type { AclFlags } from "./types.js";

const log = createLogger("acl-lookup");

/**
 * Resolve r/w/d flags for `docId` from the in-memory ACL cache.
 *
 * Semantics when the row is missing:
 * - `noacl` DB → full access (Couch `_security` only)
 * - `_design/*` → deny all (design docs must be known before access)
 * - other ids → write allowed (create path); read/delete denied until cached
 *
 * Sync ACL CPU during list filtering is attributed to the `filter` phase
 * (see actors) rather than wrapping every `flagsForDoc` call.
 */
export function flagsForDoc(state: DbAclState, principal: Principal, docId: string): AclFlags {
  const verbose = isLevelEnabled("verbose");

  if (principal.admin || state.noacl) {
    const flags = { _r: true, _w: true, _d: true };
    if (verbose) {
      log.verbose("flagsForDoc", {
        db: state.name,
        docId,
        user: principal.name,
        reason: principal.admin ? "admin" : "noacl",
        flags,
      });
    }
    return flags;
  }
  const row = state.acl.get(docId);
  if (!row) {
    if (docId.startsWith("_design/")) {
      // Design docs must be known before non-admin access (incl. create).
      const flags = { _r: false, _w: false, _d: false };
      if (verbose) {
        log.verbose("flagsForDoc", {
          db: state.name,
          docId,
          user: principal.name,
          reason: "missing-design-row-deny",
          tombstone: state.tombstones?.has(docId) ?? false,
          flags,
        });
      }
      return flags;
    }
    // Create allowed; read/delete denied until the row is known.
    const flags = { _r: false, _w: true, _d: false };
    if (verbose) {
      log.verbose("flagsForDoc", {
        db: state.name,
        docId,
        user: principal.name,
        reason: "missing-row-create-path",
        tombstone: state.tombstones?.has(docId) ?? false,
        flags,
      });
    }
    return flags;
  }
  const parentRow = row.p ? state.acl.get(row.p) : undefined;
  // resolveDocAcl emits its own verbose trail for the row/parent/dbacl path.
  // Deleted tombstones keep retained grants for `_changes` visibility and for
  // recreate authorization by prior writers; they must not become a universal
  // create-path (`_w: true`) or `_revs_diff` would leak foreign deleted ids.
  return resolveDocAcl({
    principal,
    docId,
    row,
    parentRow,
    dbacl: state.dbacl,
    noacl: state.noacl,
  });
}

/** True if the principal may read `docId` (zero-allocation fast path when non-verbose). */
export function canRead(state: DbAclState, principal: Principal, docId: string): boolean {
  if (isLevelEnabled("verbose")) {
    return flagsForDoc(state, principal, docId)._r;
  }
  if (principal.admin || state.noacl) return true;
  const row = state.acl.get(docId);
  if (!row) return false;
  const tokens = principal.aclTokens;
  const rowR = row._r;
  for (let i = 0; i < tokens.length; i++) {
    if (rowR[tokens[i]!]) return true;
  }
  if (row.p) {
    const parentRow = state.acl.get(row.p);
    if (parentRow && !parentRow.deleted) {
      const parentR = parentRow._r;
      for (let i = 0; i < tokens.length; i++) {
        if (parentR[tokens[i]!]) return true;
      }
    }
  }
  if (state.dbacl) {
    const readers = compiledDbacl(state.dbacl)._r;
    for (let i = 0; i < tokens.length; i++) {
      if (readers.has(tokens[i]!)) return true;
    }
  }
  return false;
}

/** True if the principal may write/update `docId` (or create if unknown). */
export function canWrite(state: DbAclState, principal: Principal, docId: string): boolean {
  return flagsForDoc(state, principal, docId)._w;
}

/** True if the principal may delete `docId`. */
export function canDelete(state: DbAclState, principal: Principal, docId: string): boolean {
  return flagsForDoc(state, principal, docId)._d;
}

/**
 * Warm the ACL row for `docId` (if missing), then authorize read.
 * Use on paths that observe document ids from Couch before the changes
 * follower may have written them into the in-memory map.
 */
export async function canReadEnsured(
  cache: AclCache,
  state: DbAclState,
  principal: Principal,
  docId: string,
): Promise<boolean> {
  await ensureDocRows(cache, state, [docId]);
  return canRead(state, principal, docId);
}

/**
 * Ensure the ACL row (and parent row, if any) is present before single-doc checks.
 * Fast-paths synchronously when the row (and any non-deleted parent) is already cached.
 */
export function ensureDocRow(
  cache: AclCache,
  state: DbAclState,
  docId: string,
): Promise<void> | void {
  if (state.noacl || !docId || docId.startsWith("_local/")) return;
  const row = state.acl.get(docId);
  if (row) {
    if (!row.p) return;
    const parent = state.acl.get(row.p);
    if (parent && !parent.deleted) return;
  }
  return ensureDocRows(cache, state, [docId]);
}

/**
 * Ensure many ACL rows (and their parents) are present, using batched fetches.
 * Fail-closed: view/admin errors propagate as `AclUnavailableError`.
 * Fast-paths with zero allocations when all ids and their parents are already cached.
 */
export function ensureDocRows(
  cache: AclCache,
  state: DbAclState,
  ids: Iterable<string>,
): Promise<void> | void {
  if (state.noacl) return;
  let missingSet: Set<string> | undefined;
  let parentSet: Set<string> | undefined;

  for (const id of ids) {
    // `_local/*` never appears in the ACL view; keyed `_all_docs` can still report
    // them as live winners, and reconcile would fail closed. Listings keep the
    // missing-row deny; individual `_local` CRUD uses the DB-gated pipe actor.
    if (typeof id !== "string" || id.length === 0 || id.startsWith("_local/")) continue;
    const row = state.acl.get(id);
    if (!row) {
      (missingSet ??= new Set()).add(id);
      continue;
    }
    if (row.p) {
      const parent = state.acl.get(row.p);
      // Refresh missing parents and parents still marked deleted — a recreate may
      // have cleared the tombstone in Couch while the cache lagged.
      if (!parent || parent.deleted) {
        (parentSet ??= new Set()).add(row.p);
      }
    }
  }

  if (!missingSet && !parentSet) return;
  return ensureDocRowsSlow(cache, state, missingSet, parentSet);
}

async function ensureDocRowsSlow(
  cache: AclCache,
  state: DbAclState,
  missingSet: Set<string> | undefined,
  parentSet: Set<string> | undefined,
): Promise<void> {
  if (missingSet && missingSet.size > 0) {
    const missing = [...missingSet];
    if (isLevelEnabled("verbose")) {
      log.verbose("ensureDocRows refresh", {
        db: state.name,
        count: missing.length,
        reason: "missing-row",
      });
    }
    await cache.ensureDocs(state.name, missing);

    for (const id of missing) {
      const row = state.acl.get(id);
      if (!row?.p) continue;
      const parent = state.acl.get(row.p);
      if (!parent || parent.deleted) {
        (parentSet ??= new Set()).add(row.p);
      }
    }
  }

  if (!parentSet || parentSet.size === 0) return;
  const parents = [...parentSet];
  if (isLevelEnabled("verbose")) {
    log.verbose("ensureDocRows refresh", {
      db: state.name,
      count: parents.length,
      reason: "missing-or-deleted-parent",
    });
  }
  await cache.ensureDocs(state.name, parents);
}
