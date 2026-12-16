/**
 * Generated `_design/acl` body for couch-auth-proxy.
 *
 * Uploaded (or migrated) into application databases. Contains:
 * - `views.acl` map — emits compact ACL rows keyed by doc id
 * - `validate_doc_update` — enforces creator / rwd / rw / r / inherit rules
 *
 * Document field names default to `acl:creator` / `acl:rwd` / `acl:rw` /
 * `acl:r` / `acl:inherit` and can be overridden via `ACL_FIELD_ID_*`.
 *
 * IMPORTANT (CouchDB 3.x):
 * - `options.local_seq` still exists, but `_local_seq` is shard-local.
 * - Do NOT compare `_local_seq` to global `_changes` seq strings.
 * - Freshness uses document `_rev`; the cache treats change notifications
 *   as authoritative invalidation keyed by doc id.
 *
 * Map / VDU sources are kept as strings so they upload to CouchDB unchanged.
 */
import { DEFAULT_ACL_FIELDS, type AclFieldNames } from "./fields.js";

/** Ddoc version when `ACL_REQUIRE_CREATOR` is off (v2 namespaced `acl:*` schema). */
export const ACL_DDOC_VERSION_DEFAULT = "3.0.0";
/**
 * Ddoc version when `ACL_REQUIRE_CREATOR` is on. Bumped so ensure/migrate
 * rewrites the VDU when the flag flips.
 */
export const ACL_DDOC_VERSION_REQUIRE_CREATOR = "3.1.0";

export type BuildAclDesignDocOptions = {
  /** When true, VDU rejects non-admin creates that omit the configured creator field. */
  requireCreator?: boolean;
  /** Override generated `version` (tests / migrations). */
  version?: string;
  /** Override document ACL field names (defaults to `DEFAULT_ACL_FIELDS`). */
  fields?: AclFieldNames;
};

/** Shape of a generated `_design/acl` document (including dynamic self-hiding reader field). */
export type AclDesignDoc = {
  _id: string;
  language: string;
  options: {
    local_seq: boolean;
    include_design: boolean;
    partitioned: boolean;
  };
  type: "ddoc";
  version: string;
  stamp: number;
  aclFields: AclFieldNames;
  views: {
    acl: {
      map: string;
    };
  };
  validate_doc_update: string;
  [field: string]: unknown;
};

/** Build a fresh `_design/acl` document (no `_rev`; caller supplies on update). */
export function buildAclDesignDoc(options: BuildAclDesignDocOptions = {}): AclDesignDoc {
  const requireCreator = options.requireCreator === true;
  const fields = options.fields ?? DEFAULT_ACL_FIELDS;
  const version =
    options.version ??
    (requireCreator ? ACL_DDOC_VERSION_REQUIRE_CREATOR : ACL_DDOC_VERSION_DEFAULT);
  return {
    _id: "_design/acl",
    language: "javascript",
    options: {
      local_seq: true,
      include_design: true,
      // The ACL cache queries one global view, including on partitioned DBs.
      partitioned: false,
    },
    type: "ddoc",
    version,
    stamp: Date.now(),
    aclFields: { ...fields },
    [fields.r]: [] as string[],
    views: {
      acl: {
        map: buildAclMapSource(fields),
      },
    },
    validate_doc_update: buildValidateDocUpdateSource(requireCreator, fields),
  };
}

/**
 * Build Couch map function source: emit `{ s, p, _r, _w, _d }` per document.
 * Stamp `s` is `doc._rev`. Must stay in sync with `aclRowFromDoc` semantics.
 * All field names are serialized with `JSON.stringify` for safe JS literals.
 */
export function buildAclMapSource(fields: AclFieldNames = DEFAULT_ACL_FIELDS): string {
  const fCreator = JSON.stringify(fields.creator);
  const fRwd = JSON.stringify(fields.rwd);
  const fRw = JSON.stringify(fields.rw);
  const fR = JSON.stringify(fields.r);
  const fInherit = JSON.stringify(fields.inherit);

  return `function (doc) {
  var r = { s: doc._rev || "", p: "", _r: {}, _w: {}, _d: {} };
  var tmp = "", i;
  var cr = doc[${fCreator}], rwd = doc[${fRwd}], rw = doc[${fRw}], rd = doc[${fR}];
  var S = "string", O = "object", F = "function";
  var rr = /^r-/, ru = /^u-/;
  var has = function (o, k) {
    return Object.prototype.hasOwnProperty.call(o, k);
  };
  var hasCr = has(doc, ${fCreator});
  var hasRwd = has(doc, ${fRwd});
  var hasRw = has(doc, ${fRw});
  var hasR = has(doc, ${fR});
  var ctr = (hasCr ? 1 : 0) + (hasRwd ? 1 : 0) + (hasRw ? 1 : 0) + (hasR ? 1 : 0);

  if (hasCr && typeof cr == S && cr) {
    tmp = cr;
    if (!ru.test(tmp)) tmp = "u-" + tmp;
    r._r[tmp] = r._w[tmp] = r._d[tmp] = 1;
  }

  if (hasRwd && rwd != null && typeof rwd == O && typeof rwd.slice == F) {
    for (i = 0; i < rwd.length; i++) {
      tmp = rwd[i];
      if (typeof tmp == S && tmp) {
        if (!rr.test(tmp) && !ru.test(tmp)) tmp = "u-" + tmp;
        r._r[tmp] = r._w[tmp] = r._d[tmp] = 1;
      }
    }
  }

  if (hasRw && rw != null && typeof rw == O && typeof rw.slice == F) {
    for (i = 0; i < rw.length; i++) {
      tmp = rw[i];
      if (typeof tmp == S && tmp) {
        if (!rr.test(tmp) && !ru.test(tmp)) tmp = "u-" + tmp;
        r._r[tmp] = r._w[tmp] = 1;
      }
    }
  }

  if (hasR && rd != null && typeof rd == O && typeof rd.slice == F) {
    for (i = 0; i < rd.length; i++) {
      tmp = rd[i];
      if (typeof tmp == S && tmp) {
        if (rr.test(tmp) || ru.test(tmp)) r._r[tmp] = 1;
        else r._r["u-" + tmp] = 1;
      }
    }
  }

  if (!ctr) {
    tmp = "r-*";
    if (/^_design/.test(doc._id)) r._r[tmp] = 1;
    else r._r[tmp] = r._w[tmp] = r._d[tmp] = 1;
  }

  if (typeof doc[${fInherit}] == S) r.p = doc[${fInherit}];
  emit(doc._id, r);
}`;
}

/** Default Couch map function source (for `DEFAULT_ACL_FIELDS`). */
export const ACL_MAP_SOURCE = buildAclMapSource(DEFAULT_ACL_FIELDS);

/** Require-creator VDU forbidden message for the given configured field names. */
export function requireCreatorForbiddenMessage(fields: AclFieldNames = DEFAULT_ACL_FIELDS): string {
  return `Document must have an ${fields.creator}.`;
}

/** Default marker string present in require-creator VDU bodies (`DEFAULT_ACL_FIELDS`). */
export const REQUIRE_CREATOR_FORBIDDEN = requireCreatorForbiddenMessage(DEFAULT_ACL_FIELDS);

/**
 * Build Couch `validate_doc_update` source.
 *
 * When `requireCreator` is true, non-admin creates of non-`_design` docs must
 * include a non-empty creator field. Existing creator-less docs remain readable
 * as `r-*` via the map; this flag only blocks new unstamped creates.
 */
export function buildValidateDocUpdateSource(
  requireCreator = false,
  fields: AclFieldNames = DEFAULT_ACL_FIELDS,
): string {
  const fCreator = JSON.stringify(fields.creator);
  const fRwd = JSON.stringify(fields.rwd);
  const fRw = JSON.stringify(fields.rw);
  const fR = JSON.stringify(fields.r);
  const fInherit = JSON.stringify(fields.inherit);

  const requireCreatorCheck = requireCreator
    ? `
      if (!/^_design/.test(nd._id || "")) {
        if (typeof nd[${fCreator}] != S || !nd[${fCreator}])
          throw { forbidden: ${JSON.stringify(requireCreatorForbiddenMessage(fields))} };
      }
`
    : "";

  return `function (nd, od, userCtx, secObj) {
  var roles = userCtx.roles || [];
  var adm = !!(roles.indexOf("_admin") >= 0);
  var u = userCtx.name;
  var uu = "u-" + u;
  var O = "object";
  var F = "function";
  var S = "string";
  var rr = /^r-/;
  var isA = function (o) {
    return o != null && typeof o == O && typeof o.slice == F;
  };
  var has = function (o, k) {
    return Object.prototype.hasOwnProperty.call(o, k);
  };
  var validList = function (o) {
    if (!isA(o)) return false;
    for (var j = 0; j < o.length; j++) {
      if (typeof o[j] != S || !o[j]) return false;
    }
    return true;
  };
  var listSig = function (o, k) {
    if (!has(o, k)) return "missing";
    if (!isA(o[k])) return "invalid";
    return JSON.stringify(o[k].slice().sort());
  };
  var matchesList = function (list) {
    if (!isA(list)) return false;
    if (typeof u == S && u && (list.indexOf(u) >= 0 || list.indexOf(uu) >= 0)) return true;
    for (var j = 0; j < roles.length; j++) {
      if (typeof roles[j] == S) {
        var roleToken = rr.test(roles[j]) ? roles[j] : "r-" + roles[j];
        if (list.indexOf(roleToken) >= 0) return true;
      }
    }
    return false;
  };

  if (!adm) {
    if (!nd._deleted) {
      if (has(nd, ${fCreator}) && (typeof nd[${fCreator}] != S || !nd[${fCreator}]))
        throw { forbidden: ${JSON.stringify(`${fields.creator} must be a non-empty string.`)} };
      if (has(nd, ${fRwd}) && !validList(nd[${fRwd}]))
        throw { forbidden: ${JSON.stringify(`${fields.rwd} must be an array of non-empty strings.`)} };
      if (has(nd, ${fRw}) && !validList(nd[${fRw}]))
        throw { forbidden: ${JSON.stringify(`${fields.rw} must be an array of non-empty strings.`)} };
      if (has(nd, ${fR}) && !validList(nd[${fR}]))
        throw { forbidden: ${JSON.stringify(`${fields.r} must be an array of non-empty strings.`)} };
      if (has(nd, ${fInherit}) && typeof nd[${fInherit}] != S)
        throw { forbidden: ${JSON.stringify(`${fields.inherit} must be a string.`)} };
    }

    if (!od) {
${requireCreatorCheck}      if (has(nd, ${fCreator}) && (typeof u != S || !u || (nd[${fCreator}] !== u && nd[${fCreator}] !== uu)))
        throw { forbidden: "Can't create doc on behalf of other user." };
    } else {
      var odc = od[${fCreator}];
      var ndc = nd[${fCreator}];
      var notCreator = typeof odc != S || !odc || (odc !== u && odc !== uu);
      var canEditReaders = !notCreator || matchesList(od[${fRwd}]) || matchesList(od[${fRw}]);
      var odRwdSig = listSig(od, ${fRwd});
      var odRwSig = listSig(od, ${fRw});
      var odRSig = listSig(od, ${fR});
      var odInherit = typeof od[${fInherit}] == S ? od[${fInherit}] : "";
      var ndInherit = typeof nd[${fInherit}] == S ? nd[${fInherit}] : "";

      if (!nd._deleted) {
        if (has(od, ${fCreator}) != has(nd, ${fCreator}) || odc !== ndc)
          throw { forbidden: ${JSON.stringify(`${fields.creator} can not be changed.`)} };
        if (notCreator && odRwdSig != listSig(nd, ${fRwd}))
          throw { forbidden: ${JSON.stringify(`${fields.rwd} can not be changed.`)} };
        if (notCreator && odRwSig != listSig(nd, ${fRw}))
          throw { forbidden: ${JSON.stringify(`${fields.rw} can not be changed.`)} };
        if (!canEditReaders && odRSig != listSig(nd, ${fR}))
          throw { forbidden: ${JSON.stringify(`${fields.r} can not be changed.`)} };
        if (notCreator && odInherit != ndInherit)
          throw { forbidden: ${JSON.stringify(`${fields.inherit} can not be changed.`)} };
      }
    }
  }
}`;
}

/**
 * Default VDU source (`ACL_REQUIRE_CREATOR` off, `DEFAULT_ACL_FIELDS`).
 * Kept as a constant so unit tests can assert the default create semantics are unchanged.
 */
export const VALIDATE_DOC_UPDATE_SOURCE = buildValidateDocUpdateSource(false, DEFAULT_ACL_FIELDS);
