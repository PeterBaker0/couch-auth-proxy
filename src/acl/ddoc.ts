/**
 * Default `_design/acl` body for couch-auth-proxy.
 *
 * Uploaded (or migrated) into application databases. Contains:
 * - `views.acl` map — emits compact ACL rows keyed by doc id
 * - `validate_doc_update` — enforces `acl:creator` / `acl:rwd` / `acl:rw` / `acl:r` / `acl:inherit` rules
 *
 * IMPORTANT (CouchDB 3.x):
 * - `options.local_seq` still exists, but `_local_seq` is shard-local.
 * - Do NOT compare `_local_seq` to global `_changes` seq strings.
 * - Freshness uses document `_rev`; the cache treats change notifications
 *   as authoritative invalidation keyed by doc id.
 *
 * Map / VDU sources are kept as strings so they upload to CouchDB unchanged.
 */

/** Ddoc version when `ACL_REQUIRE_CREATOR` is off (v2 namespaced `acl:*` schema). */
export const ACL_DDOC_VERSION_DEFAULT = "3.0.0";
/**
 * Ddoc version when `ACL_REQUIRE_CREATOR` is on. Bumped so ensure/migrate
 * rewrites the VDU when the flag flips.
 */
export const ACL_DDOC_VERSION_REQUIRE_CREATOR = "3.1.0";

export type BuildAclDesignDocOptions = {
  /** When true, VDU rejects non-admin creates that omit `acl:creator`. */
  requireCreator?: boolean;
  /** Override generated `version` (tests / migrations). */
  version?: string;
};

/** Build a fresh `_design/acl` document (no `_rev`; caller supplies on update). */
export function buildAclDesignDoc(options: BuildAclDesignDocOptions = {}) {
  const requireCreator = options.requireCreator === true;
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
    "acl:r": [] as string[],
    views: {
      acl: {
        map: ACL_MAP_SOURCE,
      },
    },
    validate_doc_update: buildValidateDocUpdateSource(requireCreator),
  };
}

/**
 * Couch map function source: emit `{ s, p, _r, _w, _d }` per document.
 * Stamp `s` is `doc._rev`. Must stay in sync with `aclRowFromDoc` semantics.
 */
export const ACL_MAP_SOURCE = `function (doc) {
  var r = { s: doc._rev || "", p: "", _r: {}, _w: {}, _d: {} };
  var tmp = "", i;
  var cr = doc["acl:creator"], rwd = doc["acl:rwd"], rw = doc["acl:rw"], rd = doc["acl:r"];
  var S = "string", O = "object", F = "function";
  var rr = /^r-/, ru = /^u-/;
  var has = function (o, k) {
    return Object.prototype.hasOwnProperty.call(o, k);
  };
  var hasCr = has(doc, "acl:creator");
  var hasRwd = has(doc, "acl:rwd");
  var hasRw = has(doc, "acl:rw");
  var hasR = has(doc, "acl:r");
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

  if (typeof doc["acl:inherit"] == S) r.p = doc["acl:inherit"];
  emit(doc._id, r);
}`;

/** Marker string present only in require-creator VDU bodies (migration sniff). */
export const REQUIRE_CREATOR_FORBIDDEN = "Document must have an acl:creator.";

/**
 * Build Couch `validate_doc_update` source.
 *
 * When `requireCreator` is true, non-admin creates of non-`_design` docs must
 * include a non-empty `acl:creator`. Existing creator-less docs remain readable as
 * `r-*` via the map; this flag only blocks new unstamped creates.
 */
export function buildValidateDocUpdateSource(requireCreator = false): string {
  const requireCreatorCheck = requireCreator
    ? `
      if (!/^_design/.test(nd._id || "")) {
        if (typeof nd["acl:creator"] != S || !nd["acl:creator"])
          throw { forbidden: "${REQUIRE_CREATOR_FORBIDDEN}" };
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
      if (has(nd, "acl:creator") && (typeof nd["acl:creator"] != S || !nd["acl:creator"]))
        throw { forbidden: "acl:creator must be a non-empty string." };
      if (has(nd, "acl:rwd") && !validList(nd["acl:rwd"]))
        throw { forbidden: "acl:rwd must be an array of non-empty strings." };
      if (has(nd, "acl:rw") && !validList(nd["acl:rw"]))
        throw { forbidden: "acl:rw must be an array of non-empty strings." };
      if (has(nd, "acl:r") && !validList(nd["acl:r"]))
        throw { forbidden: "acl:r must be an array of non-empty strings." };
      if (has(nd, "acl:inherit") && typeof nd["acl:inherit"] != S)
        throw { forbidden: "acl:inherit must be a string." };
    }

    if (!od) {
${requireCreatorCheck}      if (has(nd, "acl:creator") && (typeof u != S || !u || (nd["acl:creator"] !== u && nd["acl:creator"] !== uu)))
        throw { forbidden: "Can't create doc on behalf of other user." };
    } else {
      var odc = od["acl:creator"];
      var ndc = nd["acl:creator"];
      var notCreator = typeof odc != S || !odc || (odc !== u && odc !== uu);
      var canEditReaders = !notCreator || matchesList(od["acl:rwd"]) || matchesList(od["acl:rw"]);
      var odRwdSig = listSig(od, "acl:rwd");
      var odRwSig = listSig(od, "acl:rw");
      var odRSig = listSig(od, "acl:r");
      var odInherit = typeof od["acl:inherit"] == S ? od["acl:inherit"] : "";
      var ndInherit = typeof nd["acl:inherit"] == S ? nd["acl:inherit"] : "";

      if (!nd._deleted) {
        if (has(od, "acl:creator") != has(nd, "acl:creator") || odc !== ndc)
          throw { forbidden: "acl:creator can not be changed." };
        if (notCreator && odRwdSig != listSig(nd, "acl:rwd"))
          throw { forbidden: "acl:rwd can not be changed." };
        if (notCreator && odRwSig != listSig(nd, "acl:rw"))
          throw { forbidden: "acl:rw can not be changed." };
        if (!canEditReaders && odRSig != listSig(nd, "acl:r"))
          throw { forbidden: "acl:r can not be changed." };
        if (notCreator && odInherit != ndInherit)
          throw { forbidden: "acl:inherit can not be changed." };
      }
    }
  }
}`;
}

/**
 * Default VDU source (`ACL_REQUIRE_CREATOR` off). Kept as a constant so unit
 * tests can assert the default create semantics are unchanged.
 */
export const VALIDATE_DOC_UPDATE_SOURCE = buildValidateDocUpdateSource(false);
