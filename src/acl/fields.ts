/**
 * Configurable document ACL field names (`ACL_FIELD_ID_*`).
 *
 * Defaults match the v2 namespaced `acl:*` schema:
 * - `ACL_FIELD_ID_CREATOR` → `acl:creator`
 * - `ACL_FIELD_ID_RWD`     → `acl:rwd`
 * - `ACL_FIELD_ID_RW`      → `acl:rw`
 * - `ACL_FIELD_ID_R`       → `acl:r`
 * - `ACL_FIELD_ID_INHERIT` → `acl:inherit`
 *
 * Validation rejects CouchDB `_`-prefixed keys, `_design/acl` / design-doc
 * control keys, JS prototype keys, control characters, surrounding whitespace,
 * and duplicate names across the five fields.
 */

/** Document property names used for per-document ACL grants and inheritance. */
export type AclFieldNames = {
  creator: string;
  rwd: string;
  rw: string;
  r: string;
  inherit: string;
};

export type AclFieldKey = keyof AclFieldNames;

export const ACL_FIELD_KEYS: readonly AclFieldKey[] = ["creator", "rwd", "rw", "r", "inherit"];

/** Default namespaced document ACL field names. */
export const DEFAULT_ACL_FIELDS: Readonly<AclFieldNames> = Object.freeze({
  creator: "acl:creator",
  rwd: "acl:rwd",
  rw: "acl:rw",
  r: "acl:r",
  inherit: "acl:inherit",
});

/** Env variable name corresponding to each ACL field key. */
export const ACL_FIELD_ENV_VARS: Readonly<Record<AclFieldKey, string>> = Object.freeze({
  creator: "ACL_FIELD_ID_CREATOR",
  rwd: "ACL_FIELD_ID_RWD",
  rw: "ACL_FIELD_ID_RW",
  r: "ACL_FIELD_ID_R",
  inherit: "ACL_FIELD_ID_INHERIT",
});

/** Max length for a single configured ACL field name. */
export const MAX_ACL_FIELD_NAME_LENGTH = 128;

/**
 * Top-level keys reserved by `_design/acl`, CouchDB design documents, or
 * JavaScript `Object.prototype`. Allowing any of these would either overwrite
 * `_design/acl` control fields or cause `_design/acl`'s own metadata (such as
 * `type: "ddoc"` or `language: "javascript"`) to be indexed as ACL grants.
 */
export const RESERVED_ACL_FIELD_NAMES: ReadonlySet<string> = new Set([
  "language",
  "options",
  "type",
  "version",
  "stamp",
  "views",
  "validate_doc_update",
  "dbacl",
  "restrict",
  "aclFields",
  "filters",
  "updates",
  "shows",
  "lists",
  "rewrites",
  "indexes",
  "autoupdate",
  "constructor",
  "prototype",
  "toString",
  "valueOf",
  "hasOwnProperty",
]);

function hasDisallowedChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

/** Validate a single configured ACL field name; throws with `envVar` on failure. */
export function assertAclFieldName(value: string, envVar: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${envVar} must be a non-empty string`);
  }
  if (value !== value.trim()) {
    throw new Error(`${envVar} must not have leading or trailing whitespace`);
  }
  if (value.length > MAX_ACL_FIELD_NAME_LENGTH) {
    throw new Error(`${envVar} exceeds maximum length of ${MAX_ACL_FIELD_NAME_LENGTH} characters`);
  }
  if (hasDisallowedChar(value)) {
    throw new Error(`${envVar} must not contain control or line-separator characters`);
  }
  if (value.startsWith("_")) {
    throw new Error(`${envVar} ("${value}") must not start with "_" (reserved by CouchDB)`);
  }
  if (RESERVED_ACL_FIELD_NAMES.has(value)) {
    throw new Error(`${envVar} ("${value}") uses a reserved design-document or prototype key`);
  }
}

/** Validate all five configured ACL field names and verify pairwise uniqueness. */
export function assertAclFieldNames(fields: AclFieldNames): void {
  const seen = new Map<string, AclFieldKey>();
  for (const key of ACL_FIELD_KEYS) {
    const value = fields[key];
    const envVar = ACL_FIELD_ENV_VARS[key];
    assertAclFieldName(value, envVar);
    const prev = seen.get(value);
    if (prev !== undefined) {
      throw new Error(
        `${envVar} and ${ACL_FIELD_ENV_VARS[prev]} must be distinct (both set to "${value}")`,
      );
    }
    seen.set(value, key);
  }
}

/** Return true when two `AclFieldNames` configs are identical across all five fields. */
export function aclFieldsEqual(a: AclFieldNames, b: AclFieldNames): boolean {
  return (
    a.creator === b.creator &&
    a.rwd === b.rwd &&
    a.rw === b.rw &&
    a.r === b.r &&
    a.inherit === b.inherit
  );
}

/**
 * Safely parse `aclFields` metadata stored on a generated `_design/acl` doc.
 * Returns `undefined` if absent or malformed so callers can fall back cleanly.
 */
export function parseDdocAclFields(raw: unknown): AclFieldNames | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  const candidate: Record<string, unknown> = {};
  for (const key of ACL_FIELD_KEYS) {
    if (!Object.hasOwn(obj, key) || typeof obj[key] !== "string") return undefined;
    candidate[key] = obj[key];
  }
  const fields = candidate as AclFieldNames;
  try {
    assertAclFieldNames(fields);
  } catch {
    return undefined;
  }
  return fields;
}

/**
 * Extract only the five configured ACL own-properties from an arbitrary JSON doc.
 * Preserves key presence (e.g. `[]` vs absent) while ignoring unrelated fields.
 */
export function pickAclFields(
  doc: Record<string, unknown>,
  fields: AclFieldNames = DEFAULT_ACL_FIELDS,
): Record<string, unknown> {
  const picked: Record<string, unknown> = {};
  for (const key of ACL_FIELD_KEYS) {
    const fieldName = fields[key];
    if (Object.hasOwn(doc, fieldName)) {
      picked[fieldName] = doc[fieldName];
    }
  }
  return picked;
}
