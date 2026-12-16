# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.1.0] - 2026-12-16

### Added

- Configurable document ACL field names via environment variables, defaulting to
  the `acl:*` set:
  - `ACL_FIELD_ID_CREATOR` (default `acl:creator`)
  - `ACL_FIELD_ID_RWD` (default `acl:rwd`)
  - `ACL_FIELD_ID_RW` (default `acl:rw`)
  - `ACL_FIELD_ID_R` (default `acl:r`)
  - `ACL_FIELD_ID_INHERIT` (default `acl:inherit`)
- Startup config validation rejecting empty/whitespace-padded names, control or
  line-separator characters, CouchDB `_`-prefixed names, reserved `_design/acl` /
  prototype keys, oversized names, and duplicates across the five fields.
- Parameterized `_design/acl` map (`buildAclMapSource`), VDU
  (`buildValidateDocUpdateSource` with field-aware error messages), self-hiding
  reader key, `aclRowFromDoc`, optimistic write cache updates, live/tombstone
  recovery, and automatic generated `_design/acl` migration when field names
  change (preserving `dbacl`, `restrict`, custom views, custom maps, and custom
  VDUs).

## [2.0.0] - 2026-12-16

### Changed (BREAKING)

- Replaced un-namespaced document ACL fields with the explicit `acl:*` namespace
  (no backwards-compatible aliases or legacy fallbacks):
  - `creator` → `acl:creator`
  - `owners` → `acl:rw`
  - `acl` → `acl:r` (including `_design/acl`'s self-hiding `"acl:r": []`)
  - `parent` → `acl:inherit`
- Added `acl:rwd` (`string[]`) grant array granting `_r` + `_w` + `_d` to matching
  user/role tokens. Holders may edit `acl:r`, but only `acl:creator` may modify
  `acl:rwd`, `acl:rw`, or `acl:inherit`.
- Bumped generated `_design/acl` versions to `3.0.0` (default) and `3.1.0`
  (`ACL_REQUIRE_CREATOR=true`) so `ensureAclDdoc` upgrades pre-v3 dev DB design
  docs automatically while preserving `dbacl`, `restrict`, and custom views.
- Updated `REQUIRE_CREATOR_FORBIDDEN` to `"Document must have an acl:creator."`.

## [1.7.0] - 2026-07-26

### Fixed

- Live `_changes` filtering no longer denies solely because an ACL row is missing
  from the in-memory cache (`missing-row-create-path`). Continuous / eventsource /
  normal / longpoll feeds warm cold ids via `ensureDocRows` / `cache.ensureDocs`,
  then authorize with `resolveDocAcl` (row + parent + `dbacl`). True denials and
  create-path / not-found semantics remain after a successful ensure; view/admin
  failures still fail closed. Same warm-before-filter applied to `_all_docs` /
  views / `_find` response filtering.

### Changed

- `filterChangesStream` now takes `AclCache` so stream filters can warm on miss.
- Added `canReadEnsured` for ensure-then-authorize on single-id read paths.

## [1.6.0] - 2026-07-25

### Added

- `COUCH_PRELOAD_DB_INCLUDE`: warm ACL caches at boot by matching exact names or
  `/regex/flags` against admin `GET /_all_dbs` (same pattern syntax as
  `ACL_DB_INCLUDE`). Union with `COUCH_PRELOAD_DBS` when both are set; system
  DBs are skipped from pattern matches; results still honour
  `ACL_DB_INCLUDE` / `ACL_DB_EXCLUDE`. Empty/unset keeps lazy ensure-on-first-request.

## [1.5.0] - 2026-07-25

### Added

- `ACL_REQUIRE_CREATOR` (default `false`): when `true`, the generated `_design/acl`
  `validate_doc_update` rejects non-admin, non-`_design` creates that omit a
  non-empty `creator`. Existing unstamped docs remain `r-*` on the ACL map; the
  flag only blocks new open holes. Flipping the flag bumps the ddoc version
  (`2.3.0` ↔ `2.4.0`) so ensure/migrate rewrites the VDU.
