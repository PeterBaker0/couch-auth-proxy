# Application developer guide

How to model access with **couch-auth-proxy**: what Couch constructs mean at the ACL boundary, and how client apps should create, share, and sync documents through it.

For install, ops, and endpoint coverage, see [README.md](./README.md).

---

## How it works, in a nutshell

couch-auth-proxy sits in front of CouchDB and answers one question per request: **given who this caller is, may they read / write / delete this document (or see this row)?**

Identity comes from Couch (cookie, Basic, or **JWT Bearer**). The proxy does not invent its own user store—it asks Couch `GET /_session`, then turns that session into ACL **tokens**. Document grants (`acl:creator`, `acl:rwd`, `acl:rw`, `acl:r`) and bucket rules (`dbacl`, `restrict`) match those tokens.

### The JWT → roles → ACL chain

If a document has `"acl:r": ["r-teamAMember"]`, any authenticated caller whose session includes the Couch role `teamAMember` gets **read** access to that doc—**provided they already pass Couch DB membership** (`_security`).

Concrete flow:

1. **Client** sends `Authorization: Bearer <jwt>`.
2. **Couch** validates the JWT (`[jwt_keys]` / `[jwt_auth]`) and maps a claim (demo: `_couchdb.roles`) into `userCtx.roles`.
3. **Proxy** expands each role into match tokens: `teamAMember` **and** `r-teamAMember` (same for every role).
4. **DB gate** — Couch `_security` must still allow the user or role as a member (otherwise Couch rejects before/at the membership boundary).
5. **Doc ACL** — `"acl:r": ["r-teamAMember"]` grants **read** to anyone holding that token. Use `acl:rw` for read+write, `acl:rwd` for read+write+delete, and `acl:creator` for full r/w/d plus grant management.

Cookie/Basic sessions work the same way: whatever roles Couch puts on `userCtx` become the same tokens. JWT is just how those roles often arrive in modern apps.

```
JWT roles: ["teamAMember"]
        ↓  Couch /_session
userCtx.roles: ["teamAMember"]
        ↓  proxy token expansion
aclTokens: […, "teamAMember", "r-teamAMember", "r-*", …]
        ↓  match against doc
{ "acl:r": ["r-teamAMember"] }  →  read ✓
```

### Case study: team-shared notes

**Setup**

- App DB `notes` with `_security.members.roles: ["teamAMember", "teamBMember"]` (both teams may talk to the DB).
- Alice’s JWT: `{ "sub": "alice", "_couchdb.roles": ["teamAMember"], … }`.
- Bob’s JWT: `{ "sub": "bob", "_couchdb.roles": ["teamBMember"], … }`.

**Docs**

```json
{ "_id": "note-private", "acl:creator": "alice", "body": "only alice" }

{ "_id": "note-team-a", "acl:creator": "alice", "acl:r": ["r-teamAMember"], "body": "team A" }

{ "_id": "note-open", "body": "any authenticated member" }
```

**What happens**

| Caller                                     | `note-private`           | `note-team-a`     | `note-open`                    |
| ------------------------------------------ | ------------------------ | ----------------- | ------------------------------ |
| Alice (role `teamAMember`)                 | read/write/delete        | read/write/delete | full (no grant fields → `r-*`) |
| Bob (role `teamBMember`)                   | **404** (not visible)    | **404**           | full                           |
| Carol (valid JWT, role not in `_security`) | blocked at DB membership | same              | same                           |

Sharing with a role is therefore: put **`r-<roleName>`** on the doc (in `acl:r`, `acl:rw`, `acl:rwd`, or bucket `dbacl`), ensure that role is a DB member (or the user is named in membership), and mint JWTs whose roles claim includes `<roleName>`. Always use the `r-` prefix on **grants**—a bare `"teamAMember"` in `acl:r` / `acl:rw` / `acl:rwd` is treated as a **username** (`u-teamAMember`), not a role.

---

## Mental model

Treat the proxy as a **document-level ACL gate** in front of CouchDB.

```
App / PouchDB  →  couch-auth-proxy  →  CouchDB
                     │
                     ├─ auth (cookie / Basic / JWT → Couch /_session)
                     ├─ DB gate (membership + optional restrict)
                     └─ per-doc r/w/d (+ list/changes/find filters)
```

Two layers always apply:

| Layer                 | Where                      | What it controls                               |
| --------------------- | -------------------------- | ---------------------------------------------- |
| **Couch `_security`** | DB membership / admins     | Who may touch the DB at all                    |
| **Proxy ACL**         | Doc fields + `_design/acl` | Which docs a member may read, write, or delete |

**Rule of thumb:** open Couch membership wide enough for your app users/roles; enforce _sharing_ with document ACL. App users should only talk to the proxy—never to Couch directly.

Denied reads look like **missing** (`404`), not “forbidden,” so clients cannot probe foreign ids. Denied writes/deletes return **403**.

---

## Identity and ACL tokens

Auth is Couch-native (`POST /_session`, cookie, Basic, or Bearer JWT validated by Couch). Production path: the proxy forwards the credential, trusts Couch `/_session`, and expands `userCtx` into ACL tokens. It does **not** re-interpret JWT claims itself in the default mode.

| Token                      | Meaning                                                  |
| -------------------------- | -------------------------------------------------------- |
| `u-<name>` / bare `<name>` | That user (`sub` / session name)                         |
| `r-<role>`                 | That Couch role (from JWT roles claim or `_users` roles) |
| `r-*`                      | Any **authenticated** DB user (not anonymous)            |
| `_admin` role              | Server admin — full bypass                               |

**JWT roles → doc grants:** a claim role `teamAMember` becomes principal tokens `teamAMember` and `r-teamAMember`. Matching against `"acl:r": ["r-teamAMember"]` therefore grants read to every JWT that carries that role—again, only after DB membership allows the caller in.

Prefer writing grants as `u-alice` / `r-teamAMember`. Bare names on docs/restrict/dbacl are normalized to **`u-…`** (unless already `u-` / `r-` prefixed)—so role grants **must** be written with the `r-` prefix.

Anonymous callers do **not** get `r-*`. Docs that are “open to authenticated users” stay closed to the public.

---

## Couch constructs at the ACL boundary

### Databases

A normal application DB (e.g. `acldemo`) is ACL-enabled when it has `_design/acl` (auto-installed by default on first access; never into `_users` / `_replicator` / `_global_changes`).

Without a usable ACL map, the DB is **`noacl`**: the proxy only applies `restrict` (if any) and otherwise passes through to Couch `_security`.

**Warming at boot:** by default ACL ensure is lazy (first ACL-scoped request). Set `COUCH_PRELOAD_DBS` for an explicit name list, and/or `COUCH_PRELOAD_DB_INCLUDE` (exact names or `/regex/flags`, same syntax as `ACL_DB_INCLUDE`) to select DBs from Couch’s `/_all_dbs` at startup. When both are set, the preload set is their **union**. System DBs are never picked by the include patterns; `ACL_DB_INCLUDE` / `ACL_DB_EXCLUDE` still apply so preload cannot install ACL outside the intended scope. Useful for fleets of `data-*` project DBs without enumerating each name in compose/CDK.

**`/_all_dbs`** is filtered: DBs with `restrict.*` only appear for principals who match that list. Operators may also set process-wide `ACL_DB_INCLUDE` / `ACL_DB_EXCLUDE` (and `ACL_ROUTE_*`) env lists to further hide databases or API surfaces for non-admins — see the README “Env access policy” section.

### Couch `_security` vs proxy ACL

Couch still needs members (or roles) on the DB. Example for a shared app DB:

```json
{
  "admins": { "names": [], "roles": ["_admin"] },
  "members": { "names": ["alice", "bob"], "roles": ["readers", "writers"] }
}
```

Membership answers “may this user talk to this DB?” Document fields answer “may they see _this_ row?”

### Normal documents

Application data. ACL is derived from optional `acl:*` fields on the doc itself (see next section). Attachments inherit the document’s ACL.

### Permission fields (on normal docs)

These are ordinary flat JSON fields—not a separate doc type. The `_design/acl` map view indexes them into compact r/w/d grants.

| Field         | Type       | Capability                                                                                                                                                                  |
| ------------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `acl:creator` | `string`   | Full **r / w / d**. Set at create time to the current user (`"alice"` or `"u-alice"`). Immutable for non-admins. Sole authority to edit `acl:rwd`, `acl:rw`, `acl:inherit`. |
| `acl:rwd`     | `string[]` | **r / w / d** (`u-*`, `r-*`). May edit `acl:r`, but cannot change `acl:creator`, `acl:rwd`, `acl:rw`, or `acl:inherit`.                                                     |
| `acl:rw`      | `string[]` | **r / w** (not delete). May edit `acl:r`, but cannot change `acl:creator`, `acl:rwd`, `acl:rw`, or `acl:inherit`.                                                           |
| `acl:r`       | `string[]` | **read** only.                                                                                                                                                              |
| `acl:inherit` | `string`   | Parent doc id whose ACL is **unioned** (most permissive wins). One level of inheritance is used.                                                                            |

#### Customizing ACL field names (`ACL_FIELD_ID_*`)

All five document ACL field names can be overridden via environment variables (defaults shown):

- `ACL_FIELD_ID_CREATOR` (`acl:creator`)
- `ACL_FIELD_ID_RWD` (`acl:rwd`)
- `ACL_FIELD_ID_RW` (`acl:rw`)
- `ACL_FIELD_ID_R` (`acl:r`)
- `ACL_FIELD_ID_INHERIT` (`acl:inherit`)

All authentication, grant resolution, VDU checks, and VDU error messages work identically using the configured names (and default `acl:*` keys are ignored once overridden). Names must be non-empty, distinct, not start with `_`, and not collide with reserved `_design/acl` / prototype keys. When changed, generated `_design/acl` documents are updated automatically on ensure while preserving `dbacl`, `restrict`, and custom views.

**Defaults when none of `acl:creator` / `acl:rwd` / `acl:rw` / `acl:r` are present:** open **r/w/d** to `r-*` (any authenticated member).

**Important:** `"acl:r": []` (or `"acl:rw": []` / `"acl:rwd": []`) _is_ an explicit grant source. That means **no one** gets access via the `r-*` fallback—useful for hiding design docs. Omitting `acl:r` is not the same as `"acl:r": []`.

ACL fields are type-checked: `acl:creator` must be a non-empty string, `acl:rwd` / `acl:rw` / `acl:r` must be arrays of non-empty strings, and `acl:inherit` must be a string. Malformed present fields are rejected and index fail-closed. Non-admins cannot add an `acl:creator` or an empty grant field to an existing open document.

#### Opt-in: require `acl:creator` on create (`ACL_REQUIRE_CREATOR`)

Set `ACL_REQUIRE_CREATOR=true` when clients must not create unstamped docs (docs that become world-open to every DB member via `r-*`). The proxy bakes this into Couch `_design/acl` `validate_doc_update` on ensure/install:

- Non-admin creates of non-`_design/*` docs without a non-empty `acl:creator` are **forbidden** (`"Document must have an acl:creator."`).
- `_admin` and `_design/*` are exempt.
- Already-written unstamped docs stay `r-*` on the map; the flag only blocks **new** holes.
- Default is `false` (open-create semantics). Flipping the flag bumps the ddoc version (`3.0.0` ↔ `3.1.0`) so the next ensure rewrites the VDU.

### Design documents

| Doc                   | Role                                                                                                                                                                                                       |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`_design/acl`**     | Control plane: ACL view, `validate_doc_update`, optional `dbacl` / `restrict`. Uses `"acl:r": []` so non-admins cannot read the body.                                                                      |
| **Other `_design/*`** | App views, filters, etc. With no grant fields → **read-only** for `r-*`. Non-admins cannot write/delete design docs through the proxy. Use `"acl:r": []` (or explicit grants) if a ddoc must stay private. |

Unsupported / unsafe for non-admins: `_list`, `_show` / `_update` without a doc id, view `reduce`/`group` → **501**. Targeted `_update` handlers require r/w/d because their output can update or delete the document. Prefer filtered views or Mango `_find`.

### Local docs (`_local/…`)

Used for PouchDB sync checkpoints. After the DB gate, members can read/write `_local` docs (Couch checkpoint semantics). Do not put secrets you would not share among DB members there.

### System databases

`_users`, `_replicator`, `_global_changes` are never auto-mutated with `_design/acl`. Provision carefully; without a ddoc they pass through to Couch `_security` only.

---

## Capability cheat sheet

For a non-admin principal matching the listed grant:

| Standing                         | Read                         | Write / update | Delete | Change `acl:r` | Change `acl:rwd` / `acl:rw` / `acl:inherit` | Change `acl:creator` |
| -------------------------------- | ---------------------------- | -------------- | ------ | -------------- | ------------------------------------------- | -------------------- |
| `acl:creator`                    | ✓                            | ✓              | ✓      | ✓              | ✓                                           | ✗ (immutable)        |
| `acl:rwd`                        | ✓                            | ✓              | ✓      | ✓              | ✗                                           | ✗                    |
| `acl:rw`                         | ✓                            | ✓              | ✗      | ✓              | ✗                                           | ✗                    |
| `acl:r` (reader)                 | ✓                            | ✗              | ✗      | ✗              | ✗                                           | ✗                    |
| `r-*` open doc (no grant fields) | ✓                            | ✓              | ✓      | ✗              | ✗                                           | ✗                    |
| via `acl:inherit` only           | union of parent’s grants     | same           | same   | —              | —                                           | —                    |
| via `dbacl` overlay              | extra flags on **every** doc | same           | same   | —              | —                                           | —                    |

Server admins always pass. Couch `validate_doc_update` on `_design/acl` also blocks forging `acl:creator` on create and illegal `acl:*` edits. With `ACL_REQUIRE_CREATOR=true`, it additionally rejects creates that omit `acl:creator`. Delete authorization remains in the proxy because Couch's validation function cannot load a parent ACL or the ddoc's `dbacl` overlay.

---

## Bucket controls on `_design/acl`

Besides the map + VDU, the ddoc may carry:

### `dbacl` — overlay on every document

```json
{
  "dbacl": {
    "_r": ["r-writers"],
    "_w": [],
    "_d": []
  }
}
```

Matching tokens gain that flag on **all** docs in the DB (OR’d with per-doc grants). Useful for “staff can read everything” without tagging each doc.

### `restrict` — DB visibility and path/method ACL

```json
{
  "restrict": {
    "*": ["u-alice", "r-writers"],
    "get": {
      "*attachments=true": ["u-alice"]
    }
  }
}
```

- **`restrict.*`** — who may see/use the DB. Non-matches get **404** and the DB is omitted from `/_all_dbs`.
- **`restrict.get|post|put|delete|head`** — map of path+query fragments (after `/{db}`) → allowed tokens. Wildcards: `*` = any chars, `+` = any chars except `/`. If a URL matches one or more rules, the caller needs a token from the **union** of those rules; if nothing matches, the method is allowed.

Use restrict for coarse API fencing (e.g. hide a private DB, block attachment bulk-download queries). Prefer document ACL for sharing individual records.

---

## How the library interacts with Couch

1. **Ensures** `_design/acl` on app DBs (unless disabled / system DB).
2. **Indexes** every doc through `views.acl` into an in-memory cache (kept hot via `_changes`).
3. **Resolves** principal → tokens → r/w/d (doc + `acl:inherit` parent + `dbacl`).
4. **Filters** list-like APIs (`_all_docs`, views, `_changes`, `_find`, `_bulk_get`, …) so denied rows never leak.
5. Relies on Couch **`validate_doc_update`** so `acl:creator` / `acl:rwd` / `acl:rw` / `acl:r` / `acl:inherit` rules hold at write time.

If the ACL cache or follower is unhealthy, the proxy **fails closed** (`503`) rather than serving stale grants.

---

## Instrumenting an application

### 1. Point clients at the proxy

Use the proxy base URL for session, CRUD, views, Mango, and PouchDB sync. Keep admin/direct Couch off the public network.

### 2. Provision users and DB membership

Create Couch users with roles that match your product groups (`readers`, `editors`, …). Put those names/roles in `_security.members`. Document grants then use `r-<role>` / `u-<user>`.

### 3. Stamp every created doc

On create (PUT/POST/`_bulk_docs`/Pouch `put`):

```json
{
  "_id": "note-123",
  "acl:creator": "alice",
  "title": "…",
  "body": "…"
}
```

- Always set `acl:creator` to the **authenticated** user (VDU rejects spoofing).
- Private by default: `acl:creator` alone → only that user (until you add `acl:r` / `acl:rw` / `acl:rwd`).
- Shared read: `"acl:r": ["u-bob", "r-readers"]`.
- Shared edit (no delete): `"acl:rw": ["u-bob"]`.
- Shared edit + delete: `"acl:rwd": ["r-moderators"]` (holders may also edit `acl:r`, but cannot change `acl:creator`, `acl:rwd`, `acl:rw`, or `acl:inherit`).
- Hierarchy: child docs with `"acl:inherit": "folder-1"` inherit the folder’s grants (union).

Omit `acl:creator` / `acl:rwd` / `acl:rw` / `acl:r` only when you intentionally want **any authenticated member** to fully control the doc. If your app relies on per-document ownership, set `ACL_REQUIRE_CREATOR=true` so unstamped creates are rejected at the Couch VDU.

### 4. Share by updating grants, not by copying data

Creators (and `acl:rwd` / `acl:rw` holders, for `acl:r`) update the same document:

```json
{ "acl:creator": "alice", "acl:r": ["u-bob", "r-readers"], "body": "…" }
```

Revocation is the same write with a narrower list. New proxy reads and filtered changes stop exposing the document immediately after the ACL update. Bytes already copied into an offline/local database cannot be remotely erased; applications must treat client replicas as disclosed data and apply their own local cleanup policy.

### 5. Design your views for filtered clients

Non-admins never see denied docs in view/`_all_docs`/`_changes` results. Design indexes around keys you query (`key` / `keys`), not around assuming `limit=N` returns N visible rows—after ACL filtering, pages may under-deliver. `_all_docs` may preserve `not_found` slots for caller-supplied document ids; custom views drop denied matches because a view key is not a document id. Linked-view rows require access to both the source and the embedded document.

Avoid `reduce`/`group` for end-user traffic through the proxy.

### 6. PouchDB / offline sync

Sync against the proxy with the user’s session/JWT. The filtered `_changes` feed is the security boundary: the local DB only receives readable docs (and tombstones the user could previously read). Checkpoints use `_local` on the remote.

Do not assume a full replica; treat the device as a **partial, ACL-shaped** subset.

### 7. Hide control-plane design docs

Leave `_design/acl` with `"acl:r": []`. For app ddocs that must not be downloadable by clients, set `"acl:r": []` (or explicit admin-only style grants) instead of relying on the default `r-*` read.

### 8. Optional bucket policy

Admins edit `_design/acl` to set `dbacl` / `restrict` when you need DB-wide read overlays or to hide a DB from some members entirely. Prefer doc fields for day-to-day sharing.

---

## Worked patterns

**Personal note (private)**  
`{ "acl:creator": "alice", … }` — only alice.

**Share read-only with a user**  
`{ "acl:creator": "alice", "acl:r": ["u-bob"], … }`

**Share edit (no delete) with a role**  
`{ "acl:creator": "alice", "acl:rw": ["r-editors"], … }` — role members may update and edit `acl:r`; only alice deletes.

**Share full r/w/d with a role**  
`{ "acl:creator": "alice", "acl:rwd": ["r-moderators"], … }` — role members may read, update, delete, and edit `acl:r`; only alice may change `acl:rwd`, `acl:rw`, or `acl:inherit`.

**Folder + children**  
Folder: `{ "_id": "folder-1", "acl:creator": "alice", "acl:r": ["u-bob"] }`  
Child: `{ "acl:creator": "carol", "acl:inherit": "folder-1", … }` — bob can read the child via parent union even if the child has no `acl:r`.

**Team-readable corpus**  
Either tag docs `"acl:r": ["r-readers"]`, or set `dbacl._r: ["r-readers"]` once on `_design/acl`.

**Invite-only database**  
`restrict: { "*": ["u-alice", "u-bob"] }` plus normal doc ACL inside.

---

## Client expectations checklist

- Authenticate through Couch session/JWT; send the same credentials to the proxy.
- On create, set `acl:creator` to the current user; never trust client-supplied `acl:creator` for others.
- Use `acl:r` for readers, `acl:rw` for editors (no delete), `acl:rwd` for full collaborators (including delete), `acl:creator` for grant authority, and `acl:inherit` for 1-level parent inheritance.
- Treat `404` on GET as “not visible or missing”; do not retry as a different privilege probe.
- Prefer keyed queries; tolerate shorter pages after ACL filtering. Custom-view keys never reveal denied row ids.
- Sync clients: expect partial datasets and filtered live changes.
- Keep end-user traffic on mapped, filterable APIs (docs, views with `reduce=false`, `_find`, `_changes`)—not admin or unmapped endpoints (default-deny **404**).

---

## Quick reference: grant sources → flags

From the ACL map (same rules the proxy resolves):

1. **`acl:creator`** → `_r` + `_w` + `_d` for that user token
2. **`acl:rwd[]`** → `_r` + `_w` + `_d` for each token
3. **`acl:rw[]`** → `_r` + `_w` for each token
4. **`acl:r[]`** → `_r` only for each token
5. **None of the above** → `r-*` gets `_r/_w/_d` (design docs: `_r` only)
6. **`acl:inherit`** → OR parent’s flags into the child
7. **`dbacl`** → OR bucket flags onto every doc

That is the entire per-document access model your application should design around.
