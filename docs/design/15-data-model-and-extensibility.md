# 15 — Data model and extensibility

Status: draft for build, 2026-10-22. Owner prefix: **ARC** (schema IDs; ARC is owned by architecture.md, and this doc proposes new numbers for the lead to adopt). Crate: `fort-store`. Read with [`../architecture.md`](../architecture.md) §E and §I, [`../engineering-standards.md`](../engineering-standards.md) §2–§3, [`RESOLUTIONS.md`](RESOLUTIONS.md) (R4, R10, R12, R25, R26) and the storage sections of docs 01–14.

**This doc is authoritative for every table, column, constraint and index in `state.db` and `ledger.db`** (README, RESOLUTIONS "Data and evidence"). Where a component doc's storage section differs, this doc wins; every difference found is listed in §2.4.

---

## 1. Purpose and scope

### 1.1 What this doc does in v0

1. Fixes the schema rules every migration must follow: org scoping, additive-only change, versioned JSON specs, portable types, and the portable SQL subset with its Postgres mapping (§2.1).
2. Gives the complete DDL for the two M1 scaffolding migrations: `crates/fort-store/migrations/state/0001_initial.sql` (§2.2) and `crates/fort-store/migrations/ledger/0001_initial.sql` (§2.3).
3. Maps every table to the `fort-store` repository trait that owns it, and lists the unit-of-work methods that write more than one table in one transaction (§2.5).
4. Defines how gRPC plugins (architecture §I) get isolated storage (`ext_<plugin>_*` tables), how their migrations run, and what they may never touch (§2.6).
5. Gives the evolution playbook with worked examples (§3.3), retention and sizing (§6), and the CI checks that keep the rules true (§8).

### 1.2 What it does not do in v0

- No Postgres backend. v0 ships SQLite only. The schema, the lint and the type mapping keep Postgres a backend swap behind the same repository traits (§3.3 d).
- No multi-org. `org_id` is always `'default'`. Multi-org is a later feature that needs no table rewrite (§3.3 c).
- No plugin host. In v0 the `plugins` table exists and the plugin storage rules are fixed. The host, `HostService.Storage` and plugin migrations ship with the first plugin kind (signals, v0.x).
- No ledger entry formats. Entry kinds, payloads, hashing and checkpoints are owned by design/04; **design/04 §2.3 is the single entry-kind catalogue** with every kind's payload (R43 as corrected, R59). This doc only fixes how they are stored.

### 1.3 Room left for later

Limiter tables (v0.x), multi-org, Postgres, A2A (`agents.parent_id` and `approvals.caller_chain_json` are already reserved), integration delivery (`integration_outbox`), plugin tables, runtime-tunable settings (`settings`), and generic labels (`labels`).

---

## 2. Interfaces

### 2.1 Principles

#### 2.1.1 Rules (architecture §E, made exact)

| # | Rule | Enforced by |
|---|---|---|
| S1 | **Org scoping.** Every tenant-scoped table has `org_id TEXT NOT NULL DEFAULT 'default'`, and every unique key that names tenant data includes `org_id` or a column that implies it (a ULID parent). The only exceptions are install-scoped tables: `schema_meta`, `plugins`, `bundles` (content-addressed: identical bytes give an identical row, see §2.4 R-3), and the ledger.db tables other than `streams`. Plugin tables are tenant-scoped too. | ARC-012, `xtask check-schema` |
| S2 | **Additive only.** A new migration may create tables and indexes, add columns that are nullable or have a `DEFAULT`, insert seed rows, and run data backfills in `state.db`. It never drops, renames or rebuilds a table or column, except as the second step of the two-release process (§3.3 e), marked `-- arc:destructive <column> deprecated-in <version>`. It never changes rows of `entries` or `checkpoints`. | ARC-011, ARC-013, `xtask check-migrations` |
| S3 | **Versioned JSON specs.** A structured object that is read whole and not queried is stored as `<x>_json TEXT` plus `<x>_version INTEGER` (for example `spec_json` + `spec_version`). The JSON is serialized by `fort-core` with `serde(deny_unknown_fields)` for the version it declares, and validated in Rust on write and on read. A field gets a real column only when it is filtered on, joined on, unique, or used in a constraint. Canonical bytes that were hashed are stored as `<x>_jcs` and never re-serialized. | review + store conformance tests |
| S4 | **Portable types only.** ids are ULIDs as `TEXT` (26 chars, Crockford base32, uppercase). The only non-ULID ids are OpenShell's `sandbox_id`, and `runtime_ops.id`, which is a UUIDv4 because it is OpenShell's `request_id`. Timestamps are `INTEGER` Unix milliseconds UTC, with column names ending `_at` in state.db and `_ms` in ledger.db (design/04). Booleans are `INTEGER NOT NULL CHECK (c IN (0, 1))`. JSON is `TEXT`. SHA-256 values are `BLOB` of exactly 32 bytes, in both databases. Money and spend are integer micro-units. There are no floats. | `xtask check-sql-portable` |
| S5 | **No SQLite-only features in the schema** except the enumerated set in §2.1.4. Pragmas are runtime-only (§2.1.3). | ARC-016 |
| S6 | **CHECKs on enumerations only where the set is closed by meaning:** booleans, `desired IN ('present','absent')`, `decision IN ('approve','deny')`. Open sets (state, status, kind, scope, method, via) carry no CHECK. SQLite cannot alter a CHECK without a table rebuild, which S2 forbids. The Rust enum validates on write, and the store returns `StoreError::Corrupt` when it reads an unknown value. Implication-style CHECKs (`kind <> 'user' OR …`) are allowed because they stay true when the set grows. | review |
| S7 | **Identifiers** are lowercase snake_case and never a reserved word in SQLite or Postgres. That is why there is no `by`, `user`, `group`, `order` or `references`, and why the doc uses `stopped_by` and `decided_at`. No table name starts with `ext_`, `sqlite_` or `_`. | lint P006 |
| S8 | **Actor references.** Every `*_by` column is an `ActorRef TEXT` matching `^(principal:[0-7][0-9A-HJKMNP-TV-Z]{25}\|break-glass:(0\|[1-9][0-9]{0,9})\|system\|plugin:[a-z][a-z0-9]{1,23})$` (a canonical ULID; a uid ≤ 4294967295). It has no FK, because a break-glass caller (design/05 §2.7) is not a principal. A column that must be a principal (the decider, the challenger, the token owner) is named `principal_id` and carries an FK. | review |
| S9 | **Soft delete** for anything the ledger refers to: `projects`, `agents` and `tool_servers` are never deleted, only marked (`deleted_at`). That way a ledger stream always resolves (RTM-004). Unique names apply only to live rows (partial unique index `WHERE deleted_at IS NULL`). Re-adding a removed name creates a new id. | §2.2 indexes |
| S10 | **FK children are indexed.** Every FK column that a parent delete or a frequent join must scan has an index (SQLite scans child tables without one). Parent rows that are soft-deleted use `ON DELETE RESTRICT`. Pure child rows use `ON DELETE CASCADE`. | review |

Toolchain facts (M0: L-L6, spike/evidence/L-L6/): sqlx 0.9.0 → `libsqlite3-sys` 0.37.0 bundles SQLite **3.51.3**, so `STRICT`, `RETURNING`, `DROP COLUMN` and `PRAGMA optimize` are available. `query!` infers `i64` for S4 booleans (repositories use `as "x: bool"`, which works) and `Option<_>` for nullable columns, including partial-index tables, `RETURNING` and `LEFT JOIN`. Convention: use the `"x!"` non-null override only where the column cannot be NULL — on an actual NULL it silently decodes to `0` instead of failing.

#### 2.1.2 Naming conventions

| Thing | Convention |
|---|---|
| Table | plural snake_case (`approvals`). Join and cache tables are named `<a>_<b>` (`principal_groups`). |
| Index | `<table>_<purpose>`: `approvals_one_pending`, `grants_due`. |
| JSON column | `<name>_json` + `<name>_version`; exact canonical bytes as `<name>_jcs`. |
| Hash column | `<name>_hash` or `<name>_sha256`, `BLOB` 32 bytes. |
| Seal columns | `nonce`, `ciphertext`, `kek_id`, `alg`, `aad_context` (§2.2 `tool_secrets`). |

#### 2.1.3 Runtime-only pragmas (set by `fort-store` on every connection, never in a migration)

| Pragma | state.db | ledger.db | Why |
|---|---|---|---|
| `journal_mode` | `WAL` | `WAL` | readers never block the writer |
| `synchronous` | `FULL` | `FULL` | approvals, grants and stops are security state, and ledger durability is required (design/04 §3.2) |
| `foreign_keys` | `ON` | `ON` | FK enforcement is per connection in SQLite |
| `busy_timeout` | `5000` | `5000` | `StoreError::Busy` after 5 s |
| `wal_autocheckpoint` | `1000` | `1000` | design/04 |
| `auto_vacuum` | `INCREMENTAL` (set when the file is created, before `0001`) | `INCREMENTAL` | §3.2 |
| `trusted_schema` | `OFF` | `OFF` | defence against a tampered schema |
| `recursive_triggers` | `ON` | `ON` | `REPLACE` (and `INSERT OR REPLACE`) deletes the row it replaces, and SQLite fires DELETE triggers for that only with this pragma on; without it a `REPLACE` would rewrite a ledger entry or checkpoint past the append-only triggers (LED-002). Known window: while `purge_in_progress = '1'` (inside the single writer's purge transaction, design/04), a `REPLACE` on `entries` is a permitted delete plus an insert; closing it needs a forward migration (follow-up) |
| `temp_store` | `MEMORY` | `MEMORY` | |
| `cache_size` | `-16384` (16 MiB) | `-32768` (32 MiB) | |

Connection model: one write connection per database (a pool of size 1; the ledger writer task owns ledger.db's) plus a read pool of 8. A single writer means a deferred `BEGIN` never needs a lock upgrade against another writer.

#### 2.1.4 Portable subset and the Postgres mapping

The migrations are written once, in SQLite, inside a portable subset. `cargo xtask pg-translate` (v0.x; not built or tested in v0 — only the `check-sql-portable` lint runs in v0, R66) turns them into Postgres migrations mechanically using this table. The result is committed under `migrations/postgres/{state,ledger}/` and checked by CI (ARC-016).

| SQLite (as written) | Used for | Postgres |
|---|---|---|
| `TEXT` | ULIDs, names, open enums, JSON, JCS text | `TEXT` (the database is created with `LC_COLLATE = 'C'` so ordering and uniqueness are bytewise, as in SQLite `BINARY`) |
| `INTEGER` | ms timestamps, counters, `seq`, `generation`, versions | `BIGINT` |
| `INTEGER NOT NULL CHECK (c IN (0, 1))` | booleans | `BOOLEAN NOT NULL` (CHECK dropped; repositories bind `bool`) |
| `DEFAULT 0`/`DEFAULT 1` on a column with `CHECK (c IN (0, 1))`, and literal `0`/`1` inserted into such a column (seed rows) | booleans | `DEFAULT FALSE`/`DEFAULT TRUE`, literal `FALSE`/`TRUE` (Postgres has no assignment cast from integer to `BOOLEAN`) |
| `BLOB` | hashes, nonces, ciphertext, JCS bytes, tarballs | `BYTEA` |
| `length(x)` in a CHECK | byte length of BLOB, char length of TEXT | `length(x)` (same meaning for `bytea` and `text`; every length-checked text is ASCII) |
| partial index `… WHERE …` | | identical |
| `REFERENCES … ON DELETE RESTRICT \| CASCADE` | | identical |
| composite FK | `role_bindings` → `roles` | identical |
| table option `STRICT` | type enforcement in SQLite | removed (Postgres is strictly typed) |
| table option `WITHOUT ROWID` | `ocsf_seen` only | removed |
| `-- arc:dialect sqlite begin … end` block | ledger immutability triggers only | replaced by the hand-written `migrations/postgres/ledger/guards/<NNNN>.sql` (plpgsql trigger functions; the purge flag is `current_setting('fort.purge_in_progress', true)`) |
| JSON as `TEXT` | | `TEXT`, never `JSONB` (JSONB reorders keys and drops duplicates, which would break byte-exact JCS columns). JSONB indexes, if ever needed, are added as new columns. |

**Forbidden in migrations and in store SQL (lint `xtask check-sql-portable`, v0):** `AUTOINCREMENT`, `rowid`, `IFNULL`/`IIF`/`GLOB`, date functions (`datetime(`, `strftime(`, `julianday(`, `CURRENT_TIMESTAMP`), `json_*` functions, `INSERT OR …` / `REPLACE INTO`, `ATTACH`/`DETACH`, `PRAGMA`, `COLLATE NOCASE`, `LIKE` (its case behaviour differs; use exact match or `>=`/`<` ranges), `IS [NOT] <non-NULL literal>`, column-level `ON CONFLICT` clauses, `CREATE TRIGGER`/`VIEW`/`VIRTUAL TABLE` outside a dialect block, type names other than `TEXT`/`INTEGER`/`BLOB`, double-quoted string literals, backtick identifiers, and the reserved words of S7 as identifiers. Allowed and portable: `INSERT … ON CONFLICT (…) DO UPDATE/NOTHING`, `RETURNING`, `COALESCE`, partial indexes, `CHECK`, and composite keys. The SQLite maintenance statements of §3.1–§3.2 (`PRAGMA integrity_check`, `optimize`, `incremental_vacuum`, `wal_checkpoint`, `VACUUM INTO`) are backend operations, not schema or repository SQL: the lint accepts `PRAGMA` and `VACUUM` only in `fort-store::sqlite::{pool, migrate, backup, maintenance}` and `fort-store::maintenance`, never in a migration. Those modules run them with `query!` where sqlx can describe the statement, and otherwise (`PRAGMA optimize`, `wal_checkpoint(TRUNCATE)`, which return no typed column) with plain sqlx calls under `#[allow(clippy::disallowed_methods)]`; their literals are linted all the same (R109).

### 2.2 `state.db` — `crates/fort-store/migrations/state/0001_initial.sql`

```sql
-- Fort state.db, schema version 1.
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Pragmas are runtime settings (design/15 §2.1.3), never set here.
-- Timestamps: INTEGER Unix ms UTC. ids: ULID TEXT. Hashes: BLOB(32). Booleans: INTEGER 0/1.

-- ═════════════════════════════════════════ meta and extensibility ═════════════════════════════════════════

-- Install-scoped facts. Keys: install_id (ULID), created_at, created_by_version, last_opened_by_version.
CREATE TABLE schema_meta (
  key    TEXT NOT NULL PRIMARY KEY,
  value  TEXT NOT NULL
) STRICT;

-- Typed key/value settings, changeable at runtime (v0 ships no keys; first users are v0.x).
-- Keys: core.<component>.<name> | ext.<plugin>.<name>.
CREATE TABLE settings (
  org_id      TEXT    NOT NULL DEFAULT 'default',
  key         TEXT    NOT NULL CHECK (length(key) BETWEEN 3 AND 128),
  value_type  TEXT    NOT NULL,                  -- string | int | bool | json | duration_ms (open set)
  value_text  TEXT,                              -- string, json
  value_int   INTEGER,                           -- int, bool (0/1), duration_ms
  updated_at  INTEGER NOT NULL,
  updated_by  TEXT    NOT NULL,                  -- ActorRef
  PRIMARY KEY (org_id, key),
  CHECK ((value_text IS NULL) <> (value_int IS NULL)),
  CHECK (value_type <> 'bool' OR (value_int IS NOT NULL AND value_int IN (0, 1)))
) STRICT;

-- Registered out-of-process plugins (architecture §I). Install-scoped. Mirrors config + last Describe.
CREATE TABLE plugins (
  name              TEXT    NOT NULL PRIMARY KEY CHECK (length(name) BETWEEN 2 AND 24),  -- ^[a-z][a-z0-9]{1,23}$
  kind              TEXT    NOT NULL,            -- signal | limiter | notifier | step_up | tool_server_type
  version           TEXT    NOT NULL,            -- plugin semver
  protocol_version  TEXT    NOT NULL,            -- fort.plugin.v1 minor, e.g. "1.0"
  endpoint          TEXT    NOT NULL,            -- unix:/run/fort/plugins/<name>.sock | container:<name>
  manifest_json     TEXT    NOT NULL,            -- last Describe response, JCS
  manifest_version  INTEGER NOT NULL,
  manifest_sha256   BLOB    NOT NULL CHECK (length(manifest_sha256) = 32),
  storage_sha256    BLOB    CHECK (storage_sha256 IS NULL OR length(storage_sha256) = 32),  -- pinned storage package (§2.6)
  enabled           INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  status            TEXT    NOT NULL,            -- registered | ready | unavailable | disabled | incompatible
  status_reason     TEXT    NOT NULL DEFAULT '', -- reason code, never free text from the plugin
  registered_at     INTEGER NOT NULL,
  registered_by     TEXT    NOT NULL,            -- ActorRef
  updated_at        INTEGER NOT NULL,
  last_seen_at      INTEGER
) STRICT;

-- Generic labels on any entity (from bundle `labels:` maps, API, or plugins).
CREATE TABLE labels (
  org_id       TEXT    NOT NULL DEFAULT 'default',
  entity_kind  TEXT    NOT NULL,                 -- project | agent | tool_server | provider | principal | plugin (open)
  entity_id    TEXT    NOT NULL,
  key          TEXT    NOT NULL CHECK (length(key) BETWEEN 1 AND 63),     -- ^[a-z0-9][a-z0-9._/-]{0,62}$ (design/01)
  value        TEXT    NOT NULL CHECK (length(value) <= 256),
  source       TEXT    NOT NULL,                 -- bundle | api | plugin:<name>
  updated_at   INTEGER NOT NULL,
  PRIMARY KEY (org_id, entity_kind, entity_id, key)
) STRICT;
CREATE INDEX labels_selector ON labels (org_id, entity_kind, key, value);   -- "agents with label k=v"

-- Outbox for future outbound integrations (webhooks, SIEM push). Distinct from ledger_outbox. No v0 producer.
CREATE TABLE integration_outbox (
  id               TEXT    NOT NULL PRIMARY KEY,  -- ULID
  org_id           TEXT    NOT NULL DEFAULT 'default',
  sink             TEXT    NOT NULL,              -- integration name, e.g. webhook:<name>
  topic            TEXT    NOT NULL,              -- e.g. approval.opened
  payload_version  INTEGER NOT NULL,
  payload_json     TEXT    NOT NULL,
  dedupe_key       TEXT,
  state            TEXT    NOT NULL,              -- pending | delivered | dead
  attempts         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at  INTEGER NOT NULL,
  last_error       TEXT    NOT NULL DEFAULT '',   -- reason code only
  created_at       INTEGER NOT NULL,
  delivered_at     INTEGER
) STRICT;
CREATE INDEX integration_outbox_due ON integration_outbox (next_attempt_at) WHERE state = 'pending';  -- delivery loop
CREATE UNIQUE INDEX integration_outbox_dedupe ON integration_outbox (org_id, sink, dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX integration_outbox_done ON integration_outbox (delivered_at) WHERE state = 'delivered';  -- retention purge

-- Ledger facts that must commit atomically with a state.db change (R4, LED-017).
-- Drained in id order by the ledger writer; entry source_ref = 'outbox:' || id; row deleted after ledger.db commit.
CREATE TABLE ledger_outbox (
  id               TEXT    NOT NULL PRIMARY KEY,  -- ULID from the store's monotonic generator (§3.1)
  org_id           TEXT    NOT NULL DEFAULT 'default',
  stream_id        TEXT    NOT NULL,              -- system | agent:<ulid> | tools:<ulid>
  kind             TEXT    NOT NULL,              -- ledger entry kind (design/04 §2.3)
  payload_version  INTEGER NOT NULL,
  record_json      TEXT    NOT NULL,              -- core::ledger::LedgerDraft {stream_id, ts, actor, decision?, kind, payload} (design/04 §2.7); its stream_id equals this row's
  created_at       INTEGER NOT NULL
) STRICT;

-- ═════════════════════════════════════════ projects, bundles, applies ═════════════════════════════════════════

CREATE TABLE projects (
  id                   TEXT    NOT NULL PRIMARY KEY,
  org_id               TEXT    NOT NULL DEFAULT 'default',
  name                 TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 19),   -- ^[a-z][a-z0-9-]{0,18}$ (R12)
  openshell_workspace  TEXT    NOT NULL,
  desired              TEXT    NOT NULL CHECK (desired IN ('present', 'absent')),
  state                TEXT    NOT NULL,          -- pending | ready | deleting | deleted
  state_reason         TEXT    NOT NULL DEFAULT '',
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL,
  deleted_at           INTEGER
) STRICT;
CREATE UNIQUE INDEX projects_live_name ON projects (org_id, name) WHERE deleted_at IS NULL;               -- resolve by name
CREATE UNIQUE INDEX projects_live_workspace ON projects (openshell_workspace) WHERE deleted_at IS NULL;   -- adopt()

-- Content-addressed and immutable (POL-001). Install-scoped: identical bytes give an identical row.
CREATE TABLE bundles (
  hash              BLOB    NOT NULL PRIMARY KEY CHECK (length(hash) = 32),
  ir_hash           BLOB    NOT NULL CHECK (length(ir_hash) = 32),
  schema_version    INTEGER NOT NULL,             -- bundle YAML schema
  ir_version        INTEGER NOT NULL,             -- PolicyIr format (the spec_version of ir_json)
  compiler_version  TEXT    NOT NULL,
  engine_id         TEXT    NOT NULL,             -- "cedar@4.14.0"
  source_tar        BLOB    NOT NULL,             -- canonical tar, ≤ 16 MiB
  ir_json           TEXT    NOT NULL,             -- JCS
  cedar_schema      TEXT    NOT NULL,
  cedar_policies    TEXT    NOT NULL,
  created_at        INTEGER NOT NULL,             -- first upload
  created_by        TEXT    NOT NULL              -- ActorRef of the first uploader
) STRICT;
CREATE INDEX bundles_created ON bundles (created_at);   -- BundleRepo::list paging

CREATE TABLE applies (
  id              TEXT    NOT NULL PRIMARY KEY,   -- ApplyId (ULID)
  org_id          TEXT    NOT NULL DEFAULT 'default',
  bundle_hash     BLOB    NOT NULL REFERENCES bundles (hash) ON DELETE RESTRICT,
  previous_hash   BLOB    REFERENCES bundles (hash) ON DELETE RESTRICT,
  applied_by      TEXT    NOT NULL,               -- ActorRef
  request_id      TEXT,                           -- client idempotency key (API-007)
  state           TEXT    NOT NULL,               -- staged | committed | aborted
  diff_json       TEXT    NOT NULL,
  diff_version    INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  finished_at     INTEGER,
  abort_reason    TEXT    NOT NULL DEFAULT '',
  authorised_by   TEXT                            -- PrincipalId who pre-approved a widening apply, set at commit, and for earlier applies by the one-time backfill from their `diff_json` (SPA-626, APR-003; migration 0012); NULL only when none was recorded (no `authorised_by` in a version-1 envelope, or another version); a version-1 envelope that is not JSON or names an unreadable pre-approver fails the backfill `Corrupt` and fortd does not start (ENF-011)
) STRICT;
CREATE UNIQUE INDEX applies_request ON applies (org_id, request_id) WHERE request_id IS NOT NULL;  -- find_apply_by_request
CREATE INDEX applies_staged ON applies (created_at) WHERE state = 'staged';                         -- start-up recovery
CREATE INDEX applies_history ON applies (org_id, created_at);                                      -- apply history listing
CREATE INDEX applies_bundle ON applies (bundle_hash);                                              -- FK child

-- One active bundle per org (replaces the v0 sketch's singleton row).
CREATE TABLE active_bundle (
  org_id        TEXT    NOT NULL PRIMARY KEY DEFAULT 'default',
  bundle_hash   BLOB    NOT NULL REFERENCES bundles (hash) ON DELETE RESTRICT,
  apply_id      TEXT    NOT NULL REFERENCES applies (id) ON DELETE RESTRICT,
  activated_at  INTEGER NOT NULL
) STRICT;

-- ═════════════════════════════════════════ agents, sandboxes, runtime journal ═════════════════════════════════════════

CREATE TABLE agents (
  id                    TEXT    NOT NULL PRIMARY KEY,
  org_id                TEXT    NOT NULL DEFAULT 'default',
  project_id            TEXT    NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
  name                  TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 63),
  image_digest          TEXT    NOT NULL,         -- repo@sha256:…
  spec_json             TEXT    NOT NULL,         -- the agent's AgentIr (its spec fields and RuntimeIntent), JCS (includes binaries; M08d)
  spec_version          INTEGER NOT NULL,
  intent_static_hash    BLOB    NOT NULL CHECK (length(intent_static_hash) = 32),
  intent_network_hash   BLOB    NOT NULL CHECK (length(intent_network_hash) = 32),
  bundle_hash           BLOB    NOT NULL REFERENCES bundles (hash) ON DELETE RESTRICT,  -- bundle that last changed this agent (R9)
  policy_apply_id       TEXT    REFERENCES applies (id) ON DELETE RESTRICT,  -- apply that last added the agent or changed any of its
                                                  -- sections incl. `rules` (APR-003 rule a, R73); NULL only for `fort-probe` agents
  widening_apply_id     TEXT    REFERENCES applies (id) ON DELETE RESTRICT,  -- last apply that added or changed the agent and carried a
                                                  -- widening proof (`authorised_by` set); a non-widening apply keeps it (APR-003 rule a', R121,
                                                  -- migration 0013, filled once for older agents from the widening applies' diffs); NULL: none known
  generation            INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),             -- R10: sandbox incarnation
  desired               TEXT    NOT NULL CHECK (desired IN ('present', 'absent')),
  status                TEXT    NOT NULL,         -- pending | creating | running | updating | restarting | crashed |
                                                  -- stopping | stopped | deleting | deleted | failed | completed
  status_reason         TEXT    NOT NULL DEFAULT '',
  stopped               INTEGER NOT NULL DEFAULT 0 CHECK (stopped IN (0, 1)),            -- cache; `stops` is authoritative
  restart_request_json  TEXT,                     -- {mode, request_id} or NULL
  last_restart_count    INTEGER NOT NULL DEFAULT 0,
  failure_count         INTEGER NOT NULL DEFAULT 0,
  failure_window_start  INTEGER,
  next_attempt_at       INTEGER,
  parent_id             TEXT    REFERENCES agents (id) ON DELETE RESTRICT,               -- reserved (design/13), NULL in v0
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL,
  deleted_at            INTEGER
) STRICT;
CREATE UNIQUE INDEX agents_live_name ON agents (project_id, name) WHERE deleted_at IS NULL;  -- name resolution, S9
CREATE INDEX agents_project ON agents (org_id, project_id);                                 -- ListAgents, FK child
CREATE INDEX agents_due ON agents (next_attempt_at) WHERE next_attempt_at IS NOT NULL;      -- reconciler backoff queue
CREATE INDEX agents_bundle ON agents (bundle_hash);                                         -- FK child
CREATE INDEX agents_policy_apply ON agents (policy_apply_id);                               -- FK child

-- Migration 0013 (R121): for an agent made before it, each other widening apply the stored diffs cannot
-- rule out as having changed it; APR-003 rule a' bars their appliers and pre-approvers too. Only the
-- one-time backfill writes rows; a widening apply that adds or changes the agent deletes them.
CREATE TABLE agent_legacy_wideners (
  org_id    TEXT NOT NULL DEFAULT 'default',
  agent_id  TEXT NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
  apply_id  TEXT NOT NULL REFERENCES applies (id) ON DELETE RESTRICT,
  PRIMARY KEY (agent_id, apply_id)
) STRICT;

CREATE TABLE sandboxes (
  sandbox_id           TEXT    NOT NULL PRIMARY KEY,    -- OpenShell object id
  org_id               TEXT    NOT NULL DEFAULT 'default',
  agent_id             TEXT    NOT NULL REFERENCES agents (id) ON DELETE RESTRICT,
  generation           INTEGER NOT NULL CHECK (generation >= 1),
  sandbox_name         TEXT    NOT NULL CHECK (length(sandbox_name) = 19),  -- 'a' + 18 base32 (R12)
  workspace            TEXT    NOT NULL,
  policy_version       INTEGER NOT NULL DEFAULT 0,
  policy_hash          TEXT    NOT NULL DEFAULT '',     -- OpenShell's own format
  bundle_hash          BLOB    NOT NULL REFERENCES bundles (hash) ON DELETE RESTRICT,  -- middleware entry config value
  intent_static_hash   BLOB    NOT NULL CHECK (length(intent_static_hash) = 32),
  intent_network_hash  BLOB    NOT NULL CHECK (length(intent_network_hash) = 32),
  last_op_id           TEXT    NOT NULL,
  adopted              INTEGER NOT NULL DEFAULT 0 CHECK (adopted IN (0, 1)),
  created_at           INTEGER NOT NULL,
  ended_at             INTEGER
) STRICT;
CREATE UNIQUE INDEX sandboxes_agent_generation ON sandboxes (agent_id, generation);        -- ENF-001 cross-check
CREATE UNIQUE INDEX sandboxes_name ON sandboxes (workspace, sandbox_name);                 -- by_name, adoption
CREATE UNIQUE INDEX sandboxes_one_live ON sandboxes (agent_id) WHERE ended_at IS NULL;     -- RTM-008, live_for_agent
CREATE INDEX sandboxes_bundle ON sandboxes (bundle_hash);                                  -- FK child

-- Runtime op journal (RTM-006). id = OpenShell request_id.
CREATE TABLE runtime_ops (
  id              TEXT    NOT NULL PRIMARY KEY,   -- UUIDv4
  org_id          TEXT    NOT NULL DEFAULT 'default',
  kind            TEXT    NOT NULL,               -- ensure_project | delete_project | create_sandbox | update_policy |
                                                  -- stop_sandbox | start_sandbox | delete_sandbox |
                                                  -- register_provider | rotate_provider | delete_provider (open set)
  agent_id        TEXT    REFERENCES agents (id) ON DELETE RESTRICT,
  project_id      TEXT    REFERENCES projects (id) ON DELETE RESTRICT,
  generation      INTEGER,
  target          TEXT    NOT NULL,               -- workspace, sandbox or provider name
  payload_digest  BLOB    NOT NULL CHECK (length(payload_digest) = 32),  -- sha256 of the request minus secrets
  state           TEXT    NOT NULL,               -- issued | succeeded | failed | abandoned
  attempts        INTEGER NOT NULL DEFAULT 0,
  last_error      TEXT    NOT NULL DEFAULT '',    -- reason code only
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
) STRICT;
CREATE INDEX runtime_ops_open ON runtime_ops (created_at) WHERE state = 'issued';          -- open_ops() at start
CREATE INDEX runtime_ops_final ON runtime_ops (updated_at) WHERE state <> 'issued';        -- 30-day retention purge
CREATE INDEX runtime_ops_agent ON runtime_ops (agent_id) WHERE agent_id IS NOT NULL;       -- FK child, per-agent history
-- M08s1 state 0010 adds nullable TEXT stop_context and stop_settlement, plus
-- mutually exclusive recovery-only stop_legacy_observation. Exact versioned
-- types/CAS are docs/plans/M08s1/stop-protocol.md §§6.5–6.8. Owned context is
-- not dispatch permission; the separate legacy observation preserves the old
-- request/error and proves a postcondition without inventing owner or RPC answer.
-- M08e2 adds a version-2 stop_context for unnamed orphan targets (no agent: the exact sandbox
-- and a digest of its fort.io labels). The upgrade is one way: a binary that reads only v1
-- rejects a v2 row, so its debt is held as unrecoverable (fail closed), never dropped.

-- ═════════════════════════════════════════ tool servers, tool secrets, providers ═════════════════════════════════════════

CREATE TABLE tool_servers (
  id                  TEXT    NOT NULL PRIMARY KEY,
  org_id              TEXT    NOT NULL DEFAULT 'default',
  project_id          TEXT    NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
  name                TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 63),
  image_digest        TEXT    NOT NULL,
  spec_json           TEXT    NOT NULL,           -- ToolServerSpec, no secret values; later: tool fingerprints
  spec_version        INTEGER NOT NULL,
  spec_hash           BLOB    NOT NULL CHECK (length(spec_hash) = 32),  -- includes referenced secret versions (design/10)
  desired             TEXT    NOT NULL CHECK (desired IN ('present', 'absent')),
  rev                 INTEGER NOT NULL DEFAULT 0, -- current serving revision
  container_id        TEXT,
  status              TEXT    NOT NULL,           -- pulling | starting | healthy | unhealthy | crash_loop |
                                                  -- update_failed | stopping | stopped | failed
  status_reason       TEXT    NOT NULL DEFAULT '',-- ToolHostErrorKind, never Docker text
  restarts            INTEGER NOT NULL DEFAULT 0,
  relay_token_nonce   BLOB    CHECK (relay_token_nonce IS NULL OR length(relay_token_nonce) = 12),
  relay_token_ct      BLOB,                       -- AES-256-GCM ciphertext ‖ tag
  relay_token_kek_id  TEXT,
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  deleted_at          INTEGER,
  CHECK ((relay_token_ct IS NULL) = (relay_token_nonce IS NULL)),
  CHECK ((relay_token_ct IS NULL) = (relay_token_kek_id IS NULL))
) STRICT;
CREATE UNIQUE INDEX tool_servers_live_name ON tool_servers (project_id, name) WHERE deleted_at IS NULL;
CREATE INDEX tool_servers_project ON tool_servers (org_id, project_id);                    -- ListTools, FK child

-- Sealed tool credentials (design/10 §2.3). Only the latest version is stored; the ledger keeps who set which version.
-- AAD = aad_context ‖ 0x00 ‖ project_id ‖ 0x00 ‖ name ‖ 0x00 ‖ u32_be(version) ‖ 0x00 ‖ kind — all from this row.
CREATE TABLE tool_secrets (
  org_id       TEXT    NOT NULL DEFAULT 'default',
  project_id   TEXT    NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
  name         TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 63),   -- ^[a-z0-9][a-z0-9-]{0,62}$
  kind         TEXT    NOT NULL,                  -- opaque | registry
  version      INTEGER NOT NULL CHECK (version >= 1),
  alg          TEXT    NOT NULL DEFAULT 'aes-256-gcm',
  aad_context  TEXT    NOT NULL DEFAULT 'fort/toolsecret/v1',
  kek_id       TEXT    NOT NULL,                  -- first 8 bytes of sha256(KEK), hex
  nonce        BLOB    NOT NULL,                  -- 12 bytes for aes-256-gcm (CHECK below)
  ciphertext   BLOB    NOT NULL CHECK (length(ciphertext) BETWEEN 16 AND 65552),  -- ≤ 64 KiB plaintext + 16-byte tag
  created_at   INTEGER NOT NULL,
  created_by   TEXT    NOT NULL,                  -- ActorRef
  updated_at   INTEGER NOT NULL,
  updated_by   TEXT    NOT NULL,
  PRIMARY KEY (project_id, name),
  CHECK (alg <> 'aes-256-gcm' OR length(nonce) = 12)       -- implication: a new alg needs no rebuild (R107)
) STRICT;
CREATE INDEX tool_secrets_kek ON tool_secrets (kek_id);   -- reseal_all after KEK rotation

-- API request records (API-007): one row per write RPC's request_id, written in the write's own
-- transaction, so a retry after a restart is answered from it instead of written again. Shared by
-- every write RPC that needs it (PutToolSecret, M12a2; stop, release and restart, M08h2).
-- fingerprint: a keyed MAC of the payload (for tool secrets, under a key derived from the tool-secrets
-- KEK), never the payload or a plain hash of it. result_json: the first call's result, metadata only.
-- A retry whose fingerprint key differs (a KEK rotation since) cannot be checked: it is refused,
-- nothing written. Rows count for 24 h; ApiRequestRepo::purge_before removes older ones (migration 0004).
-- A payload that holds no secret (stop, release, restart) is fingerprinted with a domain-separated
-- SHA-256 of the re-encoded request instead, key_id = 'sha256' (owner decision 3 on #166); this text,
-- not migration 0004's comment, is authoritative. A reserved row holds result_json = '{"state":"pending"}'
-- until its call finishes (ApiRequestRepo::reserve, finish, abandon; design/06 §3.14).
CREATE TABLE api_requests (
  org_id       TEXT    NOT NULL DEFAULT 'default',
  request_id   TEXT    NOT NULL,                  -- the client's id, so the key includes org_id (S1)
  method       TEXT    NOT NULL,                  -- e.g. fort.v1.ToolService/PutToolSecret
  fingerprint  BLOB    NOT NULL CHECK (length(fingerprint) = 32),
  key_id       TEXT    NOT NULL,                  -- the fingerprint key (for tool secrets: the KEK id)
  result_json  TEXT    NOT NULL,
  created_at   INTEGER NOT NULL,
  PRIMARY KEY (org_id, request_id)
) STRICT;
CREATE INDEX api_requests_created ON api_requests (created_at);   -- purge

-- The latest checkpoint head of each ledger stream (SEC-007, migration 0007): a copy of the head of the
-- stream's last checkpoint in ledger.db, so a ledger.db restored from an older copy is found behind it at
-- start-up (design/04 §3.7). `fortd` replaces a row with each save (CheckpointHeadRepo::save) and never
-- saves while a rollback is suspected, or the next save would erase the evidence; a ledger recovery epoch
-- can legitimately lower a head, so the store itself only overwrites. Copies of what ledger.db holds: no
-- secret, no payload.
CREATE TABLE ledger_checkpoint_heads (
  org_id      TEXT    NOT NULL DEFAULT 'default',
  stream_id   TEXT    NOT NULL,                  -- system | gateway | agent:<ulid> | tools:<ulid>
  head_seq    INTEGER NOT NULL CHECK (head_seq >= 1),
  head_hash   BLOB    NOT NULL CHECK (length(head_hash) = 32),
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (org_id, stream_id)
) STRICT;

-- Model providers (design/08). No column may hold a secret (RTM-005).
CREATE TABLE providers (
  id                    TEXT    NOT NULL PRIMARY KEY,
  org_id                TEXT    NOT NULL DEFAULT 'default',
  project_id            TEXT    NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
  name                  TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 31),
  kind                  TEXT    NOT NULL,         -- anthropic | openai | openai-compatible | bedrock | vertex | azure-openai (open)
  credential_mode       TEXT    NOT NULL,
  spec_json             TEXT    NOT NULL,         -- ProviderParams (non-secret)
  spec_version          INTEGER NOT NULL,
  env_json              TEXT    NOT NULL,         -- env var NAMES only
  template_version      INTEGER NOT NULL,
  profile_id            TEXT    NOT NULL,
  profile_sha256        BLOB    NOT NULL CHECK (length(profile_sha256) = 32),
  status                TEXT    NOT NULL,         -- registering | ready | degraded | orphaned | deleting
  recovery              TEXT,
  openshell_request_id  TEXT    NOT NULL,
  created_at            INTEGER NOT NULL,
  created_by            TEXT    NOT NULL,         -- ActorRef
  rotated_at            INTEGER,
  rotated_by            TEXT,
  updated_at            INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX providers_name ON providers (project_id, name);
CREATE UNIQUE INDEX providers_profile ON providers (profile_id);       -- OpenShell profile ids are install-wide

-- ═════════════════════════════════════════ identity ═════════════════════════════════════════

CREATE TABLE principals (
  id                  TEXT    NOT NULL PRIMARY KEY,
  org_id              TEXT    NOT NULL DEFAULT 'default',
  kind                TEXT    NOT NULL,           -- user | service_account
  oidc_iss            TEXT,                       -- exact iss (users)
  oidc_sub            TEXT,                       -- ≤ 255 bytes (users)
  name                TEXT,                       -- ServiceAccountName (service accounts)
  display             TEXT    NOT NULL DEFAULT '' CHECK (length(display) <= 128),
  placeholder         INTEGER NOT NULL DEFAULT 0 CHECK (placeholder IN (0, 1)),   -- bound before first login
  disabled_at         INTEGER,
  disabled_by         TEXT,
  groups_observed_at  INTEGER,                    -- when principal_groups was last refreshed from a verified token
  last_seen_at        INTEGER,
  created_at          INTEGER NOT NULL,
  created_by          TEXT    NOT NULL,           -- ActorRef ('system' for JIT)
  CHECK (kind <> 'user' OR (oidc_iss IS NOT NULL AND oidc_sub IS NOT NULL AND name IS NULL)),
  CHECK (kind <> 'service_account' OR (name IS NOT NULL AND oidc_iss IS NULL AND oidc_sub IS NULL))
) STRICT;
CREATE UNIQUE INDEX principals_oidc ON principals (org_id, oidc_iss, oidc_sub);                         -- find_user_by_oidc
CREATE UNIQUE INDEX principals_sa_name ON principals (org_id, name) WHERE kind = 'service_account';

-- Group membership cache from each principal's most recent verified token (design/05 §3.6, §3.8).
CREATE TABLE principal_groups (
  org_id        TEXT    NOT NULL DEFAULT 'default',
  principal_id  TEXT    NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
  issuer        TEXT    NOT NULL,                 -- IssuerUrl
  group_name    TEXT    NOT NULL CHECK (length(group_name) BETWEEN 1 AND 256),
  observed_at   INTEGER NOT NULL,
  PRIMARY KEY (principal_id, issuer, group_name)
) STRICT;
CREATE INDEX principal_groups_group ON principal_groups (issuer, group_name, observed_at);  -- last-admin holders (RBAC-007)

-- One Slack user per principal and one principal per Slack user (design/05 §2.10).
CREATE TABLE slack_links (
  principal_id   TEXT    NOT NULL PRIMARY KEY REFERENCES principals (id) ON DELETE CASCADE,
  org_id         TEXT    NOT NULL DEFAULT 'default',
  slack_team_id  TEXT    NOT NULL,                -- ^[TE][A-Z0-9]{2,20}$
  slack_user_id  TEXT    NOT NULL,                -- ^[UW][A-Z0-9]{2,20}$
  linked_at      INTEGER NOT NULL,
  linked_by      TEXT    NOT NULL                 -- ActorRef (always the principal itself in v0)
) STRICT;
CREATE UNIQUE INDEX slack_links_user ON slack_links (slack_team_id, slack_user_id);   -- SlackLinker::resolve

-- Local tokens (AUTH-002). Format arc_pat_<prefix>_<secret>; secret never stored.
CREATE TABLE tokens (
  id             TEXT    NOT NULL PRIMARY KEY,
  org_id         TEXT    NOT NULL DEFAULT 'default',
  principal_id   TEXT    NOT NULL REFERENCES principals (id) ON DELETE RESTRICT,
  prefix         TEXT    NOT NULL CHECK (length(prefix) = 10),   -- ^[a-z2-7]{10}$
  phc_hash       TEXT    NOT NULL,               -- argon2id PHC string (params + salt + hash)
  pepper_id      TEXT    NOT NULL,               -- which token.pepper was used (rotation seam)
  description    TEXT    NOT NULL DEFAULT '' CHECK (length(description) <= 256),
  created_at     INTEGER NOT NULL,
  created_by     TEXT    NOT NULL,               -- ActorRef
  expires_at     INTEGER NOT NULL,               -- no non-expiring tokens
  revoked_at     INTEGER,
  revoked_by     TEXT,
  last_used_at   INTEGER,
  CHECK (expires_at > created_at)
) STRICT;
CREATE UNIQUE INDEX tokens_prefix ON tokens (prefix);              -- verify path (global: looked up before org is known)
CREATE INDEX tokens_principal ON tokens (principal_id, expires_at); -- list, count active (≤ 10), revoke-all

CREATE TABLE roles (
  org_id            TEXT    NOT NULL DEFAULT 'default',
  name              TEXT    NOT NULL CHECK (length(name) BETWEEN 2 AND 63),   -- ^[a-z][a-z0-9-]{1,62}$
  description       TEXT    NOT NULL DEFAULT '' CHECK (length(description) <= 256),
  permissions_json  TEXT    NOT NULL,             -- expanded, sorted ["agents:read", …]
  builtin           INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0, 1)),
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (org_id, name)
) STRICT;

CREATE TABLE role_bindings (
  id                TEXT    NOT NULL PRIMARY KEY,
  org_id            TEXT    NOT NULL DEFAULT 'default',
  role              TEXT    NOT NULL,
  scope             TEXT    NOT NULL,             -- 'global' | 'project:<ulid>' (wire form)
  scope_project_id  TEXT    REFERENCES projects (id) ON DELETE RESTRICT,   -- set iff scope is a project
  subject_kind      TEXT    NOT NULL,             -- user | group | service_account
  principal_id      TEXT    REFERENCES principals (id) ON DELETE RESTRICT, -- user, service_account
  group_issuer      TEXT,                         -- group: IssuerUrl
  group_name        TEXT,                         -- group: name
  subject_key       TEXT    NOT NULL,             -- canonical: principal id, or JCS {"issuer":…,"name":…}
  created_at        INTEGER NOT NULL,
  created_by        TEXT    NOT NULL,             -- ActorRef
  FOREIGN KEY (org_id, role) REFERENCES roles (org_id, name) ON DELETE RESTRICT,
  CHECK ((principal_id IS NULL) <> (group_issuer IS NULL)),
  CHECK ((group_issuer IS NULL) = (group_name IS NULL)),
  CHECK ((scope = 'global') = (scope_project_id IS NULL)),
  CHECK (subject_kind <> 'group' OR group_issuer IS NOT NULL),
  CHECK (subject_kind NOT IN ('user', 'service_account') OR principal_id IS NOT NULL)
) STRICT;
CREATE UNIQUE INDEX role_bindings_unique ON role_bindings (org_id, subject_kind, subject_key, role, scope);  -- Bind idempotency
CREATE INDEX role_bindings_principal ON role_bindings (principal_id) WHERE principal_id IS NOT NULL;   -- bindings of a principal
CREATE INDEX role_bindings_group ON role_bindings (group_issuer, group_name) WHERE group_issuer IS NOT NULL;  -- last-admin
CREATE INDEX role_bindings_role ON role_bindings (org_id, role);                                       -- RoleInUse, FK child
CREATE INDEX role_bindings_project ON role_bindings (scope_project_id) WHERE scope_project_id IS NOT NULL; -- FK child, stale marks

-- Built-in roles (RBAC-001). fortd re-syncs builtin rows from the binary's catalogue at start (§3.1 step 6).
INSERT INTO roles (org_id, name, description, permissions_json, builtin, created_at, updated_at) VALUES
 ('default', 'admin', 'All permissions',
  '["agents:create","agents:delete","agents:read","agents:restart","agents:stop","approvals:decide","approvals:read","identities:manage","identities:read","ledger:export","ledger:read","policy:apply","policy:read","projects:create","projects:delete","projects:read","providers:manage","providers:read","roles:manage","system:admin","system:read","tools:manage","tools:read"]',
  1, 0, 0),
 ('default', 'operator', 'Operate agents, tools and policy',
  '["agents:create","agents:delete","agents:read","agents:restart","agents:stop","approvals:decide","approvals:read","ledger:read","policy:apply","policy:read","projects:read","providers:read","tools:manage","tools:read"]',
  1, 0, 0),
 ('default', 'approver', 'Decide approvals',
  '["agents:read","approvals:decide","approvals:read","ledger:read","projects:read","tools:read"]',
  1, 0, 0),
 ('default', 'viewer', 'Read everything',
  '["agents:read","approvals:read","identities:read","ledger:read","policy:read","projects:read","providers:read","system:read","tools:read"]',
  1, 0, 0);

-- ═════════════════════════════════════════ approvals, grants, step-up, stops ═════════════════════════════════════════

CREATE TABLE approvals (
  id                  TEXT    NOT NULL PRIMARY KEY,
  org_id              TEXT    NOT NULL DEFAULT 'default',
  project_id          TEXT    NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
  agent_id            TEXT    NOT NULL REFERENCES agents (id) ON DELETE RESTRICT,
  generation          INTEGER NOT NULL CHECK (generation >= 1),
  bundle_hash         BLOB    NOT NULL REFERENCES bundles (hash) ON DELETE RESTRICT,   -- in force when opened (APR-003)
  grant_hash          BLOB    NOT NULL CHECK (length(grant_hash) = 32),               -- MCP-004
  server_json         TEXT    NOT NULL,           -- ServerRef {scheme, host, port, path}
  tool                TEXT    NOT NULL,
  call_jcs            TEXT    NOT NULL,           -- exact canonical call bytes the hash covers (MCP-003)
  rule_ids_json       TEXT    NOT NULL,           -- sorted JSON array
  required_approvals  INTEGER NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 1 AND 16),  -- 1..=5 in v0 from ask.quorum (design/03 §3.15); quorum = data
  widen_allowed       INTEGER NOT NULL DEFAULT 0 CHECK (widen_allowed IN (0, 1)),   -- fail-safe default = rule default false (design/03, design/01 allow_run_grant)
  step_up             TEXT    NOT NULL DEFAULT 'any',   -- any | oidc
  state               TEXT    NOT NULL,           -- pending | approved | denied | expired | refused
  refusal_reason      TEXT,                       -- agent_stopped | global_stop | superseded | agent_removed | clock_regression | policy_changed (R72)
  requested_at        INTEGER NOT NULL,
  expires_at          INTEGER NOT NULL,
  decided_at          INTEGER,
  origin_sandbox_id   TEXT    NOT NULL REFERENCES sandboxes (sandbox_id) ON DELETE RESTRICT,
  origin_decision_id  TEXT    NOT NULL,
  origin_request_id   TEXT    NOT NULL,
  slack_channel_id    TEXT,
  slack_message_ts    TEXT,
  slack_card_nonce    BLOB    CHECK (slack_card_nonce IS NULL OR length(slack_card_nonce) = 16),
  caller_chain_json   TEXT,                       -- reserved (design/13), NULL in v0
  CHECK (expires_at > requested_at),
  CHECK ((slack_channel_id IS NULL) = (slack_message_ts IS NULL))
) STRICT;
CREATE UNIQUE INDEX approvals_one_pending ON approvals (agent_id, generation, grant_hash) WHERE state = 'pending';  -- ENF-008
CREATE INDEX approvals_due ON approvals (expires_at) WHERE state = 'pending';           -- expiry sweeper (APR-005)
CREATE INDEX approvals_agent ON approvals (agent_id, state);                            -- refuse_for_agent, cap (APR-007)
CREATE INDEX approvals_project ON approvals (org_id, project_id, requested_at);         -- ListApprovals per project
CREATE INDEX approvals_slack_open ON approvals (decided_at) WHERE slack_message_ts IS NOT NULL AND state <> 'pending';  -- stale card sweep
CREATE INDEX approvals_sandbox ON approvals (origin_sandbox_id);                        -- FK child

CREATE TABLE approval_decisions (
  id            TEXT    NOT NULL PRIMARY KEY,
  org_id        TEXT    NOT NULL DEFAULT 'default',
  approval_id   TEXT    NOT NULL REFERENCES approvals (id) ON DELETE RESTRICT,
  decided_by    TEXT    NOT NULL,               -- ActorRef (S8): principal:<ulid> | system (probe only, R71)
  principal_id  TEXT    REFERENCES principals (id) ON DELETE RESTRICT,   -- NULL only for via = 'probe'
  via           TEXT    NOT NULL,               -- oidc | slack | probe (open set, S6; v1 adds device, design/03 §3.15)
  step_up_ref   TEXT    NOT NULL,               -- oidc:<challenge>:<hex16> | slack:<action_ts>:<user_id>:<message_ts> | probe:<probe_id>:<approval_id> (probe_id = the run's fort-probe project id)
                                                --   (the applied 0001_initial.sql comment still says slack:<envelope_id>; M0 sign-off decision 5 replaced it; a comment, so no migration)
  decision      TEXT    NOT NULL CHECK (decision IN ('approve', 'deny')),
  grant_scope   TEXT    NOT NULL,               -- once | run (once for deny)
  comment       TEXT    CHECK (comment IS NULL OR length(comment) <= 512),
  decided_at    INTEGER NOT NULL,
  CHECK ((via = 'probe') = (principal_id IS NULL)),
  CHECK (via <> 'probe' OR (decided_by = 'system' AND decision = 'approve' AND grant_scope = 'run')),
  CHECK (via = 'probe' OR decided_by = 'principal:' || principal_id)
) STRICT;
CREATE UNIQUE INDEX approval_decisions_one_each ON approval_decisions (approval_id, principal_id);  -- distinct approvers (quorum)
CREATE UNIQUE INDEX approval_decisions_step_up ON approval_decisions (step_up_ref);               -- no proof replay
CREATE UNIQUE INDEX approval_decisions_one_probe ON approval_decisions (approval_id) WHERE via = 'probe';  -- one probe decision (R71)
-- Added by M23b's forward migration (next free number, e.g. 0005_approval_decisions_void.sql; design/03 §3.15, APR-022):
--   ALTER TABLE approval_decisions ADD COLUMN policy_apply_id TEXT;  -- the agent's policy_apply_id the decision's tx verified (NULL for pre-migration rows and probe rows)
--   ALTER TABLE approval_decisions ADD COLUMN voided_at INTEGER;   -- set when an earlier approve stops counting at quorum
--   ALTER TABLE approval_decisions ADD COLUMN void_reason TEXT;    -- disabled | service_account | no_permission | applied_bundle | policy_changed
--   CHECK-equivalent enforced by the repository: (voided_at IS NULL) = (void_reason IS NULL); only approves are voided
-- Added by M23d's forward migration 0006_approval_decisions_seq.sql (design/03 §3.15, APR-025):
--   ALTER TABLE approval_decisions ADD COLUMN seq INTEGER;  -- recording order within the approval, 1 first; set in the decision's tx; backfilled (ending decision last)
--   CREATE UNIQUE INDEX approval_decisions_seq ON approval_decisions (approval_id, seq);
--   NOT NULL-equivalent enforced by the repository: a NULL seq is corrupt; reads order by seq, never by decided_at

CREATE TABLE grants (
  id                TEXT    NOT NULL PRIMARY KEY,
  org_id            TEXT    NOT NULL DEFAULT 'default',
  approval_id       TEXT    NOT NULL REFERENCES approvals (id) ON DELETE RESTRICT,
  agent_id          TEXT    NOT NULL REFERENCES agents (id) ON DELETE RESTRICT,
  generation        INTEGER NOT NULL CHECK (generation >= 1),
  grant_hash        BLOB    NOT NULL CHECK (length(grant_hash) = 32),
  scope             TEXT    NOT NULL,           -- once | run
  max_uses          INTEGER NOT NULL CHECK (max_uses >= 1),
  remaining_uses    INTEGER NOT NULL CHECK (remaining_uses >= 0),
  state             TEXT    NOT NULL,           -- active | exhausted | expired | revoked
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,
  last_used_at      INTEGER,
  last_decision_id  TEXT,
  revoked_reason    TEXT,
  CHECK (remaining_uses <= max_uses)
) STRICT;
CREATE UNIQUE INDEX grants_approval ON grants (approval_id);                                     -- one grant per approval
CREATE INDEX grants_active ON grants (agent_id, generation, grant_hash) WHERE state = 'active';  -- load_active, revoke on stop
CREATE INDEX grants_due ON grants (expires_at) WHERE state = 'active';                          -- expiry sweeper

-- OIDC device step-up challenges (design/03 §3.5, design/05 §3.4). device_code is never stored.
CREATE TABLE step_up_challenges (
  id              TEXT    NOT NULL PRIMARY KEY,
  org_id          TEXT    NOT NULL DEFAULT 'default',
  approval_id     TEXT    NOT NULL REFERENCES approvals (id) ON DELETE RESTRICT,
  principal_id    TEXT    NOT NULL REFERENCES principals (id) ON DELETE RESTRICT,
  decision        TEXT    NOT NULL CHECK (decision IN ('approve', 'deny')),
  grant_scope     TEXT    NOT NULL,             -- once | run
  grant_hash      BLOB    NOT NULL CHECK (length(grant_hash) = 32),       -- APR-011 binding
  binding_digest  BLOB    NOT NULL CHECK (length(binding_digest) = 32),   -- StepUpBinding::digest
  method          TEXT    NOT NULL DEFAULT 'oidc_device',
  issuer          TEXT,                         -- IssuerName for oidc_device
  nonce           TEXT    NOT NULL,             -- 32 random bytes, base64url
  state           TEXT    NOT NULL,             -- waiting | completed | failed | abandoned | cancelled (CancelChallenge, design/03 §3.12)
  failure         TEXT,                         -- StepUpFailure code
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  consumed_at     INTEGER,
  CHECK (expires_at > created_at)
) STRICT;
CREATE INDEX step_up_open ON step_up_challenges (principal_id, state);              -- per-principal open cap
CREATE INDEX step_up_waiting ON step_up_challenges (expires_at) WHERE state = 'waiting';  -- sweeper, abandon at start
CREATE INDEX step_up_approval ON step_up_challenges (approval_id);                  -- FK child, fail on stop/refuse
CREATE INDEX step_up_final ON step_up_challenges (created_at) WHERE state <> 'waiting';    -- retention purge

-- Apply step-up challenges and the pre-approvals they become (M08h3, AUTH-019; migration 0009).
CREATE TABLE apply_step_ups (
  id                TEXT    NOT NULL PRIMARY KEY,
  org_id            TEXT    NOT NULL DEFAULT 'default',
  purpose           TEXT    NOT NULL CHECK (purpose IN ('apply', 'preapprove')),
  challenger_id     TEXT    NOT NULL,             -- ActorRef of the caller who began it (no FK)
  principal_id      TEXT    NOT NULL REFERENCES principals (id) ON DELETE RESTRICT,   -- the human who confirms
  bundle_hash       BLOB    NOT NULL CHECK (length(bundle_hash) = 32),
  base_hash         BLOB    CHECK (base_hash IS NULL OR length(base_hash) = 32),      -- NULL: no active bundle
  widening_digest   BLOB    NOT NULL CHECK (length(widening_digest) = 32),            -- sha256(summary_json)
  summary_json      TEXT    NOT NULL CHECK (length(CAST(summary_json AS BLOB)) <= 65536),
  binding_digest    BLOB    NOT NULL CHECK (length(binding_digest) = 32),
  nonce             TEXT    NOT NULL,
  method            TEXT    NOT NULL DEFAULT 'oidc_device',
  issuer            TEXT,
  state             TEXT    NOT NULL CHECK (state IN ('waiting', 'completed', 'failed', 'abandoned', 'cancelled')),
  failure           TEXT,
  evidence_json     TEXT,                         -- the verified evidence, set at complete
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,
  completed_at      INTEGER,
  valid_until       INTEGER,
  consumed_at       INTEGER,
  consumed_by_apply TEXT,
  CHECK (expires_at > created_at),
  CHECK ((state = 'completed') = (completed_at IS NOT NULL AND valid_until IS NOT NULL AND evidence_json IS NOT NULL)),
  CHECK ((consumed_at IS NULL) = (consumed_by_apply IS NULL)),
  CHECK (consumed_at IS NULL OR state = 'completed')
) STRICT;
CREATE INDEX apply_step_open ON apply_step_ups (challenger_id, state);
CREATE INDEX apply_step_waiting ON apply_step_ups (expires_at) WHERE state = 'waiting';
CREATE INDEX apply_step_valid ON apply_step_ups (purpose, bundle_hash, base_hash, widening_digest)
  WHERE state = 'completed' AND consumed_at IS NULL;
CREATE INDEX apply_step_final ON apply_step_ups (created_at) WHERE state <> 'waiting';

-- Stop switch (STP-*). target = agent id, or '*' for scope 'all'.
CREATE TABLE stops (
  id           TEXT    NOT NULL PRIMARY KEY,
  org_id       TEXT    NOT NULL DEFAULT 'default',
  scope        TEXT    NOT NULL,              -- agent | all
  target       TEXT    NOT NULL,
  via          TEXT    NOT NULL,              -- cli | mcp | slack | api | signal | admin_socket
  reason       TEXT    CHECK (reason IS NULL OR length(reason) <= 256),
  stopped_at   INTEGER NOT NULL,
  stopped_by   TEXT    NOT NULL,              -- ActorRef
  released_at  INTEGER,
  released_by  TEXT,
  CHECK ((scope = 'all') = (target = '*')),
  CHECK ((released_at IS NULL) = (released_by IS NULL))
) STRICT;
CREATE UNIQUE INDEX stops_one_active ON stops (org_id, scope, target) WHERE released_at IS NULL;  -- load_active, one per target
```

### 2.2.1 `state.db` schema version 2 — `crates/fort-store/migrations/state/0002_approvals_opening_apply.sql`

APR-003 rule (b) checks the apply that made `approvals.bundle_hash` active when the approval opened, not the bundle's creator or the apply active at decision time (M05b, Codex review of PR #55). The gate passes it in `OpenApproval.opening_apply` from its active-bundle snapshot; `ApprovalRepo::open` stores it (`approvals_opening_apply`: an apply the store does not hold is refused) and every read returns it.

```sql
ALTER TABLE approvals ADD COLUMN opening_apply TEXT REFERENCES applies (id) ON DELETE RESTRICT;  -- NULL only for fort-probe approvals (no apply, R79)
CREATE INDEX approvals_opening_apply ON approvals (opening_apply);                       -- FK child
```

### 2.2.2 `state.db` schema version 3 — `crates/fort-store/migrations/state/0003_agents_stable_restart_count.sql`

RTM-015 counts **consecutive** restarts (owner decision on #106, design/06 §3.7). `agents.last_restart_count` holds the runtime's restart count when the sandbox last ran stably; `stable_restart_count` is the count first seen Ready since then and `stable_since` when it was first seen (both NULL when no wait is under way). The reconciler ends the streak (moves `last_restart_count` up to it) once that same count has stayed Ready for 10 s from `stable_since`; a different count starts the wait again, so a restart the reconciler never saw in Starting cannot end a streak, and the wait's own time means an unrelated row write (an apply that leaves the agent unchanged updates `updated_at`) does not move it. `AgentRepo::transition` writes both (`AgentTransition.stable_restart_count`, `stable_since`); `begin_generation` clears them and resets `last_restart_count` to 0.

```sql
ALTER TABLE agents ADD COLUMN stable_restart_count INTEGER CHECK (stable_restart_count >= 0);  -- NULL: no wait under way
ALTER TABLE agents ADD COLUMN stable_since INTEGER;                                              -- when that count was first seen Ready
```

### 2.2.3 `state.db` local-account evolution — `0008_local_accounts.sql` (M25a)

This is an additive schema-7 upgrade, not a rewrite of the historical DDL above.
Applied migrations and existing OIDC/service-account/probe rows remain unchanged.
The distinct native `principals.kind = 'local_user'` avoids the OIDC-only `user`
CHECK without rebuilding `principals` or inventing an issuer. Writers/readers
require absent issuer/sub/name, no placeholder and no cached groups for local
rows; OIDC touch/placeholder/group paths and token issuance cannot create local
authority. Local principal IDs still target direct human bindings and count in
the existing last-admin query.

| New table | Columns and constraints |
|---|---|
| `local_accounts` | `org_id` (default `default`), `principal_id` (primary key and principals FK), `username` (unique within org), nullable `password_phc`, `pepper_id`, positive INTEGER `credential_epoch`, `state`, nullable `temporary_expires_at`/`temporary_exchanged_at`, `created_at`/`created_by`, `credential_changed_at`/`credential_changed_by` |
| `local_setup_tickets` | `hash` (install-wide unique SHA-256 of 256-bit random token), `org_id` (default `default`), `principal_id` (account/principal FK), positive INTEGER `credential_epoch`, `created_at`, `expires_at`, nullable `consumed_at` |

Repository org-scoped lookups enforce account/principal ownership alongside
the account/principal FKs. Integrity CHECKs constrain positive signed epochs,
nullable credential/state/temporary metadata combinations and ticket expiry. Username format is
`[a-z][a-z0-9-]{1,62}`, exact with no normalisation; store validation enforces it.
`delivery_pending`/`setup_required` hold temporary PHC+expiry; an exchanged setup
credential also has `temporary_exchanged_at`. `active` holds a permanent PHC and
no temporary metadata. `reset_required` has no PHC or temporary metadata. Secret
records redact Debug and are not unrestricted serialisable values. No raw
password/token, in-memory CSRF context or session registry is stored.

Migration 0013 (SPA-636, R121) adds nullable `local_accounts.person`, the person root named
(`LocalPerson`, a lowercase ASCII email address), with a partial unique index on
`(org_id, person)`: one person, one local account, live or disabled. A person is set at create
or once by `LocalAccountRepo::attest_person`, never changed. The store's local challenge,
decision and apply-proof checks require it.

The setup-owner index supports epoch lookups; a partial unique index permits at
most one unconsumed setup ticket per principal. The migration also adds nullable INTEGER `local_credential_epoch` to both
`step_up_challenges` and `approval_decisions`. Legacy rows retain NULL. Row mapping
requires Some for `local_password` and None for OIDC/Slack/probe; corrupt mixtures
refuse. Existing distinct-decider/proof-replay indexes and all probe-only
actor/approve/run CHECKs remain intact. There is no ledger migration.

`LocalAccountRepo` owns each operation and its outbox in one state transaction:

| Operation | Required transition and atomic effects |
|---|---|
| `provision_local` | absent principal/account and unique org username → enabled LocalUser, epoch 1, DeliveryPending temporary PHC (expiry ≤ now+24h), supplied direct bindings and creation outbox; bootstrap mode checks existing global admins in the same transaction |
| `activate_delivery` | enabled DeliveryPending, matching epoch, unexpired temporary → SetupRequired and activation outbox; repeated activation conflicts |
| `exchange_temporary` | enabled SetupRequired, matching epoch, live temporary and NULL exchanged marker → CAS sets marker, retains PHC only for new-password comparison, inserts one hashed setup ticket and exchange outbox; ticket expiry ≤ min(now+10m, temporary expiry) |
| `activate_password` | enabled SetupRequired with exchanged marker, matching live unused ticket/epoch → consume ticket, replace PHC, Active, clear temporary metadata, advance epoch and invalidate old tickets/challenges with outbox; M25b verifies permanent password differs from retained temporary |
| `change_password` | enabled Active, expected epoch → replace permanent PHC, advance epoch, invalidate tickets/challenges and outbox; M25b first verifies current password |
| `reset_temporary` | enabled account, expected epoch → next epoch, DeliveryPending replacement PHC with ≤24h expiry and NULL exchanged marker; invalidate earlier authority and outbox; delivery must be acknowledged again |
| `revoke_credentials` | any state, expected epoch → next epoch, ResetRequired with no PHC/temporary metadata; invalidate tickets/challenges and outbox; retain identity/bindings |
| `IdentityRepo::set_disabled` | advance local epoch only when flag changes; retain Active permanent PHC across disable/re-enable for fresh login; clear temporary/setup PHC to ResetRequired; invalidate tickets/challenges and append supplied identity event plus epoch event in the same transaction |

All times are Clock-derived `TimestampMs`; expiry requires `now < expires_at`.
A wrong org/state/epoch, spent/expired ticket or checked epoch overflow writes
nothing. Epoch advances consume unspent setup tickets and fail waiting local
challenges Ineligible with their existing `step_up_failed` outbox entries. The
existing IdentityService lock, last-admin/anti-escalation and cache rebuilding
remain the only API disable/enable path; the local repository adds no setter.
M25a has no session registry; M25b must re-read state/epoch per admitted request
and finish in-memory eviction before mutation success returns.

`DecisionUnit.local_credential_epoch` and `DecideRow::CredentialChanged` extend
the existing decision transaction. Local commits require enabled Active account,
local principal/method and equal account/challenge/unit epochs, plus the unchanged
binding and expiry checks. Challenge consumption is single-use and epoch-guarded.
At final quorum every previous local vote's current account/epoch is rechecked
inside that transaction; stale state voids the vote as CredentialChanged, disabled
principal as Disabled. Kept rows preserve replay/distinct-decider indexes. Reset
and decision serialize on the state write transaction, so no old proof commits
after revocation returns; earlier committed grants retain existing grant rules.
SQLite and FakeStore run the same conformance/atomicity/race-order cases.

### 2.3 `ledger.db` — `crates/fort-store/migrations/ledger/0001_initial.sql`

```sql
-- Fort ledger.db, schema version 1. Entry format and hashing: design/04. Storage: design/15.
-- Entries and checkpoints are append-only (LED-002); later migrations add tables/columns/indexes only.

-- Keys: ledger_id (ULID), epoch, created_at, purge_in_progress ('0' | '1').
CREATE TABLE ledger_meta (
  key    TEXT NOT NULL PRIMARY KEY,
  value  TEXT NOT NULL
) STRICT;
INSERT INTO ledger_meta (key, value) VALUES ('purge_in_progress', '0');

-- Stream registry and head cache. Written in the same transaction as the entries it describes;
-- cross-checked against entries at start (design/04 LED-018).
CREATE TABLE streams (
  stream_id            TEXT    NOT NULL PRIMARY KEY,   -- system | gateway | agent:<ulid> | tools:<ulid>
  org_id               TEXT    NOT NULL DEFAULT 'default',
  kind                 TEXT    NOT NULL,               -- system | gateway | agent | tools
  entity_id            TEXT,                           -- agent or tool server ULID
  first_seq            INTEGER NOT NULL DEFAULT 1 CHECK (first_seq >= 1),  -- > 1 after a retention purge
  head_seq             INTEGER NOT NULL CHECK (head_seq >= 0),
  head_hash            BLOB    NOT NULL CHECK (length(head_hash) = 32),
  head_ts_ms           INTEGER NOT NULL,
  last_checkpoint_seq  INTEGER NOT NULL DEFAULT 0,
  created_ts_ms        INTEGER NOT NULL
) STRICT;
CREATE INDEX streams_org_kind ON streams (org_id, kind);   -- ListStreams

CREATE TABLE entries (
  stream_id        TEXT    NOT NULL,
  seq              INTEGER NOT NULL CHECK (seq >= 1),
  ts_ms            INTEGER NOT NULL,
  kind             TEXT    NOT NULL,
  payload_version  INTEGER NOT NULL DEFAULT 1,          -- denormalised from entry_jcs
  entry_jcs        BLOB    NOT NULL,                    -- exact canonical bytes that were hashed (LED-009)
  prev_hash        BLOB    NOT NULL CHECK (length(prev_hash) = 32),
  hash             BLOB    NOT NULL CHECK (length(hash) = 32),
  source_ref       TEXT,                                -- outbox:<ulid> (LED-017) | otlp:<uid> | NULL
  -- denormalised query columns, derived from entry_jcs at insert, never updated
  -- (approval_id = decision.approval_ids[0] or payload.approval_id; call_hash = decision.call_hash or the first
  --  tools/call item's call_hash; a multi-call batch is found by its first call — design/04 §2.3, R59)
  approval_id      TEXT,
  reason_code      TEXT,
  call_hash        BLOB    CHECK (call_hash IS NULL OR length(call_hash) = 32),
  ocsf_class_uid   INTEGER,
  provider         TEXT,
  PRIMARY KEY (stream_id, seq)
) STRICT;
CREATE UNIQUE INDEX entries_source_ref ON entries (source_ref) WHERE source_ref IS NOT NULL;       -- idempotent drain
CREATE INDEX entries_ts ON entries (ts_ms, stream_id, seq);                                       -- time-range query, export
CREATE INDEX entries_stream_ts ON entries (stream_id, ts_ms);                                     -- one stream by time (agent page)
CREATE INDEX entries_kind_ts ON entries (kind, ts_ms);                                            -- query by kind
CREATE INDEX entries_reason ON entries (reason_code, ts_ms) WHERE reason_code IS NOT NULL;        -- explain_denial, deny stats
CREATE INDEX entries_approval ON entries (approval_id) WHERE approval_id IS NOT NULL;             -- approval timeline
CREATE INDEX entries_call ON entries (call_hash) WHERE call_hash IS NOT NULL;                     -- same call across agents/replay
CREATE INDEX entries_class ON entries (ocsf_class_uid, ts_ms) WHERE ocsf_class_uid IS NOT NULL;   -- OCSF class filter

CREATE TABLE checkpoints (
  stream_id       TEXT    NOT NULL,
  seq             INTEGER NOT NULL CHECK (seq >= 1),
  head_hash       BLOB    NOT NULL CHECK (length(head_hash) = 32),
  checkpoint_jcs  BLOB    NOT NULL,
  signature       BLOB    NOT NULL,                    -- 64 bytes for ed25519 (CHECK below)
  key_id          TEXT    NOT NULL,
  ts_ms           INTEGER NOT NULL,
  PRIMARY KEY (stream_id, seq),
  CHECK (substr(key_id, 1, 8) <> 'ed25519:' OR length(signature) = 64)   -- a new alg needs no rebuild (R107)
) STRICT;

-- OCSF dedupe (LED-004), TTL-pruned hourly (ledger.dedupe_ttl_secs, default 24 h).
CREATE TABLE ocsf_seen (
  metadata_uid  TEXT    NOT NULL PRIMARY KEY,
  seen_ms       INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX ocsf_seen_ts ON ocsf_seen (seen_ms);

CREATE TABLE ledger_keys (
  key_id          TEXT    NOT NULL PRIMARY KEY,   -- ed25519:<32 hex>
  alg             TEXT    NOT NULL,               -- ed25519
  purpose         TEXT    NOT NULL DEFAULT 'checkpoint',
  public_key      BLOB    NOT NULL,               -- 32 bytes for ed25519 (CHECK below)
  introduced_seq  INTEGER NOT NULL,               -- system-stream seq of key_introduced
  retired_seq     INTEGER,                        -- system-stream seq of key_retired
  CHECK (alg <> 'ed25519' OR length(public_key) = 32)   -- a new alg needs no rebuild (R107)
) STRICT;

-- arc:dialect sqlite begin  (postgres equivalent: migrations/postgres/ledger/guards/0001.sql)
CREATE TRIGGER entries_immutable BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'ledger entries are immutable'); END;
CREATE TRIGGER entries_delete_only_in_purge BEFORE DELETE ON entries
WHEN (SELECT value FROM ledger_meta WHERE key = 'purge_in_progress') IS NOT '1'
BEGIN SELECT RAISE(ABORT, 'ledger entries are deleted only by retention purge'); END;
CREATE TRIGGER checkpoints_immutable BEFORE UPDATE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are immutable'); END;
CREATE TRIGGER checkpoints_no_delete BEFORE DELETE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are never deleted'); END;
-- arc:dialect sqlite end
```

### 2.4 Reconciled differences

Every place where the component docs (or architecture §E) proposed something that differs from §2.2–§2.3. "Final" is binding.

| # | Doc | Proposal | Final |
|---|---|---|---|
| R-1 | arch §E, 06 | `bundles.applied_by`, `applied_at` | Moved to `applies.applied_by` and `applies.created_at`, because the same bundle can be applied many times (rollback to an earlier hash). `bundles` keeps `created_at`/`created_by` of the first upload. |
| R-2 | 01 | `bundles.ir_hash`, `ir_version`, `compiler_version`, `cedar_schema`, `cedar_policies`, `org_id` | Columns adopted. `org_id` was not adopted, see R-3. |
| R-3 | 01 | `org_id` on `bundles` | Not added. Bundles are content-addressed and install-scoped. Org ownership lives in `applies.org_id` and `active_bundle.org_id`. This avoids composite FKs from every table that names a `bundle_hash`. |
| R-4 | arch §E, 06 | `active_bundle` singleton row (`singleton = 1`) | `active_bundle` keyed by `org_id` (one active bundle per org), so multi-org needs no change. |
| R-5 | 01 | `ApplyRepo::apply_bundle` | `BundleRepo::stage_apply` + `commit_apply` (design/06 names). `commit_apply` also writes the `bundle_applied` `ledger_outbox` row (R4). See Issue I-2. |
| R-6 | 03 | `grant_hash TEXT` (64 hex), `bundle_hash TEXT` | Every SHA-256 is `BLOB` 32 bytes in both databases (06 and 04 already did this). |
| R-7 | 10 | `spec_hash TEXT` hex; `created_at`/`updated_at` as `TEXT` RFC 3339 | `BLOB` 32 bytes; `INTEGER` ms. |
| R-8 | arch §E, 06 | `agents.binaries_json` column | Folded into `spec_json` (it is never queried). `spec_version` added (S3). |
| R-9 | 06 | `UNIQUE (project_id, name)` on `agents`; `UNIQUE` on `projects.name` and `openshell_workspace`; 10: `UNIQUE (project_id, name)` on `tool_servers` | Partial unique indexes `WHERE deleted_at IS NULL` (S9). Re-adding a removed name creates a new id with a fresh stream, consistent with design/05 "a re-created project does not inherit bindings". `projects` uniqueness includes `org_id`. |
| R-10 | 06 | `projects.id CHECK (length(id) = 26)` | Removed. ids are validated by newtypes, the same rule for every table. |
| R-11 | arch §E, 03 | `approvals.call_json`, `rule_ids` | `call_jcs` (exact hashed bytes, never re-serialized) and `rule_ids_json`. |
| R-12 | 03 | `slack_channel`, `slack_ts` | `slack_channel_id`, `slack_message_ts`, plus `slack_card_nonce` (the 16-byte card nonce, `SlackRef.card_nonce` of design/03 §2.1, must survive a restart). |
| R-13 | 03 | `origin_sandbox_id`, `origin_decision_id` | Both kept, plus `origin_request_id` (`ApprovalOrigin` has three fields). `origin_sandbox_id` gets an FK to `sandboxes`. |
| R-14 | arch §E, 03 | `approval_decisions.widen_scope`, `at`; `UNIQUE step_up_ref` inline | `grant_scope` (the core type is `GrantScope`; design/05 names it that way) and `decided_at`. Uniques become named indexes. |
| R-15 | 03 vs 05 | `step_up_challenges`: 03 has `decision`, `widen_scope`, `grant_hash`, `nonce`, `method`, `state`, `failure`; 05 adds `issuer`, `binding_digest`, `grant_scope` | Union of both. `widen_scope` becomes `grant_scope`. `device_code` is never stored. |
| R-16 | arch §E, 03 | `stops.by`, `at`; nullable `target` with unique index on `ifnull(target, '*')` | `stopped_by`, `stopped_at` (`BY` is reserved). `target NOT NULL` with `'*'` for scope `all`, which removes the SQLite-only `ifnull` expression index. `org_id` is part of the unique key. `reason` ≤ 256 (design/03 domain type; the design/04 payload limit of 512 should follow). |
| R-17 | 03, 06, 08, 10 | `CHECK (x IN (…))` on `state`, `status`, `kind`, `scope`, `via`, `method`, `step_up` | Dropped for open sets. Kept only for closed sets (S6) **[decision]**. |
| R-18 | 03 vs 04 vs 05 | `ledger_outbox`: 03 `id INTEGER AUTOINCREMENT, kind, payload_version, payload_json, created_at`; 04 `record_json, created_ms`; 05 like 03 | `id TEXT` ULID: `AUTOINCREMENT` is SQLite-only, and R4 needs entry `source_ref = outbox:<id>` to stay unique forever. Columns: `org_id`, `stream_id`, `kind`, `payload_version` (from 03/05, for diagnostics and backlog metrics), `record_json` (from 04: the full unsealed record), `created_at`. |
| R-19 | 04 | `STRICT` and `WITHOUT ROWID` on ledger tables | `STRICT` on every table in both DBs, because the translator strips it (§2.1.4). `WITHOUT ROWID` only on `ocsf_seen`. `entries` and `checkpoints` rows (1–20 KiB of JCS) are too large for a clustered B-tree; SQLite advises `WITHOUT ROWID` only for small rows. |
| R-20 | 04 | file `ledger/0001_init.sql` | `0001_initial.sql` for both sets. |
| R-21 | 04 | triggers in the main DDL | Kept, inside the single allowed `arc:dialect sqlite` block. `checkpoints_no_delete` added (purge keeps checkpoints, design/04 §3.8). |
| R-22 | 04 | no stream table (heads derived from `MAX(seq)`) | `streams` added: head cache, `first_seq` after a purge, `org_id` for multi-org, `ListStreams`. Written atomically with entries and cross-checked at start. |
| R-23 | arch §E | `entries.ts`, `payload_json`; `checkpoints.root_hash`, `ts` | design/04 names per RESOLUTIONS: `ts_ms`, `entry_jcs`, `head_hash`, `checkpoint_jcs`, `ts_ms`. `entries.payload_version` added (architecture §E rule; Issue I-1). |
| R-24 | 04 | `ledger_keys` without purpose | `purpose` added (default `checkpoint`), so a future signing key for exports or A2A needs no rebuild. |
| R-25 | 05 | `principals.slack_team_id`, `slack_user_id` with `UNIQUE (slack_team_id, slack_user_id)` | Separate `slack_links` table (PK `principal_id`, unique team+user) with `linked_at`/`linked_by`. One-to-one is enforced by two keys, and principals stay free of optional link state. |
| R-26 | 05 | `principals.last_groups_json`, `last_groups_at` | `principal_groups` rows plus `principals.groups_observed_at`. Last-admin protection (RBAC-007) queries group membership, so it must be columns (S3). |
| R-27 | arch §E, 05 | `role_bindings(subject_kind, subject_ref, role, scope)`, `UNIQUE (subject_kind, subject_ref, role, scope)`, FK `role → roles.name` | Typed subject columns (`principal_id` FK, `group_issuer`, `group_name`), canonical `subject_key` for uniqueness, `scope` wire string plus `scope_project_id` FK, composite FK `(org_id, role) → roles(org_id, name)`; unique key includes `org_id`. |
| R-28 | arch §E | `roles.name` PK | PK `(org_id, name)`; built-ins seeded for `'default'`. |
| R-29 | arch §E, 05 | `tokens.argon2_hash` | `phc_hash` (a PHC string carries the parameters and salt). Adds `pepper_id`, `description`, `created_by`, `revoked_by`, `last_used_at`; `expires_at NOT NULL`. |
| R-30 | 06 | `applies.principal_id`, `request_id UNIQUE` | `applied_by` ActorRef; `UNIQUE (org_id, request_id)`; `diff_version` added (S3). |
| R-31 | 03, 05, 06, 10 | `*_by` / `created_by` as FK to `principals` | `ActorRef TEXT`, no FK (S8). Break-glass callers are not principals. FKs remain where the actor must be a principal: `approval_decisions.principal_id` (NULL only for `via = probe`, R71), `step_up_challenges.principal_id`, `tokens.principal_id`, `role_bindings.principal_id`. |
| R-32 | 08 | `params_json` | `spec_json` + `spec_version` (S3). `kind` CHECK dropped (provider kinds will grow). `updated_at` added. |
| R-33 | 10 | `relay_token_ct` (nonce ‖ ct ‖ tag in one BLOB) | `relay_token_nonce` + `relay_token_ct` + `relay_token_kek_id`, the same layout as `tool_secrets`, with all-or-none CHECKs. |
| R-34 | 10 | `tool_secrets` without `org_id`, `alg`, AAD fields; `created_by` FK `principals` | `org_id`, `alg`, `aad_context`, `updated_by` added; ActorRef instead of FK; ciphertext length bounded (≤ 64 KiB + tag). The AAD is computed from row columns only. |
| R-35 | 10 vs 06 | `tool_servers` without `desired`, `deleted_at`, `created_at` (06 `commit_apply` upserts desired rows) | Added `desired`, `spec_version`, `status_reason`, `created_at`, `deleted_at`. |
| R-36 | 06 | `agents.restart_request` | `restart_request_json` (naming S3). |
| R-37 | 03 vs 04/05 | `ApprovalRepo::decide` | `ApprovalRepo::decide_and_grant` (04/05 name; it does both). |
| R-38 | 04 vs 03 | `StopRepo::apply` | `StopRepo::engage` / `release` (03). |
| R-39 | 05 vs 03 | `StepUpRepo::{insert_challenge, get_challenge}` | `StepUpRepo::{create, get, fail, abandon_waiting}` (03). Consumption is part of `decide_and_grant`. |
| R-40 | arch §E | `plugins`, `labels`, `settings`, "an `outbox` table" | Defined in §2.2. The outbox is named `integration_outbox` to keep it distinct from `ledger_outbox`. |
| R-41 | RESOLUTIONS R71 | `approval_decisions.via IN ('oidc','slack','probe')` | No `IN` CHECK: `via` is an open set (S6) and v1 adds `device` (design/03 §3.15). The three R71 implication CHECKs stay, and `approval_decisions_one_probe` allows one probe decision per approval. Also tightened before 0001 froze: the `settings` bool CHECK requires a value, `role_bindings.subject_kind` is tied to its subject columns, `integration_outbox_dedupe` includes `org_id`, and the algorithm-specific lengths (`checkpoints.signature`, `ledger_keys.public_key`, `tool_secrets.nonce`) are implication CHECKs on the algorithm, so a new signing or sealing algorithm needs no rebuild (R107). |

### 2.5 Repository trait map

#### 2.5.1 Table → trait

| Table | Owning trait (`fort-store`) | Owning design doc |
|---|---|---|
| `schema_meta` | `MetaRepo` | 15 |
| `settings` | none in v0 — table only; `SettingsRepo` arrives with the first setting key (R66) | 15 |
| `plugins` | none in v0 — table only; `PluginRepo` arrives with the plugin host (v0.x, R66) | 15 |
| `labels` | `LabelRepo` (reads); written by `BundleRepo::commit_apply` | 15 |
| `integration_outbox` | none in v0 — table only; `IntegrationOutboxRepo` and its purge arrive with the first integration producer (R66) | 15 |
| `ledger_outbox` | `LedgerOutboxRepo` (drain); rows inserted by every unit of work marked ✉ below | 04 |
| `ledger_checkpoint_heads` | `CheckpointHeadRepo` (`all`, `save`, `accept_heads`) | 04 |
| `projects` | `ProjectRepo` | 06 |
| `bundles`, `applies`, `active_bundle` | `BundleRepo` | 01, 06 |
| `agents` | `AgentRepo` | 06 |
| `sandboxes` | `SandboxMapRepo` | 06 |
| `runtime_ops` | `RuntimeOpRepo` | 06 |
| `tool_servers` | `ToolServerRepo` | 10 |
| `tool_secrets` | `ToolSecretRepo` | 10 |
| `providers` | `ProviderRepo` | 08 |
| `principals`, `principal_groups`, `slack_links`, `tokens`, `roles`, `role_bindings` | `IdentityRepo` | 05 |
| `local_accounts`, `local_setup_tickets` | `LocalAccountRepo` (M25a; §2.2.3) | 18 |
| `step_up_challenges` | `StepUpRepo` | 03, 05 |
| `apply_step_ups` | `ApplyStepUpRepo` (M08h3, AUTH-019) | 03 |
| `approvals`, `approval_decisions` | `ApprovalRepo` | 03 |
| `grants` | `GrantRepo` | 03 |
| `stops` | `StopRepo` | 03 |
| ledger.db: `entries`, `checkpoints`, `ocsf_seen`, `ledger_meta`, `ledger_keys`, `streams` | `LedgerRepo` | 04 |
| `ext_<plugin>_*` | `PluginStorage` (v0.x, §2.6) | 15 |

#### 2.5.2 Shared store types (`fort-store::types`, re-exporting `fort-core`)

**What a store signature may name (architecture §B "Type placement", R78).** `fort-store` depends on `fort-core` only, so every type in a trait below is either (a) an `fort-core` type — ids, `TimestampMs`, `ActorRef`, `OrgId`, `ApplyId`, `EngineId`, `ProjectState`, `AgentRef`/`AgentIds`, the approval, grant, stop and step-up domain types (design/03 §2.1), the ledger types including `LedgerDraft` and its aliases `SystemRecord`/`ToolsRecord` (design/04 §2.2, §2.7), the provider types (design/08 §2.1) and the tool-host data types `ToolServerId`, `SecretName`, `SecretKind`, `SecretMeta`, `ToolServerStatus` (`fort-core::toolhost`, design/10 §2.2) — or (b) a record, command or row type declared in **`fort-store::types`** by M01e, field lists derived from the §2.2/§2.3 columns. Never a type of `fort-toolhost`, a warden crate or the API. The (b) list, complete for v0:

| Repo | Store-local types |
|---|---|
| Meta, labels, outbox | `MetaKey`, `InstallId`, `SchemaVersions`, `EntityKind`, `Label`, `LabelSelector`, `OutboxItem`, `OutboxId`, `OutboxBacklog` |
| Projects, bundles | `ProjectQuery`, `Project`, `StoredBundle`, `ActiveBundle`, `BundleSummary`, `ApplyRecord`, `StageApply`, `CommitApply` |
| Agents, sandboxes, ops | `AgentQuery`, `AgentRecord`, `AgentTransition`, `DeploymentRead`, `BeginGeneration`, `RestartRequest`, `SandboxRecord`, `LinkSandbox`, `RecordPolicy`, `RuntimeOp`, `NewRuntimeOp`, `OpOutcome` |
| Probe (R79) | `ProbeRows`, `ProbeIds` |
| Tools | `ToolServerQuery`, `ToolServerRecord`, `SealedBlob` (`{nonce, ciphertext, kek_id}`), `StoredSecret`, `ResealError` |
| Providers, identity | `ProviderQuery`, `Principal`, `PrincipalFilter`, `NewUser`, `UserSeen`, `NewServiceAccount`, `DeletedServiceAccount`, `NewToken`, `TokenInfo`, `StoredToken`, `Role`, `NewBinding`, `BindOutcome`, `Binding`, `BindingFilter`, `AuthzSnapshot`, `AdminHolders` |
| Approvals, grants, stops | `OpenRow`, `DecisionUnit`, `DecideRow`, `ApprovalFilter`, `ConsumeRow`, `StopUnit`, `EngageRow`, `ReleaseUnit` |
| Ledger (`ledger.db`) | `LedgerMeta`, `StreamHead`, `Checkpoint`, `AppendBatch`, `AppendOutcome`, `EntryQuery`, `EntryPage`, `StreamSummary`, `LedgerSnapshot` (trait), `LedgerKey` |
| Added by M01e (field and enum types the rows above need) | `Desired`, `ApplyState`, `DesiredProject`, `DesiredAgent`, `DesiredToolServer`, `LabelTarget`, `BundleLabel`, `AgentStatus`, `RestartMode`, `OpKind`, `OpState`, `SecretOwner`, `PhcHash`, `BindingSubject` |

Every crate that names one of these (approvals, gate, ledger, authn, authz, toolhost, notify-slack, reconciler, api) depends on `fort-store` in the architecture §B table, so none of them has to move to core; a crate that does not depend on the store (core, config, proto, inspect, policy, cedar, openshell, operator-mcp) never names them.

```rust
pub use fort_core::{OrgId, TimestampMs, ActorRef};       // OrgId("default") in v0; TimestampMs(i64) ms UTC
pub struct Page { pub limit: u32 /* 1..=500, default 100 */, pub after: Option<PageToken> }
pub struct PageOf<T> { pub items: Vec<T>, pub next: Option<PageToken> }
pub struct PageToken(String);   // opaque, keyset-encoded (never OFFSET)

#[derive(Debug, thiserror::Error)]
pub enum StoreError {           // design/06 §2.9, extended; no driver type inside (ARC-014)
    #[error("database busy")] Busy,
    #[error("conflict")] Conflict,                          // compare-and-swap failed
    #[error("not found")] NotFound,
    #[error("constraint: {0}")] Constraint(&'static str),   // index/constraint name, e.g. "approvals_one_pending"
    #[error("schema {found} newer than binary {supported}")] SchemaTooNew { found: i64, supported: i64 },
    #[error("storage full")] Full,
    #[error("corrupt")] Corrupt,                            // integrity failure, or unknown enum value read
    #[error("io")] Io,
    #[error("not implemented")] NotImplemented,             // skeleton bodies until the owning task lands
}
```

Every trait has a fake in `fort-testkit` that passes `fort_store::conformance` (M01e; `<module>::run(fresh)` per module). Every method is one transaction. Callers never hold a transaction (engineering-standards §2).

#### 2.5.3 Traits and main methods

✉ = also inserts `ledger_outbox` rows in the same transaction (LED-017). Signatures list the main methods; component docs may add read helpers with the same conventions.

```rust
#[async_trait] pub trait MetaRepo: Send + Sync {
    async fn get(&self, key: MetaKey) -> Result<Option<String>, StoreError>;
    async fn init(&self, install_id: InstallId, version: &str, now: TimestampMs) -> Result<(), StoreError>;  // first start
    async fn schema_versions(&self) -> Result<SchemaVersions, StoreError>;   // {state, ledger, plugins: [(name, v)]}
    async fn record_opened(&self, version: &str) -> Result<(), StoreError>;  // every start: last_opened_by_version
}
// No SettingsRepo, PluginRepo or IntegrationOutboxRepo in v0 (R66): `settings`, `plugins` and `integration_outbox`
// are created by 0001_initial.sql so later releases need no rebuild, but each table's repository trait, testkit fake,
// conformance suite and maintenance job are written with the first feature that produces rows for it (v0.x).
#[async_trait] pub trait LabelRepo: Send + Sync {
    async fn for_entity(&self, org: &OrgId, kind: EntityKind, id: &str) -> Result<Vec<Label>, StoreError>;
    async fn select(&self, org: &OrgId, kind: EntityKind, sel: &LabelSelector, page: Page) -> Result<PageOf<String>, StoreError>;
}
#[async_trait] pub trait CheckpointHeadRepo: Send + Sync {                   // design/04 §3.7, SEC-007
    async fn all(&self, org: &OrgId) -> Result<Vec<CheckpointRef>, StoreError>;   // ORDER BY stream_id; one bad row fails the read (Corrupt)
    async fn save(&self, org: &OrgId, heads: &[CheckpointRef], at: TimestampMs) -> Result<(), StoreError>;
        // one tx, each stream's row replaced (a lower head too); a stream named twice is Constraint("ledger_checkpoint_heads"), nothing written
    async fn accept_heads(&self, org: &OrgId, epoch: u32, heads: &[CheckpointRef], at: TimestampMs) -> Result<(), StoreError>;
        // SPA-474, one tx: refused (Constraint("ledger_rollback_not_suspected")) unless the rollback flag is set; the batch becomes exactly the saved set of the org, its epoch is recorded and the flag is cleared; any failure leaves flag, rows and epoch as they were
}
#[async_trait] pub trait LedgerOutboxRepo: Send + Sync {                     // design/04 §2.8
    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError>;   // ORDER BY id
    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError>;
    async fn backlog(&self) -> Result<OutboxBacklog, StoreError>;                 // {count, oldest_at} (design/05 §3.10)
}

#[async_trait] pub trait ProjectRepo: Send + Sync {                          // design/06
    async fn list(&self, q: ProjectQuery) -> Result<PageOf<Project>, StoreError>;
    async fn resolve(&self, org: &OrgId, id_or_name: &str) -> Result<Option<Project>, StoreError>;
    /// ✉ An empty project (`present`, `pending`) and its `project_created` entry in one tx (M24a, API-011); with `req`,
    /// the request record `{"project_id": …}` in the same tx. A live name is `Constraint("projects")`, a live `absent`
    /// one (removal unfinished, S9/R55) is `Conflict`, a record that is not this project's `project_created` on `system`
    /// is `Constraint("project_record")`.
    async fn create(&self, p: NewProject, rec: LedgerDraft, req: Option<&RequestKey>) -> Result<Project, StoreError>;
    async fn set_state(&self, id: ProjectId, s: ProjectState, reason: &str, now: TimestampMs) -> Result<(), StoreError>;
}
#[async_trait] pub trait BundleRepo: Send + Sync {                           // design/01 + design/06
    async fn get(&self, h: &BundleHash) -> Result<Option<StoredBundle>, StoreError>;
    async fn active(&self, org: &OrgId) -> Result<Option<ActiveBundle>, StoreError>;
    async fn list(&self, page: Page) -> Result<PageOf<BundleSummary>, StoreError>;
    async fn find_apply_by_request(&self, org: &OrgId, r: Uuid) -> Result<Option<ApplyRecord>, StoreError>;
    /// tx: INSERT bundle ON CONFLICT DO NOTHING (POL-001 idempotent); INSERT applies(staged); CAS expected active hash.
    async fn stage_apply(&self, s: StageApply) -> Result<ApplyRecord, StoreError>;
    /// tx ✉: active_bundle := hash; upsert projects/agents/tool_servers desired rows (agents.policy_apply_id := this apply
    ///       for every agent added or changed in any section incl. rules, R73); replace bundle-sourced labels;
    ///       applies -> committed; ledger_outbox bundle_applied + agent_desired per changed agent (design/04 §2.3).
    ///       Returns the bundle's AgentIds (every AgentKey → AgentRef, existing or new ids) for GateRegistry::load_bundle (R80).
    async fn commit_apply(&self, c: CommitApply) -> Result<(ApplyRecord, AgentIds), StoreError>;
    async fn abort_apply(&self, id: ApplyId, reason: &str, now: TimestampMs) -> Result<(), StoreError>;
    async fn staged_applies(&self) -> Result<Vec<ApplyRecord>, StoreError>;
}
#[async_trait] pub trait AgentRepo: Send + Sync {                            // design/06
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError>;
    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError>;
    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError>;   // excludes project `fort-probe` (design/06 §3.5.1)
    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError>;          // CAS (status, generation)
    // `t.read_restart`: the restart request is replaced only while the row still holds the one read (owner decision 9 on #166);
    // `t.read_deployment: Option<DeploymentRead>` (bundle, intent hashes, apply): with `Some`, `Conflict` unless the row
    // still holds that deployment, checked in the same tx (coordinator decision on #184, issuecomment-6707264943).
    /// tx: agents.generation += 1, status = creating; INSERT runtime_ops(issued).
    async fn begin_generation(&self, b: BeginGeneration) -> Result<(AgentRecord, RuntimeOp), StoreError>;
    /// tx: set the two stored intent hash columns (static, network; `intent_hash` is derived from them) of each listed
    /// live, non-probe agent; rows whose hashes already match are skipped and not counted. Used only by the start-up
    /// re-hash after a config change (design/06 §3.13, R90).
    async fn refresh_intent_hashes(&self, updates: &[(AgentId, IntentHashes)]) -> Result<u32, StoreError>;
}
/// Rows of the reserved project `fort-probe` (design/16 §3.2, design/06 §3.5.1, R79). The only writer of such rows;
/// ProbeRunner (fort-api::probe) and the start-up cleanup are its only callers. Implemented in M08f.
#[async_trait] pub trait ProbeRepo: Send + Sync {
    /// INSERT bundle ON CONFLICT DO NOTHING; no `applies` row, `active_bundle` untouched (agents.bundle_hash is an FK).
    async fn put_bundle(&self, b: &StoredBundle) -> Result<(), StoreError>;
    /// tx ✉: upsert project `fort-probe` and insert its tool-server and agent rows with apply_id = probe_id,
    ///       applied_by = system, agents.policy_apply_id NULL; outbox `agent_desired {apply_id: probe_id}` per agent.
    ///       ProbeRows { probe_id: ApplyId, bundle_hash, tool_server: DesiredToolServer,
    ///       agents: Vec<DesiredAgent> }. Returns ProbeIds { probe_id, project: ProjectId,
    ///       tool_server: ToolServerId, agents: AgentIds } — the ids GateRegistry::load_probe_bundle needs (R80).
    async fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> Result<ProbeIds, StoreError>;
    /// tx ✉: soft-delete (design/15 S9) every row of this probe run; approvals/grants follow refuse_for_agent(agent_removed).
    async fn remove_rows(&self, probe: &ProbeIds, now: TimestampMs) -> Result<(), StoreError>;
    /// Non-deleted `fort-probe` rows grouped by run (earlier runs after a crash or `keep_on_failure`, and a run in
    /// progress), for the start-up cleanup, `RunProbe`'s `probe_cleanup_pending` check and adoption's probe branch (R101, R102).
    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError>;
}
#[async_trait] pub trait SandboxMapRepo: Send + Sync {                       // design/06
    async fn live_for_agent(&self, a: AgentId) -> Result<Option<SandboxRecord>, StoreError>;
    async fn by_sandbox_id(&self, id: &SandboxId) -> Result<Option<SandboxRecord>, StoreError>;
    async fn by_name(&self, ws: &WorkspaceRef, n: &SandboxName) -> Result<Option<SandboxRecord>, StoreError>;
    async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError>;                         // gate/relay index at start
    /// tx: INSERT sandboxes; runtime_ops -> succeeded; agents.status.
    async fn link(&self, l: LinkSandbox) -> Result<SandboxRecord, StoreError>;
    async fn record_policy(&self, p: RecordPolicy) -> Result<(), StoreError>;
    async fn end(&self, id: &SandboxId, at: TimestampMs) -> Result<(), StoreError>;
}
#[async_trait] pub trait RuntimeOpRepo: Send + Sync {                        // design/06
    // Also issue_stop, stop_journal, finish_stop, abandon_unsent_stop and observe_legacy_stop:
    // exact signatures/CAS are in plans/M08s1/impl-plan.md and plans/M08s1/stop-protocol.md §§6.5–6.8.
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError>;
    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError>;
    // Recovery obligations, inclusive updated_at >= since, ordered by (updated_at,id).
    // Sent abandoned/uncertain failed writes and sent Stop failures except denied/not_found.
    // Owned Stops follow settlement debt: includes Issued/attempts=0, interrupted or uncertain
    // returned calls and pending-return observations; excludes terminal and legacy-observed rows.
    // Unsupported implementations return NotImplemented, never an empty success.
    async fn unsettled_writes(&self, since: TimestampMs) -> Result<Vec<RuntimeOp>, StoreError>;
    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError>;   // any state; design/07 §3.6 attribution
    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError>;
    async fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> Result<(), StoreError>;
    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError>;
}
#[async_trait] pub trait ToolServerRepo: Send + Sync {                       // design/10
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError>;
    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError>;   // excludes project `fort-probe` (design/06 §3.5.1)
    async fn set_status(&self, id: &ToolServerId, s: &ToolServerStatus, now: TimestampMs) -> Result<(), StoreError>;
    async fn set_rev(&self, id: &ToolServerId, rev: u32, container: &str, now: TimestampMs) -> Result<(), StoreError>;
    async fn set_relay_token(&self, id: &ToolServerId, t: &SealedBlob, now: TimestampMs) -> Result<(), StoreError>;
}
#[async_trait] pub trait ToolSecretRepo: Send + Sync {                       // design/10 §2.3 — ciphertext only
    /// tx ✉: version += 1 (or 1), which must equal `version`, the one `s` is sealed for (else Conflict, nothing
    /// written); overwrite sealed value; ledger tool_secret_set {project_id, name, version, by}; with `req`, its api_requests row.
    async fn put_sealed(&self, p: &ProjectId, n: &SecretName, k: SecretKind, s: &SealedBlob, version: u32, by: &ActorRef,
        rec: ToolsRecord, req: Option<&RequestKey>) -> Result<u32, StoreError>;
    async fn get_sealed(&self, p: &ProjectId, n: &SecretName) -> Result<Option<StoredSecret>, StoreError>;
    async fn list_meta(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, StoreError>;
    async fn delete(&self, p: &ProjectId, n: &SecretName, by: &ActorRef, rec: ToolsRecord) -> Result<(), StoreError>;   // ✉
    /// tx: re-seal every tool_secrets row and every tool_servers relay token under the new KEK (all or nothing).
    /// `for<'a>` is spelled out: #[async_trait] would otherwise pin the argument's lifetime to the call.
    async fn reseal_all(&self, f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync)) -> Result<u64, StoreError>;
}
#[async_trait] pub trait ProviderRepo: Send + Sync {                         // design/08
    async fn insert(&self, p: &ProviderRecord, rec: SystemRecord) -> Result<(), StoreError>;    // ✉ provider_registered
    async fn set_status(&self, id: &ProviderId, s: ProviderStatus, rec: Option<SystemRecord>) -> Result<(), StoreError>;  // ✉
    async fn mark_rotated(&self, id: &ProviderId, by: &ActorRef, rec: SystemRecord) -> Result<(), StoreError>;  // ✉
    async fn delete(&self, id: &ProviderId, rec: SystemRecord) -> Result<(), StoreError>;       // ✉ hard delete
    async fn list(&self, q: ProviderQuery) -> Result<Vec<ProviderRecord>, StoreError>;
}
#[async_trait] pub trait IdentityRepo: Send + Sync {                         // design/05 §6 (full list there)
    async fn find_user_by_oidc(&self, org: &OrgId, iss: &IssuerUrl, sub: &str) -> Result<Option<Principal>, StoreError>;
    async fn find_by_slack(&self, t: &SlackTeamId, u: &SlackUserId) -> Result<Option<Principal>, StoreError>;
    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Result<Principal, StoreError>;                 // ✉
    /// tx (no outbox): last_seen_at; replace principal_groups rows; groups_observed_at.
    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> Result<(), StoreError>;
    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> Result<bool, StoreError>;   // no outbox; true once per placeholder
    /// tx ✉: principals.disabled_at; tokens.revoked_at for all; DELETE role_bindings of the SA.
    async fn delete_service_account(&self, id: &PrincipalId, rec: SystemRecord) -> Result<DeletedServiceAccount, StoreError>;
    async fn create_service_account(&self, a: &NewServiceAccount, rec: SystemRecord) -> Result<Principal, StoreError>; // ✉
    async fn set_disabled(&self, id: &PrincipalId, disabled: bool, at: TimestampMs, rec: SystemRecord) -> Result<(), StoreError>; // ✉
    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> Result<TokenInfo, StoreError>;               // ✉
    async fn find_token_by_prefix(&self, p: &TokenPrefix) -> Result<Option<StoredToken>, StoreError>;
    async fn revoke_token(&self, id: &TokenId, at: TimestampMs, rec: SystemRecord) -> Result<TokenInfo, StoreError>;  // ✉
    async fn put_role(&self, r: &Role, rec: SystemRecord) -> Result<(), StoreError>;                              // ✉
    async fn sync_builtin_roles(&self, cat: &[Role], rec: impl Fn(&Role) -> SystemRecord + Send) -> Result<u32, StoreError>; // ✉ per change
    async fn insert_binding(&self, b: &NewBinding, rec: SystemRecord) -> Result<BindOutcome, StoreError>;        // ✉ (none if Existing)
    async fn delete_binding(&self, id: &BindingId, rec: SystemRecord) -> Result<Binding, StoreError>;            // ✉
    async fn authz_snapshot(&self, org: &OrgId) -> Result<AuthzSnapshot, StoreError>;
    async fn admin_holders(&self, org: &OrgId, group_seen_after: TimestampMs) -> Result<AdminHolders, StoreError>;
    async fn link_slack(&self, id: &PrincipalId, t: &SlackTeamId, u: &SlackUserId, rec: SystemRecord) -> Result<(), StoreError>; // ✉
    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> Result<(), StoreError>;                 // ✉
}
#[async_trait] pub trait StepUpRepo: Send + Sync {                           // design/03 §2.3
    async fn create(&self, c: &StepUpChallenge) -> Result<(), StoreError>;   // enforces open-challenge cap → Constraint
    async fn get(&self, id: ChallengeId) -> Result<Option<StepUpChallenge>, StoreError>;
    async fn fail(&self, id: ChallengeId, f: StepUpFailure, now: TimestampMs) -> Result<(), StoreError>;
    async fn abandon_waiting(&self, now: TimestampMs) -> Result<u32, StoreError>;
    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<ChallengeId>, StoreError>; // ✉ sweeper (design/03 §3.10)
}
#[async_trait] pub trait ApprovalRepo: Send + Sync {                         // design/03 §2.3
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError>;           // ✉ Created | Existing
    /// tx ✉ (APR-006): conditional on approvals.state = 'pending' AND expires_at > now AND no active covering stop;
    /// via = probe only when the approval's project is named 'fort-probe' (else NotProbe), and any other via
    /// never on such an approval (else ProbeOnly) — design/03 §2.3, R71;
    /// refuse an approve whose grant_scope differs from an earlier approve's (ScopeMismatch, design/03 §3.15);
    /// INSERT approval_decisions; if approve count ≥ required_approvals (or decision = deny): approvals.state/decided_at,
    /// INSERT grants (approve); step_up_challenges.state = completed, consumed_at (WHERE consumed_at IS NULL AND
    /// binding_digest = u.binding_digest AND expires_at > now — both `challenge_id` and `binding_digest` are Some on the
    /// OIDC path, both None otherwise, else Constraint("decision_binding_digest"); design/03 §2.3, R98). If that challenge
    /// UPDATE matches 0 rows (wrong digest, already consumed, expired) the whole tx rolls back and returns
    /// DecideRow::ChallengeMismatch (R103); ledger_outbox approval_decided (+ grant_created), or, for an approve below
    /// quorum, approval_decision_recorded and DecideRow::Recorded { have, need }.
    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError>;
    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<ApprovalId>, StoreError>;     // ✉
    /// tx ✉: approvals -> refused; grants -> revoked; waiting challenges -> failed.
    async fn refuse_for_agent(&self, a: AgentId, before_gen: Option<Generation>, r: RefusalReason, now: TimestampMs)
        -> Result<Vec<ApprovalId>, StoreError>;
    /// tx ✉ (R72): listed pending approvals -> refused(r), listed active grants -> revoked(r), each conditional on its state.
    async fn refuse_and_revoke(&self, approvals: &[ApprovalId], grants: &[GrantId], r: RefusalReason, now: TimestampMs)
        -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError>;
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError>;
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError>;
    async fn get(&self, id: ApprovalId) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError>;
    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError>;
}
#[async_trait] pub trait GrantRepo: Send + Sync {                            // design/03 §2.3
    /// tx (no outbox; the gate's tool_call_decided entry records the consumed grant ids via LED-005): conditional decrement, all or none.
    async fn consume_many(&self, items: &[(GrantId, u32)], by: DecisionId, now: TimestampMs) -> Result<ConsumeRow, StoreError>;
    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError>;        // ✉
    async fn load_active(&self, now: TimestampMs) -> Result<Vec<Grant>, StoreError>;
}
#[async_trait] pub trait StopRepo: Send + Sync {                             // design/03 §2.3
    /// tx ✉: INSERT stops; agents.stopped = 1; covered approvals -> refused; covered grants -> revoked;
    /// covered waiting challenges -> failed; outbox on system and agent streams.
    async fn engage(&self, u: &StopUnit) -> Result<EngageRow, StoreError>;
    async fn release(&self, u: &ReleaseUnit) -> Result<(), StoreError>;      // ✉ stops.released_*, agents.stopped = 0
    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError>;
}
#[async_trait] pub trait LedgerRepo: Send + Sync {                           // design/04 §2.8 — ledger.db
    async fn meta(&self) -> Result<LedgerMeta, StoreError>;
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError>;            // from streams; verified against entries at start
    /// tx: INSERT entries (skip existing source_ref), ocsf_seen, checkpoints, ledger_keys (on key_introduced);
    /// upsert streams heads. The single ledger writer is the only caller (LED-010).
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError>;
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError>;
    async fn prune_ocsf_seen(&self, older_than: TimestampMs, limit: u32) -> Result<u64, StoreError>;
    /// tx: ledger_meta.purge_in_progress = '1'; DELETE entries prefix; INSERT purge entry; streams.first_seq/head;
    /// purge_in_progress = '0'.
    async fn purge_prefix(&self, s: &StreamId, to: Seq, purge: &SealedEntry) -> Result<u64, StoreError>;
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError>;
    async fn range(&self, s: &StreamId, from: Seq, to: Seq) -> Result<Vec<SealedEntry>, StoreError>;
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError>;
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError>;
    async fn quick_check(&self) -> Result<(), StoreError>;
}
```

Store-level maintenance (not a repository; called by the daemon's maintenance task): `fort_store::Maintenance::{optimize, incremental_vacuum, backup_into(path), integrity_check, wal_truncate, page_counts}` (`page_counts` returns `PageCounts { free, total }`; `fortd` computes the ratio).

**Signatures as implemented (M01e; `crates/fort-store/src/repos` is the code of this section).** The block above lists the main methods; the traits also carry the read helpers the component docs require: `LedgerRepo::{init_meta, last_checkpoints, checkpoints, free_bytes}` (design/04 §2.8), `ApprovalRepo::load_declined_since` (design/03 §2.3) and `IdentityRepo::{get_principal, list_principals, list_tokens, count_active_tokens, touch_token, list_roles, delete_role, list_bindings}` (design/05 §6). `BundleRepo::get_apply(id)` serves APR-003 rule (a) (`applies.applied_by` of `agents.policy_apply_id`). `DesiredAgent.change`/`sections` (core `AgentChange`/`AgentSection`) drive both `policy_apply_id` (any `Added`/`Changed`, R73) and the `agent_desired` rows `commit_apply` writes; `agents.bundle_hash` moves when `static_hash` or `network_hash` differs from the row (R9). In the same write, a live `crashed` or `failed` agent whose hashes change moves to `pending` with `status_reason = ''`, `failure_count = 0` and `failure_window_start`/`next_attempt_at` NULL (design/06 §3.5 row 26); an unchanged one keeps its status. `DecideRow::Recorded` reports an approve below `required_approvals`. `decide_and_grant` checks, in order and writing nothing on a refusal: the unit's own consistency (`Constraint` `decision_binding_digest`, `decision_via_challenge` — `via = oidc` iff a challenge —, `decision_actor`, `decision_grant` — the grant matches the approval row and `u.scope`); R71 (`NotProbe`/`ProbeOnly`); the row (`NotPending`, `Expired`, `Stopped`, and `PolicyApplyMoved`, for a deny too (M05b), when `agents.policy_apply_id` is no longer `DecisionUnit.expected_policy_apply`, closing the APR-003 rule (a) race); a missing approval is `NotFound`; the challenge (design/03 §2.3 note 2, `ChallengeMismatch`); then `AlreadyDecided` and `Constraint("approval_decisions_step_up")`. `refuse_and_revoke` also revokes the active grants of the listed approvals. `commit_apply` refuses any `fort-probe` row (`Constraint("fort_probe_only")`). `purge_prefix` refuses a `to` that is not below the head, not at or above `first_seq` or not covered by a checkpoint (`Constraint("purge_boundary")`), and a purge entry that does not continue the head (`entries_gapless`). `EntryQuery.streams` is `Option`: `Some(vec![])` matches nothing, `None` (every stream) only for callers allowed to read all. `find_token_by_prefix` returns the row in any state; the verifier checks revocation, expiry and the principal. `ProbeRepo` keeps the run id as label `fort.io/probe = <probe_id>` (`source = probe`) on each probe row, since probe rows have `policy_apply_id` NULL and no other column holds a run id; `leftovers` groups by it, so `create_rows` and `remove_rows` also write `labels`. `StepUpRepo::create` takes the configured `max_open` cap. `ApprovalRepo::open` does not check stops (the gate does). The block above still shows the older challenge condition and check order; design/03 §2.3 note 2 and this paragraph replace them. The conformance suite has one `run(fresh)` per module: meta, outbox, projects, labels, bundles (with probe rows), sandboxes, runtime_ops, tool_secrets (with relay tokens), providers, identity, approvals (with step-up challenges and grants), stops and ledger. `GrantRepo::for_approval` reads an approval's grant in any state, so the suite's "writes nothing" snapshots also see a grant inserted and revoked. `Principal.groups` carries the cached `principal_groups`; `AgentQuery.status` filters by status; `EntryQuery` follows design/04 §2.9 (`streams`, `from_seq`, `provider`, `descending`, `limit` up to 1000). `Maintenance` is a trait implemented on `SqliteDb`, and `incremental_vacuum` takes `max_pages`. Differences from the block: `find_apply_by_request` takes the request id as `&OpId` (core's UUIDv4 type; no `uuid` dependency); `put_role`, `delete_role`, `list_roles`, `list_tokens` and `sync_builtin_roles` take `&OrgId` like the other tenant reads; `sync_builtin_roles` takes `rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync)` so the trait stays object-safe; `ProbeRows` carries a `DesiredToolServer` and `Vec<DesiredAgent>` (an `agents` row needs its image and spec, not only its hashes); `AuthzSnapshot` has no `revision` (no column holds one; `fort-authz` counts changes in memory). `append_batch` refuses a batch whose non-skipped entries do not continue each stream's head (`seq` = head + 1, `prev_hash` = head hash; a new stream starts at 1) with `Constraint("entries_gapless")`; a `PageToken` the store cannot decode is `Constraint("page_token")`; a `reseal_all` callback error rolls back and returns `Corrupt`.

#### 2.5.4 Unit-of-work methods that span tables

| Method | Tables written in one `state.db` transaction |
|---|---|
| `ApprovalRepo::open` | `approvals`, `ledger_outbox` |
| `ApprovalRepo::decide_and_grant` | `approval_decisions`, `approvals` (state, decided_at), `grants`, `step_up_challenges` (state, consumed_at), `ledger_outbox` |
| `ApprovalRepo::expire_due` | `approvals`, `ledger_outbox` |
| `ApprovalRepo::refuse_for_agent` | `approvals`, `grants`, `step_up_challenges`, `ledger_outbox` |
| `ApprovalRepo::refuse_and_revoke` | `approvals`, `grants`, `ledger_outbox` |
| `GrantRepo::expire_due` | `grants`, `ledger_outbox` |
| `StepUpRepo::expire_due` | `step_up_challenges`, `ledger_outbox` |
| `StopRepo::engage` | `stops`, `agents` (stopped), `approvals`, `grants`, `step_up_challenges`, `ledger_outbox` |
| `StopRepo::release` | `stops`, `agents`, `ledger_outbox` |
| `BundleRepo::stage_apply` | `bundles`, `applies` |
| `BundleRepo::commit_apply` | `active_bundle`, `applies`, `projects`, `agents`, `tool_servers`, `labels`, `ledger_outbox` |
| `AgentRepo::begin_generation` | `agents`, `runtime_ops` |
| `ProbeRepo::create_rows` | `projects`, `tool_servers`, `agents`, `labels`, `ledger_outbox` |
| `ProbeRepo::remove_rows` | `agents`, `tool_servers`, `approvals`, `grants`, `step_up_challenges`, `ledger_outbox` (the `fort-probe` project, reused by every run, and the run's labels stay) |
| `SandboxMapRepo::link` | `sandboxes`, `runtime_ops`, `agents` |
| `IdentityRepo::delete_service_account` | `principals`, `tokens`, `role_bindings`, `ledger_outbox` |
| `IdentityRepo::touch_user` | `principals`, `principal_groups` |
| `IdentityRepo::{create_user, create_service_account, insert_token, revoke_token, put_role, delete_role, insert_binding, delete_binding, link_slack, unlink_slack, set_disabled, sync_builtin_roles}` | the identity table(s) involved + `ledger_outbox` |
| `ProviderRepo::{insert, set_status, mark_rotated, delete}` | `providers`, `ledger_outbox` |
| `ToolSecretRepo::{put_sealed, delete}` | `tool_secrets`, `ledger_outbox` |
| `ToolSecretRepo::reseal_all` | `tool_secrets`, `tool_servers` (relay tokens) |
| `LedgerRepo::append_batch` (ledger.db) | `entries`, `ocsf_seen`, `checkpoints`, `ledger_keys`, `streams` |
| `LedgerRepo::purge_prefix` (ledger.db) | `ledger_meta`, `entries`, `streams` |

### 2.6 Plugin storage

Plugins are separate processes speaking `proto/fort/plugin/v1` (architecture §I). Some plugin kinds, such as a limiter, need persistent state. They get it through fortd, never by opening a database.

#### 2.6.1 Names and namespace

| Item | Rule |
|---|---|
| Plugin name | `^[a-z][a-z0-9]{1,23}$` (no `_`, so the prefix parse is unambiguous); unique per install (`plugins.name`) |
| Plugin tables, indexes | `ext_<plugin>_<name>`, where `<name>` matches `^[a-z][a-z0-9_]{0,40}$` and does not start with `_` |
| Migration tracking table | `ext_<plugin>__migrations` (the double underscore is reserved for it) |
| Settings keys | `ext.<plugin>.<name>` in `settings` |
| Labels | `source = 'plugin:<plugin>'` |

#### 2.6.2 The storage package

A plugin ships its storage as a package embedded in its artefact: `storage/migrations/NNNN_<desc>.sql` plus `storage/statements.toml`, which lists the named statements the plugin may run. Example:

```toml
[statements.reserve]
kind = "write"                     # read | write
sql  = "INSERT INTO ext_lim_counters (org_id, agent_id, window_start, used) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (org_id, agent_id, window_start) DO UPDATE SET used = ext_lim_counters.used + excluded.used"
params = ["text", "text", "int", "int"]
```

`fort plugin add <name> --package <dir|image>` copies the package to `/var/lib/fort/plugins/<name>/storage/` (mode 0640, owner `fort`) and computes `storage_sha256 = sha256(JCS(sorted [{path, sha256}]))`. The operator pins that value in config:

```toml
[[plugins]]
name = "lim"
kind = "limiter"
endpoint = "unix:/run/fort/plugins/lim.sock"
storage_sha256 = "…64 hex…"
```

At runtime the plugin's `Describe` must report the same `storage_sha256`. If it does not, the plugin goes to status `incompatible`, and every call to it fails closed.

#### 2.6.3 Lint (run at `plugin add` and at every start; any finding rejects the whole package)

Every migration and statement is parsed with `sqlparser` (SQLite dialect) and then prepared against a scratch copy of the schema. It must satisfy all of these:

- **DDL** (migrations): only `CREATE TABLE ext_<plugin>_*`, `CREATE [UNIQUE] INDEX ext_<plugin>_* ON ext_<plugin>_*`, and `ALTER TABLE ext_<plugin>_* ADD COLUMN`. Every table has `org_id TEXT NOT NULL DEFAULT 'default'` and is `STRICT`. FKs may reference only the plugin's own tables. The portable-subset rules of §2.1.4 apply. No triggers, views, virtual tables, `ATTACH`, `PRAGMA`, `VACUUM`, or `DROP`. The one exception is `DROP` of the plugin's own table, which needs the `arc:destructive` marker.
- **Statements**: exactly one `SELECT`, `INSERT`, `UPDATE` or `DELETE` (with optional `RETURNING`). Every table reference, including those in subqueries, CTEs and joins, is an `ext_<plugin>_*` table. Only positional parameters are allowed, and their count and types match `params`. Functions come from an allowlist (`COALESCE`, `MIN`, `MAX`, `SUM`, `COUNT`, `ABS`, `LENGTH`). There is no reference to `sqlite_*` and no `ATTACH`.
- **Core never references `ext_*`.** The core lint fails if any core migration or `query!` names an `ext_` table.
- **Tracking tables are exempt.** `ext_<plugin>__migrations` is created and written by sqlx's `Migrator` (§2.6.4) as sqlx's own, non-`STRICT` table without `org_id`; the portability and schema lints skip its DDL (M0: L-L7).

#### 2.6.4 Applying plugin migrations (startup, OPS-004 extended)

```text
1. core state migrations; core ledger migrations                         (design/11 §3.10, unchanged)
2. for each plugin in config, enabled, sorted by name:
     pkg = /var/lib/fort/plugins/<name>/storage; verify storage_sha256 == pinned      else status=incompatible; continue
     lint(pkg)                                                            else status=incompatible; continue
     pending = migrations not in ext_<name>__migrations
     if pending non-empty and no state.db backup taken in step 1: VACUUM INTO backup (R26), integrity_check
     m = Migrator::with_migrations(pkg.migrations); m.dangerous_set_table_name("ext_<name>__migrations")
     m.run(state_write_conn)                     -- each migration in its own transaction; checksums immutable
       error -> status=incompatible (reason migration_failed | checksum_mismatch); core continues; ledger system
                plugin_storage_failed {plugin, version, reason}
     ok    -> ledger system plugin_storage_migrated {plugin, from, to}
3. load state, bind listeners, READY=1
```

Plugin migrations never block core start. A plugin whose storage is unusable is not called, and its kind's fail-closed rule applies (for example, a limiter that is unavailable makes the check deny, and a signal that is unavailable makes it ask). Plugins that are not registered in config get no tables. Unregistering a plugin keeps its tables. `fort plugin remove <name> --purge-data` drops `ext_<name>_*` and the tracking table in one transaction and writes `system: plugin_data_purged`.

**sqlx support (confirmed, M0: L-L7, spike/evidence/L-L7/).** docs.rs for sqlx 0.9.0 lists `Migrator::dangerous_set_table_name(&mut self, impl Into<Cow<'static, str>>)` and `Migrator::with_migrations(Vec<Migration>)`. That is enough to run a runtime-loaded migration set against its own tracking table. M0 confirmed all three points on SQLite: runtime-built `Migration`s with a custom tracking table work; a checksum mismatch fails with `VersionMismatch` and a missing applied version with `VersionMissing`; each migration runs in its own transaction. The Migrator approach above stays; the fallback below is kept for reference only. **Fallback** (not needed at sqlx 0.9.0): a core migration adds

```sql
CREATE TABLE plugin_migrations (
  plugin        TEXT    NOT NULL REFERENCES plugins (name) ON DELETE CASCADE,
  version       INTEGER NOT NULL,
  description   TEXT    NOT NULL,
  checksum      BLOB    NOT NULL CHECK (length(checksum) = 48),   -- sha384, as sqlx
  applied_at    INTEGER NOT NULL,
  execution_ms  INTEGER NOT NULL,
  PRIMARY KEY (plugin, version)
) STRICT;
```

and `fort-store::plugin::migrate` runs each pending migration in its own transaction, inserting the `plugin_migrations` row in that same transaction. A checksum mismatch on an applied version makes the plugin `incompatible`.

#### 2.6.5 Runtime access

- fortd serves `fort.plugin.v1.HostService` to each plugin on `/run/fort/plugins/<name>.host.sock`. The socket is mode 0660, its group is the plugin's own group, and the peer is checked with `SO_PEERCRED` against the registered uid or container.
- `Storage.Execute{statement, params}` and `Storage.Query{statement, params, page}` run only named statements from the pinned package, with typed params (`int`, `text`, `blob`, `null`). `Storage.Batch{[Execute]}` runs up to 32 statements in one transaction.
- Limits: 1,000 rows and 1 MiB per response; 200 statements/s per plugin (token bucket, burst 400). Each write transaction goes through the single state.db writer and is bounded by `plugins.storage_tx_timeout_ms` (50).
- **Plugins never touch core tables.** They read core data only through capability-scoped HostService read RPCs, for example `GetDecisionContext` for signals and limiters, or `GetAgent`. There is no SQL path to core data.
- Plugin statements are not compile-time checked, because they come from outside the build. Their SQL is executed only by `fort-store::plugin`, and only after the lint and prepare above. This is the one sanctioned use of non-macro `sqlx` calls (Issue I-4).
- In-process built-ins (for example, a future built-in limiter) are core code. They use core migrations and core tables, not `ext_*` tables.

---

## 3. Behaviour

### 3.1 Opening databases and migrating (OPS-004, R26)

1. Create `/var/lib/fort/{state,ledger}.db` if they are missing. On creation, set `auto_vacuum = INCREMENTAL` before any table exists.
2. Apply the runtime pragmas of §2.1.3 on every connection.
3. Compare `max(_sqlx_migrations.version)` with the embedded maximum. If the database is newer, exit with status 78 (`StoreError::SchemaTooNew`).
4. If migrations are pending, check free space (size × 1.1 + 64 MiB), take a `VACUUM INTO` backup, check it (`PRAGMA integrity_check` for `state.db`; `PRAGMA quick_check` plus a hash-chain and checkpoint re-verification for `ledger.db`, M0 finding 14; fortd sends `EXTEND_TIMEOUT_USEC` meanwhile), and keep the newest 5. Then run `sqlx::migrate!("migrations/state")` and `sqlx::migrate!("migrations/ledger")`, each migration in its own transaction. Then run `ANALYZE` on the migrated database. Then record `system: schema_migrated` (design/11 §3.10).
5. Apply plugin migrations (§2.6.4).
6. First start only: `MetaRepo::init` writes `schema_meta` (`install_id`, `created_at`, `created_by_version`). On every start, `last_opened_by_version` is updated and `IdentityRepo::sync_builtin_roles` rewrites `permissions_json` of `builtin = 1` rows from the binary's catalogue. A changed row writes `role_put` to the outbox, so a v0.x permission added to `admin` arrives without a migration.
7. The outbox id generator is seeded with `max(ledger_outbox.id)`. New ids are monotonic and strictly greater than it, even if the wall clock moved backwards.
8. Verify the ledger: `streams` heads must equal `max(seq)`/hash per stream in `entries`. A mismatch means the ledger is not ready (LED-018).

`SqliteDb::open_read_only` (used by `fort doctor`, design/11 §3.6) is the one opener that skips steps 1, 4, 5 and 6: it never creates, migrates or writes, and both of its pools are read-only. `SqliteStore::state_only` builds the state repositories over a `state.db` opened that way, without `ledger.db`: it refuses any handle that was not opened read-only (`Constraint("not_read_only")`) or is not `state.db` (`Constraint("database_kind")`), every write through it fails, and `MetaRepo::schema_versions`, which needs both databases, returns `StoreError::Io`.

### 3.2 Maintenance task (one tokio task in `fortd`; times from the injected `Clock`)

| Job | Cadence | Action |
|---|---|---|
| `PRAGMA optimize` | every 6 h, and at clean shutdown | both DBs; SQLite runs `ANALYZE` only where statistics are stale |
| Incremental vacuum | every 24 h (first run 15 min after start) | if `freelist_count > 10 %` of `page_count`, `PRAGMA incremental_vacuum(4000)` repeated with a 50 ms gap until under 2 % (short write locks); at most 100 rounds per run, and a run that stops at that cap continues 1 min later |
| Full `VACUUM` | never automatic | `fort store vacuum --db state\|ledger` (fortd stopped; needs 2× file size free) |
| `ocsf_seen` prune | hourly | `DELETE … WHERE seen_ms < now − ledger.dedupe_ttl_secs`, 10,000 rows per statement (design/04) |
| Ledger retention | `ledger.retention.run_every_secs` when `max_age_days > 0` (first run 10 min after start) | design/04 §3.8: checkpoint-aligned prefix, signed `purge` entry, `purge_prefix`; incremental vacuum afterwards |
| Ledger checkpoint heads | after start, export, purge and shutdown, and every 60 s (SEC-007) | `CheckpointHeadRepo::save(org, fort_ledger::startup::checkpoint_heads(repo), now)`, never while a rollback is suspected (`StartupReport::healthy()` is false): a save replaces what is there, so one save after a flagged start would erase the evidence |
| `runtime_ops` purge | daily | final rows with `updated_at < now − store.retention.runtime_ops_days` |
| `api_requests` purge | hourly | `ApiRequestRepo::purge_before(now − 24 h, 10,000)` until fewer rows go; lookups already ignore older rows |
| Step-up challenge purge | daily | non-waiting rows with `created_at < now − store.retention.challenges_days` |
| Approval purge | daily, only if `store.retention.approvals_days > 0` | terminal approvals older than the cutoff, together with their `approval_decisions`, `grants` and `step_up_challenges` (children first, one transaction per 1,000 approvals). An approval whose grant is still `active` is kept. The ledger already holds the evidence. |
| WAL | continuous | `wal_autocheckpoint = 1000`; daily `wal_checkpoint(TRUNCATE)` for both DBs |

On Postgres (later), autovacuum replaces the vacuum and optimize jobs. The purge jobs are unchanged.

### 3.3 Evolution playbook

**M25a local accounts.** §2.2.3 records the forward-only 0008 evolution. Add
native local-kind rows through the local repository; never loosen the historical
OIDC CHECK, rebuild principals, change probe exceptions, or rewrite ledger rows.
Nullable epoch columns preserve legacy data; transactional guards enforce the
new method's consistency. M25b/c implement authentication/completion separately.

**(a) Adding the v0.x Limiter (rate, count and spend).** New tables only. Nothing existing changes.

```sql
-- migrations/state/00NN_limiter.sql
CREATE TABLE limit_counters (
  org_id        TEXT    NOT NULL DEFAULT 'default',
  agent_id      TEXT    NOT NULL REFERENCES agents (id) ON DELETE RESTRICT,
  limit_id      TEXT    NOT NULL,          -- rule id from the IR
  dimension     TEXT    NOT NULL,          -- calls | steps | spend_micro_usd | tokens (open set)
  window_start  INTEGER NOT NULL,          -- ms, aligned to window_ms
  window_ms     INTEGER NOT NULL CHECK (window_ms > 0),
  used          INTEGER NOT NULL DEFAULT 0 CHECK (used >= 0),
  reserved      INTEGER NOT NULL DEFAULT 0 CHECK (reserved >= 0),
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (agent_id, limit_id, dimension, window_start)
) STRICT;
CREATE INDEX limit_counters_gc ON limit_counters (window_start);              -- drop windows older than the longest window
CREATE TABLE limit_reservations (
  id            TEXT    NOT NULL PRIMARY KEY,
  org_id        TEXT    NOT NULL DEFAULT 'default',
  agent_id      TEXT    NOT NULL REFERENCES agents (id) ON DELETE RESTRICT,
  limit_id      TEXT    NOT NULL,
  dimension     TEXT    NOT NULL,
  window_start  INTEGER NOT NULL,
  amount        INTEGER NOT NULL CHECK (amount >= 0),
  state         TEXT    NOT NULL,          -- held | committed | released
  decision_id   TEXT    NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL
) STRICT;
CREATE INDEX limit_reservations_due ON limit_reservations (expires_at) WHERE state = 'held';
```

Steps:

1. Bundle `schema_version` 2 un-reserves `limits:` (POL-012). The IR gains a `limits` section with `ir_version` + 1, stored in the existing `bundles.ir_json`.
2. A new `LimitRepo`, with counters authoritative in memory and written through, like grants.
3. New ledger kinds `limit_reserved` (already a reserved name) and `limit_exceeded`, with `tool_call_decided` at `payload_version` 2 carrying `limits?: […]` (see f).
4. No existing table, column or entry is touched. If limiting were ever done by a plugin instead, the same tables would be `ext_<plugin>_*`.

**(b) Quorum approvals: moved into v0 (owner, 2026-11-04), mostly a data change.** Two-person approvals ship in v0 (design/03 §3.15, cards M23a–M23d). The schema needs only two nullable columns:

- `approvals.required_approvals` already allows 1–16; v0 writes 1..=5 (the rule's `ask.quorum`, raised to the `approvals.required_approvals` config floor).
- `approval_decisions_one_each` already enforces distinct approvers (APR-021), and `decide_and_grant` already compares the approve count with `required_approvals` (§2.5.3); M23b makes it count only approves that are not void. M23b adds the one-scope check (an approve whose `grant_scope` differs from an earlier approve's is refused, `DecideRow::ScopeMismatch`), returns `Recorded { have, need }`, and writes the below-quorum ledger kind instead of `approval_decided`.
- The policy key is `ask.quorum` (design/01 §2.4.6, POL-012 amended); the IR carries it as `AskOptions.required_approvals` (`IR_VERSION` 2).
- Ledger: an approve below quorum writes the new kind `approval_decision_recorded`; the approve that reaches quorum writes `approval_decided` and `grant_created` as before; a deny writes `approval_decided` (design/04 §2.3). No existing payload changes, so no `payload_version` moves.
- An approval stays `pending` until the approves reach `required_approvals`; a deny by any eligible approver ends it (APR-024).
- One forward migration (M23b): `approval_decisions.policy_apply_id`, `voided_at` and `void_reason`, so an earlier approve that fails the re-check at quorum stops counting but stays as a row (the step-up replay guard and the one-decision-per-principal index keep holding), with the ledger kind `approval_decision_voided` (design/03 §3.15, APR-022).

**(c) Multi-org.** `org_id` already exists everywhere it is needed (S1). What changes:

1. A new `orgs` table (`id`, `name`, `created_at`). Org resolution moves from config to request context: OIDC issuer → org mapping, tokens carry the org via `tokens.org_id`, and Slack team → org mapping uses a new table `org_slack_teams`.
2. Repository methods that take `&OrgId` stop receiving the constant. Core types already carry `org_id` (design/03 `Approval.org_id`).
3. Built-in roles are seeded per org at org creation (`sync_builtin_roles(org)`). `active_bundle` already has one row per org.
4. Review of the remaining global uniques:
   - `tokens_prefix` stays global, by design: it is looked up before the org is known.
   - `providers_profile` and `projects_live_workspace` stay global. OpenShell is install-wide, so the workspace name gains an org-derived prefix.
   - `slack_links_user` stays global (one Slack identity, one principal).
   - `bundles` stays content-addressed.
5. Ledger: `streams.org_id` is set per stream, and the `system` stream splits into `system` (install) and per-org streams (naming open, see §9).
6. Every new unique index includes `org_id`. Adding or replacing indexes is additive.

**(d) Moving to Postgres.**

1. **Driver and backend.** `fort-store` gains a `pg` module implementing the same traits, with `query!` metadata generated against Postgres. Repository conformance tests run against both. Callers do not change, because no sqlx type crosses the API (ARC-009/ARC-014). Config `store.backend = "postgres"`, `store.postgres_url_file = "/etc/fort/secrets/pg.url"`.
2. **Schema.** `migrations/postgres/{state,ledger}` are generated by `cargo xtask pg-translate` with the §2.1.4 mapping, plus the hand-written guard files. CI has applied them to a `postgres:17` container since v0.x (ARC-016). The ledger may live in the same Postgres database under schema `ledger`; the outbox stays even though one transaction could span both (uniform code path, LED-017 unchanged).
3. **Data.** `fort store migrate --to postgres --url-file <f>`, run with fortd stopped:
   1. Verify the SQLite DBs (`integrity_check`, full `fort ledger verify`).
   2. Create or verify the target at the same migration versions, with `LC_COLLATE = 'C'`.
   3. Copy tables in FK order with keyset pagination (5,000 rows per batch), translating 0/1 → boolean.
   4. Copy ledger entries byte-for-byte, in `(stream_id, seq)` order, with the guards active (inserts are allowed).
   5. Verify per table: row count and `sha256` over the canonical row encoding in PK order.
   6. Run `fort ledger verify` against the target.
   7. Write `store.backend` and record `system: store_migrated {from, to, tables, digests}` in the target.

   The source files are left untouched, which is the rollback path.

**(e) Renaming a column (two releases).** Example: `approvals.step_up` → `approvals.step_up_requirement`.

- Release N, `00NN_rename_step_up_a.sql`: `ALTER TABLE approvals ADD COLUMN step_up_requirement TEXT NOT NULL DEFAULT 'any'; UPDATE approvals SET step_up_requirement = step_up;`. The code reads the new column, writes both, and adds `step_up` to the deprecated-columns list in this doc. Rollback is restore-from-backup (OPS-004), so release N−1 never runs on this database.
- Release N+1, `00MM_rename_step_up_b.sql`: `-- arc:destructive approvals.step_up deprecated-in N` followed by `ALTER TABLE approvals DROP COLUMN step_up;`. This is allowed only for a column on the deprecated list from an earlier release, and only if SQLite can drop it directly (it is not in an index, key, FK, CHECK, partial-index predicate, or trigger). Otherwise the column stays forever and is still written (with its default) until a major release. A table rebuild is never used, and the `ledger.db` tables `entries` and `checkpoints` are never subject to this.

**(f) Adding a ledger entry kind: no migration.** Example: `limit_exceeded` (reserved).

0. Add the kind and its payload to the design/04 §2.3 catalogue (the only list `EntryKind` is built from).
1. Add the payload struct in `fort-core::ledger::payload` with `kind = "limit_exceeded"`, `payload_version = 1`, `deny_unknown_fields`.
2. Teach the verifier the kind. Older verifiers report `unknown_kind` for it, and the export manifest lists the kinds used, so a version mismatch is explicit.
3. Store it like any entry: `entries.kind` is open text and `entries.payload_version` is a column.

Changing an existing payload means `payload_version` + 1. Old entries are never rewritten, and readers handle every version they know. If the new kind needs a query column, a ledger migration adds a nullable column and an index. It is NULL for old entries, because backfill would mean an `UPDATE` on entries, which the guard trigger forbids.

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| Disk full (`SQLITE_FULL`/`ENOSPC`) | `StoreError::Full`. The gate denies (`arc_fail_store_*` / `arc_fail_ledger_disk`, LED-019), API writes return `UNAVAILABLE`, `Health` is degraded. No partial transaction is possible. |
| `SQLITE_BUSY` after `busy_timeout` | `StoreError::Busy`. Callers retry per their doc (gate: deny; apply: 3 retries). This should never happen with a single writer; the metric `fort_store_busy_total` alerts. |
| Corruption (`quick_check` fails at start, or `SQLITE_CORRUPT`) | fortd does not become ready. `doctor` points to restore from backup (design/11 §3.15) or `fort ledger recover` for ledger.db (design/04). |
| Unknown enum value read | `StoreError::Corrupt` with table/column in the log. The row is not interpreted. |
| Migration error | That migration's transaction is rolled back, fortd exits 78, and the backup remains. The operator restores or fixes forward with a new release. |
| Schema newer than binary | Exit 78 (OPS-004). |
| FK/CHECK/unique violation | `StoreError::Constraint(<index or constraint name>)`. Names are stable API for callers (for example `approvals_one_pending` → `Existing`). |
| Outbox backlog (ledger writer degraded) | Rows accumulate in `ledger_outbox`. Identity mutations are refused above 1,000 rows or 60 s (design/05 §3.10). Approval and stop transactions still commit (the fail-closed direction), and their facts reach the ledger when it recovers. |
| Crash between ledger.db commit and outbox delete | Next drain re-reads the rows. `entries_source_ref` makes the inserts no-ops (LED-017). |
| Plugin package missing, changed or failing lint | Plugin `incompatible`, ledger `plugin_storage_failed`; core unaffected; plugin kind fails closed. |
| Plugin exceeds storage rate | `RESOURCE_EXHAUSTED` to the plugin; counted in `fort_plugin_storage_throttled_total`. |
| Clock moves backwards | Outbox ids stay monotonic (§3.1 step 7). Timestamps are stored as given; design/03 APR-018 handles approvals. |

---

## 5. Configuration

`/etc/fort/fortd.toml`, section `[store]` (env `FORT_STORE_*`). Ledger keys stay under `[ledger]` (design/04).

| Key | Type | Default | Validation |
|---|---|---|---|
| `store.backend` | string | `"sqlite"` | `sqlite`; `postgres` is reserved and gives the startup error "not yet supported" in v0 |
| `store.state_path` | path | `/var/lib/fort/state.db` | absolute |
| `store.busy_timeout_ms` | u32 | 5000 | 100–60,000 |
| `store.read_pool_size` | u32 | 8 | 1–64 |
| `store.backups_keep` | u32 | 5 | 1–100 |
| `store.maintenance.optimize_every_secs` | u32 | 21,600 | 600–604,800 |
| `store.maintenance.vacuum_every_secs` | u32 | 86,400 | 3,600–604,800 |
| `store.maintenance.vacuum_freelist_ratio` | f32 | 0.10 | 0.01–0.9 (config only; no floats in the DB) |
| `store.retention.runtime_ops_days` | u32 | 30 | 1–3,650 |
| `store.retention.challenges_days` | u32 | 30 | 1–3,650 |
| `store.retention.approvals_days` | u32 | 0 (keep) | 0 or 30–36,500 |
| `plugins.storage_tx_timeout_ms` | u32 | 50 | 5–1,000 |
| `plugins.storage_rate_per_sec` | u32 | 200 | 1–10,000 |
| `[[plugins]].storage_sha256` | hex(64) | none | required when the plugin ships a storage package |

---

## 6. Storage — retention and sizes

### 6.1 Reference install

Assumptions: 10 agents; 1,000 governed tool calls per agent per day (10,000/day); about 1 model call per tool call; about 2 OCSF records per tool call and 2 per model call (measured, M0: L-H5 — middleware + `l7-mcp` per tool call, `l7` rest + NetworkActivity per model call, ≈ 1.25 KB compact body; design/04 §5); 1 % of calls ask; 5 applies/day; 100 human principals, 10 service accounts.

| Table | Rows/day | Steady or 1-year rows | Avg row (incl. indexes) | 1-year size | Retention |
|---|---|---|---|---|---|
| `entries` | ≈ 50,000 (10k decisions + 40k OCSF) | 18 M | ≈ 1.7 KiB (1.4 KiB JCS + ≈ 300 B across 8 indexes) | **≈ 30 GB** | forever by default (O6); opt-in purge |
| `checkpoints` | ≈ 15,000 (≈ 13 streams × ≤ 1,440 at the 60 s cadence) | 5.5 M | ≈ 0.6 KiB | ≈ 3 GB | forever (anchor purges) |
| `ocsf_seen` | 40,000 in / 40,000 out | ≈ 40,000 | ≈ 100 B | ≈ 4 MB | 24 h TTL |
| `streams`, `ledger_keys`, `ledger_meta` | — | ≈ 20 / 1 / 4 | — | < 1 MB | forever |
| `approvals` | 100 | 36,500 | ≈ 1.8 KiB (call_jcs) | ≈ 65 MB | keep (configurable) |
| `approval_decisions` | ≈ 95 | 35,000 | ≈ 0.4 KiB | ≈ 14 MB | with approvals |
| `grants` | ≈ 80 | 29,000 | ≈ 0.3 KiB | ≈ 9 MB | with approvals |
| `step_up_challenges` | ≈ 120 | ≈ 3,600 (30 d) | ≈ 0.4 KiB | ≈ 1.5 MB | 30 d after final |
| `bundles` | ≤ 5 (deduped) | ≤ 1,800 | ≈ 60 KiB (tar + IR + Cedar) | ≈ 110 MB | forever (evidence of enforced policy) |
| `applies` | 5 | 1,800 | ≈ 2 KiB | ≈ 4 MB | forever |
| `runtime_ops` | ≈ 20 | ≈ 600 (30 d) | ≈ 0.3 KiB | < 1 MB | 30 d |
| `api_requests` | ≈ 1 per write RPC with a `request_id` | ≈ that, over 24 h | ≈ 0.5 KiB | < 1 MB | 24 h |
| `sandboxes` | ≈ 3 | ≈ 1,100 | ≈ 0.4 KiB | < 1 MB | forever (maps old ledger entries) |
| `agents`, `projects`, `tool_servers`, `providers` | ≈ 0 | tens | ≤ 8 KiB (spec_json) | < 1 MB | forever (soft delete) |
| `principals`, `principal_groups`, `slack_links`, `tokens`, `roles`, `role_bindings` | ≈ 0 | ≤ 110 / ≤ 2,000 / ≤ 100 / ≤ 200 / ≤ 104 / ≤ 10,000 | small | < 5 MB | forever (tokens kept after revocation for audit) |
| `ledger_outbox` | ≈ 400 in/out | ≤ 1,000 (refusal threshold), normally < 10 | ≈ 1 KiB | < 1 MB | deleted on drain |
| `labels`, `settings`, `plugins`, `integration_outbox`, `schema_meta` | ≈ 0 | hundreds | small | < 1 MB | as stated in §3.2 |

Totals: about **33 GB/year for `ledger.db`** and **under 300 MB/year for `state.db`** at the reference load. The disk guards of design/04 (LED-019: 1 GiB minimum, 256 MiB critical) and `doctor`'s growth projection (free bytes ÷ 7-day average growth) make the operator size the volume or enable retention. Pre-migration `VACUUM INTO` backups of a large ledger.db cost time and space (Issue I-8).

### 6.2 Index justification

Every index in §2.2–§2.3 names the query it serves in its trailing comment, and none is speculative.

- On the hot path, the gate uses in-memory state only: grants, stops, sandboxes and approvals are loaded at start through `grants_active`, `stops_one_active`, `sandboxes_one_live` and `approvals_one_pending`. Index cost there is on writes only.
- The 8 indexes on `entries` cost about 300 B/entry (about 18 % of row size), and they serve `LedgerService.Query` filters (design/04 §3.11) and the operator MCP's `explain_denial` and `query_ledger`.
- Partial indexes keep the sweeper indexes (`approvals_due`, `grants_due`, `step_up_waiting`, `runtime_ops_open`) as small as the set of live rows.

---

## 7. Test vectors and acceptance tests

| Test | Input | Expected | Contract |
|---|---|---|---|
| `arc_011_migrations_immutable` | change one byte of `state/0001_initial.sql` vs `main` | `xtask check-migrations` fails naming the file | ARC-011 |
| `arc_012_org_id_present` | migrate empty DBs; read `pragma_table_info` for every table | every table not in the S1 exception list has `org_id TEXT NOT NULL DEFAULT 'default'` | ARC-012 |
| `arc_013_additive_only` | new migration `ALTER TABLE agents DROP COLUMN status_reason` without marker; `ADD COLUMN x INTEGER NOT NULL` without DEFAULT; `ALTER TABLE entries …` UPDATE | each rejected with finding `M001`, `M002`, `M003` | ARC-013 |
| `arc_013_v3_keeps_agents_and_adds_no_wait` | a version 2 `state.db` with an agent, then migration 0003 (§2.2.2) | version 3; the agent row kept with `stable_restart_count` and `stable_since` NULL; a negative count refused | ARC-013 |
| `arc_014_no_driver_types` | `cargo public-api -p fort-store` | no path under `sqlx::`, `libsqlite3_sys::` | ARC-009, ARC-014 |
| `arc_016_portable_lint` | snippets: `AUTOINCREMENT`; `ifnull(a,b)`; `datetime('now')`; `CREATE TRIGGER` outside block; column type `BOOLEAN`; column named `by`; `IS NOT '1'` outside block; `INSERT OR REPLACE`; `LIKE 'a%'` | findings `P001`…`P009`; the shipped migrations produce zero findings | ARC-016 |
| `schema_snapshot` | migrate empty DB | `sqlite_schema` dump matches `tests/snapshots/state_schema_v4.snap` / `ledger_schema_v1.snap` | — |
| `upgrade_from_n_minus_1` | fixture DBs of release N−1 with data | migrate succeeds, backups exist and pass their OPS-004 check, conformance suite passes | OPS-004 |
| `enf_008_one_pending` | two `open` for the same (agent, generation, grant_hash) | second returns `Existing(id)` (`approvals_one_pending`) | ENF-008 |
| `stp_one_active_stop` | two `engage` for one agent; then `release`; then `engage` | second → `Constraint("stops_one_active")`; third succeeds | STP-002 |
| `apr_006_crash_injection` | kill after each statement inside `decide_and_grant` (fault-injecting store) | either nothing or all of decision, approval state, grant, challenge consumption, outbox row | APR-006, LED-017 |
| `decide_rechecks_challenge_binding` (conformance, R103) | `decide_and_grant` with a challenge whose `binding_digest` differs from `u.binding_digest`; with an already consumed challenge; with an expired challenge; with `challenge_id`/`binding_digest` Some/None mismatched | first three → `DecideRow::ChallengeMismatch`, the fourth → `Constraint("decision_binding_digest")`; in every case no `approval_decisions`, `approvals`, `grants`, `step_up_challenges` or `ledger_outbox` change | APR-011, APR-006 |
| `led_017_redrain_idempotent` | crash after `ledger.db` commit and before outbox delete; restart | each fact appears once in `entries` (`entries_source_ref`) | LED-017 |
| `led_002_triggers` | `UPDATE entries SET kind = 'x'`; `DELETE FROM entries` outside purge; `purge_prefix` | abort, abort, success; checkpoints delete always aborts | LED-002 |
| `outbox_ids_monotonic` | generate ids with the clock moved back 10 s | ids strictly increasing | LED-017 |
| `rtm_005_store_scan` | register providers and tool secrets with marker values | marker plaintext appears in no column of state.db, its WAL, or backups | RTM-005, TLH-003 |
| `tool_secret_aad_binding` | copy a `tool_secrets` row's ciphertext to another name or version | `open` fails (`Decrypt`) | design/10 |
| `builtin_roles_sync` | DB with an outdated `admin.permissions_json` | startup rewrites it and writes one `role_put` outbox row | RBAC-001, RBAC-006 |
| `soft_delete_name_reuse` | remove agent `a`, re-add `a` | new `agents.id`; old row `deleted`; both resolve their ledger streams | RTM-004 |
| `plugin_lint_*` | packages that (1) create `agents_x`, (2) create `ext_other_t`, (3) a table without `org_id`, (4) a statement joining `approvals`, (5) `ATTACH`, (6) a trigger, (7) a valid package | 1–6 rejected with named findings; 7 accepted | ARC-015 |
| `plugin_migrations_isolated` | apply plugin `lim` v1, then change applied migration 0001 | first run creates `ext_lim__migrations`; second run marks `lim` `incompatible`; core starts; ledger `plugin_storage_failed` | ARC-015, ARC-011 |
| `conformance_*` | every repository trait, run against SQLite and the testkit fake | identical results | engineering-standards §2 |

---

## 8. Contracts

**Implements:**

- ARC-009: only `fort-store` has SQL and sqlx.
- ARC-010: `query!` only. The single plugin-statement exception is in §2.6.5 and Issue I-4.
- ARC-011: core and plugin migrations are immutable, enforced by sqlx checksums.
- OPS-004: migrate before listeners, `VACUUM INTO` backups, plugin migrations after core.
- LED-002: guard triggers, and no update path in `LedgerRepo`.
- LED-017: `ledger_outbox`, plus the `source_ref` unique index.
- Also supports: APR-006 (via LED-017), ENF-008 (`approvals_one_pending`), STP-002 (`stops_one_active`), RTM-004 (soft delete), RTM-005, RTM-008 (`sandboxes_one_live`), RBAC-001 (built-in seed + sync).

**New IDs (proposed; next free after ARC-011):**

- **ARC-012** — Every tenant-scoped table, core or plugin, has `org_id TEXT NOT NULL DEFAULT 'default'`. The only tables without it are the install-scoped exceptions listed in design/15 §2.1.1 S1. *Test:* `cargo xtask check-schema` (migrates empty DBs and inspects every table).
- **ARC-013** — Migrations are additive-only. A new migration may create tables and indexes, add nullable or defaulted columns, insert seed rows, and backfill `state.db` data. It may drop a column only with an `arc:destructive` marker naming a column deprecated in an earlier release. It never rebuilds a table or changes `entries`/`checkpoints` rows. *Test:* `cargo xtask check-migrations` (parses every migration added relative to `main`).
- **ARC-014** — The public API of `fort-store`, including `StoreError` and every trait signature, contains no type from `sqlx` or any database driver, and no backend-specific concept (rowid, pragma, connection, transaction handle). *Test:* `cargo public-api` denylist in CI.
- **ARC-015** — Plugin storage is isolated. A plugin's migrations and statements may reference only `ext_<plugin>_*` tables. Core code and core migrations never reference `ext_*`. Plugin tables exist only for plugins registered in config, are migrated after core migrations with their own tracking table, and a plugin's storage failure never prevents fortd from starting. Plugins have no direct database access. *Test:* plugin lint vectors + `plugin_migrations_isolated` e2e.
- **ARC-016** — Schema and store SQL stay inside the portable subset of design/15 §2.1.4. In v0 this is enforced by a lint that forbids SQLite-only syntax outside the enumerated dialect blocks. From v0.x, CI also applies the translated migrations to Postgres in a container and runs the repository conformance tests against it. *Test:* `cargo xtask check-sql-portable` (v0); CI job `pg-compat` (v0.x).

---

## 9. Open items

**[live]** (M0 spike)

1. sqlx 0.9 `Migrator::dangerous_set_table_name` + `with_migrations` + runtime-built `Migration` with the SQLite driver: the methods are listed on docs.rs for 0.9.0; behaviour and checksum validation need confirming. If they fail, use the fallback in §2.6.4. → resolved (M0: L-L7): works; Migrator approach kept.
2. The SQLite version bundled by `libsqlite3-sys` under sqlx 0.9 is ≥ 3.45 (needed: `STRICT` 3.37, `RETURNING` and `DROP COLUMN` 3.35, `PRAGMA optimize` auto-analysis 3.46). → resolved (M0: L-L6): 3.51.3.
3. `sqlx::query!` type inference for `STRICT` INTEGER booleans (expect `i64`; repositories use `as "x: bool"` overrides) and for nullable columns in partial-index tables. → resolved (M0: L-L6): as expected; `"x!"` caveat in §2.1.1.
4. Real ledger growth per agent under the SRE demo (OCSF records per call), which sets the §6.1 numbers. → measured with a stand-in loop (M0: L-H5): ≈ 2 records per tool call and 2 per model call, as assumed; re-measure with the real loop in M17.
5. `VACUUM INTO` throughput on a 30 GB `ledger.db` on the reference VM disk. This sizes the startup time of a ledger migration (Issue I-8). → measured (M0: L-L8, `spike/evidence/L-L8/phase2-x86_64/`): 29.99 GB, pd-balanced, cold cache — `VACUUM INTO` 255 s (117 MB/s), `PRAGMA integrity_check` on the copy ≈ 3,800 s (≈ 7.9 MB/s; 4 KiB pages, default ~2 MiB page cache; a test table with one secondary index, so a lower bound for the real nine-index `entries` table). The check, required by R26, makes a ledger migration's start-up about 70 min at a year's growth; M0 finding 14 — decided by the owner 2026-10-28: the ledger backup is checked with `PRAGMA quick_check` plus a hash-chain and checkpoint re-verification, and fortd extends its start timeout meanwhile (OPS-004).

**[decision]** (recommendation stated and decided as stated; see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md))

1. CHECKs only on closed enumerations (S6). *Recommend:* yes. SQLite cannot alter a CHECK without a rebuild, which ARC-013 forbids.
2. SHA-256 values as `BLOB(32)` in state.db too (R-6). *Recommend:* yes, for one representation across both DBs; hex only at the API edge.
3. Re-adding a removed agent, project or tool server name creates a new id (S9, R-9). *Recommend:* yes. The history of the old one stays intact, and grants or approvals can never carry over.
4. `slack_links` and `principal_groups` as tables (R-25, R-26). *Recommend:* yes.
5. `bundles` install-scoped and content-addressed (R-3). *Recommend:* yes.
6. `STRICT` on every table; `WITHOUT ROWID` only on `ocsf_seen` (R-19). *Recommend:* yes.
7. Postgres: `BOOLEAN` for 0/1 columns, JSON stays `TEXT`, `C` collation. *Recommend:* yes.
8. State retention defaults: approvals kept forever (consistent with O6), `runtime_ops` and challenges 30 days. *Recommend:* yes.
9. Plugin storage through pinned packages and named statements over `HostService`, with no direct DB access (§2.6). *Recommend:* yes. The alternative, where each plugin brings its own database, loses `org_id` discipline, backups and the single-writer model.
10. Outbox ids as ULIDs instead of `AUTOINCREMENT` (R-18). *Recommend:* yes.
11. Built-in role rows re-synced from the binary at every start (§3.1 step 6). *Recommend:* yes, so a new permission never needs a data migration.
12. A storage quota for plugin tables (bytes). *Recommend:* defer to the plugin host milestone; rate limiting only at first.
13. Per-org ledger stream naming for multi-org (`system` split). *Recommend:* decide with the multi-org design; `streams.org_id` is already present.

---

## 10. Issues for the lead

- **I-1 `payload_version` is missing from the design/04 entry format.** Architecture §E says new kinds carry `kind` + `payload_version`, and the outbox rows (design/03, 05) carry one, but `EntryCore` (design/04 §2.2) has only the format `v`. *Recommend:* add `payload_version: u16` to `EntryCore` (always serialized) before golden vectors are frozen. `entries.payload_version` here mirrors it.
- **I-2 Applies vs R4.** R4 lists applies among the outbox facts, but design/06 D18 and §3.13 use stage → durable ledger append → commit, with start-up recovery through `find_system_entry`. *Recommend:* `commit_apply` writes `bundle_applied` to `ledger_outbox` in its own transaction, as specified in §2.5.3. Staging stays for request idempotency, and the recovery query becomes "commit if staged" with no ledger lookup. design/06 §3.13 and Issue 13 would change.
- **I-3 Ledger kind names disagree across docs.** design/03 emits `stop_engaged`, `grant_created`, `grant_revoked`, and refusal causes `superseded`/`agent_removed`/`clock_regression`. design/04 has `stop_applied`, no `grant_created` or `grant_revoked`, and causes `generation_replaced`/`stop_agent`. design/05 uses granular `principal_created`/`token_issued`/… while design/04 has `identity_changed`/`role_changed`. design/10 uses `tool_server_deploying`/`started`/`unhealthy`/`failed` and `tool_secret_set`/`tool_secret_deleted`, which are absent from design/04. design/04 owns the catalogue and should settle the names. Storage is unaffected (`kind` is open text). → resolved: R52, R59 (design/04 §2.3 is complete).
- **I-4 ARC-010 and plugin statements.** Plugin SQL cannot be compile-time checked. ARC-010 needs an explicit exception ("except named plugin statements executed by `fort-store::plugin` after lint and prepare, ARC-015"). The clippy `disallowed-methods` allow is confined to that module.
- **I-5 ARC-014 overlaps ARC-009.** ARC-009 already says "no `sqlx` type appears in its public API". ARC-014 widens it to any driver type and backend concept, and names the tool. The lead may instead amend ARC-009 and drop ARC-014.
- **I-6 engineering-standards §3** still says fortd "copies the database file" before migrations. R26 requires `VACUUM INTO` + `integrity_check`. It should also mention plugin migrations running after core migrations, and the `arc:destructive` marker (ARC-013).
- **I-7 Architecture §E and §C need updating to this doc.** §E's table list should become a pointer, per the RESOLUTIONS note; its `stops.by`, `approvals.call_json`, `tokens.argon2_hash`, `roles.name` PK and `active_bundle` singleton are superseded (§2.4). §C's store trait list lacks `RuntimeOpRepo`, `StepUpRepo`, `ProviderRepo`, `ToolSecretRepo`, `LedgerOutboxRepo`, `MetaRepo`, `SettingsRepo`, `LabelRepo`, `PluginRepo` and `IntegrationOutboxRepo`.
- **I-8 Pre-migration backup of a large ledger.db.** At about 33 GB/year, a `VACUUM INTO` before every ledger migration can take minutes and needs the same space again, so fortd starts late and the gate fails closed meanwhile. *Recommend:* ledger migrations only when unavoidable, in releases that announce it; `doctor` warns when free space is below 1.1 × ledger size; design/11's free-space check already refuses to migrate without room. Design/12 already treats backups as an evidence-rollback vector.
- **I-9 `*_by` columns as ActorRef.** design/03 (`stops.by` as `PrincipalId`), design/06 (`applies.principal_id`) and design/10 (`tool_secrets.created_by` FK) assumed principals, but break-glass actors (design/05 AUTH-013) are not principals. Their domain types should use `ActorRef`.
- **I-10 Stop reason length.** design/03 domain type ≤ 256; design/04 `stop_applied.reason` ≤ 512. This doc uses 256, and design/04 should align.
- **I-11 Re-added names get new ids.** design/06 should state this in its apply and diff logic (an agent removed and re-added in one bundle is a delete plus a create, not a change). design/01's diff classification (§3.6) should do the same.
- **I-12 Timestamp type naming.** design/03 uses `TimestampMs`, design/05 `Timestamp`, design/04 `LedgerTs`. *Recommend:* one `fort-core::TimestampMs(i64)` for storage-facing types, with `LedgerTs` as its RFC 3339 serde wrapper.
- **I-13 Decisions the schema accepts but no decision may carry.** The `grants` CHECKs allow rows APR-004/APR-015 forbid (a `once` grant with `max_uses > 1`, an `active` grant with no use left, `expires_at <= created_at`), and a CHECK cannot be added without a table rebuild (ARC-013). So the SQLite `ApprovalRepo::decide_and_grant` (M05c) refuses: such a grant, or one already used or revoked (`Constraint("grants_check")`); a grant whose approval, agent, generation or grant hash differ from the approval row or whose scope differs from the unit's, or a deny of scope `run` (`Constraint("decision_grant")`); an empty `step_up_ref`; and, once the approval is known to be pending, unexpired and unstopped, a `run` approve of an approval without `widen_allowed` (`decision_scope`) or a non-OIDC approve of an OIDC-only approval (`decision_via`). Toward quorum it counts only approvals of the unit's scope, and below quorum it drops the unit's `grant_created` draft. `open` refuses an approval whose project or org is not its agent's (`approvals_project`, `approvals_org`) or that is not pending (`approvals_state`); `StepUpRepo::create` a challenge that is not waiting or whose `grant_hash` is not its approval's. A stop or `refuse_for_agent` fails every challenge still waiting on the agent's (older-generation) approvals, not only those of the approvals it refuses (STP-005). The testkit fake follows (follow-up "From M05c").
