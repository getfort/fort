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
  record_json      TEXT    NOT NULL,              -- unsealed LedgerRecord {actor, decision?, kind, payload}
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
  abort_reason    TEXT    NOT NULL DEFAULT ''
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
  spec_json             TEXT    NOT NULL,         -- AgentSpec + RuntimeIntent, JCS (includes binaries)
  spec_version          INTEGER NOT NULL,
  intent_static_hash    BLOB    NOT NULL CHECK (length(intent_static_hash) = 32),
  intent_network_hash   BLOB    NOT NULL CHECK (length(intent_network_hash) = 32),
  bundle_hash           BLOB    NOT NULL REFERENCES bundles (hash) ON DELETE RESTRICT,  -- bundle that last changed this agent (R9)
  policy_apply_id       TEXT    REFERENCES applies (id) ON DELETE RESTRICT,  -- apply that last added the agent or changed any of its
                                                  -- sections incl. `rules` (APR-003 rule a, R73); NULL only for `fort-probe` agents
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
  required_approvals  INTEGER NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 1 AND 16),  -- 1 in v0; quorum = data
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
  step_up_ref   TEXT    NOT NULL,               -- oidc:<challenge>:<hex16> | slack:<envelope_id> | probe:<probe_id>:<approval_id>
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
