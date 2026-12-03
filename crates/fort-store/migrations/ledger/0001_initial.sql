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
