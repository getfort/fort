-- Fort state.db, schema version 7: the latest checkpoint head of each ledger stream (SEC-007,
-- SPA-332; design/04 §3.7).
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Additive only (ARC-013).

-- One row per stream: a copy of the head of the stream's last checkpoint in ledger.db, so a
-- ledger.db restored from an older copy is found behind it at start-up. The saver (fortd) replaces
-- a row with each save; it never saves while a rollback is suspected. Copies of what ledger.db
-- already holds: no secret and no payload.
CREATE TABLE ledger_checkpoint_heads (
    org_id     TEXT    NOT NULL DEFAULT 'default',
    stream_id  TEXT    NOT NULL,                                         -- system | gateway | agent:<ulid> | tools:<ulid>
    head_seq   INTEGER NOT NULL CHECK (head_seq >= 1),
    head_hash  BLOB    NOT NULL CHECK (length(head_hash) = 32),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, stream_id)
) STRICT;
