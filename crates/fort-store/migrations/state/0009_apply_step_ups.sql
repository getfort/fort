-- Human step-up for applies that widen (SPA-545, AUTH-019, owner decision O1). Forward-only
-- and additive: one new table, no existing row, CHECK or index changes.
--
-- One row is one challenge: a human proves one bundle on one active bundle with one set of
-- widenings (`purpose = 'apply'`, used by that human's own ApplyBundle), or approves it for a
-- service account to apply once (`purpose = 'preapprove'`). A completed row keeps the verified
-- evidence (`evidence_json`), so a proof used after a daemon restart, or a recovery commit,
-- reads its evidence from here.
CREATE TABLE apply_step_ups (
  id                TEXT    NOT NULL PRIMARY KEY,
  org_id            TEXT    NOT NULL DEFAULT 'default',
  purpose           TEXT    NOT NULL CHECK (purpose IN ('apply', 'preapprove')),
  challenger_id     TEXT    NOT NULL,                  -- ActorRef of the caller who began it (no FK: break-glass has no principal row)
  principal_id      TEXT    NOT NULL REFERENCES principals (id) ON DELETE RESTRICT,   -- the human who confirms
  bundle_hash       BLOB    NOT NULL CHECK (length(bundle_hash) = 32),
  base_hash         BLOB    CHECK (base_hash IS NULL OR length(base_hash) = 32),      -- NULL: no active bundle (first apply)
  widening_digest   BLOB    NOT NULL CHECK (length(widening_digest) = 32),            -- sha256(summary_json)
  summary_json      TEXT    NOT NULL CHECK (length(CAST(summary_json AS BLOB)) <= 65536),  -- the confirmation snapshot, JCS, bytes not characters
  binding_digest    BLOB    NOT NULL CHECK (length(binding_digest) = 32),             -- ApplyBinding::challenge_binding
  nonce             TEXT    NOT NULL,                  -- 32 random bytes, base64url
  method            TEXT    NOT NULL DEFAULT 'oidc_device',
  issuer            TEXT,
  state             TEXT    NOT NULL CHECK (state IN ('waiting', 'completed', 'failed', 'abandoned', 'cancelled')),
  failure           TEXT,
  evidence_json     TEXT,                              -- the verified evidence, set at complete
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,                  -- the challenge's own lifetime
  completed_at      INTEGER,                           -- the daemon's clock, not the IdP's auth_time
  valid_until       INTEGER,                           -- completed_at + proof_ttl or preapproval_ttl
  consumed_at       INTEGER,
  consumed_by_apply TEXT,
  CHECK (expires_at > created_at),
  CHECK ((state = 'completed') = (completed_at IS NOT NULL AND valid_until IS NOT NULL AND evidence_json IS NOT NULL)),
  CHECK ((consumed_at IS NULL) = (consumed_by_apply IS NULL)),
  CHECK (consumed_at IS NULL OR state = 'completed')
) STRICT;
CREATE INDEX apply_step_open ON apply_step_ups (challenger_id, state);                   -- per-challenger open cap
CREATE INDEX apply_step_waiting ON apply_step_ups (expires_at) WHERE state = 'waiting';  -- sweeper, abandon at start
CREATE INDEX apply_step_valid ON apply_step_ups (purpose, bundle_hash, base_hash, widening_digest)
  WHERE state = 'completed' AND consumed_at IS NULL;                                     -- find_valid
CREATE INDEX apply_step_final ON apply_step_ups (created_at) WHERE state <> 'waiting';   -- retention purge
