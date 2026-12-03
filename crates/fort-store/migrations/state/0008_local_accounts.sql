-- Optional local humans, credential epochs and one-use setup authority (M25a).
-- Forward-only additive migration. No existing ledger entries or CHECKs change.
CREATE TABLE local_accounts (
  principal_id TEXT NOT NULL PRIMARY KEY REFERENCES principals (id) ON DELETE RESTRICT,
  org_id TEXT NOT NULL DEFAULT 'default',
  username TEXT NOT NULL CHECK (length(username) BETWEEN 2 AND 63),
  password_phc TEXT,
  pepper_id TEXT NOT NULL,
  credential_epoch INTEGER NOT NULL CHECK (credential_epoch > 0),
  state TEXT NOT NULL,
  temporary_expires_at INTEGER,
  temporary_exchanged_at INTEGER,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  credential_changed_at INTEGER NOT NULL,
  credential_changed_by TEXT NOT NULL,
  CHECK (temporary_exchanged_at IS NULL OR temporary_expires_at IS NOT NULL),
  CHECK (state <> 'active' OR (password_phc IS NOT NULL AND temporary_expires_at IS NULL AND temporary_exchanged_at IS NULL)),
  CHECK (state <> 'reset_required' OR (password_phc IS NULL AND temporary_expires_at IS NULL AND temporary_exchanged_at IS NULL)),
  CHECK (state NOT IN ('delivery_pending', 'setup_required') OR (password_phc IS NOT NULL AND temporary_expires_at IS NOT NULL)),
  CHECK (state <> 'delivery_pending' OR temporary_exchanged_at IS NULL)
) STRICT;
CREATE UNIQUE INDEX local_accounts_username ON local_accounts (org_id, username);
CREATE TABLE local_setup_tickets (
  hash BLOB NOT NULL PRIMARY KEY CHECK (length(hash) = 32),
  org_id TEXT NOT NULL DEFAULT 'default',
  principal_id TEXT NOT NULL REFERENCES local_accounts (principal_id) ON DELETE RESTRICT,
  credential_epoch INTEGER NOT NULL CHECK (credential_epoch > 0),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CHECK (expires_at > created_at)
) STRICT;
CREATE INDEX local_setup_owner ON local_setup_tickets (principal_id, credential_epoch);
CREATE UNIQUE INDEX local_setup_one_pending ON local_setup_tickets (principal_id) WHERE consumed_at IS NULL;
ALTER TABLE step_up_challenges ADD COLUMN local_credential_epoch INTEGER;
ALTER TABLE approval_decisions ADD COLUMN local_credential_epoch INTEGER;
