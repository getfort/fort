-- A local approver's apply pre-approval (M08h5, AUTH-019, owner decision O1). Forward-only and
-- additive: one nullable column, no existing row, CHECK or index changes.
--
-- `local_credential_epoch` is the approver's `local_accounts.credential_epoch` that the
-- challenge was begun against: NULL for an OIDC row, set for a `local_password` row. It guards
-- the pre-approval: a password reset, a disable or a revoke moves the account's epoch or state,
-- so `complete` and `consume` (which re-check it in their own transaction) refuse afterwards.
-- SQLite cannot tie it to `method` with ADD COLUMN, so the repo enforces the tie on every write
-- and `ApplyStepUp::verify_local` on every read.
ALTER TABLE apply_step_ups ADD COLUMN local_credential_epoch INTEGER
  CHECK (local_credential_epoch IS NULL OR local_credential_epoch >= 1);
