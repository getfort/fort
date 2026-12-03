-- Fort state.db, schema version 5: void state of multi-person approval decisions (design/03
-- §3.15, APR-022, R116; card M23b).
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Additive only (ARC-013).

-- policy_apply_id: the agent's policy_apply_id that the decision's own transaction verified
-- (NULL for rows written before this migration and for probe rows, whose agents have none). An
-- earlier approve whose value differs from the agent's current one stops counting at quorum.
-- voided_at/void_reason: set together, only on an approve that stopped counting, when a later
-- approve would reach the quorum (disabled | service_account | no_permission | applied_bundle |
-- policy_changed); the row stays, so the step-up replay guard and the one-decision-per-principal
-- index keep holding. The repository enforces (voided_at IS NULL) = (void_reason IS NULL).
ALTER TABLE approval_decisions ADD COLUMN policy_apply_id TEXT;
ALTER TABLE approval_decisions ADD COLUMN voided_at INTEGER;
ALTER TABLE approval_decisions ADD COLUMN void_reason TEXT;
