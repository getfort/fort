-- Fort state.db, schema version 2: the apply in force when an approval opened.
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Additive only (ARC-013).

-- APR-003 rule (b): the applier of the apply that made `approvals.bundle_hash` active may not
-- decide the approval. NULL only for `fort-probe` approvals, whose bundle has no apply (R79).
ALTER TABLE approvals ADD COLUMN opening_apply TEXT REFERENCES applies (id) ON DELETE RESTRICT;
CREATE INDEX approvals_opening_apply ON approvals (opening_apply);                       -- FK child
