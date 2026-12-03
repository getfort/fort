-- Fort state.db, schema version 6: the recording order of approval decisions (design/03 §3.15,
-- APR-025, R116; card M23d).
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Additive only (ARC-013).

-- seq: the decision's place within its approval, 1 for the first one recorded. The store sets it
-- to one more than the approval's highest in the decision's own transaction and reads decisions
-- in seq order; wall-clock decided_at can step back and can tie, so it never decides the order.
-- SQLite cannot add a NOT NULL column without a default: the repository treats a NULL seq as
-- corrupt, and the backfill below leaves none.
ALTER TABLE approval_decisions ADD COLUMN seq INTEGER;

-- Backfill, per approval. An approved or denied approval was ended by the decision written in the
-- same transaction as approvals.decided_at, so a decision whose decided_at equals it goes last:
-- that recovers the ending decision even when the clock stepped back between approves. The rest,
-- and several decisions that all match, keep (decided_at, id) order among themselves.
-- Best effort: two decisions of one approval in the same millisecond keep (decided_at, id) order,
-- which may not be the order they were recorded in. Only a build that ran M23c's multi-person
-- approvals before this migration can hold such rows, and the order only changes what the
-- displays name as the ending decision, never what was decided or granted.
UPDATE approval_decisions SET seq = (
  SELECT r.n FROM (
    SELECT d.id AS id, ROW_NUMBER() OVER (
      PARTITION BY d.approval_id
      ORDER BY
        CASE WHEN a.state IN ('approved', 'denied') AND d.decided_at = a.decided_at THEN 1 ELSE 0 END,
        d.decided_at, d.id
    ) AS n
    FROM approval_decisions d JOIN approvals a ON a.id = d.approval_id
  ) r WHERE r.id = approval_decisions.id
);

CREATE UNIQUE INDEX approval_decisions_seq ON approval_decisions (approval_id, seq);
