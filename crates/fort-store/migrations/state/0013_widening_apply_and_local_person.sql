-- One person past the pre-approver bar (SPA-636, APR-003; owner decision "1A, 2A" on #441).
-- Forward-only and additive: two nullable columns, one new table and one partial unique index; no
-- existing row, CHECK or index changes.
--
-- `agents.widening_apply_id` is the last apply that added or changed the agent and carried a
-- widening proof (`applies.authorised_by` set). `commit_apply` writes it in the same transaction
-- as `policy_apply_id`; an apply that widens nothing never clears it, so a later harmless apply
-- cannot lift the bar on the last widening's applier and pre-approver (APR-003 rule a'). Agents
-- that exist before this migration are filled once, at the next start, from the applies' own
-- stored diffs (fort-store's `sqlite::applies::backfill_widening`), and a diff that does not read
-- stops start-up (ENF-011). NULL means no widening apply is known to have changed the agent.
ALTER TABLE agents ADD COLUMN widening_apply_id TEXT REFERENCES applies (id) ON DELETE RESTRICT;
-- `agent_legacy_wideners` holds, for an agent made before this migration, each other widening
-- apply that may have changed it: a stored diff names a project or nothing, not the agent, so the
-- backfill cannot tell, and bars that apply's applier and pre-approver too (fail toward more bar).
-- Only the backfill writes rows; a later widening apply that changes the agent deletes them, as it
-- moves `widening_apply_id` (the bar moves to the new widener).
CREATE TABLE agent_legacy_wideners (
  org_id    TEXT NOT NULL DEFAULT 'default',
  agent_id  TEXT NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
  apply_id  TEXT NOT NULL REFERENCES applies (id) ON DELETE RESTRICT,
  PRIMARY KEY (agent_id, apply_id)
) STRICT;
-- `local_accounts.person` is the person root names for a local account (`LocalPerson`, a
-- lowercased email address). One person holds one local account, live or disabled. A local
-- account with no person (one made before this migration) cannot confirm an approval or an
-- apply with its password until root records one (`AttestLocalPerson`).
ALTER TABLE local_accounts ADD COLUMN person TEXT;
CREATE UNIQUE INDEX local_accounts_person ON local_accounts (org_id, person) WHERE person IS NOT NULL;
