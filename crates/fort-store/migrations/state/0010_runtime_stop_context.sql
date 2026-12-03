-- Current Stop ownership/result recovery only. Existing rows remain genuine legacy rows.
ALTER TABLE runtime_ops ADD COLUMN stop_context TEXT
  CHECK (stop_context IS NULL OR kind = 'stop_sandbox');
ALTER TABLE runtime_ops ADD COLUMN stop_settlement TEXT
  CHECK (stop_settlement IS NULL OR
    (kind = 'stop_sandbox' AND stop_context IS NOT NULL AND state <> 'issued'));
ALTER TABLE runtime_ops ADD COLUMN stop_legacy_observation TEXT
  CHECK (stop_legacy_observation IS NULL OR (kind = 'stop_sandbox' AND state = 'succeeded'
    AND stop_context IS NULL AND stop_settlement IS NULL));
