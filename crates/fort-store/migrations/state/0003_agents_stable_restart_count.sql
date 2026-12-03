-- Fort state.db, schema version 3: the restart count a crash-loop streak's reset is waiting on.
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Additive only (ARC-013).

-- RTM-015 counts consecutive restarts: `last_restart_count` holds the runtime's count when the
-- sandbox last ran stably. These are the count first seen Ready since then and when it was
-- first seen; the streak ends once that same count has stayed Ready for 10 s (any other count
-- starts the wait again). Both NULL when no wait is under way. The wait has its own time, so
-- an unrelated write to the row (an apply that leaves the agent unchanged) does not move it.
ALTER TABLE agents ADD COLUMN stable_restart_count INTEGER CHECK (stable_restart_count >= 0);
ALTER TABLE agents ADD COLUMN stable_since INTEGER;
