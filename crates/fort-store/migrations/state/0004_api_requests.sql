-- Fort state.db, schema version 4: API request records (API-007; owner decision on #143).
-- Authoritative definition: docs/design/15-data-model-and-extensibility.md.
-- Portable subset only (ARC-016). Additive only (ARC-013).

-- One row per write RPC's request_id, committed in the same transaction as the write, so a
-- retry after a restart answers the recorded result instead of writing again. `fingerprint`
-- binds the id to its payload (a keyed MAC, never a value or a plain hash of one); `result_json`
-- is the result the first call returned; `key_id` names the key the fingerprint was made with, so
-- a retry under another key is refused as unverifiable rather than mismatched. Rows count for 24 h.
-- A request_id is the client's, so the key includes org_id (design/15 S1).
CREATE TABLE api_requests (
    org_id      TEXT    NOT NULL DEFAULT 'default',
    request_id  TEXT    NOT NULL,
    method      TEXT    NOT NULL,
    fingerprint BLOB    NOT NULL CHECK (length(fingerprint) = 32),
    key_id      TEXT    NOT NULL,
    result_json TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (org_id, request_id)
) STRICT;
CREATE INDEX api_requests_created ON api_requests (created_at);                          -- purge
