-- Representative rows valid at state schema 5 (M18c, OPS-004), each with a fixed id. Nothing
-- is active and every agent is gone, so fortd has nothing to deploy from them. `${NOW}` is the
-- build time (ms). A `-- seeded: <table> <key> <id>` line names each row the step checks (a BLOB key, `bundles.hash`,
-- is given as upper-case hex: the step looks it up with `hex(hash)`).
-- seeded: projects id 01JE2EOLDERPROJECT00000000
INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, updated_at, deleted_at)
VALUES ('01JE2EOLDERPROJECT00000000', 'e2e-older', 'ws-e2e-older', 'absent', 'deleted', ${NOW}, ${NOW}, ${NOW});
-- seeded: bundles hash 00E2E00000000000000000000000000000000000000000000000000000000001
INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version, engine_id, source_tar,
                     ir_json, cedar_schema, cedar_policies, created_at, created_by)
VALUES (X'00e2e00000000000000000000000000000000000000000000000000000000001',
        X'00e2e00000000000000000000000000000000000000000000000000000000002',
        1, 1, 'e2e', 'cedar@4.14.0', X'00', '{}', '', '', ${NOW}, 'system');
-- seeded: applies id 01JE2EOLDERAPPLY0000000000
INSERT INTO applies (id, bundle_hash, applied_by, state, diff_json, diff_version, created_at, finished_at)
VALUES ('01JE2EOLDERAPPLY0000000000', X'00e2e00000000000000000000000000000000000000000000000000000000001',
        'system', 'aborted', '{}', 1, ${NOW}, ${NOW});
-- seeded: agents id 01JE2EOLDERAGENT0000000000
INSERT INTO agents (id, project_id, name, image_digest, spec_json, spec_version, intent_static_hash,
                    intent_network_hash, bundle_hash, policy_apply_id, generation, desired, status,
                    created_at, updated_at, deleted_at)
VALUES ('01JE2EOLDERAGENT0000000000', '01JE2EOLDERPROJECT00000000', 'older-agent',
        'fort-e2e/agent@sha256:e2e0', '{}', 1,
        X'00e2e00000000000000000000000000000000000000000000000000000000003',
        X'00e2e00000000000000000000000000000000000000000000000000000000004',
        X'00e2e00000000000000000000000000000000000000000000000000000000001',
        '01JE2EOLDERAPPLY0000000000', 1, 'absent', 'deleted', ${NOW}, ${NOW}, ${NOW});
-- seeded: sandboxes sandbox_id sbx-e2e-older
INSERT INTO sandboxes (sandbox_id, agent_id, generation, sandbox_name, workspace, bundle_hash,
                       intent_static_hash, intent_network_hash, last_op_id, created_at, ended_at)
VALUES ('sbx-e2e-older', '01JE2EOLDERAGENT0000000000', 1, 'ae2eolder0000000000', 'ws-e2e-older',
        X'00e2e00000000000000000000000000000000000000000000000000000000001',
        X'00e2e00000000000000000000000000000000000000000000000000000000003',
        X'00e2e00000000000000000000000000000000000000000000000000000000004',
        'op-e2e-older', ${NOW}, ${NOW});
-- seeded: approvals id 01JE2EOLDERAPPROVAL0000000
INSERT INTO approvals (id, project_id, agent_id, generation, bundle_hash, grant_hash, server_json, tool,
                       call_jcs, rule_ids_json, state, requested_at, expires_at, origin_sandbox_id,
                       origin_decision_id, origin_request_id, opening_apply)
VALUES ('01JE2EOLDERAPPROVAL0000000', '01JE2EOLDERPROJECT00000000', '01JE2EOLDERAGENT0000000000', 1,
        X'00e2e00000000000000000000000000000000000000000000000000000000001',
        X'00e2e00000000000000000000000000000000000000000000000000000000005',
        '{}', 'restart_deployment', '{}', '[]', 'expired', ${NOW}, ${NOW} + 60000, 'sbx-e2e-older',
        'dec-e2e-older', 'req-e2e-older', '01JE2EOLDERAPPLY0000000000');
-- seeded: api_requests request_id e2e-older-request
INSERT INTO api_requests (request_id, method, fingerprint, key_id, result_json, created_at)
VALUES ('e2e-older-request', 'Apply', X'00e2e00000000000000000000000000000000000000000000000000000000006',
        'e2e', '{}', ${NOW});
