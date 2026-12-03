# 04 — Evidence ledger (`fort-ledger`)

Status: draft for build, 2026-10-22. Owner prefix: **LED**. Reads: [`../architecture.md`](../architecture.md) §C, §E, §F2, §F5, §G; [`../CONTRACTS.md`](../CONTRACTS.md) LED-*, ARC-008…011, OPS-004; [`../engineering-standards.md`](../engineering-standards.md); [`../openshell-extension-points.md`](../openshell-extension-points.md) §7.

Markers: **[live]** = confirm in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

The ledger is the tamper-evident record of everything Fort decided and everything OpenShell reported about the agents Fort runs. An auditor verifies it offline with only an export and the ledger public key.

**v0 does:**

- Append-only, gapless, hash-chained **streams**: one per agent (`agent:<agent_id>`), one per tool server (`tools:<tool_server_id>`), `system` (daemon, apply, identity/roles, global stop, providers, keys, exports) and `gateway` (OpenShell events with no sandbox, or a sandbox Fort does not know — new, see §10).
- Records Fort's own decisions (gate, approvals, grants, stops, control-plane changes) and OpenShell's OCSF 1.8 events received over OTLP/gRPC logs.
- Ed25519-signed checkpoints per stream; a signed export manifest.
- Records OpenShell drop reports (`openshell.ocsf.gap`) and Fort-side ingest failures as explicit `loss` entries.
- Gate denies when it cannot enqueue a decision (LED-005).
- Retention purge of an old, checkpoint-aligned prefix, recorded by a signed `purge` entry (LED-002).
- Export (directory or deterministic tar) and `fort ledger verify` (offline; detects gaps, reordering, duplicates, tampering, truncation, and rollback against a baseline).
- `LedgerService` query, checkpoint, online range verification and export.

**v0 does not:** sign individual entries; publish checkpoints to an external transparency log; capture tool *results* (responses); build evidence packs or control maps; compute taint/provenance; offer any API that deletes or edits entries.

**Seams kept for later** (§8): evidence packs and control maps (versioned export format, reserved manifest fields), SCITT-style statements (checkpoint statement is a self-contained signed object), taint/provenance (reserved entry fields), tool-result capture (reserved kind), key rotation (key history entries exist in v0).

### Crate placement (ARC-001, ARC-009)

| Piece | Crate | Notes |
|---|---|---|
| Ledger domain types (`StreamId`, `EntryKind`, `EntryCore`, `SealedEntry`, the signed `CheckpointBody` statement), payloads (`fort-core::ledger::payload`), sink traits | `fort-core::ledger` | Repositories return these (ARC-009); the stored `Checkpoint` row and the query types (`EntryQuery`, `EntryPage`, `StreamSummary`, …) are `fort-store::types` (design/15 §2.5.2) |
| Hashing, JCS, sealing, writer task, checkpointer, retention, export, verifier, query validation, OCSF summarisation, dedupe logic | `fort-ledger` | **No SQL, no `sqlx`** |
| `LedgerRepo` trait + SQLite impl over `ledger.db`; `LedgerOutboxRepo` over `state.db`; migrations `migrations/ledger/*` | `fort-store` | Only crate with SQL (ARC-009/010) |
| OTLP `LogsService` tonic server, bearer check, OTLP/OpenShell attribute mapping → neutral `IngestBatch` | `fort-openshell::otlp` | Only crate that knows `openshell.*` attribute names (ARC-001); depends on `opentelemetry-proto` 0.33 |
| `LedgerService` tonic service | `fort-api` | Calls `fort-ledger` query/export/verify |
| `fort ledger verify|export|query` | `bins/fort` → `fort-ledger::verify` | The verifier links no store and no network |

Module layout for `fort-ledger` (each file ≤ 400 counted lines, ARC-008; tests in sibling `tests.rs`):

```
src/lib.rs                 re-exports, LedgerConfig
src/jcs.rs                 RFC 8785 wrapper (serde_jcs) + is_canonical()
src/hash.rs                domain tags, genesis, entry_hash, call_hash
src/keys.rs                load signing key, key_id, public key file
src/seal.rs                LedgerRecord -> SealedEntry (uses StreamHeads)
src/writer/mod.rs          LedgerWriter task, handles, state machine
src/writer/batch.rs        batch collection policy
src/writer/heads.rs        in-memory stream heads (advance after commit only)
src/writer/outbox.rs       state.db outbox drain
src/checkpoint.rs          schedule, sign, verify one checkpoint
src/ingest/mod.rs          EvidenceIngest impl: route, dedupe, seal
src/ingest/summary.rs      OCSF summary extraction
src/ingest/routing.rs      sandbox -> stream resolution
src/retention.rs           purge planning and purge entry
src/export/mod.rs          export orchestration
src/export/manifest.rs     manifest build/sign
src/export/tar.rs          deterministic ustar writer
src/query.rs               filter validation, page tokens
src/verify/mod.rs          verify driver + report
src/verify/stream.rs       chain checks
src/verify/checkpoints.rs  checkpoint + manifest checks
src/verify/baseline.rs     rollback/fork detection
src/payload/{decisions,approvals,lifecycle,system,evidence}.rs   payload structs (in fort-core if repos need them; see §2.2)
```

---

## 2. Interfaces

### 2.1 Identifiers and encodings

| Item | Format |
|---|---|
| `ledger_id` | ULID generated once by `fort up` (stored in `ledger_meta`), Crockford base32, 26 chars |
| `epoch` | `u32`, starts at 1, incremented only by `fort ledger recover` (§4.2) |
| `stream_id` | `system` \| `gateway` \| `agent:<ULID>` \| `tools:<ULID>`; regex `^(system|gateway|agent:[0-9A-HJKMNP-TV-Z]{26}|tools:[0-9A-HJKMNP-TV-Z]{26})$` |
| `seq` | `u64`, first entry of a stream is 1, gapless |
| `ts` | RFC 3339 UTC, exactly millisecond precision, `Z` suffix: `YYYY-MM-DDTHH:MM:SS.mmmZ`, from the injected `Clock` |
| hashes | lowercase hex, 64 chars, SHA-256 |
| signatures | lowercase hex, 128 chars, Ed25519 (RFC 8032, pure) |
| `key_id` | `ed25519:` + first 16 bytes of `sha256(raw 32-byte public key)` as hex (32 chars) |
| JSON numbers | integers only, in `[-(2^53-1), 2^53-1]` (core's `U53`/`I53`, `Seq` and `Generation` refuse larger values: RFC 8785 writes numbers as doubles); no floats anywhere in entry cores (OCSF bodies are carried as strings, §2.4) except inside a recorded tool call's `arguments`, which is the agent's JSON as hashed (`CallArguments`: an object whose integers are in the same range) |
| Optional fields | **omitted** when absent — never `null` (serde `skip_serializing_if = "Option::is_none"`; deserialising refuses `null`, and `EntryCore::from_jcs` refuses any non-canonical byte form) |

### 2.2 Entry schema (Rust)

```rust
// fort-core::ledger
pub struct StreamId(String);                       // validated by the regex above
pub enum StreamRef { System, Gateway, Agent(AgentId), Tools(ToolServerId) }
pub struct Seq(core::num::NonZeroU64);
pub struct Hash32(pub [u8; 32]);                    // serde: lowercase hex
pub use fort_core::TimestampMs;                     // i64 unix ms UTC (R54); in entry JCS serialized as RFC 3339 ms Z (§2.1)
pub struct KeyId(String);                           // "ed25519:<32 hex>"

/// The hashed object. Serialized with RFC 8785 JCS. `hash` is NOT part of it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryCore {
    pub v: u16,                                     // entry format version, = 1 in v0
    pub payload_version: u16,                       // version of this kind's payload schema, always serialized (R51); = 1 unless the catalogue says otherwise;
                                                    // mirrored by the `entries.payload_version` column (design/15 R-23)
    pub stream_id: StreamId,
    pub seq: Seq,
    pub ts: TimestampMs,
    pub prev_hash: Hash32,
    pub actor: Actor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionRecord>,
    #[serde(flatten)]
    pub body: EntryBody,                            // -> "kind": "...", "payload": {...}
    // Reserved, rejected when present with v = 1 (deny_unknown_fields): "provenance", "taint".
}

pub struct SealedEntry {
    pub core: EntryCore,
    pub jcs: Vec<u8>,                               // exact canonical bytes that were hashed and stored
    pub hash: Hash32,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Actor {
    System {},                                       // fortd itself (empty braces: serde ignores extra members of unit variants)
    Runtime {},                                      // OpenShell gateway/supervisor reported it
    Agent { agent_id: AgentId, generation: Generation, sandbox_id: SandboxId },
    Principal {
        principal_id: PrincipalId,
        via: Via,                                    // how the human/service account reached us
        #[serde(skip_serializing_if = "Option::is_none")]
        display: Option<ActorDisplay>,               // 1–128 chars (validated), informational only
    },
    BreakGlass { uid: u32 },                         // admin-socket caller; not a principal (design/05 §2.7, design/15 S8)
}
// Payload `by` fields use the `ActorRef` string form of design/15 S8:
// "principal:<ulid>" | "break-glass:<uid>" | "system" | "plugin:<name>" (R54).

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via { Cli, Mcp, Slack, Oidc, Api, AdminSocket }

/// LED-006: present on every entry where a policy decision is involved.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    pub layer: DecisionLayer,                        // fort_gate | fort_approvals | openshell
    pub verdict: DecisionVerdict,                    // enum {Allow, Ask, Deny} (core::ledger; not warden-policy's `Verdict`, R78) — for gate entries the combined verdict of all items (ENF-012)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,             // ENF-010 format; absent exactly on allow, required on ask/deny (also per McpItem)
    pub rule_ids: Vec<String>,                       // matched rule ids (union over items), sorted ascending, may be empty
    pub bundle_hash: BundleHash,                     // the ACTIVE bundle that was evaluated (ENF-023, R58); BundleHash::NONE
                                                     // (64 zeros) with engine_id "none" (EngineId::none()) only on an mcp_decided
                                                     // deny taken before a bundle was chosen (no items, no rules):
                                                     // arc_deny_sandbox_unknown, arc_deny_sandbox_mismatch, arc_deny_entry_config,
                                                     // arc_fail_policy_unloaded, arc_fail_internal, arc_fail_timeout, arc_fail_draining (design/02 §4.2 step 1, §3.1,
                                                     // §6.3, §6.4)
    pub engine_id: EngineId,                         // "cedar@4.14.0"; EngineId(String) is core::ids (named by core and warden-policy, R78)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_hash: Option<Hash32>,                   // §3.1 — only on entries about exactly one call (approval_*);
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_hash: Option<GrantHash>,               // MCP-004 — same (64 hex, like Hash32); gate entries carry both per item instead
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_ids: Vec<ApprovalId>,               // approvals opened or reused by this decision (ENF-008, ENF-012), item order
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_ids: Vec<GrantId>,                     // grants consumed by this decision (ENF-007, ENF-017), item order
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<SignalOutcomeRecord>,           // {signal_id, outcome: none|ask|stop}; empty in v0
}
```

Besides its schema, every entry (and every outbox draft and ledger record, §2.7) passes `core::ledger::check`:
- the kind is on a stream §2.3 places it on (a kind not placed is `system`-only);
- the actor is the one §2.3's actor column gives the kind: Agent for `tool_call_decided`, `approval_opened` and `mcp_decided` on an agent stream; Runtime for `mcp_decided` on `system` (where it records only an unbound sandbox's deny, `items: []`), `tool_call_result`, `ocsf`, the interceptor post-commit kinds, `runtime_provider_committed`, `runtime_profiles_committed`, `runtime_unattributed_commit` and `relay_rejected`; Runtime or System for `loss`; a principal, break-glass or System for the kinds whose doc admits several (step-ups, `approval_decided`, `grant_created`, stops, tool secrets, `bundle_applied`, `ledger_exported`, `probe_run`, identity and role changes, `break_glass_session`, the principal-driven provider kinds); System for every other kind. An `Agent` actor writes only to its own stream;
- a decision record exactly on the kinds marked "decision: yes"; `reason_code` absent exactly on allow; `rule_ids` sorted and unique; layer `fort_gate` on gate entries; `approval_opened` a `fort_gate` ask with `arc_ask_<approval>`; `approval_decided` `fort_approvals`, an allow with no code when it approves and a deny with `arc_deny_declined_<approval>` when it denies;
- the `BundleHash::NONE` rule above, and only on an `mcp_decided` with no items and no rules;
- gate items: an item's `verdict` is its verdict before grants, and a `grant_id` turns an ask into an allow (never a deny, ENF-017); an allowed item has no code, a denied one has one, and an ask has `arc_ask_<approval>` exactly when it opened or reused an approval (an ask refused for a cap, a rate or a cooldown opened none and carries no code; the decision denies with that refusal's code); `approval_id` only on an ask without a grant; `decision.approval_ids`/`grant_ids` are exactly the items' in item order; indices increase; at most one item per single request and 64 per batch (none for a request denied before it was parsed; a stop denial lists the items its request inspects into, each denied with the stop's code); `tool_call_decided` exactly when an item's method is `tools/call`; the decision at least as strict as its strictest item after grants. A batch with an ask records `ask`: ENF-012's "the batch is denied" is the answer on the wire, where an ask already denies;
- `gate_overload` and `runtime_validate_denied` count something (non-empty, every count ≥ 1); `bundle_applied` never records engine `none`;
- a stop on its own stream (`agent:<target>`, or `system` for all).

`EntryBody` has exactly one variant per kind in §2.3, each wrapping its payload struct (`#[serde(deny_unknown_fields)]`). The payload structs live in `fort-core::ledger::payload` so `fort-store` can return them without depending on `fort-ledger`.

### 2.3 Entry kinds and payloads (complete list for entry `v = 1`)

**This section is the single catalogue of record (R43, R52, R59).** Every kind any component writes is listed here with its payload; other docs name kinds and point here, and where another doc's prose lists payload fields that differ, this section wins. `EntryKind`/`EntryBody` (M01d) are generated from exactly this list, and the verifier rejects any kind not in it (LED-009). Every kind below has **`payload_version = 1`**, except `tool_secret_set` and `tool_secret_deleted` at 2 (their version 1 is still read); changing a payload is `payload_version + 1` (design/15 §3.3 f). Adding a kind is a change to this section first.

Type shorthand: `Ulid` = 26-char uppercase Crockford string; `Hex32` = 64-hex; `Ts` = RFC 3339 ms; `?` = optional (omitted when absent); `[T]` = array; `{str: T}` = object with string keys, sorted by JCS. Every payload rejects unknown fields. Strings carrying free text are capped at 512 chars unless stated. Shared shapes:

| Shape | Fields |
|---|---|
| `Server` | `{scheme: str, host: str, port: u16, path: str}` |
| `CanonicalCall` | `{server: Server, tool: str, arguments: <JSON value>}` — exactly what `fort-warden-inspect::canonical_call` canonicalises (MCP-003) |
| `AgentCommon` | `{generation: u64, bundle_hash: Hex32, intent_hash: Hex32}` — on every reconciler entry of an agent stream (the stream names the agent; `bundle_hash` is the agent's deployment bundle, `agents.bundle_hash`) |
| `Caller` | `{kind: str, fingerprint: str}` — OpenShell caller kind and certificate fingerprint (design/07) |
| `SubjectRecord` | `{kind: "user", principal_id: Ulid}` \| `{kind: "oidc", issuer: str, subject: str}` \| `{kind: "group", issuer: str, name: str}` \| `{kind: "service_account", principal_id: Ulid}` — `issuer` is the issuer URL (RBAC-010) |
| `ActorRef` | string form of design/15 S8 (`principal:<ulid>`, `break-glass:<uid>`, `system`, `plugin:<name>`) |

**Agent stream `agent:<id>` — gate (design/02)**

| kind | actor | decision | payload |
|---|---|---|---|
| `tool_call_decided` | Agent | yes (`fort_gate`) | `McpDecision` (below) — written when any item is a `tools/call` |
| `mcp_decided` | Agent (Runtime when on `system`) | yes (`fort_gate`) | `McpDecision` — every other gate decision: non-call methods, transport operations, and requests denied before parsing (identity, parse errors) with `items: []`. A stopped agent's request is denied before its items are decided, but the entry still lists the items it inspects into, each denied with the stop's code (a `tools/call` among them makes it a `tool_call_decided`), and `items: []` only when it does not inspect (SPA-645). What a stopped agent was told, read from its entry when `items` is not empty: the ENF-024 deny stamp (a JSON-RPC `-32050` error per request item, or `202` with no body for notifications only) exactly when `http_method` is `POST`, every item's `method` is `initialize`, `notifications/initialized` or `tools/list`, and the signed stamp fit in 2,048 bytes; otherwise a plain 403 (`middleware_denied:<entry>:arc_stop_*`). A stop entry with `items: []` is indeterminate on its own: the request's inspection failed (for example a server the agent lacks), panicked, or was skipped because the decision was within twice the finish margin of its deadline (design/02 §4.2 step 2), yet a handshake-only body still gets the stamp, because the stamp's own check parses the body separately (design/02 §4.2 `finish`). For such an entry, and for very long request ids, the request's OpenShell OCSF event settles it: `decision=Allow` for a stamp, `decision=Deny` for a 403 (§3.6). A request whose sandbox has no binding (`arc_deny_sandbox_unknown` at step 1) is written to `system` with actor `Runtime` |
| `gate_overload` | System | no | `{window_ms: u32, counts_by_code: {str: u32}}` — unrecorded refusals (`arc_fail_overloaded`, `arc_fail_ledger_*`, and `arc_fail_internal` for a record `LedgerRecord::new` refused, §2.7) counted per code over the window (design/02 §6.2, ENF-022); written every 10 s with a non-zero count, to the agent's stream, or to `system` for unknown sandboxes |

`McpDecision` = `{decision_id: Ulid, request_id: str, sandbox_id: str, deployment_bundle_hash?: Hex32, http_method: str, server: Server, transport: "post"|"get_stream"|"delete_session", mcp_revision?: str, batch: bool, items: [McpItem], latency_us: u32, grant_consumed_without_allow?: true}`.
`deployment_bundle_hash` is the entry config's `bundle_hash` (POL-006; absent if the entry config did not parse); `decision.bundle_hash` is the active bundle that was evaluated (ENF-023). `grant_consumed_without_allow` is set only when a deadline fired, or a stop or a revocation was found, or the full record could not be built (§2.7, slim fallback), after a grant commit (design/02 §6.3; M04c).

`McpItem` = `{index: u16, kind: "call"|"notification"|"response"|"transport", method?: str, tool?: str, call?: CanonicalCall, call_bytes?: u32, call_omitted?: "too_large"|"disabled", call_hash?: Hex32, grant_hash?: Hex32, verdict: "allow"|"ask"|"deny", reason_code?: str, rule_ids: [str], approval_id?: Ulid, grant_id?: Ulid}`.
`verdict` is the item's verdict before grants; a `grant_id` marks an ask the consumed grant turned into an allow. One item per JSON-RPC message of the request (a batch has 1–64, ENF-012), or one `transport` item for a GET stream / session DELETE. For `tools/call` items `tool`, `call_bytes`, `call_hash` are always present, `call` per §3.3, `grant_hash` whenever the verdict before grants was `ask`; `approval_id` is the approval this item opened or reused, `grant_id` the grant it consumed. Grant consumption has no entry of its own: it is this item's `grant_id` plus `decision.grant_ids` (design/03 §3.1).

**Agent stream — approvals, grants, stops (design/03; via the outbox, LED-017)**

| kind | actor | decision | payload |
|---|---|---|---|
| `approval_opened` | Agent | yes (`verdict: ask`, `reason_code: arc_ask_<id>`, `call_hash`, `grant_hash`) | `{approval_id: Ulid, generation: u64, tool: str, server: Server, expires_at: Ts, required_approvals: u8}` |
| `step_up_started` | Principal | no | `{approval_id, challenge_id: Ulid, requested: "approve"\|"deny", widen_scope: "once"\|"run", method: "oidc_device"\|"slack", expires_at: Ts}` |
| `step_up_failed` | Principal | no | `{approval_id, challenge_id, cause: <design/03 StepUpFailure, snake_case: "stale_auth"\|"subject_mismatch"\|"nonce_mismatch"\|"nonce_missing"\|"invalid_token"\|"access_denied"\|"expired"\|"idp_unavailable"\|"agent_stopped"\|"not_pending"\|"ineligible"\|"abandoned"\|"cancelled">}` |
| `approval_decided` | Principal (System only for `step_up.method: "probe"`, design/16 §3.2, O10) | yes (`fort_approvals`; verdict = allow for approve, deny for deny; `call_hash`, `grant_hash`) | `{approval_id, decision: "approve"\|"deny", scope?: "once"\|"run", grant_id?: Ulid, grant_expires_at?: Ts, comment?: str (≤ 512), step_up: {method: "oidc_device"\|"slack"\|"probe", challenge_id?: Ulid, idp_iss?: str, auth_time?: Ts, slack_user_id?: str}}` |
| `approval_decision_recorded` | Principal | no | `{approval_id, decision: "approve", scope: "once"\|"run", required_approvals: u8, comment?: str (≤ 512), step_up: {method: "oidc_device"\|"slack", challenge_id?: Ulid, idp_iss?: str, auth_time?: Ts, slack_user_id?: str}}` — one approve of a multi-person approval that did not reach its quorum; the approval stays pending and no grant exists (APR-023, design/03 §3.15). The approve that reaches the quorum writes `approval_decided` instead |
| `approval_decision_voided` | System | no | `{approval_id, principal_id: Ulid, reason: "disabled"\|"service_account"\|"no_permission"\|"applied_bundle"\|"policy_changed"}` — an earlier approve of a multi-person approval that no longer counts, found when a later approve would reach the quorum; written in that decision's transaction (APR-022, R116) |
| `approval_expired` | System | no | `{approval_id, expired_at: Ts}` |
| `approval_refused` | System | no | `{approval_id, cause: <design/03 RefusalReason: "agent_stopped"\|"global_stop"\|"superseded"\|"agent_removed"\|"clock_regression"\|"policy_changed">}` |
| `grant_created` | Principal | no | `{grant_id, approval_id, scope: "once"\|"run", max_uses: u32, expires_at: Ts}` (same `state.db` transaction as `approval_decided`) |
| `grant_revoked` | System | no | `{grant_id, approval_id, cause: <RefusalReason>}` |
| `grant_expired` | System | no | `{grant_id, approval_id}` |
| `stop_applied` | Principal | no | `{stop_id: Ulid, scope: "agent", target: Ulid, via: "cli"\|"mcp"\|"slack"\|"api"\|"signal"\|"admin_socket" (design/03 `StopVia`, STP-009), reason?: str (≤ 256, operator text, design/15 R-16; core `StopReason`, read back only in its sanitized form)}` |
| `stop_released` | Principal | no | `{stop_id, scope: "agent", target, via?, reason?: str (≤ 256, `StopReason`)}` — names its reason, and its channel when the release path carries one (STP-009; `StopSwitch::release` takes no channel in v0) |

**Agent stream — relay (design/10)**

| kind | actor | payload |
|---|---|---|
| `tool_call_result` | Runtime | `{decision_id: Ulid, server: str, method: str, status: u16, duration_ms: u32, req_bytes: u32, resp_bytes: u32, rev: u32}` — every forwarded request; status and sizes only, never response content (TLH-015) |

**Agent stream — reconciler (design/06 §3.5, §3.9, §3.10; actor System; every payload also carries `AgentCommon`, and every entry for a runtime write carries `op_id: str`)**

| kind | written at | payload (in addition to `AgentCommon`) |
|---|---|---|
| `agent_desired` | apply commit, per added/changed/removed agent | `{apply_id: Ulid, change: "added"\|"changed"\|"removed", sections: [str]}` — `sections` ⊆ `static`, `network`, `rules`, sorted |
| `deploy_requested` | row 3, before `CreateSandbox` (RTM-011) | `{op_id, sandbox_name: str, image_digest: str}` |
| `runtime_write_requested` | before every runtime write that has no row kind of its own (owner decision, question 4 on #156; also on `system` for project and provider writes, without `AgentCommon`) | `{op_id, write: "create"\|"update_policy"\|"stop"\|"start"\|"delete"\|"ensure_project"\|"delete_project"\|"delete_provider"\|"create_provider"\|"rotate_provider", target: str, cause: str}`; `create_provider` is `CreateProvider`, `rotate_provider` is every other provider write that installs or changes credentials (`UpdateProvider`, `RotateProviderCredential`, `ConfigureProviderRefresh`), each on `system` with the provider name as `target` (RTM-011) |
| `deployed` | row 6 | `{op_id, sandbox_id: str, sandbox_name, image_digest, policy_version: u64, policy_hash: str}` |
| `deploy_failed` | row 7 | `{op_id, error_code: str, detail?: str}` |
| `policy_update_requested` | row 10 | `{op_id, sandbox_id, from_policy_hash: str}` |
| `policy_updated` | row 11 | `{op_id, sandbox_id, policy_version: u64, policy_hash: str}` |
| `policy_update_failed` | row 12 | `{op_id, sandbox_id, attempt: u8, error_code: str}` |
| `redeploy_requested` | row 13, 13a | `{op_id, sandbox_id, cause: "static_changed"\|"providers_drift"\|"image_drift"\|"restart_recreate"\|"runtime_upgraded"}` (`runtime_upgraded`: the sandbox was created under another OpenShell, M26a) |
| `agent_removal_requested` | rows 24, 27 | `{op_id, sandbox_id?: str}` |
| `sandbox_deleted` | row 25 | `{op_id, sandbox_id, outcome: "completed"\|"already_absent"\|"accepted_gone"}` |
| `agent_deleted` | row 25 | `{}` (only `AgentCommon`) |
| `agent_restarted` | row 14 (OpenShell in-place restart) | `{sandbox_id, restart_count: u32, exit_code?: i32}` |
| `agent_crash_loop` | row 16 | `{op_id, sandbox_id, restart_count: u32, limit: u32}` |
| `sandbox_lost` | row 18 | `{sandbox_id, phase?: str, failure_count: u32}` |
| `sandbox_restart_after_gateway` | rows 17a, 17b, 17d | `{sandbox_id, cause: "gateway_restart"\|"gateway_extension_auth"\|"supervisor_exited"}`: the one Stop+Start after a gateway outage (M0 findings 1 and 12; added by M08e2), or after the sandbox's supervisor exited, as when a forward clock step expired its token (row 17d, SPA-640) |
| `agent_completed` | row 17 | `{sandbox_id, exit_code?: i32}` |
| `agent_stop_requested` | row 19 | `{op_id, sandbox_id, stop_id: Ulid}` |
| `agent_stopped` | row 20 | `{op_id, sandbox_id}` |
| `agent_start_requested` | row 21 | `{op_id, sandbox_id}` |
| `stop_violation_corrected` | row 23 (RTM-009) | `{op_id, sandbox_id, observed_phase: str}` |
| `runtime_ungoverned_stop` | row 29 | `{op_id, sandbox_id, cause: "runtime_not_governed"\|"global_policy_active"}` |
| `sandbox_adopted` | §3.10 | `{sandbox_id, sandbox_name}` |
| `drift_detected` | §3.9, before remediation | `{sandbox_id, drift: "policy_changed"\|"policy_unattributed"\|"global_policy_active"\|"providers_changed"\|"image_changed"\|"stop_violation"\|"sandbox_lost", expected: str, observed: str}` (each ≤ 256) |
| `drift_corrected` | §3.9 | `{op_id, sandbox_id, drift, action: "update_policy"\|"recreate"\|"stop"}` |

**Agent stream — interceptor post-commit (design/07 §3.6; actor Runtime; written to `system` when the sandbox cannot be attributed)**

| kind | payload |
|---|---|
| `runtime_sandbox_committed` | `{rpc: "CreateSandbox", sandbox_id: str, sandbox_name: str, workspace: str, caller: Caller, op_id?: str, mutation_id?: str, policy_version?: u64, policy_hash?: str, labels: {str: str}}` (Fort labels only) |
| `runtime_sandbox_delete_committed` | `{rpc: "DeleteSandbox", sandbox_id, sandbox_name?, workspace, caller, op_id?, mutation_id?}` |
| `runtime_policy_committed` | `{rpc: "CreateSandbox"\|"UpdateConfig"\|"AttachSandboxProvider"\|"DetachSandboxProvider", sandbox_id, caller, op_id?, mutation_id?, policy_version?: u64, policy_hash?: str, settings_revision?: u64}` |

**Agent and gateway streams — evidence:** `ocsf` (actor Runtime, §2.4) and `loss` (actor Runtime or System, §2.5). The `gateway` stream holds only these two.

**Tool-server stream `tools:<id>`** (design/10; actor System unless noted)

| kind | payload |
|---|---|
| `tool_server_deployed` | `{rev: u32, name, image_digest, container_id, spec_hash: Hex32, bundle_hash: Hex32}` — rev N is healthy and now serving (design/10 §3.4) |
| `tool_server_restarted` | `{rev, container_id, previous_container_id?, exit_code?: i32, restarts: u32, cause: "crash"\|"operator"\|"spec_changed"\|"unhealthy"}` |
| `tool_server_unhealthy` | `{rev, container_id, consecutive_failures: u32}` |
| `tool_server_failed` | `{rev?, kind: str}` — design/10 `ToolHostErrorKind` snake_case (pull, digest, root image, secret, health timeout, crash loop, update failed) |
| `tool_server_stopped` | `{container_id, cause: "removed_from_bundle"\|"operator"\|"stop_all"\|"orphan"}` |

**`system` stream — daemon, policy, keys, ledger**

| kind | actor | payload |
|---|---|---|
| `daemon_start` | System | `{fort_version, config_sha256: Hex32, ledger_schema_version: u32, state_schema_version: u32, first_start?: true, previous_stop?: {clean: bool, last_ts?: Ts, downtime_ms?: u64}, openshell_version?: str}` |
| `daemon_stop` | System | `{cause: "sigterm"\|"sigint"\|"watchdog"\|"fatal", uptime_ms: u64, drained: bool}` |
| `bundle_applied` | Principal | decision absent; `{bundle_hash, previous_bundle_hash?, schema_version: u32, engine_id, diff: {projects_added: [str], projects_removed: [str], agents_added: [str], agents_changed: [str], agents_removed: [str], tools_added: [str], tools_changed: [str], tools_removed: [str]}}` (names `<project>/<name>`, sorted) — `payload_version` 2 adds `authorised_by?: {kind: "step_up"\|"preapproval", principal, method, idp_iss?: str, auth_time?: Ts, step_up_ref}`, how a widening apply was authorised (written by `ApplyBundle` with M08h4); version 1, without it, is still read, and a sealed entry or an outbox draft is decoded by its stored `payload_version` (design/15 §3.3 f) |
| `bundle_preapproved` | Principal or break-glass | decision absent; `{bundle_hash, base_hash?, by: PrincipalId, challenger: ActorRef, method, idp_iss?: str, auth_time?: Ts, step_up_ref, valid_until: Ts, widenings: [{d_code, scope, subject, detail}]}` — a human confirmed this bundle on this active bundle (`base_hash` absent: no active bundle) for a service account or break-glass to apply once (AUTH-019); `by` is the human, `challenger` the caller who began it, so the ledger shows who asked after the store row is purged |
| `bundle_recompiled` | System | `{bundle_hash, old_ir_hash: Hex32, new_ir_hash: Hex32, compiler_version: str}` — start-up recompile changed the IR (design/01 §3.7) |
| `stop_applied` / `stop_released` | Principal | as agent stream, with `scope: "all"` and `target: "*"` (R57) |
| `key_introduced` | System | `{key_id, alg: "ed25519", public_key: Hex32, purpose: "checkpoint"}` |
| `key_retired` | System | `{key_id, successor_key_id?: str}` (written by `fort keys rotate`, v0.x) |
| `ledger_exported` | Principal | `{export_id: Ulid, manifest_sha256: Hex32, streams: [{stream_id, from_seq, to_seq}]}` |
| `ledger_recovered` | System | `{previous_epoch: u32, reason: "corrupt"\|"chain_tail_invalid", quarantined_file_sha256?: Hex32, last_known_heads: [{stream_id, seq, hash}]}` |
| `ledger_heads_accepted` | Principal | `{suspected_since: ts, epoch: u32, heads: [{stream_id, seq, hash}]}`: an operator accepted the current ledger after a suspected rollback (SEC-007, `fort ledger accept-heads` over the admin socket; the actor is the break-glass session) |
| `ledger_rollback_suspected` | System | `{streams: [{stream_id, state_db_seq: u64, state_db_head: Hex32, ledger_db_seq: u64}]}` — `ledger.db` is behind the heads recorded in `state.db` (SEC-007) |
| `clock_anomaly` | System | `{direction: "backwards"\|"forwards", drift_ms: i64, refused_approvals: u32, revoked_grants: u32}` (APR-018, design/03 §3.16) |
| `probe_run` | Principal (the caller; BreakGlass when via the admin socket) | `{probe_id: Ulid, bundle_hash: Hex32 (the generated probe bundle), image_digest: str, attempts: [{id: str, from: "sandbox"\|"host", target: str, outcome: "blocked"\|"succeeded"\|"error", evidence: str (≤ 128)}], blocked: u16, succeeded: u16, errors: u16, exit_code: u8, duration_ms: u32}` — one `doctor --probe` run (TRU-004, design/16 §3.2) |
| `probe_cleanup_failed` | System | `{probe_ids: [Ulid], error_kind: str (snake_case `ReconcileError` variant), attempt: u32}` — a start-up probe-leftover cleanup attempt failed; it is retried in the background (design/06 §3.5.1, R97) |
| `tool_secret_set` | Principal | `{project_id: Ulid, name, version: u32, by: ActorRef}` at `payload_version` 2 (version 1, without `project_id`, is still read; SPA-311) — value never recorded; on `system` because a secret belongs to a project and may exist before any tool server uses it (owner decision on PR #66, 2026-10-29) |
| `tool_secret_deleted` | Principal | `{project_id: Ulid, name, by: ActorRef}` at `payload_version` 2 (version 1, without `project_id`, is still read) (same stream rule) |

**`system` stream — identity and roles (design/05; via the outbox, RBAC-006)**

`identity_changed` (actor Principal, or System for `bootstrap_admin_created`) payload = `{change, by: ActorRef, …}` with the per-change fields below; `role_changed` likewise. Secrets, token hashes and peppers are never included.

| kind / `change` | payload fields besides `change` and `by` |
|---|---|
| `identity_changed` / `principal_created` | `{principal_id, kind: "human"\|"service_account", oidc_issuer?, oidc_subject?, name?, display: str, via: "jit"\|"placeholder"\|"api"}` |
| `identity_changed` / `principal_disabled` | `{principal_id}` |
| `identity_changed` / `principal_enabled` | `{principal_id, target_roles: [str]}` — role names bound to the target at that moment (RBAC-008) |
| `identity_changed` / `service_account_created`, `service_account_deleted` | `{principal_id, name, revoked_tokens: [Ulid], removed_bindings: [Ulid]}` |
| `identity_changed` / `token_issued` | `{token_id, principal_id, prefix, expires_at_ms: i64, description: str, target_roles: [str]}` (RBAC-008) |
| `identity_changed` / `token_revoked` | `{token_id, principal_id, prefix}` |
| `identity_changed` / `slack_linked`, `slack_unlinked` | `{principal_id, slack_team_id, slack_user_id}` |
| `identity_changed` / `bootstrap_admin_created` | `{principal_id, token_id, expires_at_ms}` (`by: "break-glass:0"`; design/05 §2.6, design/11 §3.11) |
| `identity_changed` / `break_glass_admin_issued` | `{principal_id, token_id, expires_at_ms, peer_uid: u32}` (design/11 §3.13.4) |
| `role_changed` / `role_put` | `{name, permissions: [str], previous_permissions?: [str]}` |
| `role_changed` / `role_deleted` | `{name, previous_permissions: [str]}` |
| `role_changed` / `binding_added`, `binding_removed` | `{binding_id: Ulid, subject: SubjectRecord, role: str, scope: "global"\|"project:<ulid>"}` |

| kind | actor | payload |
|---|---|---|
| `break_glass_session` | Principal (`via: admin_socket`) | `{uid: u32, gid: u32, pid: u32, exe?: str}` (AUTH-013) |
| `auth_config_loaded` | System | `{issuers: [{name, issuer, client_id, audience, groups_claim}]}` |
| `api_access_denied` | System | `{principal_id?: Ulid, actor: ActorRef, rpc: str, permission: str, scope: str, count: u32}` — first 10 denials per principal per minute individually (`count: 1`), then one summary per minute (design/06 §2.6) |

**`system` stream — operator console (design/17 §6)**

The principal is in the payload, so the actor is System. No tokens, cookies or codes.

| kind | actor | payload |
|---|---|---|
| `console_login` | System | `{principal: Ulid, issuer: str, session: str (first 8 hex of the session id's SHA-256), peer_ip: str}` — committed before the session cookie is set |
| `console_local_login` | System | `{principal: Ulid, credential_epoch: u53, session_ref: Ulid (the opaque local session id, never derived from the cookie), peer_ip: str}` — a local-password sign-in (design/18 §3), committed before the session cookie is set; no issuer, username or credential |
| `console_logout` | System | `{principal: Ulid, session: str, reason: "logout"\|"idle"\|"max"\|"refresh_failed"\|"rejected"\|"evicted"}` (best effort) |
| `console_listener` | System | `{state: "started"\|"stopped", listen: str, tls: bool}` — `started` committed before the listener accepts; `stopped` best effort |

**`system` stream — runtime and relay (design/06, design/07, design/10)**

| kind | actor | payload |
|---|---|---|
| `runtime_connected` | System | `{gateway_version: str, extensions: [str]}` |
| `runtime_disconnected` | System | `{error_code: str}` |
| `runtime_not_governed` | System | `{missing: [str]}` — extensions or registrations absent (RTM-007) |
| `runtime_degraded` | System | `{reason: "gateway_extension_auth", since: Ts, count: u32}`: fortd entered a degraded state (design/06 §3.16; added by M08e2) |
| `runtime_recovered` | System | `{reason: "gateway_extension_auth", since: Ts, duration_ms: u53, confirmed: bool}`: the state ended; `confirmed: false` when it ended by the quiet timeout (design/06 §3.16; added by M08e2) |
| `global_policy_detected` | System | `{policy_version?: u64, policy_hash?: str}` |
| `global_policy_cleared` | System | `{}` |
| `project_created` | Principal | `{project_id: Ulid, name: str}` — an empty project made by `ProjectService.CreateProject` before its first apply (M24a); written in the transaction that inserts the row; `project_ready` follows when its workspace exists |
| `project_ready` | System | `{project_id: Ulid, name: str, workspace: str}` |
| `project_deleted` | System | `{project_id, name, workspace}` |
| `sandbox_orphaned` | System | `{sandbox_id, sandbox_name, labels: {str: str}, action: "stopped"\|"stopped_deleted"}` |
| `runtime_write_denied` | System | `{op_id: str, rpc: str, target: str, grpc_code: str}` — OpenShell refused one of our own writes (design/06 §3.12.6) |
| `runtime_provider_committed` | Runtime | `{rpc: str, workspace: str, provider_name?: str, caller: Caller, mutation_id?: str}` (ICP-003) |
| `runtime_profiles_committed` | Runtime | `{rpc: str, profile_ids: [str], caller: Caller}` |
| `runtime_unattributed_commit` | Runtime | `{rpc: str, sandbox_id: str}` — post-commit of a sandbox write with no matching op (ICP-008) |
| `runtime_validate_denied` | System | `{rpc: str, caller_kind: "operator"\|"sandbox"\|"user"\|"peer"\|"anonymous"\|"unknown", counts_by_reason: {str: u32} (GuardReason codes, design/07 §2.1), window_ms?: u32}` — control-plane guard denials (ICP-008): individually up to 10/s per `(rpc, caller_kind)` with one reason counted 1, then one summary per 10 s with `window_ms` and the counts of every reason in the window (design/07 §2.2 `DenialRecorder`) |
| `interceptor_observation_lost` | System | `{count: u64, since: Ts}` |
| `runtime_sandbox_committed`, `runtime_sandbox_delete_committed`, `runtime_policy_committed` | Runtime | as agent stream, when the sandbox is not attributable |
| `relay_rejected` | Runtime | `{reason: "peer_rejected"\|"attest_missing"\|"attest_invalid"\|"attest_stale"\|"attest_replay", sandbox_id?: str, count: u32}` — rate-limited per reason (TLH-012) |
| `relay_unavailable` | System | `{cause: str}` — once per relay outage (design/10 §4) |

*Added by M08e2 (M0 findings 1 and 12; lead decision 2026-10-23 and owner decision 3 of 2026-10-28), in this table and in `fort-core`'s `EntryKind` and payloads together (LED-009 keeps the two lists equal; the `fort-core` edit is a frozen-type change, Tier A):* `runtime_degraded`, `runtime_recovered` and `sandbox_restart_after_gateway`, rows above. A new reason value is `payload_version + 1`.

**`system` stream — providers (design/08; actor Principal, System for `provider_status_changed`)**

| kind | payload |
|---|---|
| `provider_registered` | `{provider_id: Ulid, project_id: Ulid, name, kind, mode, profile_id, profile_sha256: Hex32, template_version: u32, credential_env: [str], config_env: [str], params: ProviderParams}` (`ProviderParams` = design/08 §2.1, non-secret only) |
| `provider_registration_failed` | `{project_id, name, kind, stage: "validate"\|"create"\|"refresh"\|"compensate", error_code: str}` |
| `provider_rotated` | `{provider_id, name, rotation: "static_update"\|"refresh_rotate"\|"refresh_reconfigure", sandboxes: [{sandbox_id, state}], restarted_agents: [Ulid]}` |
| `provider_status_changed` | `{provider_id, name, from: str, to: str, recovery?: str, failure_code?: str}` (OpenShell's structured code, never `LAST_ERROR` text) |
| `provider_deleted` | `{provider_id, name}` |

**`system` stream — install and operations (design/11; actor System)**

| kind | payload |
|---|---|
| `install_override` | `{check: str, by: ActorRef}` — a pre-flight check overridden by root (`by: "break-glass:0"`), copied from `install.json` at the next start |
| `schema_migrated` | `{db: "state"\|"ledger", from: u32, to: u32, backup: str}` |
| `config_drift` | `{path: str, expected: Hex32, actual: Hex32}` (OPS-007) |
| `upgraded` | `{from: str, to: str}` |
| `rolled_back` | `{from: str, to: str, reason: str, lost_from?: Ts, lost_to?: Ts}` |
| `restored_from_backup` | `{archive_sha256: Hex32, created_at: Ts}` |
| `disk_low` | `{path: str, free_bytes: u64, threshold: "warn"\|"min"\|"critical"}` — on crossing below a threshold (OPS-017, LED-019) |
| `disk_ok` | `{path: str, free_bytes: u64}` — back above every threshold |

**Every stream:** `purge` (§3.8), actor System.

**Reserved names (never emitted in v0, rejected by the v0 verifier; payloads are defined when the feature ships):** `model_call_decided` (design/08 §3.9), `a2a_call_decided`, `a2a_inbound`, `a2a_inbound_completed` (design/13 §3.4), `signal_raised`, `limit_reserved`, `limit_exceeded` (design/15 §3.3), `evidence_pack_sealed`, `plugin_registered`, `plugin_storage_failed`, `plugin_storage_migrated`, `plugin_data_purged`, `store_migrated` (design/15, v0.x).

Names that earlier drafts used and that are **not** kinds: `restarted`, `stopped`, `deleted` (→ `agent_restarted`, `agent_stopped`, `agent_deleted`), `sandbox_exited` (→ `agent_completed` / `sandbox_lost`), `grant_consumed` (→ `McpItem.grant_id`), `stop_engaged` (→ `stop_applied`), and design/05's granular identity names (→ `identity_changed.change`).

**M25a additive local evidence (R119).** Existing kinds and entry/hash format
remain unchanged. `identity_changed.change` gains `local_account_created`
(`by`, `principal_id`, `username`, `credential_epoch`) and
`local_credential_changed` (`by`, `principal_id`, `credential_epoch`, typed reason:
`delivery_activated`, `temporary_consumed`, `password_set`, `password_changed`,
`reset_staged`, `revoked`, `disabled`, `enabled`). These commit through the account
mutation's outbox. SPA-636 (R121) adds optional `person_digest` to
`local_account_created` and `local_person_attested` (`by`, `principal_id`,
`person_digest`): `sha256("fort/local-person/v1" ‖ 0x00 ‖ person)`, never the
email address itself. The digest is pseudonymous, not anonymous: anyone holding a
list of addresses can test them against it. Challenge/decision method names gain `local_password`;
`StepUpRecord` gains optional `local_credential_epoch` and `verified_at`, omitted
for legacy/OIDC/Slack records. Local evidence requires the epoch and contains no
IdP/Slack fields. `approval_decision_voided.reason` adds `credential_changed`
when a local vote's epoch/state is no longer valid at final quorum. Never include
a password, PHC, setup-ticket hash, raw session handle or caller capability.

**M25c local confirmation evidence.** No new kind. A local `BeginDecision` writes the existing
`step_up_started` (method `local_password`), and the fifth wrong password writes the existing
`step_up_failed` with cause `abandoned`; neither carries a password, hash or nonce. The decision's
`approval_decided` record carries `via = local_password` and `step_up_ref =
local_password:<challenge>:<credential_epoch>`, and the decision's comment is the one submitted at
begin, unchanged.

### 2.4 `ocsf` payload

```rust
pub struct OcsfPayload {
    pub origin: OcsfOrigin,                 // "supervisor" | "gateway"
    pub routing: Routing,                   // "record_attribute" | "resource_attribute" | "container_uid" | "sandbox_name" | "unknown_sandbox" | "no_sandbox"
    pub sandbox_id: Option<String>,
    pub metadata_uid: String,               // OCSF metadata.uid (UUIDv4, openshell-ocsf builders/mod.rs:214)
    pub class_uid: u32,
    pub activity_id: u8,
    pub severity_id: u8,
    pub time_ms: i64,                       // OCSF `time`
    pub observed_ms: i64,                   // OTLP observed_time_unix_nano / 1e6
    pub summary: OcsfSummary,               // §3.6, every field optional, strings ≤ 512 chars
    pub body: String,                       // the OTLP log body exactly as received (OCSF JSON text)
    pub body_sha256: Hash32,
}
```

The body is kept as an opaque string so the hash covers the exact bytes OpenShell sent and no float or key-order normalisation can change it.

### 2.5 `loss` payload

```rust
pub struct LossPayload {
    pub source: LossSource,                 // "openshell_otlp" | "fort_ingest"
    pub cause: LossCause,                   // "openshell_reported" | "malformed" | "oversized" | "unsupported_scope"
    pub origin: Option<OcsfOrigin>,
    pub sandbox_id: Option<String>,
    pub gateway_name: Option<String>,
    pub dropped: u64,                       // records lost (openshell.ocsf.gap.dropped, or count rejected by us)
    pub since_unix_ms: Option<u64>,         // openshell.ocsf.gap.since_unix_ms
    pub sample_sha256: Option<Hash32>,      // sha256 of first rejected record body (fort_ingest only)
}
```

### 2.6 JSON form (canonical; one line per entry in exports)

Test vector `led_001_e2` (§7.1), pretty-printed here; the stored/exported form is the JCS bytes:

```json
{
  "actor": {"agent_id": "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C", "generation": 3, "kind": "agent", "sandbox_id": "sbx-7f3a"},
  "decision": {
    "bundle_hash": "aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0",
    "engine_id": "cedar@4.14.0", "layer": "fort_gate",
    "reason_code": "arc_deny_no_delete", "rule_ids": ["ops.deny-delete"], "verdict": "deny"
  },
  "kind": "tool_call_decided",
  "payload": {
    "batch": false, "decision_id": "01JB2K70000000000000000D01",
    "deployment_bundle_hash": "aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0",
    "http_method": "POST",
    "items": [{
      "call": {"arguments": {"namespace": "prod"},
               "server": {"host": "host.openshell.internal", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"},
               "tool": "delete_namespace"},
      "call_bytes": 156,
      "call_hash": "5dc7cede8fc5e1be09834260e8373b75c64e7a9e442c91ef36622fdac6aecf22",
      "index": 0, "kind": "call", "method": "tools/call",
      "reason_code": "arc_deny_no_delete", "rule_ids": ["ops.deny-delete"], "tool": "delete_namespace", "verdict": "deny"
    }],
    "latency_us": 840, "mcp_revision": "2025-11-25",
    "request_id": "5b0c6c1e-8f0e-4c55-9d1e-2b7f3c9a0d11", "sandbox_id": "sbx-7f3a",
    "server": {"host": "host.openshell.internal", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"},
    "transport": "post"
  },
  "payload_version": 1,
  "prev_hash": "030437fff48ee1f6c63121dffa5901439515d592f6d0179d7604e8a16514677d",
  "seq": 1, "stream_id": "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C", "ts": "2026-10-22T09:00:05.250Z", "v": 1
}
```

The export line adds the hash as a sibling envelope (not hashed): `{"entry": <EntryCore JCS>, "hash": "<hex>"}`; see §2.10.

### 2.7 Sink traits (in `fort-core`, implemented by `fort-ledger`)

```rust
/// Unsealed record. The writer assigns seq, prev_hash and hash. Fields are private: LedgerRecord::new(stream, ts, actor,
/// decision, body, source_ref) -> Result<_, LedgerError> runs every §2.2 `core::ledger::check` rule and a trial encoding (every timestamp in RFC 3339 range, every `*_ms` in
/// ±(2^53−1)), so the caller denies before allowing (ENF-011) and every record that reaches the queue can be sealed. LedgerDraft::new runs
/// the same checks. Err is a bug in the record's writer: the caller denies unrecorded with arc_fail_internal
/// (LedgerError::reason_code), counted in the next gate_overload like the other unrecorded refusals.
/// The gate does not leave a reserved slot empty for it: it records a slim deny (`arc_fail_internal`, same entry kind,
/// bundle, engine and per-item ids, no stored call bodies) in the slot, and still counts the refusal.
pub struct LedgerRecord {                      // private fields; getters, and into_parts(self) for the writer's seal
    stream: StreamRef,
    ts: TimestampMs,                           // time of the fact (Clock), not of sealing
    actor: Actor,
    decision: Option<DecisionRecord>,
    body: EntryBody,
    source_ref: Option<SourceRef>,             // "outbox:<id>" for outbox items (idempotency); None otherwise
}

pub trait DecisionSink: Send + Sync {
    /// Non-blocking; reserves one slot in the bounded decision queue at admission (gate step 0, design/02 §4.2), so a
    /// request that will not be recordable is denied before any work. Err => caller MUST deny unrecorded (LED-005, LED-019).
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable>;
    /// Non-blocking; used on the gate hot path and by the control-plane guard. Err => caller MUST deny (LED-005).
    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable>;
}
/// A reserved queue slot; dropping it unused frees the slot. Core has no timer (R105), so the ledger builds slots and
/// tickets from its own closures: RecordSlot::new(FnOnce(LedgerRecord) -> RecordTicket), RecordTicket::new(FnOnce(Duration) -> BoxFuture<..>).
#[must_use] pub struct RecordSlot { /* opaque */ }
impl RecordSlot { pub fn record(self, rec: LedgerRecord) -> RecordTicket; }   // never fails: the slot is already held

/// A ledger fact written inside a `state.db` transaction through `ledger_outbox` (LED-017). Named by store traits
/// (`ApprovalRepo::open`, `DecisionUnit.outbox`, `IdentityRepo`, `ProviderRepo`, `ToolSecretRepo`), so declared here (R78).
/// It is the outbox's `record_json` (design/15: `{stream_id, ts, actor, decision?, kind, payload}`), so it carries the typed actor and
/// the decision record that outbox kinds such as approval_opened (actor Agent) and approval_decided need (LED-006).
/// LedgerDraft::new runs the same checks and trial encoding as LedgerRecord::new.
pub struct LedgerDraft { stream_id: StreamId, ts: TimestampMs, actor: Actor, decision: Option<DecisionRecord>, body: EntryBody }   // private: new()/serde check it; getters + into_record(source_ref)
pub type SystemRecord = LedgerDraft;   // a draft on the `system` stream (design/05 §2.15 builders)
pub type ToolsRecord  = LedgerDraft;   // a draft on a `tools:<id>` stream (design/10)
#[async_trait]
pub trait DurableSink: Send + Sync {
    /// Waits until the entry is committed (fsync). For control-plane facts that are not
    /// already in a state.db transaction (deploy, restart, daemon_start/stop, export).
    async fn record_durable(&self, rec: LedgerRecord, timeout: Duration) -> Result<EntryRef, LedgerError>;
    /// Seals a signed checkpoint of `stream` at its current head now (after every entry already accepted for it,
    /// §3.4), waits until it is committed, and returns it. Used by `doctor --probe` (TRU-004, design/16 §3.2 step 8, R70).
    async fn force_checkpoint(&self, stream: &StreamId, timeout: Duration) -> Result<CheckpointRef, LedgerError>;
}
#[async_trait]
pub trait EvidenceIngest: Send + Sync {
    /// All-or-nothing for one OTLP request. Ok only after every item is committed (LED-011).
    async fn ingest(&self, batch: IngestBatch) -> Result<IngestAck, IngestError>;
}

#[must_use] pub struct RecordTicket { /* the ledger's wait closure */ }
impl RecordTicket { pub async fn durable(self, timeout: Duration) -> Result<EntryRef, LedgerError>; }
pub struct EntryRef { pub stream_id: StreamId, pub seq: Seq, pub hash: Hash32 }
pub struct CheckpointRef { pub stream_id: StreamId, pub head_seq: Seq /* last entry covered */, pub head_hash: Hash32 }

#[derive(thiserror::Error, Debug)]
pub enum LedgerUnavailable {
    #[error("decision queue full")] QueueFull,              // -> arc_fail_ledger_backpressure
    #[error("writer stopped")] Stopped,                     // -> arc_fail_ledger_unavailable
    #[error("disk below critical watermark")] DiskCritical, // -> arc_fail_ledger_disk
}
#[derive(thiserror::Error, Debug)]
pub enum LedgerError {
    #[error(transparent)] Unavailable(#[from] LedgerUnavailable),
    #[error("timed out waiting for commit")] Timeout,
    #[error("storage")] Storage,                         // the ledger maps StoreError here; core never names store types (R78)
    #[error("record invalid: {0}")] Invalid(&'static str),
}
pub enum IngestError { Busy, Unavailable, Timeout }      // all map to gRPC UNAVAILABLE

pub struct IngestBatch { pub items: Vec<IngestItem> }
pub enum IngestItem {
    Ocsf(OcsfRecord),
    Gap { origin: OcsfOrigin, sandbox_id: Option<SandboxId>, gateway_name: Option<String>, dropped: U53, since_unix_ms: Option<U53> },   // U53/I53: JSON-safe; the mapper
                                                                    // turns an out-of-range value into Rejected { cause: Malformed }
    Rejected { origin: OcsfOrigin, sandbox_id: Option<SandboxId>, cause: LossCause, sample_sha256: Hash32 },
}
pub struct OcsfRecord {
    pub origin: OcsfOrigin,
    pub sandbox_id: Option<SandboxId>, pub sandbox_id_source: Routing, pub sandbox_name: Option<String>,
    pub metadata_uid: String, pub class_uid: u32, pub activity_id: u8, pub severity_id: u8,
    pub time_ms: I53, pub observed_ms: I53, pub body: OcsfBody,   // OcsfBody: the text as received; Debug shows only its length
}

/// The writer's health for `GetStats` (SPA-461; design/06 §2.4). Observation only: it admits or refuses nothing.
pub trait WriterHealthSource: Send + Sync {
    /// None when the health cannot be read: reported as unknown, never as Ok.
    fn writer_health(&self) -> Option<WriterHealth>;
}
pub struct WriterHealth {
    pub state: WriterState,
    pub decision_queue_depth: u32,                 // slots in use, reserved ones included
    pub decision_queue_capacity: u32,              // ledger.decision_queue_capacity
    pub oldest_uncovered: Option<TimestampMs>,     // when the oldest entry not covered by a checkpoint committed; None when all are
}
/// The worst that holds, in this order: Down (closed, or its task ended or panicked; LED-005), DiskCritical
/// (LED-019, or the store said full), Degraded (the last commit failed and is retried, or no progress for 15 s,
/// the watchdog's bound), DiskLow (LED-019), Ok. The `LedgerWriter` always answers: a stopped writer is Down.
pub enum WriterState { Down, DiskCritical, Degraded, DiskLow, Ok }
```

### 2.8 Repository traits (in `fort-store`, ARC-009)

```rust
#[async_trait]
pub trait LedgerRepo: Send + Sync {
    async fn meta(&self) -> Result<LedgerMeta, StoreError>;                  // ledger_id, epoch, schema_version
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError>;    // first start only
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError>;           // {stream_id, seq, hash, ts}
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError>;
    /// One transaction: insert entries, insert ocsf_seen rows, insert checkpoints.
    /// Entries whose source_ref already exists are skipped and reported (idempotent outbox drain).
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError>;
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError>;   // subset already seen
    async fn prune_ocsf_seen(&self, older_than: TimestampMs, limit: u32) -> Result<u64, StoreError>;
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError>;   // ordered (ts_ms, stream_id, seq), a single stream included; the API's single-stream QueryLedger does not use it: it reads by seq (§3.11)
    async fn range(&self, stream: &StreamId, from: Seq, to: Seq) -> Result<Vec<SealedEntry>, StoreError>;
    async fn checkpoints(&self, stream: &StreamId, from: Seq, to: Seq) -> Result<Vec<Checkpoint>, StoreError>;
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError>;
    /// One transaction: delete entries [first..=to] of `stream`, insert the purge entry.
    async fn purge_prefix(&self, stream: &StreamId, to: Seq, purge: &SealedEntry) -> Result<u64, StoreError>;
    /// Read-only snapshot (one read transaction) used by export.
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError>;
    async fn quick_check(&self) -> Result<(), StoreError>;                  // PRAGMA quick_check
    async fn free_bytes(&self) -> Result<u64, StoreError>;                  // statvfs of the db directory
}

#[async_trait]
pub trait LedgerOutboxRepo: Send + Sync {                // state.db
    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError>;     // ordered by id
    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError>;
    /// One fact the ledger refused, kept in its own state.db transaction (M08e2): the
    /// reconciler's `drift_detected` after a failed append and `policy_updated` once its revision
    /// is Loaded. A store without it answers `NotImplemented` and the caller fails its pass.
    async fn enqueue(&self, draft: LedgerDraft) -> Result<(), StoreError>;
}
// Other repos insert outbox rows inside their own unit-of-work methods, e.g.
// ApprovalRepo::decide_and_grant(..) inserts approval_decided + grant_created (APR-006, design/03 §2.3),
// StopRepo::engage(..) inserts stop_applied, IdentityRepo::* inserts identity_changed/role_changed.
```

### 2.9 `LedgerService` (`proto/fort/v1/ledger_service.proto`)

Design/06 §2.3 lists the RPCs, permissions and scope options and owns the final proto text (R45); this section owns the ledger message fields. `proto/fort/v1/ledger_service.proto` (M01h) carries them with the `(fort.v1.scope)` options of design/06 §2.3 and wraps every response in a `<Rpc>Response` message (buf lint STANDARD).

```proto
service LedgerService {
  rpc QueryLedger(QueryLedgerRequest) returns (QueryLedgerResponse)            { option (fort.v1.permission) = "ledger:read"; }
  rpc ListStreams(ListStreamsRequest) returns (ListStreamsResponse)      { option (fort.v1.permission) = "ledger:read"; }      // R7
  rpc GetCheckpoint(GetCheckpointRequest) returns (GetCheckpointResponse) { option (fort.v1.permission) = "ledger:read"; }
  rpc VerifyRange(VerifyRangeRequest) returns (VerifyRangeResponse)      { option (fort.v1.permission) = "ledger:read"; }
  rpc ExportLedger(ExportLedgerRequest) returns (stream ExportLedgerResponse) { option (fort.v1.permission) = "ledger:export"; }
}

enum Order { ORDER_UNSPECIFIED = 0; /* = ASC */ ORDER_ASC = 1; ORDER_DESC = 2; }

message QueryLedgerRequest {
  repeated string stream_ids = 1;          // empty = every stream the caller may read
  repeated string kinds = 2;               // EntryKind names
  google.protobuf.Timestamp from_ts = 3;   // inclusive
  google.protobuf.Timestamp to_ts = 4;     // exclusive
  string agent_id = 5;                     // shorthand for stream agent:<id>
  string project_id = 6;                   // restrict to agent/tools streams of this project
  string approval_id = 7;
  string reason_code = 8;
  string call_hash = 9;                    // hex
  uint32 ocsf_class_uid = 10;
  string provider = 11;                    // ocsf summary.provider
  uint64 from_seq = 12;                    // only with exactly one stream_id
  uint32 page_size = 13;                   // default 100, max 1000
  string page_token = 14;
  Order order = 15;                        // ASC (default) | DESC
  bool include_body = 16;                  // include OCSF bodies (default false: bodies replaced by body_sha256)
}
message LedgerEntry {
  string stream_id = 1; uint64 seq = 2; string ts = 3; string kind = 4;
  string entry_json = 5;                   // JCS of EntryCore (bodies elided when include_body=false: see note)
  string hash = 6;
  bool body_elided = 7;
}
message QueryLedgerResponse { repeated LedgerEntry entries = 1; string next_page_token = 2; }

message ListStreamsRequest { string project_id = 1; uint32 page_size = 2; string page_token = 3; }
message StreamSummary { string stream_id = 1; uint64 first_seq = 2; uint64 last_seq = 3; string head_hash = 4;
                        string last_ts = 5; uint64 last_checkpoint_seq = 6; uint64 loss_records = 7; }
message ListStreamsResponse { repeated StreamSummary streams = 1; string next_page_token = 2; }

message GetCheckpointRequest { string stream_id = 1; uint64 seq = 2; /* 0 = latest */ }
message SignedCheckpoint { string checkpoint_json = 1; string signature = 2; string key_id = 3; }
message GetCheckpointResponse { SignedCheckpoint checkpoint = 1; }

message VerifyRangeRequest { string stream_id = 1; uint64 from_seq = 2; uint64 to_seq = 3; /* 0 = head */ }
message VerifyReport { bool valid = 1; repeated Finding findings = 2; uint64 entries_checked = 3; uint64 checkpoints_checked = 4; }
message Finding { string code = 1; string severity = 2; string stream_id = 3; uint64 seq = 4; string detail = 5; }
message VerifyRangeResponse { VerifyReport report = 1; }

message ExportLedgerRequest {
  repeated string stream_ids = 1;          // empty = all streams caller may export
  google.protobuf.Timestamp from_ts = 2;   // rounded down to a checkpoint boundary (§3.9)
  google.protobuf.Timestamp to_ts = 3;     // rounded up to the forced head checkpoint
  string project_id = 4;
}
message ExportLedgerResponse { bytes data = 1; }   // consecutive chunks of one deterministic ustar archive, ≤ 64 KiB each
```

Elided bodies: when `include_body=false`, the server returns the stored JCS with `payload.body` replaced by `""` and sets `body_elided=true`; such an entry cannot be hash-checked by the client (the response says so). Export never elides.

### 2.10 Export format (version 1)

```
fort-ledger-<ledger_id>-<yyyymmddThhmmssZ>/
  manifest.json              JCS
  manifest.sig.json          {"key_id": "...", "signature": "..."}
  keys.json                  JCS array of {key_id, alg, public_key, introduced: {stream_id:"system", seq}, retired?: {stream_id, seq}}
  streams/<file>.jsonl       one line per entry: {"entry":<EntryCore>,"hash":"<hex>"}  (JCS, LF-terminated), ascending seq
  checkpoints/<file>.jsonl   one line per checkpoint: {"checkpoint":<CheckpointBody>,"signature":"<hex>"} (JCS), ascending seq
  VERIFY.txt                 fixed text: how to run `fort ledger verify`
```

File name for a stream: `system`, `gateway`, `agent-<ULID>`, `tools-<ULID>` + `.jsonl`.

```json
// manifest.json (pretty-printed here)
{
  "format": "fort-ledger-export",
  "format_version": 1,
  "profile": "ledger",                       // reserved: "evidence-pack" later
  "ledger_id": "01JB2K00000000000000000000",
  "epoch": 1,
  "export_id": "01JB2M...",
  "created_at": "2026-10-22T10:00:00.000Z",
  "created_by": {"actor": "principal:01JB...", "via": "cli"},
  "fort_version": "0.1.0",
  "openshell_version": "v0.1.5",
  "entry_version": 1,
  "ledger_schema_version": 1,
  "canonicalization": "RFC8785",
  "hash_alg": "sha256",
  "sig_alg": "ed25519",
  "keys": {"file": "keys.json", "sha256": "<hex>"},
  "streams": [{
    "stream_id": "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C",
    "entries": {"file": "streams/agent-01JB2K6Y8Q9V3W4X5Y6Z7A8B9C.jsonl", "sha256": "<hex>", "count": 2},
    "checkpoints": {"file": "checkpoints/agent-01JB2K6Y8Q9V3W4X5Y6Z7A8B9C.jsonl", "sha256": "<hex>", "count": 1},
    "from_seq": 1, "to_seq": 2, "head_hash": "<hex>",
    "anchor": {"kind": "genesis"}            // or {"kind":"checkpoint","seq":N} or {"kind":"purge","seq":P}
  }],
  "attachments": []                          // reserved for evidence packs; MUST be empty in v1
}
```

Tar form (`--format tar`): POSIX ustar, entries in byte-wise path order, `mtime=0`, `uid=gid=0`, `uname=gname=""`, mode `0644` files / `0755` dirs, no compression. Same contents as the directory. Identical ledger snapshot ⇒ identical tar bytes.

### 2.11 CLI

```
fort ledger query       [--stream S]... [--agent A] [--kind K]... [--since T] [--until T] [--reason-code C]
                        [--approval ID] [--limit N=50] [--json]
fort ledger export      [--stream S]... [--agent A]... [--project P] [--since T] [--until T] --out PATH [--format dir|tar]
fort ledger verify      PATH [--key HEX|@FILE]... [--baseline PATH] [--stream S]... [--strict] [--json]   # offline (default)
fort ledger verify      --online --stream S [--from N] [--to M] [--json]     # server-side VerifyRange (§3.12)
fort ledger recover --quarantine            # admin socket only (§4.2)
fort ledger accept-heads                    # admin socket only: accepts the ledger after a suspected rollback (SEC-007, §3.7)
```

CLI spelling follows design/06 §2.11 (R44); `--agent <project>/<name>` (query and export) is sugar for `--stream agent:<id>`, resolved with `GetAgent`; the offline `verify PATH` is the headline verifier and needs no daemon. `verify` exit codes: `0` valid; `1` invalid (any `error` finding); `2` usage or I/O error; `3` valid but `--strict` and at least one `warn` finding.

---

## 3. Behaviour

### 3.1 Hashing (LED-001 as amended; LED-008)

```
TAG_ENTRY      = "fort/ledger/entry/v1"
TAG_GENESIS    = "fort/ledger/genesis/v1"
TAG_CHECKPOINT = "fort/ledger/checkpoint/v1"
TAG_MANIFEST   = "fort/ledger/manifest/v1"
TAG_PURGE      = "fort/ledger/purge/v1"
TAG_CALL       = "fort/call/v1"
NUL            = 0x00

genesis(ledger_id, epoch, stream_id) =
    SHA256( TAG_GENESIS ‖ NUL ‖ utf8(ledger_id) ‖ NUL ‖ u32_be(epoch) ‖ utf8(stream_id) )

entry_hash(core) =
    SHA256( TAG_ENTRY ‖ NUL ‖ prev_hash[32 raw bytes] ‖ u64_be(seq) ‖ JCS(core) )
    -- core includes v, payload_version, stream_id, seq, ts, prev_hash, actor, decision?, kind, payload; never `hash`

prev_hash(seq = 1)  = genesis(ledger_id, epoch, stream_id)
prev_hash(seq = n)  = entry_hash(entry n-1)

call_hash(call) = SHA256( TAG_CALL ‖ NUL ‖ JCS(CanonicalCall) )
```

This is LED-001's `sha256(prev_hash ‖ seq ‖ jcs(entry))` with a domain tag in front and a fixed binary encoding for `seq`; the genesis value binds a stream to one installation and epoch so streams cannot be spliced between installations or across a recovery.

### 3.2 Writer architecture

One tokio task, `LedgerWriter`, owns the only write connection to `ledger.db` (through `LedgerRepo`). It is the only place `seq`, `prev_hash` and `hash` are assigned (LED-010).

```
 gate (try_record) ──▶ decisions: mpsc(8192) ──┐
 control plane (record_durable) ──────────────┤  biased select: decisions > outbox > ingest
 state.db outbox (Notify + 250 ms poll) ──────┤
 OTLP shell (ingest) ──▶ ingest: mpsc(128 batches, ≤ 64 MiB) ┘
                                   │
                                   ▼
                  collect batch ─▶ seal ─▶ LedgerRepo::append_batch (1 tx, fsync)
                                   │
                    on commit: advance heads, ack tickets, delete outbox ids, schedule checkpoints
```

Defaults: decision queue capacity **8,192** records; ingest queue **128** requests and **64 MiB** of bodies (byte semaphore); batch closes at **512** entries, **4 MiB** of JCS, or **2 ms** after its first item, whichever first; SQLite `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000`, `wal_autocheckpoint=1000`.

Writer loop (pseudo-code):

```rust
loop {
    let first = select_biased! {
        r = decisions.recv() => Item::Decision(r?),
        _ = outbox_tick()    => Item::Outbox(outbox.pending(256).await?),
        r = ingest.recv()    => Item::Ingest(r?),
        _ = shutdown.wait()  => break,
    };
    let mut batch = Batch::new(first);
    let deadline = clock.now() + cfg.batch_linger;            // 2 ms
    while !batch.full() && clock.now() < deadline {
        if let Ok(d) = decisions.try_recv() { batch.push(d); continue; }
        if let Ok(i) = ingest.try_recv()   { batch.push(i); continue; }
        yield_until(deadline).await;
    }
    let (append, acks) = seal(&mut heads.tentative(), batch)?;  // assigns seq/prev/hash; dedupes ocsf (§3.5)
    match retry_with_backoff(|| repo.append_batch(&append)).await {   // 100 ms, x2, cap 5 s
        Ok(outcome) => { heads.commit(&append); outbox.delete(outcome.outbox_ids).await; acks.ok(outcome); 
                         checkpointer.after_commit(&heads)?; }
        Err(e)      => { heads.rollback(); state.set(Degraded(e)); /* items stay in `append` and are retried */ }
    }
}
```

While the writer is `Degraded`, it keeps retrying the same batch (never drops it); the queues fill; the gate starts denying with `arc_fail_ledger_backpressure`; the OTLP receiver returns `UNAVAILABLE`.

**Durability of gate decisions [decision]:** the gate calls `try_record` and does not wait for fsync (LED-005 as written). Worst case on a crash: decisions enqueued in the last ≤ 2 ms plus the batch in flight are lost; `daemon_start.previous_stop.clean = false` records that the window existed. *Recommendation:* keep this default; offer `ledger.gate_wait_durable = true` (gate awaits `RecordTicket::durable` with `gate_durable_timeout_ms = 15`, deny on timeout) for operators who prefer latency over the crash window. With it on, the gate answers only after `RecordTicket::durable` returns, within `gate_durable_timeout_ms` and never past the decision deadline less the finish margin; a timeout, a ledger error, a commit inside the margin or a stop engaged meanwhile denies (`arc_fail_ledger_unavailable`, `arc_fail_timeout` when the deadline cut the wait, or the stop's code). The first entry may still commit after such a denial, so the gate queues a linked denial entry with the same `decision_id` behind it; the later entry stands (SPA-471).

**Transactional facts use the outbox (LED-017, adopted per R4).** SQLite gives no atomic commit across two attached databases in WAL mode, so APR-006 ("decision, grant and ledger entry in one transaction") cannot be met by writing `ledger.db` from the approvals transaction. Instead, every unit-of-work in `state.db` that must be ledgered (approval opened/decided/expired/refused, grant created/expired/revoked, stop applied/released, identity and role changes, bundle applied, provider registered/rotated/deleted) inserts a row into `ledger_outbox` **in the same `state.db` transaction**. The writer drains it in id order, seals each item with `source_ref = "outbox:<id>"`, and deletes the outbox rows after `ledger.db` commits. A unique index on `entries.source_ref` makes a re-drain after a crash idempotent.

Exception: grant consumption happens on the gate hot path against the in-memory grant index (ENF-007). It has no entry kind of its own: it is recorded in the gate's `tool_call_decided` entry (`McpItem.grant_id`, `decision.grant_ids`, §2.3), which goes through `try_record` like any gate decision; its write-through to `state.db` is design/03's concern.

### 3.3 Sealing

```rust
// crates/fort-ledger/src/seal.rs (M06a). The writer seals against a clone of its StreamHeads
// and keeps the clone only after the batch commits (LED-010).
fn seal(heads: &mut StreamHeads, rec: LedgerRecord) -> Result<(SealedEntry, Option<SourceRef>), LedgerError> {
    let parts = rec.into_parts();
    let stream_id = parts.stream.id();
    let (seq, prev_hash) = heads.next(&stream_id)?;           // (Seq 1, genesis) if the stream has no head
    let core = EntryCore { v: 1, payload_version: parts.body.payload_version() /* 1 unless the catalogue says otherwise */, stream_id, seq, ts: parts.ts,
                           prev_hash, actor: parts.actor, decision: parts.decision, body: parts.body };
    // No truncation here (M06a): every size limit is enforced when the record is built, and
    // LedgerRecord::new already ran core::ledger::check and a trial encoding, so seal never
    // refuses a record it accepted and an allowed decision always reaches the ledger.
    let jcs = jcs::to_vec(&core)?;                            // serde_jcs
    let hash = hash::entry_hash(&prev_hash, seq, &jcs);
    heads.set(core.stream_id.clone(), Head { seq, hash, ts: core.ts });
    Ok((SealedEntry { core, jcs, hash }, parts.source_ref))
}
```

`McpItem.call` (in `tool_call_decided`) is included when `ledger.store_tool_arguments = true` (default) and `JCS(call)` ≤ `ledger.max_call_bytes` (16 KiB); otherwise `call` is omitted and `call_omitted` is `"too_large"` or `"disabled"`. The item's `call_bytes` and `call_hash` are always present for `tools/call`. The one exception to the size rule is the gate's slim fallback record (§2.7), written when the full record was refused or its builder panicked: it omits `call` as `"disabled"` whatever the settings, and keeps everything else, so the bundle, engine and grant ids still reach the ledger.

### 3.4 Checkpoints (LED-003)

```rust
#[serde(deny_unknown_fields)]
pub struct CheckpointBody {
    pub v: u16,                        // 1
    pub ledger_id: Ulid,
    pub epoch: u32,
    pub stream_id: StreamId,
    pub seq: Seq,                      // covered head
    pub head_hash: Hash32,             // entry_hash of entry `seq`
    pub ts: TimestampMs,
    pub key_id: KeyId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint: Option<PrevCheckpoint>,  // {seq, digest}; absent for the first checkpoint of a stream
}
pub struct PrevCheckpoint { pub seq: Seq, pub digest: Hash32 }   // digest = SHA256(TAG_CHECKPOINT ‖ NUL ‖ JCS(prev body))

signature = Ed25519_sign(k_ledger, TAG_CHECKPOINT ‖ NUL ‖ JCS(CheckpointBody))
```

Cadence: per stream, when `seq − last_checkpoint_seq ≥ 1000` (checked after each commit) **or** when the stream has uncovered entries and `now − last_checkpoint_ts ≥ 60 s` (1 s ticker). Forced checkpoints at every stream head: before `daemon_stop` is sealed and after it commits (system stream), at export start, and immediately before a purge. Checkpoints are written in the next `append_batch` transaction (or a dedicated one if no batch is pending). Signing is in-process (`ed25519-dalek`), ~50 µs.

Key: `/var/lib/fort/keys/ledger.ed25519` holds the 32-byte seed (raw, mode 0600, SEC-001); `/var/lib/fort/keys/ledger.pub` (name per design/11 §3.5, R37) holds the public key as 64 hex chars + LF (mode 0644). On first start the writer seals `key_introduced` as `system` seq 2 (after `daemon_start`), and `ledger_keys` records `introduced_seq`. A checkpoint is valid only if its `key_id` was introduced in `system` at or before the checkpoint's `ts` and not retired before it. A rotation (`fort up --rotate ledger`, design/11 §3.5) archives the retired public key as `/var/lib/fort/keys/ledger.pub.d/<kid>.pub` (`<kid>` is the `key_id` without `ed25519:`), so verification of older checkpoints stays possible.

### 3.5 OTLP logs receiver (`fort-openshell::otlp`)

Listener: `127.0.0.1:7417`, gRPC over cleartext HTTP/2 (the gateway's endpoint is `http://127.0.0.1:7417`, architecture §A). Supervisors run in the host network namespace (`supervisor_network_mode = "host"`) and push directly; the gateway delivers the same `authorization` header to supervisors with their launch credentials (`docs/how-it-works/gateways/configuration.mdx:464`, `crates/openshell-server/src/otel_tracing.rs:216-233`). Confirmed (M0: L-H1, spike/evidence/L-H1/): the gateway (`service.name = openshell-gateway`) and Docker-driver supervisors (`openshell-supervisor`, host netns) push to `127.0.0.1:7417`, and every request carries `authorization: Bearer <token>` (the `%20` in `OTEL_EXPORTER_OTLP_LOGS_HEADERS` is percent-decoded); exporter `OTel-OTLP-Exporter-Rust/0.32.0 tonic/0.14.6`.

```rust
#[tonic::async_trait]
impl LogsService for OtlpReceiver {
    async fn export(&self, req: Request<ExportLogsServiceRequest>)
        -> Result<Response<ExportLogsServiceResponse>, Status>
    {
        // 1. LED-007: bearer before anything else is read.
        let ok = req.metadata().get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| constant_time_eq(t.as_bytes(), self.token.expose()));
        if !ok { metrics::auth_failures.inc(); return Err(Status::unauthenticated("bearer required")); }

        // 2. Size/shape limits (records counted across the request).
        let req = req.into_inner();
        // Over max_records_per_request: accepted; every OCSF record becomes loss{oversized} (owner E3, LED-011).

        // 3. Map to neutral items. Never fails the whole request for bad records.
        let batch = map_request(&req, &self.sandbox_index);    // §3.6

        // 4. All-or-nothing durable ingest (LED-011).
        match timeout(self.cfg.durable_ack_timeout, self.ingest.ingest(batch)).await {
            Ok(Ok(_)) => Ok(Response::new(ExportLogsServiceResponse { partial_success: None })),
            _ => Err(Status::unavailable("ledger busy")),       // exporter retries; dedupe absorbs repeats
        }
    }
}
```

- Server settings: `max_decoding_message_size = 8 MiB` (OpenShell batches ≤ 1 MiB, `crates/openshell-otel/src/ocsf.rs:29`), `concurrency_limit_per_connection = 16`, global in-flight limit **64** (tower `ConcurrencyLimit`; excess waits ≤ 1 s then `UNAVAILABLE`), request timeout **10 s**, gzip accepted (OpenShell v0.1.5 does not compress: no `grpc-encoding` on any request, M0: L-H3).
- **Never** return `partial_success` with rejected records: OpenShell counts a partially successful batch as exported and does not report the rejected records as a gap (`configuration.mdx:486`). Bad records are accepted and recorded as `loss` (`cause: malformed|oversized|unsupported_scope`) instead.
- Returning `UNAVAILABLE` is safe: OpenShell retries a failed batch up to 4 attempts with 250 ms→2 s backoff and then reports the drop through a later gap record (`crates/openshell-otel/src/ocsf.rs:34-36, 300-322`).

### 3.6 Mapping OTLP → items

For each `ResourceLogs` → `ScopeLogs` → `LogRecord`:

```
resource attrs: service.name ("openshell-supervisor" | "openshell-gateway"),
                openshell.sandbox.id (supervisors only, crates/openshell-supervisor/src/main.rs:603-615),
                openshell.gateway.name
origin = supervisor if service.name == "openshell-supervisor" else gateway

if scope.name != "openshell.ocsf":            → Rejected{cause: unsupported_scope}  (one item per record; the ingest merges a request's rejected items per (origin, sandbox, cause) into one loss, dropped = record count)
if record.event_name == "openshell.ocsf.gap": → Gap{dropped = attr openshell.ocsf.gap.dropped (int),
                                                     since_unix_ms = attr openshell.ocsf.gap.since_unix_ms,
                                                     sandbox_id = resource openshell.sandbox.id}
                                                (crates/openshell-otel/src/ocsf.rs:352-372). M0 (L-H2, L-L4): gap records
                                                carry event_name "openshell.ocsf.gap" (LogRecord.event_name, tag 12 in
                                                opentelemetry-proto 0.33.1), severity WARN, both attributes int-typed,
                                                body "OCSF log records dropped before export: N"; every other record
                                                has an EMPTY event_name (class only in attribute ocsf.class_uid, L-H1)
else:
  body must be AnyValue::StringValue, ≤ ledger.ocsf_max_body_bytes (1 MiB)     else Rejected{oversized|malformed}
  body must parse as a JSON object with metadata.uid (string), class_uid, activity_id, severity_id, time
  attribute ocsf.metadata.uid must equal body.metadata.uid when both present    else Rejected{malformed}
  attribute ocsf.class_uid must equal body.class_uid when both present          else Rejected{malformed}
  sandbox_id, routing =
      record attr openshell.sandbox.id  → (id, record_attribute)       (ocsf.rs:404-411)
    | resource attr openshell.sandbox.id → (id, resource_attribute)
    | body.device.container.uid, else body.container.uid
                                        → (id, container_uid)          (absent after a schema downgrade)
    | none                              → (None, no_sandbox)
  sandbox_name = body.device.container.name, else body.container.name (= the CreateSandbox name, uid = sandbox id,
                                       on every supervisor event — M0: L-G8). OpenShell v0.1.8 moved both under
                                       `device` (#5048) and emits OCSF 1.8.0 only (v0.1.7 #5036); the top-level
                                       paths are kept for records from earlier versions (M26a).
  → Ocsf(OcsfRecord{…, body: original string})
```

Fort does not configure `schema_version` (no downgrade), so bodies are native OCSF 1.8.

**Routing to a stream** (`ingest/routing.rs`):

```
match sandbox_id:
  Some(id) if SandboxIndex.get(id) = Some((agent_id, gen))  → agent:<agent_id>
  Some(id) if SandboxIndex.by_name(sandbox_name) = Some((agent_id, gen))  → agent:<agent_id>, routing = sandbox_name
      // sandbox names are hashes of (agent, generation) (R12, design/06 §3.12.1), so the agent id cannot be
      // parsed from the name; the index keeps a name → agent map for every sandbox Fort created
  Some(_)                                                   → gateway, routing = unknown_sandbox  (warn log + metric)
  None                                                      → gateway, routing = no_sandbox
```

`SandboxIndex` is an in-memory map loaded from `sandboxes` (state.db) at boot and updated by the reconciler before it records `deployed`. Because the reconciler writes it and the ledger reads it (and neither may depend on the other), it is a core type: `fort_core::runtime::SandboxIndex { get(&SandboxId), by_name(&SandboxName), insert, end, is_active }` over an `RwLock` map (core has no `arc-swap`; reads are short), created by fortd and shared (architecture §B "Type placement", R78). Ended sandboxes stay in the index so late events still route. Gap and Rejected items route the same way using the resource `openshell.sandbox.id` (gateway-origin gaps go to `gateway`).

**Summary extraction** (`ingest/summary.rs`; JSON pointers into the body; missing → omitted; strings truncated to 512 chars):

| summary field | pointer(s) |
|---|---|
| `status_detail` | `/status_detail` |
| `action` | `/action` (or `/action_id` as string) |
| `disposition` | `/disposition` (or `/disposition_id`) |
| `firewall_rule_type` | `/firewall_rule/type` (e.g. `l7-mcp`, `middleware`) |
| `dst_host` | `/dst_endpoint/hostname`, else `/dst_endpoint/domain`, else `/dst_endpoint/ip` |
| `dst_port` | `/dst_endpoint/port` |
| `http_method` | `/http_request/http_method` |
| `url_path` | `/http_request/url/path` |
| `finding_title` | `/finding_info/title` (class 2004) |
| `reason_code_ref` | from `status_detail` matching `^middleware_denied:[^:]*:(arc_[a-z0-9_]{1,59})$` (extension-points §7) |
| `provider` | name of the agent's declared provider whose host set contains `dst_host` (design/08 §3.9), else omitted; fortd injects fort-api's `ProviderHosts` (SPA-398, SPA-465) |

Observed values (M0: L-C9, L-D11, spike/evidence/L-C9/, L-D11/; fixtures `spike/fixtures/ocsf/`, raw protobuf in `spike/fixtures/otlp/`, copied by M06d):

- **Gate decisions** are HttpActivity 4002 with **`firewall_rule.type = "middleware"`** (`crates/openshell-supervisor-network/src/l7/middleware.rs:919`; R32's `"supervisor-middleware"`, lines 231/379, is the WebSocket coverage event, not HTTP decisions), `firewall_rule.name` = the network policy name, `message = "MIDDLEWARE <entry key> <registration> decision=Deny"`, `status_detail = middleware_denied:<entry key>:<reason_code>` (or `middleware_denied:<entry key>` without a code). An invalid code gives `status_detail = middleware_failed: response_reason_code_invalid` plus a DetectionFinding 2004 "Required supervisor middleware failed closed". A handshake denial (ENF-024) appears here as an OpenShell `Allow` (the gate answered `DECISION_ALLOW` with a deny stamp); the gate's own `mcp_decided` entry records the deny (for the step-0 `arc_fail_ledger_*` denials only the `gate_overload` count does), so summaries must not treat that OCSF allow as an allowed call.
- **OpenShell's MCP prefilter** emits HttpActivity 4002 with `firewall_rule.type = "l7-mcp"` and only a flat `message` (`JSONRPC_L7_REQUEST decision=allow|deny rule_methods=tools/call tools=<name> http_method=POST endpoint=<host:port/path> policy_version=<n> reason=…`); there is no structured tool field, so the summary takes nothing from it beyond the pointers above.

**Dedupe (LED-004):** before queueing a request's job, the ingest (`ingest/dedupe.rs`) checks each `metadata_uid`, under one lock, against (a) an in-memory cache of **100,000** recent committed uids, (b) the claims of jobs still queued (a retry waits for that job's result), then (c) `LedgerRepo::ocsf_seen`. Seen ⇒ the item is acknowledged and dropped silently (metric `fort_ledger_ocsf_duplicates_total`). New uids are inserted into `ocsf_seen` in the same transaction as their entries. A pruner deletes `ocsf_seen` rows older than **24 h** (`ledger.dedupe_ttl_secs`) every hour, 10,000 rows per statement. OpenShell's retry window is about 40 s (`configuration.mdx:484`), so 24 h is a wide margin.

### 3.7 Startup, shutdown and checks

Startup (before any listener binds; OPS-003/OPS-004 ordering):

1. Migrations (store; backup first, OPS-004).
2. `quick_check` on `ledger.db`. Failure ⇒ refuse to start (LED-018).
3. Load `ledger_meta`; if absent (first start) create `{ledger_id: a new random LedgerId, epoch: 1}` (M08i2 decision 2; nothing outside `ledger.db` holds it).
4. Load heads and last checkpoints; for each stream re-verify the last `min(1000, entries since last checkpoint + 1000)` entries (hashes, links) and the last checkpoint signature. Failure ⇒ refuse to start.
5. Load key; key must match a `ledger_keys` row (or this is first start).
6. Start writer; drain outbox; `record_durable(daemon_start{previous_stop})` where `previous_stop.clean` = whether the last `system` entry is `daemon_stop`; `last_ts` = max head ts; `downtime_ms = now − last_ts`.
7. Only then the gate and OTLP listeners may bind.

Shutdown: stop accepting API calls → drain gate (≤ 5 s) → close queues → writer flushes everything queued → seal `daemon_stop` (durable) → forced checkpoints for every stream with uncovered entries → close DB.

### 3.8 Retention and purge (LED-002, LED-016)

Default: **no retention** — `ledger.retention.max_age_days = 0` keeps everything (**[decision] O6**, recommended: yes — evidence is the product; operators opt in to deletion).

When `max_age_days > 0`, a job runs every `run_every_secs` (86,400; first run 10 min after start):

```
for stream in streams():
    cutoff = now - max_age_days
    cp = latest checkpoint of stream with ts < cutoff and seq < head.seq     // never the head
    if cp is None or cp.seq <= stream.first_seq - 1: continue
    to = min(cp.seq, stream.first_seq - 1 + max_delete_per_run)    → round down to a checkpoint seq
    force checkpoint at head
    purge_payload = { purged: {from_seq: stream.first_seq, to_seq: to},
                      cumulative_from_seq: 1,
                      boundary: {seq: to, hash: entry(to).hash,
                                 checkpoint: {body: <CheckpointBody at to>, signature}},
                      retention: {max_age_days},
                      entries_deleted: to - first_seq + 1,
                      prior_purge?: {seq} }
    purge_payload.signature = Ed25519(k, TAG_PURGE ‖ NUL ‖ JCS(purge_payload without signature)), key_id
    seal purge entry at head.seq + 1, then repo.purge_prefix(stream, to, &purge_entry)  // one tx
```

`purge_prefix` sets `ledger_meta.purge_in_progress = '1'` inside its transaction so the delete trigger (§6) allows the delete, then clears it. There is **no RPC that purges** and no CLI except configuration. Checkpoints with `seq ≤ to` are kept (they are small and anchor the boundary). `ocsf_seen` is unaffected.

### 3.9 Export

1. Authorise: `ledger:export` in the scope of each requested stream (`system` and `gateway` need a global binding).
2. Force checkpoints at every requested stream head (durable) — every export ends on a signed checkpoint (LED-014).
3. Open `LedgerRepo::snapshot()` (one read transaction).
4. Per stream: resolve `from_ts` → first seq with `ts ≥ from_ts`, then round **down** to `last_checkpoint_seq_before + 1` (or the stream's first retained seq) so the first exported entry is anchored: `anchor = genesis` (seq 1), `checkpoint` (its prev_hash equals that checkpoint's `head_hash`), or `purge` (its prev_hash equals the latest purge entry's `boundary.hash`; the purge entry itself is included even if outside the time range). `to_ts` rounds up to the forced head checkpoint.
5. Write entries, checkpoints (all checkpoints in range plus the anchor checkpoint), `keys.json`, manifest, `manifest.sig.json`, `VERIFY.txt`; stream as tar chunks or (CLI) write a directory.
6. Seal `ledger_exported` in `system` (durable) after the stream completes. A failed/cancelled export records nothing.

### 3.10 `fort ledger verify` (offline; LED-003, LED-015)

Inputs: export path (dir or tar), zero or more trusted keys (`--key`), optional `--baseline` (an earlier export, or a `checkpoints.jsonl` file). No network, no store.

`--key` may repeat, in any order. The manifest signer must be one of the supplied keys (`key_not_trusted` otherwise). Checkpoints are checked against `keys.json`, which the signed manifest authenticates, so a retired key need be supplied only when it signed the manifest (for example an export made before a rotation).

```
verify(export, trusted_keys, baseline):
  m = read manifest.json; require is_canonical(m) and format_version == 1 and attachments == []
  for each file in manifest: require sha256(file) == manifest digest           // file_digest_mismatch
  keys = parse keys.json; require key_id(pk) == key_id for each
  if trusted_keys nonempty: require manifest.sig.key_id ∈ trusted_keys          // key_not_trusted (error)
  else: finding warn unanchored_keys ("verified only against keys shipped in the export")
  require Ed25519_verify(manifest.sig, TAG_MANIFEST ‖ NUL ‖ JCS(m))             // manifest_signature_invalid

  for stream in m.streams:
    lines = read entries file
    prev_seq = None
    for line in lines:
      require is_canonical(line)                                                 // non_canonical_entry
      e = parse {entry, hash}; core = e.entry (deny unknown fields/kinds for v=1)  // unknown_field / unknown_kind
      require core.stream_id == stream.stream_id
      if prev_seq is None:
         require core.seq == stream.from_seq
         require core.prev_hash == anchor_hash(stream.anchor)                    // genesis_mismatch / anchor_mismatch
      else:
         require core.seq != prev_seq        else seq_duplicate
         require core.seq >  prev_seq        else seq_out_of_order
         require core.seq == prev_seq + 1    else seq_gap{expected, got}
         require core.prev_hash == prev_hash else prev_hash_mismatch
      require entry_hash(core) == e.hash     else hash_mismatch                  // tampering
      kind-specific checks: purge (signature, boundary consistency, cumulative ranges);
                            key_introduced/retired (key history)
      warn: ts < previous ts − 5 s  → clock_regression
      info: loss entry              → loss_recorded{dropped}
      warn: daemon_start.previous_stop.clean == false → unclean_shutdown
      prev_seq, prev_hash = core.seq, e.hash
    require last seq == stream.to_seq and last hash == stream.head_hash          // truncated / head_mismatch_manifest
    for cp in checkpoints file:
      require key valid at cp.ts; require Ed25519_verify(...)                    // checkpoint_signature_invalid
      require cp.seq within [from_seq-1, to_seq]          else checkpoint_beyond_entries (truncation)
      require hash_of_entry(cp.seq) == cp.head_hash       else checkpoint_head_mismatch
      require prev_checkpoint digests chain                else checkpoint_chain_broken
    require a checkpoint exists at to_seq                  else warn uncovered_tail

  if baseline:
    for each stream in baseline with latest checkpoint (s, h):
      if stream absent from export: warn baseline_stream_missing
      elif s within [from_seq, to_seq]: require hash_of_entry(s) == h else error baseline_fork
      elif s > to_seq: error baseline_rollback ("export ends before a checkpoint the baseline already saw")
      elif s < from_seq: require a purge entry whose boundary/purged range covers s, else warn baseline_unverifiable

  cross-stream (warn only): every decision.bundle_hash in agent streams appears in a system bundle_applied
    (exceptions: BundleHash::NONE, and a probe bundle named by a system probe_run.bundle_hash — design/16)
                            entry when `system` is in the export → bundle_unreferenced
  report = {valid: no error findings, findings[], per_stream {entries, checkpoints, loss_total}}
```

Finding codes and severities are fixed (snapshot-tested): `error`: `file_digest_mismatch`, `manifest_signature_invalid`, `key_not_trusted`, `non_canonical_entry`, `unknown_field`, `unknown_kind`, `genesis_mismatch`, `anchor_mismatch`, `seq_gap`, `seq_out_of_order`, `seq_duplicate`, `prev_hash_mismatch`, `hash_mismatch`, `head_mismatch_manifest`, `checkpoint_signature_invalid`, `checkpoint_head_mismatch`, `checkpoint_beyond_entries`, `checkpoint_chain_broken`, `purge_invalid`, `baseline_fork`, `baseline_rollback`; `warn`: `unanchored_keys`, `uncovered_tail`, `unclean_shutdown`, `clock_regression`, `baseline_stream_missing`, `baseline_unverifiable`, `bundle_unreferenced`; `info`: `loss_recorded`, `duplicate_ocsf_uid`.

What rollback detection can and cannot do: an attacker with root on the VM can restore an old `ledger.db` and keep appending; the result is internally consistent. Only a baseline (an earlier export or checkpoint held elsewhere) exposes it. Operators who need this run `fort ledger export` on a schedule to storage they control and pass the previous export as `--baseline`. Automatic external anchoring is a seam (§8).

### 3.11 Query semantics

- Authorisation: an explicit `stream_ids` entry the caller cannot read ⇒ `PERMISSION_DENIED` (never silently filtered). Without `stream_ids`, results are limited to streams the caller can read: `agent:*`/`tools:*` of projects where they hold `ledger:read`; `system`/`gateway` only with a global `ledger:read`.
- Filters are ANDed. `agent_id` ⇒ `stream_ids = [agent:<id>]`. `from_seq` only with exactly one stream.
- Order: exactly one requested stream (`stream_ids` or `agent_id`) ⇒ `(seq)`; otherwise ⇒ `(ts_ms, stream_id, seq)`, however many streams the caller can read; `DESC` reverses.
- Page token: design/06 §2.1's `PageCursor`, bound to the method and the request's filter fingerprint (the request minus `page_token`/`page_size`); a token used with different filters ⇒ `INVALID_ARGUMENT`. Tokens carry no authority — authorisation is re-checked on every page.
- `page_size` default 100, max 1,000; response ≤ 4 MiB (bodies elided by default).

### 3.12 Online `VerifyRange`

Same stream checks as §3.10 against `ledger.db` (keys from `ledger_keys`), for `[from_seq, to_seq]` (default whole stream), reading 10,000 entries per chunk; max 10,000,000 entries per call (`INVALID_ARGUMENT` above, use export).

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| Decision queue full | `try_record` → `QueueFull`; gate denies `arc_fail_ledger_backpressure` (LED-005). Metric + `warn` log (rate-limited 1/s). |
| Writer stopped / panicked | Supervisor task restarts it once, from the store, after a panic with no close requested (a failed rebuild, or any end after a close, is final); if it fails again, `fortd` health = `ledger_down`, gate denies `arc_fail_ledger_unavailable`, systemd watchdog stops being petted ⇒ restart. |
| SQLite error on commit (I/O, busy) | Batch kept, heads rolled back, retry 100 ms ×2 up to 5 s; state `Degraded`; queues fill ⇒ backpressure. |
| Disk below `min_free_bytes` (1 GiB) | Ingest refused (`UNAVAILABLE`), decisions still accepted; `warn`. OpenShell later reports drops as gaps → `loss` entries once space returns. |
| Disk below `critical_free_bytes` (256 MiB) — the only disk rule on the decision path (LED-019, R35) | `try_record` → `DiskCritical` ⇒ gate denies `arc_fail_ledger_disk`; control-plane mutations that must be ledgered fail with `UNAVAILABLE`; stop switch still applies in memory and in `stops` (fail-closed direction wins). Checked every 5 s and on every `SQLITE_FULL`. |
| `SQLITE_FULL` despite watermarks | Same as critical. |
| Corrupted `ledger.db` (quick_check fails, chain tail invalid, signature invalid) | Refuse to start (LED-018); governed calls fail closed in OpenShell (`middleware_failed`). Operator runs `fort doctor` then `fort ledger recover --quarantine` via the admin socket: moves `ledger.db*` to `/var/lib/fort/quarantine/ledger-<ts>.db`, creates a new DB with `epoch + 1`, writes `ledger_recovered` with the last heads readable from the quarantined file's checkpoints. Old exports remain verifiable; the new epoch is a fresh chain. |
| Key file missing or not matching `ledger_keys` | Refuse to start. Never auto-generate a key when the DB already has one. |
| Clock jumps backwards | Entries record the real clock; `seq` orders the chain, verification, export and a single-stream `QueryLedger` read, while a multi-stream `QueryLedger` read and a direct `LedgerRepo::query` order by time, so after a step back the entries recorded after it can list before earlier ones (§3.11); verifier warns `clock_regression` (> 5 s). Checkpoint `ts` likewise. `fort doctor` warns when NTP is unsynchronised. |
| Clock jumps forwards | Recorded as is; retention uses the clock, so a large forward jump can make purge eligible early — purge never removes the newest checkpoint-covered range and requires `max_age_days > 0`. |
| OTLP flood | Concurrency 64; ingest queue 128 requests / 64 MiB; beyond ⇒ `UNAVAILABLE` (retries, then OpenShell gap ⇒ `loss`). Decisions are never starved (biased select, separate queue, LED-013). |
| OTLP without/with wrong bearer | `UNAUTHENTICATED`, nothing parsed, nothing ledgered; metric `fort_otlp_auth_failures_total` (LED-007). |
| Malformed / oversized record | Request still `OK`; `loss{source: fort_ingest, cause}` with `sample_sha256`. |
| Unknown sandbox | `gateway` stream, `routing: unknown_sandbox`, `warn` log. Never dropped (LED-012). |
| Outbox row whose `source_ref` already exists | Skipped (already ledgered), outbox row deleted. |
| Export interrupted | Client gets a broken stream; nothing recorded; no state change. |
| Verify on a tampered export | Exit 1 with findings; never panics on any input (fuzzed). |

---

## 5. Configuration

`/etc/fort/fortd.toml` (`FORT_LEDGER_*` env overrides per `fort-config`):

| Key | Type | Default | Validation |
|---|---|---|---|
| `ledger.path` | path | `/var/lib/fort/ledger.db` | absolute |
| `ledger.key_path` | path | `/var/lib/fort/keys/ledger.ed25519` | file mode 0600 owner fort |
| `ledger.decision_queue_capacity` | u32 | 8192 | 256–1,048,576 |
| `ledger.ingest_queue_requests` | u32 | 128 | 8–4096 |
| `ledger.ingest_queue_max_bytes` | u64 | 67,108,864 | 8 MiB–1 GiB, and ≥ `ledger.otlp.max_message_bytes` + 512 × `ledger.otlp.max_records_per_request` (one OTLP request must fit, D11) |
| `ledger.batch_max_entries` | u32 | 512 | 1–10,000 |
| `ledger.batch_max_bytes` | u64 | 4,194,304 | 64 KiB–64 MiB |
| `ledger.batch_linger_ms` | u32 | 2 | 0–100 |
| `ledger.gate_wait_durable` | bool | false | |
| `ledger.gate_durable_timeout_ms` | u32 | 15 | 1–500 |
| `ledger.checkpoint_every_entries` | u32 | 1000 | 1–1,000,000 |
| `ledger.checkpoint_every_secs` | u32 | 60 | 1–86,400 |
| `ledger.store_tool_arguments` | bool | true | |
| `ledger.max_call_bytes` | u32 | 16,384 | 0–1,048,576 |
| `ledger.ocsf_max_body_bytes` | u32 | 1,048,576 | 4 KiB–4 MiB |
| `ledger.dedupe_ttl_secs` | u32 | 86,400 | 600–2,592,000 |
| `ledger.dedupe_cache_entries` | u32 | 100,000 | 0–10,000,000 |
| `ledger.min_free_bytes` | u64 | 1,073,741,824 | > `critical_free_bytes` |
| `ledger.critical_free_bytes` | u64 | 268,435,456 | ≥ 64 MiB |
| `ledger.startup_verify_entries` | u32 | 1000 | 0–1,000,000 |
| `ledger.retention.max_age_days` | u32 | 0 (keep forever) | 0 or 30–36,500 |
| `ledger.retention.run_every_secs` | u32 | 86,400 | 3,600–604,800 |
| `ledger.retention.max_delete_per_run` | u64 | 1,000,000 | ≥ 1000 |
| `ledger.otlp.listen` | socket addr | `127.0.0.1:7417` | loopback only unless `allow_non_loopback` (ARC-007) |
| `ledger.otlp.token_path` | path | `/var/lib/fort/keys/otlp.token` | 0600; 32 random bytes, base64url, written by `fort up` |
| `ledger.otlp.max_message_bytes` | u32 | 8,388,608 | 1–16 MiB |
| `ledger.otlp.max_concurrent_requests` | u32 | 64 | 1–1024 |
| `ledger.otlp.max_records_per_request` | u32 | 4096 | 1–100,000 |
| `ledger.otlp.durable_ack_timeout_ms` | u32 | 4000 | 100–4500 (must stay below the exporter timeout: design/11 §3.8.2 renders `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=5000`; M0 L-H2) |
| `ledger.transparency` | table | — | **reserved**; any value ⇒ startup error "not yet supported" |

Sizing input (M0: L-H5, spike/evidence/L-H5/; a 30-min SRE-like stand-in loop, one governed `tools/call` every 2 s and one model call every 10 s): **72 OCSF records/min** from one sandbox's supervisor (~2.4 records per governed call: middleware + `l7-mcp` HttpActivity per call, plus `l7` rest, NetworkActivity and a few 5019/4007), compact body ≈ **1.25 KB/record → ~123 MiB/day per agent** before ledger overhead; plus bursts of ~2,300 Authentication 3002 `stale_identity` records (gateway stream) per sandbox deletion. The ingest queue defaults above hold this with a wide margin; disk growth is dominated by OCSF bodies. Re-measure with the real design/14 loop in M17.

---

## 6. Storage

Authoritative schema: design/15 (every table and column; where this section differs, design/15 wins). The DDL below is this component's requirement.

### 6.1 `ledger.db` — `crates/fort-store/migrations/ledger/0001_init.sql`

```sql
CREATE TABLE ledger_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
-- keys: ledger_id, epoch, created_at, purge_in_progress ('0'|'1')

CREATE TABLE entries (
  stream_id      TEXT    NOT NULL,
  seq            INTEGER NOT NULL CHECK (seq >= 1),
  ts_ms          INTEGER NOT NULL,
  kind           TEXT    NOT NULL,
  entry_jcs      BLOB    NOT NULL,             -- exact canonical bytes (LED-009)
  prev_hash      BLOB    NOT NULL CHECK (length(prev_hash) = 32),
  hash           BLOB    NOT NULL CHECK (length(hash) = 32),
  source_ref     TEXT,
  -- denormalised query columns, derived from entry_jcs at insert
  -- (approval_id = decision.approval_ids[0] or payload.approval_id; call_hash = decision.call_hash or the first
  --  tools/call item's call_hash; a multi-call batch is found by its first call — design/04 §2.3, R59)
  approval_id    TEXT,
  reason_code    TEXT,
  call_hash      BLOB,
  ocsf_class_uid INTEGER,
  provider       TEXT,
  PRIMARY KEY (stream_id, seq)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX entries_source_ref ON entries(source_ref) WHERE source_ref IS NOT NULL;
CREATE INDEX entries_ts       ON entries(ts_ms, stream_id, seq);
CREATE INDEX entries_kind_ts  ON entries(kind, ts_ms);
CREATE INDEX entries_reason   ON entries(reason_code, ts_ms) WHERE reason_code IS NOT NULL;
CREATE INDEX entries_approval ON entries(approval_id) WHERE approval_id IS NOT NULL;
CREATE INDEX entries_call     ON entries(call_hash) WHERE call_hash IS NOT NULL;
CREATE INDEX entries_class    ON entries(ocsf_class_uid, ts_ms) WHERE ocsf_class_uid IS NOT NULL;

CREATE TABLE checkpoints (
  stream_id       TEXT    NOT NULL,
  seq             INTEGER NOT NULL,
  head_hash       BLOB    NOT NULL CHECK (length(head_hash) = 32),
  checkpoint_jcs  BLOB    NOT NULL,
  signature       BLOB    NOT NULL CHECK (length(signature) = 64),
  key_id          TEXT    NOT NULL,
  ts_ms           INTEGER NOT NULL,
  PRIMARY KEY (stream_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE ocsf_seen (metadata_uid TEXT PRIMARY KEY, seen_ms INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE INDEX ocsf_seen_ts ON ocsf_seen(seen_ms);

CREATE TABLE ledger_keys (
  key_id TEXT PRIMARY KEY, alg TEXT NOT NULL CHECK (alg = 'ed25519'),
  public_key BLOB NOT NULL CHECK (length(public_key) = 32),
  introduced_seq INTEGER NOT NULL, retired_seq INTEGER
) STRICT;

-- LED-002 store-level assertion
CREATE TRIGGER entries_immutable BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'ledger entries are immutable'); END;
CREATE TRIGGER entries_delete_only_in_purge BEFORE DELETE ON entries
WHEN (SELECT value FROM ledger_meta WHERE key = 'purge_in_progress') IS NOT '1'
BEGIN SELECT RAISE(ABORT, 'ledger entries are deleted only by retention purge'); END;
CREATE TRIGGER checkpoints_immutable BEFORE UPDATE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are immutable'); END;
```

Later ledger migrations may add tables, columns and indexes only (engineering-standards §3).

### 6.2 `state.db` — `ledger_outbox` (R4, LED-017)

Authoritative schema: design/15 (it reconciles this shape with the columns design/03 and design/05 asked for). Required content:

```sql
CREATE TABLE ledger_outbox (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  stream_id   TEXT    NOT NULL,
  record_json TEXT    NOT NULL,            -- serialized LedgerRecord (unsealed)
  created_ms  INTEGER NOT NULL
) STRICT;
```

---

## 7. Test vectors and acceptance tests

### 7.1 Golden vectors (`crates/fort-ledger/tests/vectors/led_001.json`)

Inputs common to all: `ledger_id = "01JB2K00000000000000000000"`, `epoch = 1`. Computed with an independent implementation: sorted-key JCS, SHA-256 and RFC 8032 Ed25519 from Node's `crypto`. The generator is committed as `crates/fort-ledger/tests/vectors/gen/led_001.mjs` (M06a); `--check` confirms that the committed JSON matches it. Every entry core carries `payload_version: 1` (R51), and `tool_call_decided` has the `items[]` form (R59). M06a regenerated every value with the `fort/…` domain tags of §3.1. The earlier table was computed with the pre-rename `arcology/…` tags, and its `e1` JCS was not in key order. The Rust implementation must reproduce these values byte for byte; they are frozen once M06a merges.

| id | input | expected |
|---|---|---|
| `genesis_system` | `genesis(ledger_id, 1, "system")` | `a5d525c0822b9019eaa860b1cdf21440a277ee0087a05b268dc856b762504f09` |
| `genesis_agent` | `genesis(ledger_id, 1, "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C")` | `030437fff48ee1f6c63121dffa5901439515d592f6d0179d7604e8a16514677d` |
| `e1` | system seq 1, `daemon_start` (JCS below) | hash `11e788fb983e0e9f80690f37cdd18c275d9dcc37826921d8dc0e04086d72c9fd` |
| `call` | CanonicalCall of §2.6 | JCS `{"arguments":{"namespace":"prod"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"delete_namespace"}` (156 bytes); `call_hash` `5dc7cede8fc5e1be09834260e8373b75c64e7a9e442c91ef36622fdac6aecf22` |
| `e2` | agent seq 1, `tool_call_decided` of §2.6 (JCS below; `items[]` shape, R59) | hash `304bfd9c93ad30bf9940ae39327469db9075558dc295b5f07cd7e03fe9431ab5` |
| `e3` | agent seq 2, `loss` (JCS below) | hash `4d53ef924d77f28780f0ef66c3e7fd592e206317d4855aa90e1a0ed254737c5c` |
| `e2_tampered` | `e2` with `decision.verdict = "allow"` | recomputed hash `3cacb58d6d287f86a3228093f5586f51f38464b478117c789f6a3837dfa428fb` ≠ stored ⇒ `hash_mismatch` at seq 1, and `prev_hash_mismatch` would follow if the attacker rehashed seq 1 only |
| `key` | RFC 8032 §7.1 test 1 seed `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`, public `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` | `key_id = ed25519:21fe31dfa154a261626bf854046fd227` |
| `cp1` | checkpoint of agent stream at seq 2 (JCS below) | signature `1c9107024811518dc267d638ee178a3225e3ed18506e0b7e93d5e455b8bccc845249d544bfc6a6a31f0ae96b0aa262e5fb5bf889d8a764e5ed4a2ee17393080f`; digest (for `prev_checkpoint` of the next one) `5e6ec0d3063d5cd5c4702fda9205b4d14bf44d2854324dc930b63f1fe321b568` |

`e1` JCS:
```
{"actor":{"kind":"system"},"kind":"daemon_start","payload":{"config_sha256":"776202cb9fdc3914b95dab8a3596f8810b887bed6e570c610bd42013ce04074b","first_start":true,"fort_version":"0.1.0","ledger_schema_version":1,"state_schema_version":1},"payload_version":1,"prev_hash":"a5d525c0822b9019eaa860b1cdf21440a277ee0087a05b268dc856b762504f09","seq":1,"stream_id":"system","ts":"2026-10-22T09:00:00.000Z","v":1}
```
`e2` JCS:
```
{"actor":{"agent_id":"01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","generation":3,"kind":"agent","sandbox_id":"sbx-7f3a"},"decision":{"bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","engine_id":"cedar@4.14.0","layer":"fort_gate","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"verdict":"deny"},"kind":"tool_call_decided","payload":{"batch":false,"decision_id":"01JB2K70000000000000000D01","deployment_bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","http_method":"POST","items":[{"call":{"arguments":{"namespace":"prod"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"delete_namespace"},"call_bytes":156,"call_hash":"5dc7cede8fc5e1be09834260e8373b75c64e7a9e442c91ef36622fdac6aecf22","index":0,"kind":"call","method":"tools/call","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"tool":"delete_namespace","verdict":"deny"}],"latency_us":840,"mcp_revision":"2025-11-25","request_id":"5b0c6c1e-8f0e-4c55-9d1e-2b7f3c9a0d11","sandbox_id":"sbx-7f3a","server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"transport":"post"},"payload_version":1,"prev_hash":"030437fff48ee1f6c63121dffa5901439515d592f6d0179d7604e8a16514677d","seq":1,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.250Z","v":1}
```
`e3` JCS:
```
{"actor":{"kind":"runtime"},"kind":"loss","payload":{"cause":"openshell_reported","dropped":12,"origin":"supervisor","sandbox_id":"sbx-7f3a","since_unix_ms":1792659604000,"source":"openshell_otlp"},"payload_version":1,"prev_hash":"304bfd9c93ad30bf9940ae39327469db9075558dc295b5f07cd7e03fe9431ab5","seq":2,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.300Z","v":1}
```
`cp1` JCS:
```
{"epoch":1,"head_hash":"4d53ef924d77f28780f0ef66c3e7fd592e206317d4855aa90e1a0ed254737c5c","key_id":"ed25519:21fe31dfa154a261626bf854046fd227","ledger_id":"01JB2K00000000000000000000","seq":2,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:01:05.000Z","v":1}
```
(`config_sha256` = SHA-256 of ASCII `example-config`; `bundle_hash` = SHA-256 of ASCII `example-bundle`.)

### 7.2 Unit and property tests

| Test | Covers |
|---|---|
| `led_001_golden_vectors` — reproduce every value in §7.1 | LED-001, LED-008 |
| `led_001_chain_property` — random record sequences per stream: seq gapless, each prev_hash = previous hash, any single-byte mutation of any stored JCS is detected | LED-001 |
| `led_009_non_canonical_rejected` — a line with whitespace, reordered keys or `null` fields fails verify | LED-009 |
| `led_009_catalogue_exhaustive` — the `EntryKind` variants equal the §2.3 kind list exactly (a test parses this doc's tables from `docs/design/04-evidence-ledger.md` at build time or a checked-in copy); every payload struct round-trips its `deny_unknown_fields` sample; a reserved or unlisted kind fails verify with `unknown_kind` | LED-009 |
| `led_010_heads_advance_only_on_commit` — fake repo fails commit N times; no seq is skipped or reused | LED-010 |
| `led_005_backpressure` — fill decision queue (fake writer paused); gate returns `Deny{arc_fail_ledger_backpressure}` | LED-005 |
| `led_013_ingest_flood_does_not_block_decisions` — saturate ingest; decisions still commit with p99 < 10 ms in the fake | LED-013 |
| `led_006_decision_fields` — every gate/approval entry has bundle_hash, engine_id, rule_ids | LED-006, POL-010 |
| `led_017_outbox_idempotent` — crash between ledger commit and outbox delete; re-drain creates no duplicate | LED-017, APR-006 |
| `led_003_checkpoint_cadence` — Clock-driven: 1000 entries ⇒ cp; 1 entry + 60 s ⇒ cp; idle ⇒ none | LED-003 |
| `led_002_store_immutability` — UPDATE/DELETE on `entries` outside purge aborts (SQLite test) | LED-002 |
| `led_016_purge` — purge with retention; verify passes; purge entry signature verifies; forged purge range fails | LED-002, LED-016 |
| `verify_fuzz` — cargo-fuzz target over export bytes: never panics | LED-015 |
| `verify_findings_snapshot` — insta snapshot of finding codes for: gap, reorder, duplicate, tamper, truncation (drop last line; drop last file), checkpoint beyond entries, rollback vs baseline, fork vs baseline | LED-015 |
| `query_token_filter_bound` — token reused with another filter ⇒ INVALID_ARGUMENT | — |

### 7.3 OTLP tests (`fort-openshell` + testkit OTLP client)

| Test | Covers |
|---|---|
| `led_007_rejects_missing_bearer` / wrong bearer ⇒ `UNAUTHENTICATED`, ledger unchanged | LED-007 |
| `led_004_dedupe_replay` — send the same batch 3× ⇒ one entry per `metadata.uid` | LED-004 |
| `led_004_gap_to_loss` — gap record `dropped=12` ⇒ `loss{dropped:12}` in the resource's agent stream | LED-004 |
| `led_011_ack_after_commit` — writer paused ⇒ request times out with `UNAVAILABLE`; resume; retried request commits once | LED-011 |
| `led_012_unknown_sandbox` — record with unmapped sandbox ⇒ `gateway` stream | LED-012 |
| `otlp_malformed_body` — non-JSON body ⇒ request OK, `loss{cause: malformed}` | LED-011 |
| `otlp_fixture_from_openshell` — replay OTLP payloads captured from OpenShell v0.1.5 in M0 (fixtures committed) | LED-004 |

### 7.4 End-to-end (Ubuntu 24.04 + OpenShell v0.1.9)

1. `led_003_e2e_export_verify`: run the SRE demo (one deny, one approved ask), `fort ledger export --out x`, copy `x` and `ledger.ed25519.pub` to a clean container with only the `fort` binary and no network, `fort ledger verify x --key @ledger.ed25519.pub` ⇒ exit 0; delete one line ⇒ exit 1 `seq_gap`; swap two lines ⇒ `seq_out_of_order`; edit a byte ⇒ `hash_mismatch`.
2. `led_e2e_otlp_from_supervisor`: an agent makes one allowed and one denied HTTP call; both OCSF `HttpActivity` events appear in `agent:<id>` with `routing = record_attribute`.
3. `led_e2e_restart_window`: `kill -9 fortd`; restart ⇒ `daemon_start.previous_stop.clean = false`.
4. `led_e2e_rollback`: export A; more activity; restore `ledger.db` backup from before A's end; export B; `verify B --baseline A` ⇒ `baseline_rollback` or `baseline_fork` (coordinator decision #8 C on #432; fortd may append after the restore before B is exported; either, as an error on a restored stream, says B is not a continuation of A; SPA-681).

---

## 8. Contracts

Implements: **LED-001…LED-007**, ARC-008, ARC-009, ARC-010, ARC-011, OPS-004 (ledger set), POL-010, ICP-003 (recording side), RBAC-006 (recording side), APR-006 (via outbox).

**LED-001 amendment (applied in CONTRACTS.md):** replace the formula with the exact one in §3.1: `hash = sha256("fort/ledger/entry/v1" ‖ 0x00 ‖ prev_hash ‖ u64_be(seq) ‖ jcs(entry_core))`, `entry_core` = entry without `hash`.

**New IDs (adopted in CONTRACTS.md):**

- **LED-008** — The first entry of every stream links to `genesis = sha256("fort/ledger/genesis/v1" ‖ 0x00 ‖ ledger_id ‖ 0x00 ‖ u32_be(epoch) ‖ stream_id)`; the hash and signature domain tags in design/04 §3.1 are fixed for entry format v1. *Test:* golden vectors.
- **LED-009** — Entries are stored and exported as exactly the JCS bytes that were hashed; the verifier rejects any non-canonical line, unknown field or unknown kind. *Test:* `led_009_*`.
- **LED-010** — Only the single ledger writer assigns `seq`, `prev_hash` and `hash`; stream heads advance only after the store commit succeeds. *Test:* fault-injecting fake repo.
- **LED-011** — The OTLP receiver returns success only after every record in the request is committed (as `ocsf`, or as `loss` for records it rejects); otherwise it returns `UNAVAILABLE`, and it never returns an OTLP partial success. *Test:* OTLP tests.
- **LED-012** — No well-formed OCSF record is dropped for lack of routing; records without a known sandbox go to the `gateway` stream. *Test:* OTLP test.
- **LED-013** — OCSF ingest has its own bounded queue and lower priority than decisions; ingest load alone never causes a gate denial. *Test:* flood test.
- **LED-014** — Every export ends each stream on a signed checkpoint at the exported head and carries a manifest signed by the ledger key that lists per-stream first/last seq, head hash and file digests. *Test:* e2e export/verify.
- **LED-015** — `fort ledger verify` detects, with the fixed finding codes of design/04 §3.10, gaps, reordering, duplicates, content tampering, truncation against the manifest, and rollback or fork against a supplied baseline; it never panics on any input. *Test:* findings snapshot + fuzz.
- **LED-016** — Retention purge deletes only a checkpoint-aligned prefix older than `max_age_days`, never the stream head's covered range; it is configured, never invoked by an API; the purge entry carries the boundary checkpoint and an Ed25519 signature. *Test:* `led_016_purge`.
- **LED-017** — Facts committed in `state.db` reach the ledger through an outbox row written in the same `state.db` transaction; draining is idempotent by `source_ref`. *Test:* crash injection.
- **LED-018** — `fortd` does not become ready if `ledger.db` fails `quick_check`, its recent chain or last checkpoint fails verification, or the signing key does not match the recorded key. *Test:* startup tests with corrupted fixtures.
- **LED-019** — Below `critical_free_bytes` free disk the gate denies with `arc_fail_ledger_disk`; below `min_free_bytes` OCSF ingest is refused while decisions are still recorded. *Test:* fake `free_bytes`.

---

## 9. Open items

**[decision]**

1. Gate does not wait for fsync (crash window ≤ one batch); opt-in `gate_wait_durable`. *Recommend:* as designed.
2. **O6** Retention default = keep forever (`max_age_days = 0`). *Recommend:* yes (owner decision O6).
3. Store canonical tool-call arguments in `tool_call_decided` by default (≤ 16 KiB). Evidence and replay need them; it puts agent-supplied (possibly sensitive) data in the ledger. *Recommend:* default on, `ledger.store_tool_arguments = false` for privacy-sensitive deployments.
4. New `gateway` stream for OCSF events without a known sandbox, instead of `system`. *Recommend:* yes — gateway events (e.g. per-RPC Authentication 3002) would otherwise drown the `system` stream.
5. Outbox in `state.db` for transactional facts (LED-017) instead of the literal single-transaction reading of APR-006. *Resolved:* R4 (APR-006 and RBAC-006 amended).
6. OCSF bodies stored verbatim as strings rather than parsed JSON. *Recommend:* yes (exact-bytes evidence; no float/ordering issues).
7. `fort ledger recover` starts a new epoch rather than attempting repair. *Recommend:* yes; repairs would rewrite evidence.
8. Rollback detection only against an operator-supplied baseline in v0; external anchoring later. *Recommend:* yes, and document "export on a schedule to object-locked storage".

**[live]** — resolved by the M0 spike unless noted (evidence under `spike/evidence/`)

1. Supervisor (host netns) can reach `127.0.0.1:7417` and sends the bearer from `OTEL_EXPORTER_OTLP_LOGS_HEADERS`. → confirmed (M0: L-H1, §3.5).
2. `openshell.ocsf.gap` arrives as `LogRecord.event_name` in the opentelemetry-proto 0.33 types (otherwise match on the `openshell.ocsf.gap.dropped` attribute). → confirmed (M0: L-H2, L-L4, §3.6); non-gap records have an empty `event_name`.
3. Whether OpenShell compresses OTLP requests (gzip accepted either way). → no (M0: L-H3).
4. Real OCSF bodies for middleware deny, `l7-mcp`, `credential_endpoint_mismatch` and DetectionFinding — capture as fixtures for summary extraction. → captured in `spike/fixtures/ocsf/` and `spike/fixtures/otlp/` (M0: L-H4); the middleware events use `firewall_rule.type = "middleware"` (M0: L-C9, §3.6). The `credential_endpoint_mismatch` HttpActivity is captured too (`spike/fixtures/ocsf/misc-4002-credential-binding-denied-credential_endpoint_mismatch.json`, L-H4).
5. Event volume per agent under the SRE demo (sizing `ingest_queue_*` and disk growth). → measured with a stand-in loop (M0: L-H5, §5); re-measure in M17.
6. `container.name` equals the sandbox name Fort set at `CreateSandbox` (routing fallback). → confirmed (M0: L-G8).
7. OpenShell's OTLP exporter timeout — resolved: OpenShell's built-in default is 10 s, but Fort renders `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=5000` (design/11 §3.8.2), and M0 L-H2 confirmed exports time out at 5 s (a 6 s sink delay produced drops and gap records). `ledger.otlp.durable_ack_timeout_ms` therefore defaults to 4000 (range 100–4500).

---

## 10. Issues for the lead

1. **APR-006 vs separate `ledger.db`.** SQLite cannot commit atomically across two WAL databases, so "decision, grant and ledger entry in one transaction" is impossible as written. Proposed fix: LED-017 outbox (§3.2). APR-006's wording should become "decision, grant and ledger outbox row in one `state.db` transaction". Also needs `ledger_outbox` in architecture §E `state.db`. → resolved: R4 (APR-006 amended; LED-017; architecture §E lists `ledger_outbox`).
2. **Architecture §E `ledger.db` columns differ from this design:** `payload_json` → `entry_jcs` (whole canonical entry), `checkpoints.root_hash` → `head_hash` (it is a chain head, not a Merkle root) plus `checkpoint_jcs`; new columns `ts_ms`, `source_ref` and query columns; new tables `ledger_meta`, `ledger_keys`. Please update §E. → resolved: R4/design/15 (authoritative schema; architecture §E is a summary).
3. **New stream `gateway`** (decision 4) — architecture §E lists only agent, system, tools. → resolved: architecture §E lists the `gateway` stream.
4. **LED-001 formula refinement** (domain tag, fixed `seq` encoding, `hash` excluded) — amendment proposed in §8. → resolved: LED-001 amended.
5. **`LedgerService.ListStreams`** is new; architecture §D should list it (`ledger:read`). → resolved: R7.
6. **Crate split:** the OTLP receiver lives in `fort-openshell::otlp` (it reads `openshell.*` attributes, ARC-001) and calls `EvidenceIngest` from `fort-core`; the gate depends on `DecisionSink` in `fort-core`, not on `fort-ledger`. §B's dependency diagram should show `opentelemetry-proto` in `fort-openshell`, and ledger payload types in `fort-core` (repos must return core types, ARC-009). → resolved: R22.
7. **Sandbox naming scheme** for the OCSF routing fallback must be fixed in design/06 (e.g. `arc-<agent_ulid_lowercase>-g<generation>`). → resolved: R12 fixes the name as a hash, so routing uses the SandboxIndex name map (§3.6).
8. **`call_hash`** (`sha256("fort/call/v1" ‖ 0x00 ‖ jcs(call))`) should be exposed by `fort-warden-inspect` next to `grant_hash` (design/02); MCP-004's `agent_id ‖ generation` concatenation should also fix an unambiguous encoding (lengths/fixed width). → resolved: MCP-004 states the fixed encoding; `call_hash` is exposed by `fort-warden-inspect` (design/02).
9. **Reason codes** `arc_fail_ledger_backpressure`, `arc_fail_ledger_unavailable`, `arc_fail_ledger_disk` must be in design/02's catalogue (all match ENF-010). → resolved: R33 (in the design/02 §8.1 catalogue).
10. **OPS-004 backups + rollback:** the pre-migration backups of `ledger.db` in `/var/lib/fort/backups/` are themselves a rollback vector (restore = silent history rewind). Worth stating in the threat model (design/12) together with the baseline mitigation. → resolved: stated in design/12 (threat 29, SEC-007).
11. **Stop switch vs ledger outage:** STP-001 requires the stop to apply before returning; with the disk critical the stop applies but its ledger entry may fail. This doc lets the stop win (fail-closed direction) and returns an error naming the ledger failure — design/03 should confirm. → resolved: design/03 confirms the stop wins (STP-007).
