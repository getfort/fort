# OpenShell extension points — what Fort can build on

Status: research note, 2026-10-21; corrected 2026-10-22 during design consolidation (middleware map, OCSF rule type, interceptor registrations, providers, start-up sync, restart policy, name limits, default enforcement — [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md) R32). Source: NVIDIA/OpenShell at tag **v0.1.5** (commit `bdb956f`, 2026-10-20), read from source, not only docs. Paths below are relative to the OpenShell repo root at that tag. Items marked **[live]** are inferred from code and must be confirmed against a running gateway before we depend on them. **M0 spike applied 2026-10-23** (OpenShell v0.1.5 on Ubuntu 24.04 arm64, phase 1; `docs/spike/M0-report.md`): every earlier `[live]` here is now confirmed, corrected or restated with its M0 status; §13 lists what was confirmed, with evidence under `spike/evidence/<L-id>/`. **Fort pins v0.1.9 from M26a** (owner, 2026-11-23): §14 lists what changed from v0.1.5 and what was re-confirmed live on v0.1.9; a statement below that names v0.1.5 holds for v0.1.9 too unless §14 says otherwise.

This file records facts. Design choices built on them live in `docs/design/`.

---

## 1. Summary: what this means for v0

| Need | What OpenShell gives | Consequence |
|---|---|---|
| Argument-level MCP policy | Native MCP L7 rules match `method` and tool name only; "tool arguments are not matched". Our supervisor middleware receives the **raw JSON-RPC body** after those rules pass. | We parse JSON-RPC ourselves and evaluate arguments. OpenShell's MCP rules stay as a coarse prefilter. |
| "Ask" (human approval) | Middleware is synchronous unary gRPC, 500 ms default, 30 s max per stage and per chain. Decisions are only allow/deny. | Ask = deny now, approve out of band, allow the retry with a one-time grant bound to the request content. |
| Telling the agent why | Free-text `reason` is dropped. Only `reason_code` (`^[a-z][a-z0-9_]{0,63}$`) reaches the agent, inside an HTTP 403 JSON body (not a JSON-RPC error). | Approval ID travels in `reason_code`. Claude Code 2.1.308 shows the **full 403 JSON body** to the model as an error tool result and keeps its `Mcp-Session-Id` after `Connection: close` (M0 L-E2). |
| Who made the request | Middleware gets `sandbox_id`, sandbox name, workspace name. `originating_process` is always empty; no user, no policy version. | Fort maps `sandbox_id` → session, principal, policy bundle from its own state. |
| Signed policy only | Gateway interceptor can deny `CreateSandbox` / `UpdateConfig` etc. without a valid signature in annotations. `examples/governance-interceptor` does exactly this. | Proven pattern; we extend it to the draft-approval, provider-attach and global-policy paths it leaves open. |
| Evidence | OCSF 1.8 events via OTLP (gateway + supervisors), JSONL (gateway only), stderr, or `WatchSandbox` (text only). No signing, no sequence numbers; at-least-once with gap records. | We run an OTLP logs receiver, dedupe on `metadata.uid`, build our own hash chain, and record gaps as ledger entries. Our middleware decisions are the authoritative tool-call record. |
| Registering our services | Interceptors and middleware are **static TOML** in `gateway.toml`; a restart is needed; the gateway refuses to start if a registered service is unreachable. Fail-closed validation plus post-commit evidence needs two interceptor registrations (§6). | `fort attach` cannot register itself over the API. It verifies via `GetGatewayInfo` and emits a config snippet for the operator. Every gateway restart stops and restarts every sandbox (M0 L-A8). |
| Stability | Gateway API `openshell.v1` is "stable" under RFC 0014 (still in review). Middleware contract is an explicit **research preview**. SDK is git-only, version 0.0.0. | Pin to a tag; conformance tests against every weekly stable; isolate all OpenShell types behind our own adapter crate. |

---

## 2. Supervisor middleware (RFC 0009)

**Contract:** `proto/supervisor_middleware.proto`, package `openshell.middleware.v1`.

- `service SupervisorMiddleware { Describe; ValidateConfig; EvaluateHttpRequest; EvaluateWebSocketSession (stream) }` (lines 15–35). Separate `service HttpResponsePreReturn { Evaluate (stream) }` (45–51) for response inspection.
- `Describe` returns `MiddlewareManifest { name, bindings[], expected_audience, extension PeerMetadata }`. Must declare protocol 1.0 and capability `openshell.supervisor-middleware.contract`. Callers (M0 L-C2): the gateway once at start-up (`caller_kind = gateway`) and every supervisor at sandbox start (`caller_kind = supervisor`, `sandbox_id` set). `ValidateConfig` is called by the gateway only, once per `CreateSandbox`/policy write.
- Accepted bindings: `HTTP_REQUEST/PRE_CREDENTIALS`, `HTTP_RESPONSE/PRE_RETURN`, `WEBSOCKET_MESSAGE/PRE_CREDENTIALS` (`crates/openshell-supervisor-middleware/src/lib.rs:870-897`).

**Input — `HttpRequestEvaluation`** (110–131): `phase`, `context: RequestContext` (≤4 KiB), `config: Struct` (≤64 KiB, from policy), `target {scheme, host, port, method, path, query}`, `headers[]` (pre-credential; auth, cookie and hop-by-hop headers stripped; `mcp-session-id`, `mcp-protocol-version`, `mcp-method`, `mcp-name` **are** visible), `body` (≤4 MiB), `middleware_name` (registration name, e.g. `fort-mcp` — not the policy map key; M0 L-C3). The path is **normalised** before L7 and the middleware (`%6D` → `m`, `..`, `./`, `//` resolved) and forwarded normalised; the query is raw; chunked bodies arrive de-chunked and are forwarded with `Content-Length` — upstream receives exactly `body` and `target.path`(+query) (M0 L-C6). `config` arrives unchanged; integers arrive as protobuf numbers (`3` → `3.0`) (L-C3).

**`RequestContext`** (585–600): `request_id` (fresh UUIDv4 per request), `sandbox_id` (authoritative), `originating_process` (**always `None`** in v0.1.5 — `lib.rs:1710`, `l7/middleware.rs:94`, `l7/relay.rs:868`), `sandbox` and `workspace` names (display only). No principal, no policy version, no policy-local entry key.

**Output — `HttpRequestResult`** (689–722): `decision` (`ALLOW`/`DENY`; `UNSPECIFIED` = failure), `reason` (**never relayed** to client or logs), optional replacement `body` + `header_mutations`, `findings[]`, `metadata` (**discarded** for external services), `reason_code` (`^[a-z][a-z0-9_]{0,63}$`; invalid → treated as middleware failure). `header_mutations` with `OVERWRITE` replace every agent-supplied copy of a header (M0 L-C5).

**What the agent receives on deny** (`crates/openshell-supervisor-network/src/l7/rest.rs:2863-2950`):

```
HTTP/1.1 403 Forbidden
Content-Type: application/json
X-OpenShell-Policy: <network policy name>
Connection: close

{"error":"middleware_denied","detail":"Request rejected by configured middleware",
 "policy":"…","middleware":"<policy entry key>","reason_code":"<ours, if set>",
 "layer":"l7","method":"POST","path":"…","host":"…","port":443,"binary":"…"}
```

Confirmed byte-for-byte in M0 (L-C4, L-E4; fixtures `spike/fixtures/http403/`): `middleware` is the policy map key; an empty `reason_code` gives `middleware_denied` without a `reason_code` key; an invalid one gives `middleware_failed` without `middleware`/`reason_code` keys.

Failures under `fail_closed` → 403 `middleware_failed` (a 600 ms answer against `timeout = "500ms"` failed after ~507 ms, M0 L-C8). Admission (M0 L-C8): **32 active + 64 queued** evaluations per supervisor (`MAX_CONCURRENT_MIDDLEWARE_WORK = 32`, `MAX_QUEUED = 64`), 503 `admission_exhausted` only beyond that — but each sandbox has only **96 network relay streams** (`MAX_NETWORK_STREAMS = 96`, shared with model egress and exec), so a 97th concurrent request stalls at connect and the 503 path is effectively unreachable from one sandbox. For MCP the deny is a plain HTTP 403, not a JSON-RPC error envelope (`l7/relay.rs:2625-2645`).

**Ordering for MCP** (`l7/relay.rs:2438-2715`): parse JSON-RPC → authority check → MCP version check → MCP L7 policy → OCSF L7 event → **middleware chain (only if L7 allowed)** → credential injection → forward. Middleware therefore never sees requests OpenShell already denied, and never sees real credentials (placeholders at most).

**Registration** — gateway TOML, static, restart required (`crates/openshell-server/src/config_file.rs:478-505`):

```toml
[[openshell.supervisor.middleware]]
name = "fort"                          # 1–128 chars, not "openshell/…"
grpc_endpoint = "https://…"            # reachable from gateway AND every supervisor
tls_ca_cert_path = "…"                 # optional private CA
audience = "urn:openshell:extension:middleware:fort"       # default shown
allow_insecure_transport = false       # true only for local dev; slated for removal
max_payload_bytes = 1048576            # required, ≤ 4 MiB
timeout = "500ms"                      # 10 ms – 30 s
```

Gateway calls `Describe` at startup and refuses to start if it fails (M0 L-A6: exit status 1 with one clear log line; `config preflight` does not check reachability). mTLS client auth to the middleware is not supported; the gateway/supervisor present an EdDSA extension JWT (`iss, aud, sub, iat, exp, jti, caller_kind, sandbox_id` — `crates/openshell-extension-core/src/jwt.rs:36-46`) when `[openshell.gateway.gateway_jwt]` is configured and transport is not insecure. M0 L-C1: header `typ = openshell-ext+jwt`, `alg = EdDSA`, `kid`; exactly those claims; `sub = spiffe://openshell/sandbox/<id>`; `exp − iat = gateway_jwt.ttl_secs`; the **same `jti` is reused** for every request from a sandbox until rotation (never reject a repeated `jti`).

**Policy binding** — `network_middlewares` in sandbox policy is a **map** keyed by a policy-local entry name (`map<string, NetworkMiddlewareConfig>`, `proto/sandbox.proto:35`; schema `crates/openshell-policy-schema/src/lib.rs:474-498`); each value is `{ name, middleware, order, config, on_error, endpoints { include, exclude } }`, and the map key is what the 403 body reports as `middleware`. At most 10 entries, unique `order`, `on_error` default `fail_closed`. **Selection is by destination host only** — every request to a selected host (including `initialize`, `tools/list`, GET streams) pays the middleware call (confirmed, M0 L-C10; `order` is kept in the policy but not sent to the middleware, L-C3). The gateway calls `ValidateConfig` on every policy write; if our service is down, policy writes fail with `INVALID_ARGUMENT` "policy middleware validation failed … ValidateConfig failed", running sandboxes keep running and governed calls get `middleware_failed` (M0 L-A7). A policy naming an unregistered middleware fails with `INVALID_ARGUMENT` "middleware … is not registered", and after such `gateway.toml` drift existing sandboxes stay Provisioning with admission `REJECTED` — sticky: only delete + recreate recovers (M0 L-A9).

**Stability:** "Supervisor middleware is a research preview. Its policy and service contracts may change without compatibility guarantees" (`examples/supervisor-middleware-content-guard/README.md:9`). Plaintext transport and `fail_open` are slated for removal.

**Reference implementation:** `examples/supervisor-middleware-content-guard` — standalone Cargo workspace, edition 2024, tonic/prost 0.14, depends on `openshell-core` by path for generated protos.

---

## 3. MCP handling in OpenShell

- Endpoint `protocol: mcp`, Streamable HTTP over **HTTP/1.1 only** (ALPN `http/1.1`, `l7/tls.rs:226,282`; M0 L-I8: the same holds for every L7-inspected TLS endpoint — even `--http2-prior-knowledge` ends as HTTP/1.1). Plain HTTP forward-proxy MCP works (L-D10); the proxy is transparent (no `*_PROXY` env vars in the sandbox).
- Rules: `method`, `tool` (string or `{any:[…]}`), `params.name`; `deny_rules`; options `mcp { strict_tool_names, allow_all_known_mcp_methods, versions[] }` (`docs/how-it-works/policies/schema.mdx:335-501`).
- **Version pitfall:** `mcp.versions` defaults to `["2025-11-25"]`; a request **without** `MCP-Protocol-Version` is treated as `2025-03-26` and denied unless listed. M0 L-D6: Claude Code 2.1.308, the Python SDK 1.30.0, the TS SDK 1.32.1 and langchain-mcp-adapters 0.3.2 send **no** header on `initialize` (which OpenShell does not version-check) and `2025-11-25` on every later request, including GET streams.
- Batches (2025-03-26 only, ≤64 messages): one denied call denies the batch.
- Server responses and SSE streams are not inspected by MCP rules. Response middleware can stream raw bytes but sees no SSE framing.
- Body limit: the endpoint field **`json_rpc_max_body_bytes`** (proto `NetworkEndpoint` field 22; there is no `mcp.max_body_bytes`), default 65,536 B, honoured before the middleware — but an over-limit body gets **no 403/413**: the proxy closes the connection without a response (OCSF `NET:OPEN DENIED … exceeds … inspection limit`) (M0 L-D4).
- Verbs (M0 L-D5): `GET` with `Accept: text/event-stream` is admitted, evaluated by the middleware (empty body) and streamed unbuffered; **`DELETE` is refused by L7** with 400 `invalid_mcp_request` ("invalid JSON; selected MCP revision 2025-11-25") and never reaches the middleware or the server. A stateless JSON-response server (FastMCP `stateless_http=True, json_response=True`) works (L-D8).
- Path selection between several `protocol: mcp` endpoints on one host:port: most specific `path` wins; a tool allowed only on another path is denied by L7 (403 `policy_denied`) before the middleware (M0 L-D3).
- No supervisor cut-off ≤ 600 s for long responses or SSE (150 s non-streaming and 600 s SSE both completed; M0 L-D9).
- Every endpoint's `enforcement` defaults to **`audit`** (log only, allow): an endpoint must say `enforcement: enforce` to block (`docs/how-it-works/policies/schema.mdx:159`).
- No profile in the repo uses `protocol: mcp`; the stock `github` profile does not cover `api.githubcopilot.com/mcp`.
- Host-run MCP servers are reached at `host.openshell.internal:<port>`. With `host_gateway_ip = <docker0>` the alias points at docker0 and the endpoint is reachable with `allowed_ips: [<docker0>/32]` — and also without it, because an exact hostname may reach the private IPs it resolves to (`schema.mdx:136`); the supervisor logs that the trusted-gateway SSRF exemption is disabled for a non-link-local address (M0 L-D1). Connections from the host-netns supervisor arrive on `lo`, but Docker's `MASQUERADE` rule rewrites their source to the host's primary address (M0 L-D2).

---

## 4. Gateway API

- One public service, `openshell.v1.OpenShell` (`proto/openshell.proto`). gRPC only; HTTP is health, metrics and auth discovery.
- Every workspace-scoped request needs an explicit `WorkspaceSelector` (named workspace or `all_workspaces`).
- **Sandboxes:** `CreateSandbox{workspace_scope, spec (incl. policy), name, labels, annotations, …}`, `Get/List/Stop/Start/DeleteSandbox`, `ExecSandbox` (stream), `ExecSandboxInteractive` (bidi).
- **Policy:** per sandbox or gateway-global only — **no workspace-level policy object**. `UpdateConfig{workspace_scope, sandbox, policy | setting | merge_operations, annotations, expected_resource_version}` needs Workspace Admin; returns `{version, policy_hash}`. `UpdateConfig` annotations are stored immutably as that revision's `provenance` (exactly the request's annotations, `internal.*` excluded); **create-time annotations are not** — revision 1 has empty provenance, they live only on the sandbox metadata (M0 L-G1). `GetSandboxPolicyStatus(version=0)` returns revision 1 right after `CreateSandbox` (status `PENDING` until the supervisor loads it). Global `UpdateConfig` rejects annotations. **Global policy status (live-confirmed on v0.1.5, M18c runs 22, 25 and 28, SPA-647):** `GetSandboxPolicyStatus{global:true}` answers `NOT_FOUND` only before any global policy was ever set. A set one is a revision `LOADED` at once, and `active_version` stays 0 (the field is per sandbox; a global query names none). Deleting it (`UpdateConfig{global, setting_key:"policy", delete_setting}` answers `deleted: true`) keeps the revision as `SUPERSEDED` with `active_version` 0, and the status never returns to `NOT_FOUND`. A global `UpdateConfig` omits `workspace_scope`.
- **Policy identifiers for the ledger:** `SandboxPolicyRevision { version (monotonic per sandbox), policy_hash (gateway's SHA-256), status, provenance }`; `SandboxStatus.current_policy_version`.
- **Hot reload:** network sections (incl. `network_middlewares`) reload live (`PENDING` → `LOADED` in ~5 s, the supervisor's poll; M0 L-G4) and close existing connections (code; not determinable in M0); filesystem, landlock, process need sandbox recreation. M0 L-G4: a `process` change or a removed read-write path is rejected on a live sandbox, but **added filesystem paths are accepted, reported `LOADED` and not enforced**.
- **Supervisor start-up policy sync:** the code lets a supervisor that enriches its policy with the proxy's baseline filesystem paths (`crates/openshell-supervisor/src/lib.rs:1651-1667`) write it back with `UpdateConfig` as a *sandbox principal* (`lib.rs:2551-2562`; sandbox callers are limited to this sync, `crates/openshell-server/src/grpc/policy.rs:2628-2650`). **Not observed in M0** (L-F4, Docker driver): no sandbox-principal `UpdateConfig` across ~30 sandboxes, with or without the baseline paths, and no enrichment either — without the paths `/etc` is unreadable and the entrypoint may fail to exec (L-A5), so policies must carry them. Sandbox principals do call `SubmitPolicyAnalysis` after denials.
- **Restart policy:** `SandboxSpec.restart_policy` (`proto/openshell.proto:1074-1076`, enum `:3828-3833`) makes the gateway restart a crashed main process in place: 0 s for the first restart, then 1 s doubling to a 180 s cap, reset after 10 s of stable running (`crates/openshell-server/src/compute/mod.rs:403-407,6249-6257`). Confirmed with the Docker driver (M0 L-G2): workload and supervisor containers restart in place; `WatchSandbox` shows `restartCount`, `exitCode`, `nextRestartTime`; observed ~0.3 s, 1 s, 2 s, 4 s.
- **Gateway restart = sandbox restart** (M0 L-A8): the graceful shutdown stops every sandbox and start-up starts them again (same containers, files kept, processes restarted, exec streams cut); there is no config knob. After a **crash** every sandbox goes to Error/StartFailed ("sandbox runtime is already bound to another supervisor process") until it is stopped and started explicitly.
- **A restart during start-up can leave a sandbox stuck for good** (SPA-686, seen on x86 and arm in the 2026-11-25 enforcement runs; read from v0.1.5's source). Start-up starts the sandboxes one after another, and each start first writes a durable `provisioning.driver_operation_pending` claim. Only the task that owns the start clears it (`compute/provisioning_operation.rs`; the proto says "owner loss ... do not clear it"). If the gateway is restarted, or exits, while it is still starting a sandbox, the claim stays. From then on start-up skips that sandbox ("Retaining pending driver operation during gateway recovery"), and Stop, Start and Delete are refused with `FAILED_PRECONDITION` "previous driver operation is still pending; retry and deletion are blocked". No published call clears it. Fort stays fail closed: the sandbox never runs again, and the gate has nothing to allow. The agent never comes back, though: it shows `restarting`, and after `ready_timeout` `deleting`, with Fort retrying the delete (design/06 rows 15, 18 and 18a). Wait for every agent to be running between gateway restarts (design/11 §3.15). Upstream: `docs/spike/upstream-drafts.md` report 6.
- **Listing and workspaces:** `ListSandboxes{all_workspaces}` works for the operator; `label_selector` accepts only comma-joined `key=value` equality terms (bare keys, `!=`, `in (…)` → `INVALID_ARGUMENT`; duplicate keys: last wins) (M0 L-B3). `DeleteWorkspace` of a non-empty workspace fails `FAILED_PRECONDITION` "still contains resources" (L-B5).
- **`request_id` replay** (M0 L-G3): one effect, identical responses (also after the client died before the response); same id with another payload → `FAILED_PRECONDITION`. A request is admitted under its id before it runs. If the run fails, or is still running, the same payload again is answered `FAILED_PRECONDITION` with `google.rpc.ErrorInfo` reason `REQUEST_OUTCOME_UNCERTAIN` (domain `openshell.nvidia.com`), "reconcile effects before starting a new request" (`crates/openshell-server/src/grpc/mutation_replay.rs`). So an id that failed once never succeeds: Fort checks the effects and sends any new attempt under a new id (SPA-620). Other reasons: ABORTED `RESOURCE_VERSION_CONFLICT`, UNAVAILABLE `MUTATION_LOCK_TIMEOUT` (`grpc/mod.rs`). A name is reusable right after `DeleteSandbox` (L-G5).
- **Spec details** (M0): Docker-driver `template.resources` accepts only `{limits: {cpu: "500m", memory: "256Mi"}}` — other keys fail with a misleading "does not support template.platform_config" (L-G6); policy `version` is not validated (0, 1, 2 accepted; L-G9); a root workload identity is refused ("must not contain UID or GID zero") (L-G7); `CreateSandbox` latency is bimodal (48–72 ms or ~1 s) and the workload's first request can precede the response by up to ~730 ms (L-C7).
- **Name limits:** workspace and sandbox names are DNS-1123 labels of at most 19 characters (`MAX_ROUTABLE_NAME_LEN`, `crates/openshell-server/src/grpc/mod.rs:149`) — confirmed: 19 accepted, 20 rejected; lowercase alphanumeric or `-`, no leading/trailing hyphen (M0 L-B4).
- **`GetGatewayInfo`** lists each extension with `kind`, `configuredName`, implementation name/version and `protocolMajor` only — no minor version, no bindings or phases, no provider-profile sources (M0 baseline B-3, `spike/fixtures/gateway-info/`).
- **Policy advisor (agent-proposed network rules):** `GetDraftPolicy`, `ApproveDraftChunk`, `RejectDraftChunk`, `ApproveAllDraftChunks`, `EditDraftChunk`, `UndoDraftChunk`, `ClearDraftChunks`; auto-approval via `proposal_approval_mode=auto` setting.
- **Labels/annotations:** set at create (≤128 annotations, 8 KiB values; `internal.openshell.ai/` reserved). Labels are immutable; annotations can be merged only alongside a policy/setting/merge mutation. **The gateway does not record who created a sandbox** — attribution is left to the control plane.
- **Rust client:** `crates/openshell-sdk`, git dependency pinned to a tag (not on crates.io, version 0.0.0). Its curated `SandboxSpec` lacks `policy` and `annotations` → use the `raw` tonic client. No mTLS client-cert support; OIDC bearer with a caller-supplied refresh trait.

## 5. Authentication and roles

- Mechanisms: OIDC bearer JWT; mTLS user; mTLS **operator** (`OU=operator`, opt-in, counts as Platform Admin everywhere); sandbox JWT (supervisors only). With no auth configured, every caller is a dev user with admin rights.
- M0 L-B1: with `mtls_auth.enabled = false` + `operator_enabled = true`, a hand-built tonic channel with the `OU=operator` cert (`tls_server_name = localhost`) acts across workspaces; a non-operator cert from the same CA, or no cert, gets `UNAUTHENTICATED` "missing authorization header" on every RPC. The JWKS (`/.well-known/openid-configuration`, `/.well-known/jwks.json`) is reachable with the CA cert while mTLS users are off; one OKP Ed25519 key, `kid` = the configured kid, issuer `openshell-gateway:<gateway_id>` (L-B6).
- OIDC client-credentials service account with an admin role — M0: not run (L-B7, record-only; v0 does not use gateway OIDC, R2).
- Roles: Platform Admin (OIDC role), Workspace Admin and Workspace User (membership rows keyed by OIDC `sub`). Policy changes need Workspace Admin; sandbox create/stop/delete/exec need only User; every workspace member can exec into every sandbox in that workspace.
- **No impersonation / on-behalf-of.** Fort either forwards the user's own token or acts as a service account (attribution then lives only in Fort's annotations and ledger).
- Local Homebrew gateway on macOS listens at `https://localhost:17670` with mTLS; client certs under `~/.config/openshell/gateways/openshell/mtls/`.

## 6. Gateway interceptors (RFC 0010)

- Contract: `proto/gateway_interceptor.proto` — `Describe`, `SnapshotProviderProfiles`, `Evaluate`. Phases `MODIFY_OPERATION`, `VALIDATE`, `POST_COMMIT`.
- Input: `service`, `method`, `principal` (map: `kind`, `subject`, `provider`, `roles`, `scopes`, …), and `proposed_operation` (ProtoJSON Struct) or `committed_response`. **`current_state` is always empty** (`crates/openshell-server/src/multiplex.rs:695-702`; confirmed, M0 L-F3/L-F9) — validation must be stateless or read state itself. ProtoJSON is lowerCamelCase with defaults omitted, and `(openshell.options.v1.secret)` fields such as `Provider.credentials` are omitted (L-F9). Principal maps (M0 L-B2): operator `{kind: operator, provider: mtls, subject, certificate_sha256 = sha256(leaf DER)}`, sandbox `{kind: sandbox, sandbox_id, source: bootstrap_jwt, trust_domain: openshell}`.
- Output: `allowed`, `reason`, `status_code`, RFC 6902 `patches` (modify phase only), `log_annotations`. The shipped proto differs from RFC 0010 (no `warnings`/`audit_annotations`) — code against the proto.
- **Interceptable RPCs are a fixed list** (`crates/openshell-gateway-interceptors/src/routes.rs:17-43`): CreateSandbox, DeleteSandbox, Attach/DetachSandboxProvider, CreateSshSession, ExposeService, DeleteService, RevokeSshSession, provider and provider-profile writes, UpdateConfig, SubmitPolicyAnalysis, and all draft-chunk RPCs. **Not interceptable:** Stop/StartSandbox, ExecSandbox, templates, workspace and membership RPCs, all reads.
- Registration: static `[[openshell.gateway.interceptors]]` TOML with `bindings`, `binding_policy = dynamic|allowlist|exact`, `failure_policy`, timeout 500 ms default; `post_commit` must be `fail_open`. M0: the extension JWT is attached on `unix://` endpoints too (L-F1); the gateway reconnects after the interceptor restarts, without its own restart (L-F5); peer uid is the gateway's user (L-F6); with the validate interceptor down, interceptable writes get `PERMISSION_DENIED` "… failed closed", reads are unaffected (L-F7).
- **Post-commit** (M0 L-F3, L-G3): skipped on `request_id` replays (validate re-runs), and **cancelled when the original caller disconnects** even within the timeout — the interceptor must persist what it received before any await. Modify-phase patches — M0: not run (L-F8, record-only; v0 uses no modify phase).
- **One registration cannot both fail closed on `validate` and observe `post_commit`:** any binding that includes `post_commit` resolves to `fail_open` (`crates/openshell-gateway-interceptors/src/plan.rs:686-692`), and under `allowlist`/`exact` an RPC may be bound only once per registration (`plan.rs:574-579` duplicate selector, `plan.rs:514-519` multiple manifest bindings). Several registrations may bind the same RPC and phase (`plan.rs:314-317`), so Fort registers two: `fort` (validate, fail_closed) and `fort-audit` (post_commit, fail_open).
- **Provider profiles from an interceptor:** an interceptor that advertises `provider_profiles` serves `SnapshotProviderProfiles`; with `provider_profile_sources = [{type = "interceptor", name = …}]` its catalogue is authoritative, vended profiles are read-only through the API and duplicate ids fail closed (`docs/extensibility/gateway-interceptors.mdx:139-155`); without a refresh interval every catalogue read calls the interceptor (`crates/openshell-server/src/provider_profile_sources.rs:340-345`; ~4 reads/min per running sandbox, p50 < 1 ms). Confirmed in M0 (L-F10, L-I3): `ListProviderProfiles` returns exactly the served set (platform scope, visible from every workspace); imported profiles are stored but not mixed in. **An empty snapshot makes every `CreateSandbox` fail** ("returned no profiles"), and **one invalid id** (only lowercase `a-z`, `0-9`, `-`; no 64-char limit at v0.1.5) invalidates the whole source.
- **Signed-policy pattern** (`examples/governance-interceptor`): signs a canonical policy digest (`sha256:v2:<hex>`) as an EdDSA JWT into `CreateSandbox.annotations["openshell.nvidia.com/policy-signature"]`, verifies on validate, denies unsigned `UpdateConfig`, denies merge operations, blocks auto-approval and agent proposals. **Gaps it leaves:** global policy writes, draft approve/edit/undo, provider attach/detach and profile changes (all can widen effective policy).

## 7. Events (OCSF)

- OCSF 1.8. Classes emitted: NetworkActivity 4001, HttpActivity 4002 (incl. MCP and middleware decisions), SshActivity 4007, ProcessActivity 1007 (main process start only), DetectionFinding 2004, Authentication 3002 (gateway), DeviceConfigStateChange 5019 (policy loads with `policy_hash`; gateway policy mutations with actor, version, hash), ApplicationLifecycle 6002. ApiActivity 6003 is defined but **never emitted**; `ai_model` objects are never populated.
- Sandbox identity: `container.uid` = sandbox id, `container.name` = the sandbox name from `CreateSandbox` (M0 L-G8). **No workspace or user principal on sandbox events.**
- MCP decisions: HttpActivity with `firewall_rule.type = "l7-mcp"` and a flat message `JSONRPC_L7_REQUEST decision=… rule_methods=… tools=… http_method=… endpoint=… policy_version=… reason=…` — no structured tool field (confirmed, M0 L-D11).
- Middleware decisions (corrected by M0 L-C9; R32's `"supervisor-middleware"` was wrong for HTTP): HttpActivity 4002 with **`firewall_rule.type = "middleware"`** (`crates/openshell-supervisor-network/src/l7/middleware.rs:919`), `firewall_rule.name` = the network policy name, `message = "MIDDLEWARE <entry key> <registration> decision=Allow|Deny"`; on deny `status_detail = middleware_denied:<entry key>:<reason_code>` (`middleware_denied:<entry key>` without a code); an invalid code gives `middleware_failed: response_reason_code_invalid` plus a DetectionFinding 2004 "Required supervisor middleware failed closed". `"supervisor-middleware"` (`middleware.rs:231,379`) is the **WebSocket** coverage event. **Our `reason_code` is the only join key we control** between OpenShell events and our decisions. `request_id` is not in events or in the 403 body.
- OTLP specifics (M0 L-H1–L-H3, L-L4): normal OCSF records have an **empty `LogRecord.event_name`** (the class is in attribute `ocsf.class_uid`); gap records have `event_name = "openshell.ocsf.gap"`, severity WARN, int attributes `openshell.ocsf.gap.dropped` and `openshell.ocsf.gap.since_unix_ms`; requests are not gzipped; the bearer from `OTEL_EXPORTER_OTLP_LOGS_HEADERS` (`%20` decoded) reaches gateway and supervisor exports. Volume (L-H5, SRE-like stand-in loop): ~72 records/min per agent (~2.4 per governed call), ~1.25 KB each (~123 MiB/day), plus ~2,300 Authentication 3002 `stale_identity` records per sandbox deletion. Real bodies and raw OTLP: `spike/fixtures/ocsf/`, `spike/fixtures/otlp/` (L-H4; the `credential_endpoint_mismatch` HttpActivity fixture is `ocsf/misc-4002-credential-binding-denied-credential_endpoint_mismatch.json`, JSON only, with no `.pb`).
- **Not emitted at all:** per-access Landlock denials, child-process exec, file activity.
- **Export options:**
  1. **OTLP logs** `[openshell.gateway.otlp.ocsf] enabled = true` — gRPC only; gateway *and each supervisor* push directly, so the receiver must be reachable from sandboxes; at-least-once (dedupe on `ocsf.metadata.uid`); `openshell.ocsf.gap` records report drops. **Best fit for the ledger.**
  2. Supervisor stderr (`ocsf_json_enabled` setting) → `docker logs`; lossy 1,024-line queue.
  3. Gateway JSONL file — gateway-origin events only.
  4. `WatchSandbox` stream — resumable cursor, but OCSF arrives as shorthand text only.
- No signatures, hashes or sequence numbers on events.

## 8. Providers and credentials

- Profiles are **import-only** since 0.1.0 (gateway ships none). `providers/claude-code.yaml`: credential `ANTHROPIC_API_KEY`/`CLAUDE_API_KEY` as `x-api-key` to `api.anthropic.com`; also allows `statsig.anthropic.com` and `sentry.io`; binaries `/usr/bin/claude`, `/usr/local/bin/claude`. M0 notes on Claude Code 2.1.308 (L-E1, L-I11): installed with npm it runs as `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`, and OpenShell matches and logs the **resolved** path, so the stock symlink paths deny every connection — rules must name the resolved binary (also true for interpreters: `python3` → `python3.12`, L-I8). Its telemetry no longer uses `statsig.anthropic.com` or `sentry.io`: it posts to **api.anthropic.com paths** (`/api/event_logging/v2/batch`, `/api/claude_code/metrics`, …) and tries `http-intake.logs.us5.datadoghq.com`; only `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` + `DISABLE_TELEMETRY=1` reduce it to `/v1/messages`, `/api/claude_code/settings`, `/api/claude_code/policy_limits`.
- **Claude subscription login is not supported** — "Subscription users must generate a separate API key" (`docs/how-it-works/providers/overview.mdx:544`).
- Default credential store: encrypted DB (AES-256-GCM, local KEK). Vault and Kubernetes Secrets drivers optional. `[openshell.gateway.credential_storage] key_encryption_key_path` is accepted; the gateway creates the 32-byte KEK there on first start (M0 L-A3).
- Placeholders in the sandbox env (`openshell:resolve:env:…`) are resolved only when network policy allows the binary+destination **and** the profile's endpoints cover the request; otherwise 403 `{"error":"credential_endpoint_mismatch","message":"Credential is not authorized for this request endpoint"}` plus OCSF FINDING `openshell.provider_credential.endpoint_mismatch` (M0 L-I8). M0 (L-I1, L-I5, L-I10, L-I12): a served profile with `binaries: []` plus a base-policy rule naming the binary resolves; placeholders are replaced in **any** header value (the `anthropic` Python SDK 2.1.0 sends `Authorization: Bearer`); plain-HTTP and IP-literal endpoints resolve too. Running processes see a rotation only with `stable_placeholder: true` (placeholder `…:s<64hex>_NAME`, new value within 6–8 s); otherwise placeholders are revision-bound (`…:v<n>_NAME`) (L-I4). CA material in the sandbox: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` = `/run/openshell-supervisor-ca/material/ca-bundle.crt`, `NODE_EXTRA_CA_CERTS`, `DENO_CERT` = `…/ca.crt`; **`AWS_CA_BUNDLE` is not set** (L-I8). Expired placeholders — M0: partial (not yet tested), see M0-report.
- **Bedrock:** the shipped `providers/aws-bedrock.yaml` is a bridge-fronted shape only — no endpoints, and its AWS credentials are declarative and never injected (`providers/aws-bedrock.yaml:25-79`). SigV4 works only through a policy endpoint with `credential_signing` (e.g. `sigv4:body`, bodies ≤ 10 MiB) plus a profile declaring `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` that covers the signed host, with placeholder AWS credentials in the agent (`docs/how-it-works/providers/aws.mdx:10-16,54-84,129,162-178`). Assume-role refresh makes the *gateway process* call AWS STS. M0: Bedrock `credential_signing` with an endpoint-bearing profile — accepted as blocked by the owner (L-I2); gateway STS egress and `AWS_ENDPOINT_URL_STS` redirect — accepted as blocked by the owner 2026-10-28 (L-I9; verify before shipping that provider); see M0-report.
- **Vertex:** OpenShell special-cases profile id `google-vertex-ai`: only under that id is the service-account key credential non-injectable (`crates/openshell-server/src/grpc/provider.rs:2514-2517`) and is Vertex env projected into the sandbox (`crates/openshell-providers/src/providers/vertex.rs:13-46`); the GCE metadata emulator is tied to profile id `google-cloud` (`crates/openshell-providers/src/providers/google_cloud.rs:13-17`). Token refresh makes the gateway call the Google OAuth token endpoint. M0: Vertex paths and CLIs on Vertex — blocked, awaiting credentials (L-I7); Azure — accepted as blocked by the owner (L-I6); see M0-report.
- **`LintProviderProfiles` on a profile a source manages** answers `valid: false` and one diagnostic: severity `error`, field `id`, message `provider profile '<id>' is managed by source '<source>' and cannot be overwritten` (for Fort's own profiles `<source>` is `interceptor/fort`). Observed on a real gateway at v0.1.5 on 2026-11-12 (read from its answer, not from OpenShell's source). Fort skips exactly this text for a profile it sent (`crates/fort-openshell/src/client/profile_lint.rs`, `FORT_PROFILE_SOURCE`) and rejects everything else, so a reworded message refuses provider writes; the weekly conformance run (M19b) should watch it.

- **Credential refresh runs on a fixed 60 s sweep** (v0.1.5; SPA-625). The gateway's refresh worker logs `provider credential refresh worker started interval_seconds=60` and refreshes due credentials once per sweep. After `ConfigureProviderRefresh` a credential stays `configured` until the next sweep. `RotateProviderCredential` only records a request, which the same sweep serves. No RPC, flag or `gateway.toml` key refreshes sooner. Measured in SPA-612's enforcement runs on the build VM, as the gap from `ConfigureProviderRefresh` to the next sweep: 5 of 10 runs at 34–51 s outlasted Fort's old 30 s wait and were undone; 5 of 10 at 18–26 s passed. Fort therefore waits 90 s by default (`providers.refresh_ready_timeout_secs`, design/08 §3.1) and warns under 65 s. **Revisit on an OpenShell upgrade (post-v0):** if a newer gateway refreshes on `ConfigureProviderRefresh` or on request, the wait and the warning can shrink.

## 9. Laptop (macOS) path

- Install: `install.sh` → Homebrew formula (Apple Silicon only) → gateway as a `brew services` service at `https://localhost:17670` (mTLS). Config `~/.config/openshell/gateway.toml`; env `~/.config/openshell/gateway.env`.
- Not exercised in M0 (L-A11 not run); the macOS developer path is not supported in v0 (owner decision 2026-10-28, M0 sign-off).
- Driver auto-detection picks Docker on a Mac with Docker Desktop (28.0+). Docker Desktop must have host networking enabled, or set `supervisor_network_mode = "bridge"`. Landlock/seccomp run inside the Docker Desktop Linux VM and are probed fail-closed. libkrun VM driver is an opt-in alternative.
- Default image `nvcr.io/nvidia/base/ubuntu:24.04` has **no node and no claude** — we must ship our own image (non-root `USER` — OpenShell refuses UID/GID 0, M0 L-G7 — and policy rules naming `claude`'s **resolved** path, M0 L-E1). TLS-inspecting proxy CA is injected via `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`.
- Key CLI: `openshell profile import`, `provider create --from-existing`, `sandbox create --from <image> --provider <p> --policy <file> -- claude`, `sandbox connect`, `policy update`, `logs`.

## 10. Telemetry

OpenShell telemetry is **on by default** (`https://events.telemetry.data.nvidia.com/…`, `crates/openshell-core/src/telemetry.rs`). Disable with `OPENSHELL_TELEMETRY_ENABLED=false` (in `gateway.env` on Homebrew). Fort's no-phone-home rule means our installer must set this and say so. Confirmed in M0 (L-A4): telemetry is **event-driven, not periodic** — one HTTPS POST from the gateway process (never from supervisors) per sandbox/provider/policy lifecycle event, so an idle capture shows nothing and a test must drive lifecycle RPCs; with the flag, a 10-minute capture spanning 58 lifecycle RPCs had 0 telemetry lookups and 0 external connections. Claude Code's own telemetry now goes to api.anthropic.com paths (§8), so dropping hosts from its profile is not enough; agents must also set its opt-out env vars.

## 11. Building against OpenShell from Rust

- Toolchain 1.95.0, MSRV 1.94, edition 2024; tonic / prost / tonic-prost-build 0.14.
- Protos are Apache-2.0 with SPDX headers — vendorable with attribution. `openshell-core/build.rs` generates all stubs with vendored protoc.
- Conformance crate `crates/openshell-conformance` drives the `openshell` CLI (needs `OPENSHELL_BIN`); usable downstream to qualify a gateway, not to test Fort.

## 12. Live tests required before design freeze

All run in M0 phase 1 (arm64); results in §13 and `docs/spike/M0-report.md`.

1. Claude Code in a custom image: sandbox passes qualification; API key placeholder substitution works; logged binary path → confirmed; the **resolved** path is logged and matched (L-E1). (Run on the Lima VM, not Docker Desktop: the macOS path is L-A11, not run.)
2. Claude Code → HTTP MCP server via `host.openshell.internal`: `MCP-Protocol-Version` → none on `initialize`, `2025-11-25` after (L-D6); `l7-mcp` events → confirmed (L-D11).
3. **Our middleware denies a `tools/call` with a `reason_code`** → the model sees the full 403 body and quotes the code; `Mcp-Session-Id` kept after `Connection: close`. A 403 on `initialize` makes Claude Code cache "needs OAuth" for that server (L-E2).
4. **Retry behaviour** → canonical `{server, tool, arguments}` identical for Claude Code, the Python SDK and the LangGraph adapter; Claude Code's raw bodies differ in `params._meta` (`claudecode/toolUseId`, `progressToken`) on every retry (L-E3).
5. Middleware reachability from the host-netns supervisor; extension JWT validation → confirmed (L-C1).
6. OTLP OCSF export from a Docker-driver supervisor to a host receiver; gap records under load → confirmed (L-H1, L-H2).
7. Interceptor: draft-approval RPCs blocked; gateway behaviour when the interceptor is down → confirmed (L-F7). Modify-phase annotation patch — M0: not run (L-F8, record-only).
8. mTLS operator path with a hand-built tonic channel → confirmed (L-B1). Service-account (client-credentials) token — M0: not run (L-B7, record-only).
9. `ListSandboxPolicies` returns `provenance` → yes, for `UpdateConfig` revisions only (L-G1).
10. `OPENSHELL_TELEMETRY_ENABLED=false` stops all telemetry egress → confirmed (L-A4).

## 13. Confirmed in M0

Phase 1: OpenShell v0.1.5 (`bdb956f`), Ubuntu 24.04.5 arm64 (Lima), Docker 29.9.2. Items marked † were re-run on x86_64 (GCP, Ubuntu 24.04.5, kernel 7.0.0-1014-gcp) in phase 2 on 2026-10-25, with the same results (`spike/evidence/<L-id>/phase2-x86_64/`; L-J1 also showed a Docker restart restarting the gateway, M0 finding 13). Evidence paths are relative to the repo root. Not listed (no result yet): L-A11, L-B7, L-F8 (not run); L-I2, L-I6, L-I7 (accepted as blocked by the owner); L-I9 (blocked); L-L5 (deferred to M11). L-K1–L-K5 are identity/Slack results (not OpenShell) and L-L8 is a SQLite measurement; both are in the M0 report.

| Fact | L-item | Result | Evidence |
|---|---|---|---|
| Gateway tarball sha256 (x86_64, aarch64) and multi-arch index digests of supervisor, sandbox and default image (design/11 §2.2) | L-A1 † | confirmed | `spike/evidence/L-A1/` |
| Gateway runs as non-root `openshell` (groups docker, fort-icp) under `ProtectSystem=full`; needs `/etc/fort` and `/etc/openshell` at 0751 | L-A2 † | confirmed | `spike/evidence/L-A2/`, `spike/evidence/baseline/` |
| `credential_storage.key_encryption_key_path` accepted; KEK created there; secrets not in the DB in plaintext | L-A3 | confirmed | `spike/evidence/L-A3/` |
| `OPENSHELL_TELEMETRY_ENABLED=false` stops telemetry; telemetry is event-driven, from the gateway only | L-A4 | confirmed | `spike/evidence/L-A4/` |
| Workload qualifies under Docker's default AppArmor profile with Landlock `hard_requirement`; a policy without `filesystem` cannot exec | L-A5 † | confirmed | `spike/evidence/L-A5/` |
| Gateway exits (status 1, clear log line) when an extension is unreachable or `Describe` fails | L-A6 | confirmed | `spike/evidence/L-A6/` |
| Middleware down: policy writes `INVALID_ARGUMENT`, sandboxes keep running, governed calls `middleware_failed` | L-A7 | confirmed (status code) | `spike/evidence/L-A7/` |
| Gateway restart restarts every sandbox; a crash leaves them StartFailed until Stop+Start | L-A8 | differs | `spike/evidence/L-A8/` |
| Unregistered middleware → policy writes fail closed and existing sandboxes are admission-REJECTED (sticky) | L-A9 | confirmed (stricter) | `spike/evidence/L-A9/` |
| PKI rotation = rewrite files + gateway restart; sandboxes restart with the new guest CA, no recreate | L-A10 | differs (benign) | `spike/evidence/L-A10/` |
| The gateway's own credential for an authenticated interceptor expires when the wall clock runs more than 12 min ahead of the monotonic clock since the last refresh (shown with a clock step; a guest suspend stops the monotonic clock); interceptor-bound RPCs and `StartSandbox` fail until the delayed refresh, and a sandbox whose start failed stays in `Error` until Stop + Start | L-A12 | differs | `spike/evidence/L-A12/phase2-x86_64/` |
| `OU=operator` cert via a hand-built tonic channel acts across workspaces; other certs `UNAUTHENTICATED` | L-B1 | confirmed | `spike/evidence/L-B1/` |
| Interceptor principal `certificate_sha256` = sha256(leaf DER) | L-B2 | confirmed | `spike/evidence/L-B2/` |
| `ListSandboxes{all_workspaces}` works; `label_selector` is equality-only | L-B3 | differs | `spike/evidence/L-B3/` |
| Workspace/sandbox names ≤ 19 chars, lowercase alphanumeric or hyphen, no leading or trailing hyphen | L-B4 | confirmed (Fort's R12 project rule still allows a trailing hyphen; owner decision 2026-10-30, fixed by SPA-321) | `spike/evidence/L-B4/` |
| `CreateWorkspace`/`DeleteWorkspace` by the operator; delete of a non-empty workspace refused | L-B5 | confirmed | `spike/evidence/L-B5/` |
| JWKS reachable on the host while mTLS users are off; key = `public.pem` | L-B6 | confirmed | `spike/evidence/L-B6/` |
| Supervisor reaches `https://127.0.0.1:7444`; extension JWT header and claims as documented; `jti` reused | L-C1 † | confirmed | `spike/evidence/L-C1/` |
| `Describe`: gateway + every supervisor; `ValidateConfig`: gateway only | L-C2 | confirmed | `spike/evidence/L-C2/` |
| `network_middlewares` map accepted; `config` unchanged (integers as numbers); `middleware_name` = registration name; `order` not sent | L-C3 | confirmed | `spike/evidence/L-C3/` |
| 403 body exactly as §2, `Connection: close`; invalid code → `middleware_failed` | L-C4 | confirmed | `spike/evidence/L-C4/`, `spike/fixtures/http403/` |
| `OVERWRITE` header mutation replaces agent-supplied `x-fort-*` headers | L-C5 † | confirmed | `spike/evidence/L-C5/` |
| Upstream receives exactly the evaluated body and `target.path`(+query); path normalised first | L-C6 | confirmed | `spike/evidence/L-C6/` |
| First request can arrive ~0.6–0.7 s before `CreateSandbox` returns (bimodal create latency) | L-C7 | differs | `spike/evidence/L-C7/` |
| Middleware timeout → `middleware_failed`; admission 32 + 64 queued; 96 network streams per sandbox | L-C8 | differs | `spike/evidence/L-C8/` |
| OCSF middleware events use `firewall_rule.type = "middleware"`; `status_detail` format | L-C9 | differs | `spike/evidence/L-C9/`, `spike/fixtures/ocsf/` |
| Every request to the selected host reaches the middleware (initialize, tools/list, tools/call, GET) | L-C10 | confirmed | `spike/evidence/L-E3/`, `spike/evidence/L-D5/`, `spike/evidence/L-D8/` |
| `host_gateway_ip` rebinds `host.openshell.internal`; relay reachable with — and without — `allowed_ips` | L-D1 † | differs (minor) | `spike/evidence/L-D1/` |
| Supervisor→relay arrives on `lo` with the host's primary address as source (Docker MASQUERADE) | L-D2 † | differs | `spike/evidence/L-D2/` |
| Most specific `path` wins between `protocol: mcp` endpoints; wrong-tool calls denied by L7 | L-D3 | confirmed | `spike/evidence/L-D3/` |
| `json_rpc_max_body_bytes` honoured before the middleware; over-limit → connection close, not 403 | L-D4 | differs | `spike/evidence/L-D4/` |
| GET SSE admitted and evaluated; DELETE refused by L7 (400 `invalid_mcp_request`) | L-D5 | differs | `spike/evidence/L-D5/` |
| Clients send no `MCP-Protocol-Version` on initialize, `2025-11-25` after | L-D6 | confirmed | `spike/evidence/L-D6/` |
| Client methods within ENF-006 defaults (no `notifications/progress`) | L-D7 | confirmed | `spike/evidence/L-D7/` |
| Stateless JSON-response MCP server accepted with `2025-11-25` | L-D8 | confirmed | `spike/evidence/L-D8/` |
| No supervisor cut-off ≤ 600 s for long responses or SSE | L-D9 | confirmed | `spike/evidence/L-D9/` |
| Plain HTTP forward-proxy MCP to the relay works (transparent proxy) | L-D10 | confirmed | `spike/evidence/L-D1/` |
| `l7-mcp` HttpActivity events with flat message | L-D11 | confirmed | `spike/evidence/L-D11/` |
| Claude Code passes qualification and placeholder substitution; OpenShell matches the resolved binary path | L-E1 † | differs (binary path) | `spike/evidence/L-E1/` |
| Claude Code shows the full 403 body to the model and keeps `Mcp-Session-Id` | L-E2 | confirmed | `spike/evidence/L-E2/` |
| A JSON-RPC error on `initialize`/`tools/list` (instead of 403) leaves no needs-OAuth cache in Claude Code (ENF-024) | L-E2 follow-up | confirmed | `spike/evidence/ENF-024/` |
| Retried `tools/call` canonical-identical for all clients; Claude Code varies `params._meta` | L-E3 | confirmed | `spike/evidence/L-E3/` |
| Python `httpx` receives the 403 body byte-for-byte with `connection: close` | L-E4 | confirmed | `spike/evidence/L-E4/` |
| Extension JWT bearer on `unix://` interceptor endpoints, per-socket audience | L-F1 | confirmed | `spike/evidence/L-F1/` |
| Two registrations bind the same RPC in different phases; `GetGatewayInfo` lists both (major only) | L-F2 | confirmed | `spike/evidence/L-F2/`, `spike/evidence/baseline/` |
| `post_commit` skipped on replays; `committed_response` shapes captured | L-F3 | confirmed (9 of 12 shapes; RotateProviderCredential, ConfigureProviderRefresh → M09b; DeleteProviderProfile n/a) | `spike/evidence/L-F3/`, `spike/fixtures/interceptor/` |
| No supervisor start-up policy sync and no enrichment at v0.1.5 | L-F4 | differs | `spike/evidence/L-F4/` |
| Gateway reconnects to the interceptor socket after it restarts | L-F5 | confirmed | `spike/evidence/L-F5/` |
| `SO_PEERCRED` uid on the sockets is `openshell` | L-F6 | confirmed | `spike/evidence/L-F6/` |
| Interceptor down → `PERMISSION_DENIED` (fail closed); draft-approval RPCs denied by validate | L-F7 | confirmed | `spike/evidence/L-F7/` |
| ProtoJSON omits secret fields; lowerCamelCase; `current_state` absent | L-F9 | confirmed | `spike/evidence/L-F9/` |
| Interceptor-served catalogue is exactly the served set; empty snapshot breaks `CreateSandbox` | L-F10 | confirmed | `spike/evidence/L-F10/` |
| Revision 1 exists right after create; create-time annotations are not provenance | L-G1 | differs | `spike/evidence/L-G1/` |
| `restart_policy = ON_FAILURE` restarts in place; counts and exit code on `WatchSandbox` | L-G2 | confirmed | `spike/evidence/L-G2/` |
| `request_id` replay after a client crash: one effect, same response; post_commit cancelled on disconnect | L-G3 | confirmed | `spike/evidence/L-G3/` |
| Network-only `UpdateConfig` hot-reloads; filesystem additions accepted but not enforced | L-G4 | differs | `spike/evidence/L-G4/` |
| Sandbox name reusable right after `DeleteSandbox` | L-G5 | confirmed | `spike/evidence/L-G5/` |
| Docker-driver resources only as `limits.{cpu,memory}` | L-G6 | differs | `spike/evidence/L-G6/` |
| Root workload identity refused | L-G7 | confirmed | `spike/evidence/L-G7/` |
| OCSF `container.name` = sandbox name, `container.uid` = sandbox id | L-G8 | confirmed | `spike/evidence/L-G8/` |
| Policy `version: 1` accepted (field not validated) | L-G9 | confirmed (note) | `spike/evidence/L-G9/` |
| Gateway and supervisors push OTLP to `127.0.0.1:7417` with the decoded bearer (x86_64: supervisors shown); normal records have empty `event_name` | L-H1 † | confirmed | `spike/evidence/L-H1/` |
| Gap records: `event_name = openshell.ocsf.gap`, int `dropped`/`since_unix_ms` attributes | L-H2 | confirmed | `spike/evidence/L-H2/` |
| OTLP requests are not gzipped | L-H3 | confirmed | `spike/evidence/L-H3/` |
| Real OCSF bodies captured as fixtures | L-H4 | confirmed | `spike/fixtures/ocsf/`, `spike/fixtures/otlp/` |
| Event volume ~72 records/min, ~123 MiB/day per agent (stand-in loop) | L-H5 | measured | `spike/evidence/L-H5/` |
| Profile with `binaries: []` + base-policy rule resolves the credential | L-I1 | confirmed | `spike/evidence/L-I1/` |
| Served profile ids: no 64-char limit, strict charset, one bad id invalidates the source; platform scope | L-I3 | differs (minor) | `spike/evidence/L-I3/` |
| Rotation reaches a running process only with `stable_placeholder: true` | L-I4 | confirmed (needs `stable_placeholder`) | `spike/evidence/L-I4/` |
| Placeholders resolve over plain HTTP | L-I5 | confirmed | `spike/evidence/L-I5/` |
| `credential_endpoint_mismatch` body; resolved-path binary matching; transparent proxy; CA paths; no `AWS_CA_BUNDLE`; HTTP/1.1 only | L-I8 | partial | `spike/evidence/L-I8/` |
| IP-literal provider profile works for the CI fake LLM | L-I10 | confirmed | `spike/evidence/L-I10/` |
| Trimmed Claude Code profile works; its telemetry now uses api.anthropic.com paths; L7 path rules on the credentialed endpoint keep the placeholder working and deny the telemetry paths | L-I11 | differs | `spike/evidence/L-I11/`, `spike/evidence/L-I11/l7-rules/` |
| `anthropic` Python SDK sends `Authorization: Bearer`; OpenShell substitutes it anyway | L-I12 | differs | `spike/evidence/L-I12/` |
| `inet fort` nftables table coexists with Docker's iptables-nft rules | L-J1 † | confirmed | `spike/evidence/L-J1/` |
| Firewall input chain needs `ct state established,related accept` first; then tool containers reach no host listener | L-J2 † | differs | `spike/evidence/L-J2/` |
| Every bypass attempt from a sandbox denied (`EACCES`; loopback `ECONNREFUSED`) | L-J3 † | confirmed | `spike/evidence/L-J3/` |
| A socket bound to docker0 reaches the relay, but the relay sees the host's primary address | L-J4 † | differs | `spike/evidence/L-J4/` |
| Cedar 4.14 API as designed (`new_decimal` needs a fraction) | L-L1 | confirmed | `spike/evidence/L-L1/` |
| rmcp 3.6 API as designed; default protocol list wider than ours | L-L2 | confirmed | `spike/evidence/L-L2/` |
| tonic over UDS with per-request peer credentials | L-L3 | confirmed | `spike/evidence/L-L3/` |
| `opentelemetry-proto` 0.33 `LogRecord.event_name` | L-L4 | confirmed | `spike/evidence/L-L4/` |
| sqlx 0.9 bundles SQLite 3.51.3 (`STRICT`, `RETURNING`, `DROP COLUMN`) | L-L6 | confirmed | `spike/evidence/L-L6/` |
| sqlx `Migrator` with a custom table and runtime-built migrations | L-L7 | confirmed | `spike/evidence/L-L7/` |
| `ExposeService` reaches a `network=none` workload's loopback port (needs `enable_loopback_service_http`) | L-M1 | confirmed | `spike/evidence/L-M1/` |
| `BEARER_PASSTHROUGH` delivers the bearer; cross-origin check passes without `Origin`/`Referer` | L-M2 | confirmed | `spike/evidence/L-M2/` |
| Service routing streams SSE unbuffered; long responses not cut | L-M3 | confirmed | `spike/evidence/L-M3/` |
| Routes survive a gateway restart (sandbox restarts) and are withdrawn on deletion | L-M4 | confirmed | `spike/evidence/L-M4/` |
| `SandboxSpec.environment` visible to the workload, not logged, but readable via `GetSandbox` and the interceptor | L-M5 | recorded | `spike/evidence/L-M5/` |
| 40 concurrent inbound service requests succeed (32-relay cap not hit) | L-M6 | recorded | `spike/evidence/L-M6/` |

## 14. OpenShell v0.1.9 (M26a)

Fort moved from v0.1.5 to v0.1.9 (`ce58cf8`, upstream now `ai-openshell/openshell`) in card M26a; the full diff of release notes and source is `docs/plans/M26a/research.md`. Read from source at both tags:

- **Protos** change only additively (the vendored set is v0.1.9's; `supervisor_host.proto` is vendored, not compiled). New: `Suspend`/`ResumeSandbox`, `SandboxUpdates.UpdateSandbox`, `ServiceDiscovery`, sandbox phases `SUSPENDING`/`SUSPENDED` (Fort reads them as `Unknown`), middleware `binding_policy`/`bindings` (Fort renders `exact` with its one binding), and the `HttpHooks` middleware service, with the legacy `EvaluateHttpRequest` deprecated (removed in 0.2.0; Fort still serves it).
- **Interceptable RPCs**: 29 `OpenShell` methods plus `SandboxUpdates/UpdateSandbox`. Fort binds all but `StopSandbox` (design/07 §3.4, R122).
- **OCSF**: 1.8.0 only (v0.1.7 #5036); supervisor events name the sandbox under `device.container.*` (v0.1.8 #5048); write denials are classed Create/Update/Delete, not Other (v0.1.9 #5606). Fort's mapper reads both container paths (design/04 §3.6).
- **Credential placement** (v0.1.8 #4886): a static key is substituted only where its profile says; Fort's Anthropic provider chooses `x-api-key` or `Authorization: Bearer` (design/08 §9 #6).
- **Stricter egress**, shipped as they come (owner `2accept`): REST endpoints refuse HTTP upgrades (v0.1.8 #5336), filesystem policy paths through a symlink in a writable workspace fail the start (v0.1.8 #5278), wildcard endpoints no longer admit private IP literals (v0.1.9 #5522).
- **Unchanged from v0.1.5** (source read; live re-check below): the sticky `driver_operation_pending` claim after a gateway restart during start-up (§9; `compute/provisioning_operation.rs` byte-identical), the fixed 60 s credential refresh sweep (§11; `lib.rs:1322`), the OCSF export's 4 attempts with the configured 5 s timeout and gap records (design/04 §9 #7), and the relay dialled before the middleware (SPA-661; `proxy.rs`). v0.1.10 changes none of them either.
- **Upgrade**: a sandbox created under v0.1.5 keeps its old supervisor and control-connection direction (v0.1.6 #4656), so Fort recreates every one (design/11 §3.15.2, design/06 §3.5 row 13a).

Live re-confirmation on v0.1.9 (x86 n2-standard-4 and arm t2a-standard-8, GCP, one suite per fresh VM; evidence under `spike/evidence/v019/`, one row per research.md §4 group in the M0 report's "v0.1.9 re-check"):

- The control, enforcement, security and ops suites pass on both arches (see the M0 report for the one pending run).
- The gateway accepts all 41 bindings Fort renders (29 validate, 12 post_commit), `SandboxUpdates.UpdateSandbox` included; an operator `StartSandbox` that fortd did not intend is refused (ICP-004).
- OCSF arrives as 1.8.0 with `device.container.*`, and every agent record is routed by it (LED-012).
- Both Anthropic placements behave as design/08 says: the default provider never sends its key as `Authorization: Bearer` (the request gets 403); an `--auth bearer` provider does.
- The Vertex refresh against the suite's fake token endpoint now reaches `refreshed` (M0 L-I9 was blocked at v0.1.5).
- A stopped sandbox is not started by the gateway's start-up sweep after a restart.
- The sticky `driver_operation_pending` claim reproduced live on x86 (ops run; M26b handles it). The other three defects above were read from source, not reproduced live.
