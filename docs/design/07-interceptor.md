# 07 — Gateway interceptor

Status: draft for build, 2026-10-22. Component: the gateway interceptor shell in `fort-openshell` (`interceptor/`), hosting a `ControlPlaneGuard` implementation (`fort-warden-gate::control_plane`) injected by `fortd`. Contract prefix: **ICP**.

Read first: [`../architecture.md`](../architecture.md) §A, §C, §G; [`../CONTRACTS.md`](../CONTRACTS.md) ICP-*; [`../openshell-extension-points.md`](../openshell-extension-points.md) §5–§6; [`06-control-plane-api-and-reconciler.md`](06-control-plane-api-and-reconciler.md) §2.8 (write intents) and §3.12 (runtime adapter). OpenShell paths are relative to the OpenShell repo at tag v0.1.5 (`bdb956f`).

Markers: **[live]** = must be confirmed in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

### 1.1 What it does in v0

The OpenShell gateway calls our `openshell.gateway_interceptor.v1.GatewayInterceptor` service for every interceptable control-plane write. The interceptor makes the gateway refuse any write that `fortd` did not intend, and records every committed write in the evidence ledger:

1. **Validate (fail closed):** for every interceptable RPC of the pinned OpenShell but `StopSandbox` (29 at v0.1.9, §3.4), allow a write only when the caller is `fortd`'s operator certificate (ICP-001) **and** `fortd`'s runtime adapter registered a matching single-use write intent (ICP-004); always deny the RPCs that can widen effective policy outside the bundle (ICP-002).
2. **Post-commit (fail open by OpenShell rule):** record `CreateSandbox`, `DeleteSandbox`, `UpdateConfig` and provider/profile writes in the ledger (ICP-003).
3. **Serve the provider-profile catalogue:** the `fort` registration advertises `providerProfiles: true` and answers `SnapshotProviderProfiles` from design/08's `ProfileCatalogSource`, so the gateway's catalogue is exactly Fort's rendered profiles (`provider_profile_sources = [{type = "interceptor", name = "fort"}]`, rendered by design/11; R20, PRV-007).
4. Authenticate the gateway (extension JWT + Unix-socket peer credentials) and declare an exact manifest so the gateway refuses to start if registration and manifest disagree.

### 1.2 What it does not do

- It does not compute or check the content of the policy against the bundle (that is the reconciler's job and drift detection, doc 06 §3.9). v0 trusts content written by the pinned operator together with a registered intent.
- It does not mutate operations (`modify_operation` unused in v0).
- It does not render or store provider profiles itself: design/08 renders them; the interceptor only converts the neutral `CatalogSnapshot` to `openshell.v1.ProviderProfile` (R20).
- It cannot see or govern non-interceptable RPCs (§3.7); those are covered by compensating controls.

### 1.3 Seams it leaves

| Later feature | Seam |
|---|---|
| Signed policy bundles (v1) | Annotation keys `fort.io/bundle-signature`, `fort.io/bundle-signature-kid`; config `require_bundle_signature` (rejected when `true` in v0); guard views already carry annotations (§3.9). |
| Interceptor-vended provider profiles | Built in v0 (R20): `SnapshotProviderProfiles` on the `fort` registration; later catalogue kinds (e.g. per-workspace profiles) extend `ProfileCatalogSource` (design/08 §2.5). |
| Two-person policy changes (v1) | Guard decision is a pure function of `(op, caller, intents)`; a quorum check slots in before `Allow`. |
| Kubernetes / attach | `ControlPlaneGuard` is runtime-neutral (`fort-core`); only the shell is OpenShell-specific. |

---

## 2. Interfaces

### 2.1 Neutral types (`fort-core::control_plane`)

Architecture §C's trait is kept; the types are specified here.

```rust
#[async_trait]
pub trait ControlPlaneGuard: Send + Sync {
    /// Validate phase. MUST be pure in-memory work (no store, no network); budget 100 ms.
    async fn check(&self, op: ControlPlaneOp, caller: RuntimePrincipal) -> GuardDecision;
    /// Post-commit phase. MUST NOT block on the ledger; uses DecisionSink::try_record (core, design/04 §2.7; R78).
    async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal);
}

pub enum RuntimePrincipal {
    Operator { subject: String, certificate_sha256: String }, // lowercase hex sha256(leaf DER)
    Sandbox  { sandbox_id: String },
    User     { subject: String, provider: String },             // "oidc" | "mtls" | "local_dev" | ...
    Peer     { replica_id: String },
    Anonymous,
    Unknown,
}

pub enum ControlPlaneOp {
    CreateSandbox(SandboxCreateView),
    DeleteSandbox  { request_id: Option<OpId>, workspace: String, name: String },
    UpdateConfig(ConfigWriteView),
    ProviderWrite  { kind: WriteKind, request_id: Option<OpId>, workspace: String, target: String },
    PolicyAnalysis { has_proposals: bool },
    Forbidden      { method: ForbiddenMethod },
    Malformed      { method: String, detail: &'static str },
}

pub struct SandboxCreateView {
    pub request_id: Option<OpId>,
    pub workspace: String,
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub policy: Option<PolicyShape>,         // None = spec.policy absent
    pub uses_workload_template: bool,
    pub service_exposures: u32,
    pub await_main_process_attachment: bool,
}
pub struct PolicyShape {
    pub fort_middleware_entries: u32,        // entries with middleware == configured name ("fort-mcp")
    pub other_middleware_entries: u32,
    pub fort_entry_fail_open: bool,          // on_error == "fail_open"
}
pub struct ConfigWriteView {
    pub request_id: Option<OpId>,
    pub workspace: String,
    pub sandbox: String,
    pub annotations: BTreeMap<String, String>,
    pub shape: ConfigWriteShape,
}
pub enum ConfigWriteShape {               // exactly one; a request setting several (e.g. policy + merge operations) is Malformed
    SandboxPolicy(PolicyShape),
    Global,                                   // global == true (policy or setting)
    MergeOperations,
    Setting { key: String, auto_approval: bool }, // auto_approval: proposal_approval_mode == "auto"
    DeleteSetting,
    Empty,
}
pub enum ForbiddenMethod {
    AttachSandboxProvider, DetachSandboxProvider, CreateSshSession, ExposeService, DeleteService,
    RevokeSshSession, ApproveDraftChunk, RejectDraftChunk, ApproveAllDraftChunks, EditDraftChunk,
    UndoDraftChunk, ClearDraftChunks,
}

pub enum GuardDecision { Allow, Deny { reason: GuardReason } }

/// Stable snake_case codes; also the `reason` sent to the gateway and the ledger.
pub enum GuardReason {
    Forbidden(ForbiddenMethod),        // "forbidden_<method_snake>"
    CallerNotFortd,                    // "caller_not_fortd"
    OperatorNotPinned,                 // "operator_not_pinned"
    RequestIdRequired,                 // "request_id_required"
    NoWriteIntent,                     // "no_write_intent"
    GlobalPolicyForbidden,             // "global_policy_forbidden"
    AutoApprovalForbidden,             // "auto_approval_forbidden"
    SettingsForbidden,                 // "settings_forbidden"
    MergeOperationsForbidden,          // "merge_operations_forbidden"
    SandboxPolicySyncForbidden,        // "sandbox_policy_sync_forbidden"
    PolicyProposalsForbidden,          // "policy_proposals_forbidden"
    AnalysisRequiresSandbox,           // "analysis_requires_sandbox"
    MiddlewareBindingInvalid,          // "middleware_binding_invalid"
    WorkloadTemplateForbidden,         // "workload_template_forbidden"
    ServiceExposureForbidden,          // "service_exposure_forbidden"
    AttachmentForbidden,               // "await_attachment_forbidden"
    ManagedLabelMissing,               // "managed_label_missing"
    PolicyMissing,                     // "policy_missing"
    MalformedOperation,                // "malformed_operation"
    GuardTimeout,                      // "guard_timeout"
    Internal,                          // "internal_error"
}

pub enum CommittedOp {
    SandboxCreated  { sandbox_id: String, name: String, workspace: String,
                      labels: BTreeMap<String, String>, annotations: BTreeMap<String, String> },
    SandboxDeleted  { sandbox_id: String, outcome: String },
    PolicyCommitted { version: u32, policy_hash: String, settings_revision: u64,
                      annotations: BTreeMap<String, String> },
    ProviderCommitted { kind: WriteKind, workspace: String, name: String, provider_type: String,
                        mutation_id: String },
    ProfilesCommitted { kind: WriteKind, ids: Vec<String> },
    Unknown { method: String },
}
```

`WriteKind` and `WriteIntents` are defined in doc 06 §2.8 (`fort-core::write_intent`); `OpId` in doc 06 §2.7 (`fort-core::runtime`).

### 2.2 Guard implementation (`fort-warden-gate::control_plane`)

**[decision] D1:** the guard logic lives in `fort-warden-gate::control_plane` (enforcement code, neutral types), not in the adapter; `fort-openshell` only translates OpenShell messages into `ControlPlaneOp`/`CommittedOp` and hosts the gRPC service — same pattern as `ToolCallGate` (architecture §B).

```rust
pub struct ControlPlaneGuardImpl {
    pinned: BTreeSet<String>,            // fortd's operator fingerprint + extra_operator_fingerprints
    intents: Arc<WriteIntents>,          // shared with OpenShellRuntime (doc 06)
    middleware_name: String,             // "fort-mcp"
    ledger: Arc<dyn DecisionSink>,       // core trait (R78)
    sandboxes: Arc<dyn SandboxMapRepo>,  // committed(): sandbox_id -> agent stream (50 ms budget)
    ops: Arc<dyn RuntimeOpRepo>,         // committed(): op-id attribution check
    denials: DenialRecorder,             // rate-limited system-ledger `runtime_validate_denied` entries (ICP-008)
    clock: Arc<dyn Clock>,
}
```

### 2.3 Describe manifests

Two interceptor registrations, served on two sockets by the same process (**[decision] D2**, reason in §3.2):

```jsonc
// Describe on /run/fort/icp/validate.sock      (registration "fort")
{
  "name": "fort",
  "failurePolicy": "fail_closed",
  "providerProfiles": true,                     // R20: SnapshotProviderProfiles serves design/08's catalogue
  "expectedAudience": "urn:openshell:extension:interceptor:fort",
  "extension": {
    "protocolVersion": { "major": 1, "minor": 0 },
    "implementationName": "fort/interceptor",
    "implementationVersion": "<fortd semver>",
    "supportedCapabilities": ["openshell.gateway-interceptor.contract"],
    "requiredCapabilities": ["openshell.gateway-interceptor.contract"]
  },
  "bindings": [
    // one binding per interceptable RPC; id = "arc-v-<method kebab>"; phases [VALIDATE]; failurePolicy "fail_closed"
    { "id": "arc-v-create-sandbox", "selector": { "rpc": "openshell.v1.OpenShell/CreateSandbox" },
      "phases": ["GATEWAY_INTERCEPTOR_PHASE_VALIDATE"], "failurePolicy": "fail_closed" }
    // … all 25 methods of §3.4
  ]
}

// Describe on /run/fort/icp/audit.sock      (registration "fort-audit")
{
  "name": "fort-audit",
  "failurePolicy": "fail_open",
  "providerProfiles": false,
  "expectedAudience": "urn:openshell:extension:interceptor:fort-audit",
  "extension": { /* same as above */ },
  "bindings": [
    // id = "arc-pc-<method kebab>"; phases [POST_COMMIT]; failurePolicy "fail_open"
    // CreateSandbox, DeleteSandbox, UpdateConfig, CreateProvider, UpdateProvider, DeleteProvider,
    // ImportProviderProfiles, UpdateProviderProfiles, DeleteProviderProfile,
    // ConfigureProviderRefresh, RotateProviderCredential, DeleteProviderRefresh   (12 RPCs)
  ]
}
```

`Describe` rejects the gateway's `PeerMetadata` with `FAILED_PRECONDITION` unless `protocol_version.major == 1` and `supported_capabilities` contains `openshell.gateway-interceptor.contract` (negotiation rules: `crates/openshell-core/src/extension_protocol.rs:122-138,223-229`). The gateway then refuses to start (`crates/openshell-gateway-interceptors/src/plan.rs:235-243`).

### 2.4 Gateway registration (values owned here, rendered into `/etc/openshell/gateway.toml` by doc 11; R39)

```toml
[openshell.gateway]
provider_profile_sources = [ { type = "interceptor", name = "fort" } ]       # R20; design/08 §2.5

[[openshell.gateway.interceptors]]
name = "fort"
grpc_endpoint = "unix:///run/fort/icp/validate.sock"
order = 0
binding_policy = "exact"
failure_policy = "fail_closed"
timeout = "500ms"
max_response_bytes = 1048576                # fits the provider-profile catalogue snapshot
max_patches = 0                             # no modify_operation in v0
# audience omitted -> "urn:openshell:extension:interceptor:fort" (config.rs:531-541)

[[openshell.gateway.interceptors.bindings]]
rpc = "openshell.v1.OpenShell/CreateSandbox"
phases = ["validate"]                       # validate only; no modify_operation in v0 (D8)
failure_policy = "fail_closed"
# … one [[…bindings]] table per method in §3.4 (25 in total), identical shape

[[openshell.gateway.interceptors]]
name = "fort-audit"
grpc_endpoint = "unix:///run/fort/icp/audit.sock"
order = 10
binding_policy = "exact"
failure_policy = "fail_open"
timeout = "500ms"
max_response_bytes = 1048576
max_patches = 0

[[openshell.gateway.interceptors.bindings]]
rpc = "openshell.v1.OpenShell/CreateSandbox"
phases = ["post_commit"]
failure_policy = "fail_open"
# … one table per audit RPC (12 in total)

[openshell.gateway.gateway_jwt]            # REQUIRED: the interceptor refuses unauthenticated calls (ICP-005)
signing_key_path = "/etc/openshell/jwt/signing.pem"   # openshell 0600
public_key_path  = "/etc/openshell/jwt/public.pem"    # root 0644; fortd reads it directly (R37)
kid_path         = "/etc/openshell/jwt/kid"           # root 0644
gateway_id       = "fort"                             # iss = "openshell-gateway:fort" (R37)

[openshell.gateway.mtls_auth]
enabled = false                             # R2: no mTLS users
operator_enabled = true                     # fortd only
```

With `binding_policy = "exact"` the gateway refuses to start unless the configured RPC/phase sets equal our manifest (`plan.rs:473-555`, `docs/how-it-works/gateways/configuration.mdx:581-587`), and only methods in its allowlist may be bound (`plan.rs:290-300`).

### 2.5 Shell service (`fort-openshell::interceptor`)

```rust
pub struct InterceptorConfig { pub interceptor: fort_config::interceptor::InterceptorConfig } // §5
pub struct InterceptorDeps { pub guard: Arc<dyn ControlPlaneGuard>, pub clock: Arc<dyn Clock> }
pub enum InstanceRole { Validate, Audit }

/// Spawns both listeners; returns when both sockets are bound with final permissions.
/// Synchronous (inside the runtime), so a bind failure stops fortd's synchronous wiring (M09b).
pub fn spawn(
    cfg: InterceptorConfig,
    deps: InterceptorDeps,
    shutdown: CancellationToken,
    tracker: &TaskTracker,
) -> Result<InterceptorHandles, InterceptorStartError>;

#[derive(Debug, thiserror::Error)]
pub enum InterceptorStartError {
    #[error("bind {path}: {source}")] Bind { path: PathBuf, source: std::io::Error },
    #[error("socket group {0} not found")] Group(String),
    #[error("gateway user {0} not found")] GatewayUser(String),
    #[error("gateway JWT public key: {0}")] JwtKey(String),
    #[error("require_bundle_signature is not supported in v0")] SignatureNotSupported,  // ICP-010
}
```

---

## 3. Behaviour

### 3.1 Request pipeline (per socket)

```text
accept(UnixStream)
  peer = stream.peer_cred()                                   // tokio, SO_PEERCRED
  if peer.uid != uid(interceptor.gateway_user) -> close, metric peer_rejected, warn log   (ICP-005)
tonic request
  token = metadata "authorization: Bearer <jwt>"             // absent -> UNAUTHENTICATED
  claims = jwt::verify(token, role.audience)                 // §3.3; failure -> UNAUTHENTICATED
Describe            -> manifest(role) after PeerMetadata check
SnapshotProviderProfiles -> Validate role: catalog.snapshot() converted to openshell.v1.ProviderProfile[] with its revision (R20);
                            Audit role: UNIMPLEMENTED (its manifest advertises providerProfiles: false)
                            (until M10c builds the catalogue, both roles answer UNIMPLEMENTED)
Evaluate(e):
  check e.interceptor_name == role.instance_name, e.service == "openshell.v1.OpenShell",
        e.binding_id ∈ manifest(role), phase variant matches role
  Validate role:
     result = timeout(handler_budget,
                guard.check(translate::op(e.method, e.validate.proposed_operation),
                            translate::principal(e.principal))).await
     timeout / translate error / any internal error -> Deny(guard_timeout | malformed_operation | internal_error)  (ICP-006)
     Allow -> InterceptorResult{ allowed: true, log_annotations: {"fort.decision":"allow","fort.op_id":<id>} }
     Deny{r} -> InterceptorResult{ allowed: false, status_code: "PERMISSION_DENIED",
                                   reason: "fort: <r>",
                                   log_annotations: {"fort.decision":"deny","fort.reason":<r>} }
  Audit role:
     timeout(handler_budget, guard.committed(translate::committed(e.method, e.post_commit.committed_response),
                                             translate::principal(e.principal))).await
     ALWAYS returns InterceptorResult{ allowed: true }       // post_commit cannot deny (`crates/openshell-gateway-interceptors/src/runtime.rs:406-425`)
```

Any mismatch in the `check` step returns `allowed: false` on the validate socket and `allowed: true` + error log on the audit socket. The interceptor never returns patches.

### 3.2 Why two registrations and two sockets

Under `binding_policy = "exact"` (or `allowlist`) a configured RPC may appear only once per registration (`plan.rs:574-579` duplicate selector error; `plan.rs:514-519` multiple manifest bindings error), each binding has exactly one failure policy, and any binding that includes `post_commit` must resolve to `fail_open` (`plan.rs:686-692`). A single registration therefore cannot be fail-closed on `validate` and also observe `post_commit` for the same RPC. Two registrations (`fort` fail_closed/validate, `fort-audit` fail_open/post_commit) are allowed: execution plans key bindings by `(selector, phase)` and accept several interceptors per key (`plan.rs:314-317`). Separate sockets let each `Describe` return its own manifest without inspecting audiences.

### 3.3 Extension JWT verification (ICP-005)

Keys: the gateway's Ed25519 public key (SPKI PEM) is read once at start from `interceptor.gateway_jwt_public_key` (default `/etc/openshell/jwt/public.pem`, R37); no discovery over the network (the documented guidance is to pin keys from the operator, `docs/extensibility/overview.mdx:145`). Claims shape: `crates/openshell-extension-core/src/jwt.rs:36-46`.

```text
verify(token, expected_aud):
  header.alg == "EdDSA"                      (pinned; never read alg from the token to pick a verifier)
  header.typ == "openshell-ext+jwt"          (jwt.rs:21)
  header.kid == contents of interceptor.gateway_jwt_kid_path
  Ed25519 signature valid under the pinned key
  iss == "openshell-gateway:" + interceptor.gateway_id
  aud == expected_aud                        (exact string; per socket)
  caller_kind == "gateway" and sandbox_id absent
  iat <= now + leeway; exp > now - leeway; exp - iat <= jwt_max_lifetime (1 h)   (leeway 30 s)
  jti: not checked for replay (the gateway reuses tokens until rotation, overview.mdx:154)
cache: verified tokens in an LRU of 64 entries keyed by sha256(token), valid until exp
errors: UNAUTHENTICATED with message "fort: extension_jwt_invalid (<check>)", e.g. (exp), (aud), (kid); never the strings
        "extension bearer token has expired" / "… is unavailable", which are the gateway's own (design/06 §3.12.6)
```

The gateway attaches the bearer on `unix://` interceptor endpoints when `gateway_jwt` is configured (the slot logic only skips `allow_insecure_transport`, `plan.rs:193-205`). Confirmed in M0 (L-F1, `spike/evidence/L-F1/`): every `Describe`, `Evaluate` and `SnapshotProviderProfiles` call on both sockets carries it, header `typ = openshell-ext+jwt`, `alg = EdDSA`, `kid`; `aud` exactly `urn:openshell:extension:interceptor:fort` / `…:fort-audit`; `caller_kind = gateway`; signature valid. The `require_jwt = false` fallback is not needed.

### 3.4 Interceptable RPCs at v0.1.9 and our verdict (ICP-001, ICP-002)

Source of the list: `crates/openshell-gateway-interceptors/src/routes.rs` at v0.1.9 (`ce58cf8`): 29 unary methods of `openshell.v1.OpenShell` plus `openshell.v1.SandboxUpdates/UpdateSandbox`. OpenShell v0.1.8 made `StopSandbox`, `StartSandbox`, `SuspendSandbox` and `ResumeSandbox` interceptable (#5173), and v0.1.9 added the optional `SandboxUpdates` service. Fort binds every one but `StopSandbox` (row 26a; owner decision `1A` on #442, M26a). `fort-openshell::interceptor::routes::INTERCEPTABLE` holds the 29 bound names, `routes::service_of` gives each one's service, a unit test checks each against the vendored descriptor set (exists, unary, under its own service), and `render::tests::icp_007_binds_every_v019_interceptable_rpc` diffs the list against upstream's, copied by hand at each pin; the weekly conformance job diffs it against the upstream file of the OpenShell version under test.

"Operator + intent" means: caller is `Operator` with `certificate_sha256 ∈ pinned` **and** the request carries a `request_id` **and** `WriteIntents::consume(kind, request_id, workspace, target, fingerprint)` succeeds.

| # | RPC | Bound (registration: phase) | Validate verdict | Post-commit → ledger |
|---|---|---|---|---|
| 1 | `CreateSandbox` | fort: validate; audit: post_commit | Operator + intent (`target` = `name`, `fingerprint` = annotation `fort.io/intent-hash`) **and** `labels["fort.io/managed-by"] == "fortd"` **and** `spec.policy` present with exactly one middleware entry naming `fort-mcp`, `onError` ∈ {"", "fail_closed"}, no other middleware **and** `workloadTemplate == ""`, `serviceExposures` empty, `awaitMainProcessAttachment == false` (ICP-009) | `runtime_sandbox_committed` |
| 2 | `AttachSandboxProvider` | fort: validate | **always deny** — providers are fixed at create; changes recreate the sandbox | — |
| 3 | `DetachSandboxProvider` | fort: validate | **always deny** | — |
| 4 | `DeleteSandbox` | fort; audit | Operator + intent (`target` = `name`) | `runtime_sandbox_delete_committed` |
| 5 | `CreateSshSession` | fort | **always deny** | — |
| 6 | `ExposeService` | fort | **always deny** in v0 (ICP-002, R27); the A2A track adds an fortd-only exception (A2A-004, design/13) | — |
| 7 | `DeleteService` | fort | **always deny** (no service can exist) | — |
| 8 | `RevokeSshSession` | fort | **always deny** (no session can exist) | — |
| 9 | `CreateProvider` | fort; audit | Operator + intent (`target` = `provider.metadata.name`) | `runtime_provider_committed` |
| 10 | `ImportProviderProfiles` | fort; audit | Operator + intent (`target` = sorted `profiles[].profile.id` joined by `,`). Fort never issues it (catalogue served by `SnapshotProviderProfiles`, PRV-007), so no intent ever exists and every call is denied `no_write_intent` | `runtime_profiles_committed` |
| 11 | `UpdateProviderProfiles` | fort; audit | Operator + intent (`target` = `id`); never issued (PRV-007) → denied in practice | `runtime_profiles_committed` |
| 12 | `UpdateProvider` | fort; audit | Operator + intent (`target` = `provider.metadata.name`) | `runtime_provider_committed` |
| 13 | `ConfigureProviderRefresh` | fort; audit | Operator + intent (`target` = `provider`) | `runtime_provider_committed` |
| 14 | `RotateProviderCredential` | fort; audit | Operator + intent (`target` = `provider`) | `runtime_provider_committed` |
| 15 | `DeleteProviderRefresh` | fort; audit | Operator + intent (`target` = `provider`) | `runtime_provider_committed` |
| 16 | `DeleteProvider` | fort; audit | Operator + intent (`target` = `name`) | `runtime_provider_committed` |
| 17 | `DeleteProviderProfile` | fort; audit | Operator + intent (`target` = `id`); never issued (PRV-007) → denied in practice | `runtime_profiles_committed` |
| 18 | `UpdateConfig` | fort; audit | `global == true` → deny `global_policy_forbidden`; `settingKey == "proposal_approval_mode"` with value `auto` → deny `auto_approval_forbidden`; any other `settingKey` or `deleteSetting` → deny `settings_forbidden`; `mergeOperations` non-empty → deny `merge_operations_forbidden`; caller `Sandbox` → deny `sandbox_policy_sync_forbidden`; sandbox-scoped `policy` → Operator + intent (`target` = `sandbox`, `fingerprint` = annotation `fort.io/intent-hash`) and middleware shape as in row 1 | `runtime_policy_committed` |
| 19 | `SubmitPolicyAnalysis` | fort | allow **only** if caller is `Sandbox` and `proposedChunks` is empty (denial summaries/telemetry); otherwise deny `policy_proposals_forbidden` / `analysis_requires_sandbox` (ICP-002) | — |
| 20 | `ApproveDraftChunk` | fort | **always deny** (ICP-002) | — |
| 21 | `RejectDraftChunk` | fort | **always deny** | — |
| 22 | `ApproveAllDraftChunks` | fort | **always deny** | — |
| 23 | `EditDraftChunk` | fort | **always deny** | — |
| 24 | `UndoDraftChunk` | fort | **always deny** | — |
| 25 | `ClearDraftChunks` | fort | **always deny** | — |
| 26 | `StartSandbox` | fort | Operator + intent (`target` = `name`); `WriteKind::StartSandbox`, decided from the neutral `ControlPlaneOp::SandboxLifecycle` (v0.1.8 on) | — |
| 26a | `StopSandbox` | **not bound** | — (owner decision `1A` on #442: a bound Stop would fail closed while the gateway cannot reach the interceptor or its extension credential has expired, M0 L-A12, design/06 §4, so the stop switch would no longer reach the sandbox; a Stop reaching the guard anyway is `malformed_operation`) | — |
| 27 | `SuspendSandbox` | fort | **always deny** (ICP-002; Fort never suspends) | — |
| 28 | `ResumeSandbox` | fort | **always deny** (ICP-002) | — |
| 29 | `UpdateSandbox` (`openshell.v1.SandboxUpdates`) | fort | **always deny** (ICP-002; an image or command change is a recreate) | — |

Notes:

- ProtoJSON field names are lowerCamelCase and default values are omitted (the gateway serialises a `prost_reflect::DynamicMessage`, `crates/openshell-gateway-interceptors/src/proto_json.rs:83-96`); the translator reads the JSON name first and the proto name as fallback, and treats a missing field as its default. Fields marked `(openshell.options.v1.secret)` (e.g. `Provider.credentials`) are omitted by the gateway (`docs/extensibility/gateway-interceptors.mdx:122`) — we never see secrets.
- Row 18, sandbox caller: the code allows supervisors to call `UpdateConfig` as a sandbox principal to sync a policy they enriched with baseline filesystem paths (`crates/openshell-supervisor/src/lib.rs:2551-2562`; sandbox callers are limited to policy sync, `crates/openshell-server/src/grpc/policy.rs:2628-2650`). M0 L-F4 observed **no** sandbox-principal `UpdateConfig` at all (0 across ~30 sandboxes, with and without the baseline paths; the supervisor does not enrich the policy either), so the deny costs nothing; doc 06 RTM-012 still compiles the paths in because the workload needs them. Any sandbox-principal policy write is a widening attempt and is denied.
- Row 19: sandbox principals do call `SubmitPolicyAnalysis` (policy-advisor summaries after denials, L-F4); with `proposedChunks` empty they are allowed, with proposals denied. Rows 20 and 22 confirmed denied by validate (`ApproveDraftChunk`, `ApproveAllDraftChunks` → `PERMISSION_DENIED`, L-F7).
- The secret-field omission is confirmed: `CreateProvider`/`UpdateProvider` show `provider: {metadata, type}` only; a marker credential appears in no interceptor log, gateway journal or OTLP export; `current_state` is always absent (M0 L-F9, L-F3).
- Row 19 keeps the supervisor's mechanistic denial aggregation working while making the policy advisor inert: no proposals can be submitted, so rows 20–25 never have anything to act on. `proposal_approval_mode=auto` is additionally blocked (row 18) at both scopes.
- `ConfigureProviderRefresh`/`RotateProviderCredential`/… are allowed only through `fortd`'s runtime adapter (doc 08). Profile writes (`ImportProviderProfiles`/`UpdateProviderProfiles`/`DeleteProviderProfile`) are never issued: the catalogue is served by this interceptor (R20, PRV-007), and interceptor-vended profiles are read-only through the gateway API.

### 3.5 Recognising and pinning the operator principal

The gateway builds the principal map in `gateway_principal_fields` (`crates/openshell-server/src/multiplex.rs:704-760`):

| `principal["kind"]` | Other keys | Our `RuntimePrincipal` |
|---|---|---|
| `operator` | `subject`, `provider = "mtls"`, `certificate_sha256` | `Operator` |
| `sandbox` | `sandbox_id`, `source`, `trust_domain?` | `Sandbox` |
| `user` | `subject`, `display_name?`, `provider`, `roles?`, `scopes?` | `User` |
| `peer` | `replica_id`, `pod_uid` | `Peer` |
| `anonymous` / `unknown` / anything else | — | `Anonymous` / `Unknown` |

`certificate_sha256` is lowercase hex of SHA-256 over the verified leaf certificate DER (`multiplex.rs:1453-1466`; confirmed in M0 L-B2: the operator arrives as `{kind: operator, provider: mtls, subject: fortd, certificate_sha256: <sha256(leaf DER)>}`, sandbox callers as `{kind: sandbox, sandbox_id, source: bootstrap_jwt, trust_domain: openshell}`), and an operator principal exists only for a verified client certificate with `OU=operator` when `operator_enabled` (`multiplex.rs:276-289`). At start-up `fortd` computes the same value from `openshell.client_cert` (doc 06 §3.2 step 4) and pins it; `interceptor.extra_operator_fingerprints` (default empty) allows a rotation overlap. `kind = operator` with `provider != "mtls"` or an empty fingerprint is treated as `Unknown`. A `user` with `provider = "local_dev"` (gateway started with `allow_unauthenticated_users`) is never accepted.

### 3.6 Post-commit handling → ledger (ICP-003)

The gateway runs post-commit only after the handler returned gRPC status 0, and skips it for `request_id` replays (`openshell-replayed: true`, `multiplex.rs:463-472`; confirmed in M0 L-F3: replayed `CreateSandbox`, `UpdateConfig`, `CreateProvider`, `DeleteSandbox` re-run `validate` but produce no second post_commit; `committed_response` fixtures in `spike/fixtures/interceptor/`). Failures never alter the committed response (`multiplex.rs:474-509`).

**Persist on arrival** (M0 L-G3, `spike/evidence/L-G3/`): when the original caller disconnects after the commit, the gateway **cancels the in-flight post_commit call** (even inside the 500 ms timeout), and a replay of that `request_id` never re-delivers it. The audit handler therefore hands the event to a detached task (`tokio::spawn`, bounded queue) before any `.await`, and returns; translation, attribution lookups and `try_record` run in that task, so a cancelled RPC cannot lose an observation it already received. The reconciler never depends on post_commit: it reconciles state it did not see committed (doc 06 §3.11, RTM-006). Post-commit of `CreateSandbox` is also too late to bind the sandbox for the gate (the first request can arrive before it, doc 06 §3.11 "bind before create returns", L-C7).

```text
committed(op, caller):
  stream, attribution =
    SandboxCreated   -> "agent:" + labels["fort.io/agent"]                (else "system")
    SandboxDeleted   -> sandboxes.by_sandbox_id(id) within 50 ms -> agent stream  (else "system")
    PolicyCommitted  -> "agent:" + annotations["fort.io/agent-id"]         (else "system")
    Provider*/Profiles* -> "system"
  op_id = annotations["fort.io/op-id"] (create, policy) — for others none
    SandboxDeleted carries no annotations: the guard remembers each DeleteSandbox it allowed,
    (workspace, name) -> request_id, for intent_ttl + 60 s (90 s by default); by_sandbox_id gives
    the workspace and name, the memo gives op_id. A sandbox the map has no row for (an orphan, SPA-619)
    is found by the memo's second index: the intent the adapter registered for the delete named the
    sandbox id (`WriteIntent.sandbox_id`), the guard keeps it with the allowed delete, and the commit's
    own sandbox_id selects the entry, giving workspace, name and op_id; an unknown, empty or different id
    finds nothing and the commit is reported (ICP-008). "" sandbox_id (already absent) is recorded, not attributed.
    PolicyCommitted's sandbox_id comes from the UpdateConfig the guard allowed with that op_id
    (by_name), never from the agent's current sandbox. The memo is lost on restart, so a delete
    committed across a fortd restart is reported unattributed; the reconciler's entries remain.
  entry = { kind, method, caller_kind, caller_fingerprint, sandbox_id/name/workspace or provider/type,
            policy_version, policy_hash, settings_revision, mutation_id, op_id, labels (ours only) }
  ledger.try_record(entry)            // never awaits; LedgerUnavailable -> lost_observations += 1
  if sandbox op and (op_id missing or ops.get(op_id) is None within 50 ms
                   or its kind/target is not this commit's
                   or its state is failed/abandoned     // a Fort write that did not happen vouches for nothing
                   or the commit's sandbox is unknown): // e.g. a policy commit the guard did not allow
       ledger.try_record(system "runtime_unattributed_commit" {method, sandbox_id}); error log   (ICP-008)
every 10 s, if lost_observations > 0: enqueue system "interceptor_observation_lost" {count, since}; reset
```

Ledger kinds (payloads defined in the design/04 §2.3 catalogue, R59): `runtime_sandbox_committed`, `runtime_sandbox_delete_committed`, `runtime_policy_committed`, `runtime_provider_committed`, `runtime_profiles_committed`, `runtime_unattributed_commit`, `interceptor_observation_lost`. These complement — not replace — the reconciler's own `deployed`/`policy_updated` entries (doc 06 §3.17), which are written even when post-commit is skipped or lost.

### 3.7 Non-interceptable RPCs and compensating controls

Not interceptable at v0.1.9 (anything outside upstream `routes.rs`): `ExecSandbox`, `ExecSandboxInteractive`, `ForwardTcp`, `BeginRootfsTarStaging`, `Create/DeleteSandboxTemplate`, `CreateWorkspace`, `DeleteWorkspace`, `AddWorkspaceMember`, `RemoveWorkspaceMember`, `GetProviderCredentials` (operator-only credential export, `proto/openshell.proto:301-306`), every read, and supervisor callbacks.

| Risk | Compensating control |
|---|---|
| Someone starts a stopped agent (`StartSandbox`) | Closed from v0.1.8: `StartSandbox` is bound, and allowed only with fortd's intent (row 26, C3). The earlier controls stay: C1–C2, the gate keeps denying governed tools for a stopped agent (ENF-003), and the reconciler re-stops a running stopped agent within one resync (RTM-009). |
| Someone stops an agent (`StopSandbox`, unbound by decision, row 26a) | C1–C2. A stop only takes an agent down, never widens what it can do; the reconciler starts a running agent whose sandbox was stopped out of band again (design/06 §3.5 row 21) and records it. |
| `Exec*`/`ForwardTcp` into a sandbox | C1–C2; `fortd` never calls them. Residual: an operator-cert holder (only root, §3.8). |
| Workload templates / rootfs staging used to shape a sandbox | `CreateSandbox` with `workloadTemplate` is denied (row 1). |
| Workspace deleted or membership changed | No OIDC on the gateway → no bearer users → membership has no effect; a deleted workspace kills its sandboxes → reconciler `sandbox_lost`/`project` re-ensure and ledger entries. |
| `GetProviderCredentials` exfiltrates provider secrets | Requires the operator certificate (C1–C2). |
| Gateway reconfigured to drop our interceptors/middleware | `Runtime::info()` after any reconnect checks the negotiated extensions; ungoverned → all agents stopped, no creates, ledger `runtime_not_governed` (RTM-007). |
| Out-of-band policy change through a bypass | Drift detection (RTM-010). |

Controls:

- **C1 — `fortd` is the sole gateway principal.** Gateway config has no `[openshell.gateway.oidc]`, `allow_unauthenticated_users = false`, `mtls_auth.enabled = false`, `operator_enabled = true`, bound to `127.0.0.1:17670`. The client CA trusted by the gateway is a dedicated "gateway client CA" whose private key `fort up` destroys after issuing `fortd`'s single `OU=operator` certificate (**[decision] D3**; rotation = new CA + gateway restart, doc 11). Anyone who can issue under the client CA can mint operators (`docs/how-it-works/gateways/authentication.mdx:87-89`), so no issuer key is left on the VM.
- **C2 — Humans get no gateway credentials on the VM.** No `openshell` CLI gateway config or certificates in any home directory; the operator key is `0600 fort` (SEC-001); `fort doctor` (doc 11) checks for stray `~/.config/openshell/gateways/*/mtls` material and warns.
- **C3 — Interceptor pin + single-use intents** (ICP-001, ICP-004): a copied operator certificate alone cannot pass `validate`, because intents exist only in `fortd`'s memory.
- **C4 — Detection and evidence:** reconciler drift and stop-violation checks; `runtime_unattributed_commit`; `daemon_start` with downtime.

### 3.8 What a user with root on the VM can still do

Root is outside the v0 threat model; Fort detects and records but does not prevent. Root can:

1. Read every key under `/var/lib/fort/keys` (operator certificate, ledger signing key, attestation key) and OpenShell's credential store and KEK → impersonate `fortd` to the gateway, call `GetProviderCredentials`, forge relay attestations, re-sign ledger checkpoints.
2. Edit `gateway.toml` to remove our interceptors and middleware and restart the gateway → detected by `fortd` on reconnect (RTM-007) unless `fortd` is also tampered with.
3. Stop or replace `fortd`, edit `state.db`/`ledger.db` → ledger history rewritten and re-signed; only checkpoints exported off the VM beforehand (doc 04 `fort ledger export`) still prove the earlier history.
4. `docker exec` into any sandbox or tool container; read tool credentials.
5. Disable `OPENSHELL_TELEMETRY_ENABLED=false`.

Documented in doc 12 (threat model) and the install guide: restrict root, ship ledger checkpoints off the VM, use the cloud provider's instance audit logs.

### 3.9 Bundle-signature seam (v1, not built in v0)

- Annotation keys reserved: `fort.io/bundle-signature` (compact JWS, `alg: EdDSA`, `typ: fort-bundle+jwt`, claims `{bundle_hash, policy_digest, agent_id, generation, iat}`) and `fort.io/bundle-signature-kid`.
- `policy_digest` = `sha256:v1:<hex>` of the canonical ProtoJSON of `spec.policy` (keys sorted recursively, repeated order kept) computed with the vendored descriptor set — the pattern of `examples/governance-interceptor` (signature in annotations verified on `validate`), using our own digest contract and code.
- v1 `validate` on rows 1 and 18 verifies the signature against keys configured off-VM; the signing happens in CI/CLI with a key `fortd` never holds, so a compromised `fortd` cannot deploy an unsigned policy.
- v0: `interceptor.require_bundle_signature = true` → start-up error `SignatureNotSupported` (ICP-010); the annotations are not written.

### 3.10 Unix socket permissions

- Directory `/run/fort`: systemd `RuntimeDirectory=fort`, mode `0751`, owner `fort:fort`; sub-directory `/run/fort/icp`: mode `0750`, owner `fort:fort-icp` (design/11 §3.3, R39). `fortd` creates it (closed at `0700`, then the group, then `0750`; its parent is systemd's and is never created) and refuses to start, exit 78, when an existing socket directory is not owned by the user running `fortd`, not in `socket_group`, not exactly `0750`, or not a real directory; every socket's directory is checked before any is created or bound.
- `icp/validate.sock`, `icp/audit.sock`: created by `fortd`, then `chmod 0660`, `chown fort:fort-icp` **before** the accept loop starts (a stale socket file is removed first; if the path exists and is not a socket → start-up error). Group `fort-icp` contains exactly `fort` and `openshell` (**[decision] D4**: a dedicated group instead of adding `fort` to `openshell`, so `fortd` gains no access to OpenShell's files). Between `bind` and `chmod`, the default umask gives mode `0755`, which grants no connect (write) permission to others.
- Every accepted connection is checked with `SO_PEERCRED` (`tokio::net::UnixStream::peer_cred`, no `unsafe`): uid must equal the uid of `interceptor.gateway_user` (`openshell`); others are closed before any gRPC frame is read.
- Gateway JWT public key and kid: `/etc/openshell/jwt/public.pem` and `/etc/openshell/jwt/kid`, `0644 root:root` (public material; written by `fort up`, design/11 §3.5, R37).

### 3.11 Timeouts and fail-closed behaviour

| Where | Value | On expiry |
|---|---|---|
| Gateway → interceptor (`timeout` in gateway.toml) | 500 ms (`plan.rs:31`) | validate: gateway fails closed → caller gets `PERMISSION_DENIED` "failed closed" (`crates/openshell-gateway-interceptors/src/runtime.rs:373-405`); post_commit: logged, response unchanged |
| Guard budget inside `Evaluate` (`handler_budget`) | 100 ms | validate: `Deny(guard_timeout)`; audit: allow + count |
| Write intent TTL (`intent_ttl`) | 30 s | intent swept; a late `validate` → `Deny(no_write_intent)`; adapter re-registers on retry |
| JWT leeway | 30 s | outside → `UNAUTHENTICATED` → gateway failure policy (closed for validate) |
| Store lookups in `committed` | 50 ms | fall back to `system` stream / skip attribution check (counted) |

Fail-closed rules (ICP-006): any decode error, unknown method, unknown phase, missing `request_id` on an "operator + intent" RPC, guard panic (caught by `catch_unwind` on the task boundary — `panic = "abort"` is not used in `fortd`), or timeout in the validate role produces `allowed = false`. The interceptor never returns `allowed = true` from an error path on the validate socket.

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| `fortd` not running when the gateway starts | Gateway `Describe` fails → gateway exits with status 1 and one log line ("gateway interceptor initialization failed: … Describe failed for 'fort'" / "could not connect to extension service") (`plan.rs:218-234`; M0 L-A6); systemd keeps restarting it until `fortd` is READY (`After=fortd`). `config preflight` does not check reachability. |
| `fortd` stops while the gateway runs | `validate` calls fail → fail_closed → every interceptable write denied with `PERMISSION_DENIED` "gateway interceptor 'fort' failed closed: … Connection refused"; reads unaffected (M0 L-F7); post-commit fail_open → gateway logs only. Governed tool calls already fail closed (doc 02). |
| `fortd` restarts | The gateway's lazily-connected channel reconnects on the next call, no gateway restart (M0 L-F5: next `CreateSandbox` succeeded, gateway `NRestarts=0`); our in-flight intents are lost → the reconciler resumes ops and re-registers intents (doc 06 RTM-006). |
| Gateway JWT key rotated without restarting `fortd` | All calls `UNAUTHENTICATED` → our own writes denied → doc 06 `runtime_write_denied` alarm; `fort doctor` checks `public.pem` against `signing.pem`; `fort up --rotate openshell-pki` restarts both (design/11). |
| `SnapshotProviderProfiles` fails or times out | The gateway cannot read its catalogue; provider and sandbox operations that need profiles fail closed (design/08 §4). The same happens when the snapshot is **empty** (`CreateSandbox` → `FAILED_PRECONDITION` "returned no profiles") or contains **one invalid profile id** (the whole source becomes invalid) — so the snapshot always holds ≥ 1 profile and ids are validated before serving (design/08 §2.5, §2.6; M0 L-F10, L-I3). With no refresh interval the gateway calls `SnapshotProviderProfiles` on every catalogue read (~4/min per running sandbox, bursts on create; p50 0.7–0.9 ms). |
| Gateway `gateway_jwt` not configured | No bearer → `UNAUTHENTICATED` on `Describe` → gateway refuses to start (fail closed). |
| Peer uid mismatch | Connection closed; if it is the real gateway (misconfigured user), the gateway fails to start. |
| Clock skew > 30 s between processes | JWT rejected → writes denied; both processes share one host clock in v0. |
| Ledger backpressure during post-commit | Observation dropped and counted; `interceptor_observation_lost` written when possible; reconciler entries still exist. |
| Request body too large for gateway interception (> 1 MiB + 5) | Gateway rejects before calling us (`multiplex.rs:217-218,609-624`); our compiled policies are ≤ 256 KiB (doc 06). |
| OpenShell upgrade adds an interceptable RPC | Not bound by our exact manifest → not intercepted. Mitigation: pinned OpenShell version; weekly conformance diffs `routes.rs`; the version bump PR must add the binding (ICP-007). |
| Operator certificate rotated without updating the pin | Our own writes denied (`operator_not_pinned`) → alarm; rotation procedure adds the new fingerprint to `extra_operator_fingerprints` first (doc 11). |
| Intent registry full | Bounded at 4,096 entries; registration beyond → adapter returns `Unavailable` (write not attempted). |
| Denial flood (misbehaving caller) | Ledger recording rate-limited to 10/s per `(method, caller kind)`; the rest summarised every 10 s (ICP-008); metrics count all. |

---

## 5. Configuration (`[interceptor]` in `/etc/fort/fortd.toml`)

```toml
[interceptor]
socket = "${run_dir}/icp/validate.sock"
audit_socket = "${run_dir}/icp/audit.sock"
socket_group = "fort-icp"                      # must exist (doc 11 creates it)
socket_mode = "0660"                           # 0600|0660 only
gateway_user = "openshell"                     # SO_PEERCRED uid check
instance_name = "fort"                         # must equal gateway.toml registration name
audit_instance_name = "fort-audit"
audience = ""                                  # "" -> urn:openshell:extension:interceptor:<instance_name>
audit_audience = ""                            # "" -> urn:openshell:extension:interceptor:<audit_instance_name>
require_jwt = true                             # M0 L-F1: the bearer arrives on unix sockets, so the false fallback is not needed (§3.3)
gateway_id = "fort"                            # iss = "openshell-gateway:<gateway_id>" (R37; design/11 renders gateway_id = "fort")
gateway_jwt_public_key = "/etc/openshell/jwt/public.pem"
gateway_jwt_kid_path = "/etc/openshell/jwt/kid"  # header kid must match its contents
jwt_leeway = "30s"                             # 0s..=120s
jwt_max_lifetime = "1h"                        # <= 1h (MAX_EXTENSION_TOKEN_TTL, jwt.rs:12)
handler_budget = "100ms"                       # 10ms..=400ms (must stay below the gateway's 500ms)
intent_ttl = "30s"                             # 5s..=120s
intent_capacity = 4096
middleware_name = "fort-mcp"                   # must equal openshell.middleware_name (doc 06)
extra_operator_fingerprints = []               # lowercase 64-hex strings
denial_ledger_rate_per_second = 10
denial_summary_interval = "10s"
committed_lookup_budget = "50ms"
require_bundle_signature = false               # v1 seam; true -> start-up error in v0 (ICP-010)
```

Validation at start-up: `instance_name != audit_instance_name`; sockets differ; group and user resolve; public key parses as Ed25519 SPKI; `handler_budget` < 500 ms; fingerprints are 64 lowercase hex.

---

## 6. Storage

Authoritative schema: design/15. None owned. The guard reads `sandboxes` and `runtime_ops` (doc 06) through `SandboxMapRepo`/`RuntimeOpRepo` in `committed()` only, and writes through the core `DecisionSink` (doc 04 §2.7). Write intents are in memory only (lost on restart by design: a restarted `fortd` re-registers).

Module layout (≤ 400 counted lines per file, ARC-008):

```
crates/fort-core/src/control_plane.rs               trait + neutral types              (~250)
crates/fort-warden-gate/src/control_plane/
  mod.rs        ControlPlaneGuardImpl, construction, pin set                          (~200)
  rules.rs      check(): decision table §3.4                                          (~300)
  commit.rs     committed(): stream resolution, attribution, entries                   (~250)
  denials.rs    rate-limited denial recording + summaries                             (~150)
crates/fort-openshell/src/interceptor/
  mod.rs        spawn(), handles                                                       (~150)
  listener.rs   UDS bind, permissions, peer-cred filtered incoming                     (~200)
  auth.rs       JWT verification, key loading, LRU                                     (~250)
  manifest.rs   both manifests, PeerMetadata negotiation                               (~200)
  profiles.rs   SnapshotProviderProfiles: CatalogSnapshot -> openshell.v1.ProviderProfile (~150)
  routes.rs     INTERCEPTABLE (25), AUDITED (12), ForbiddenMethod mapping              (~120)
  service.rs    tonic GatewayInterceptor impl, role checks, budget, result building   (~300)
  audit.rs      post-commit queue (1,024 events) and its worker                        (~140)
  json.rs       prost_types::Struct -> serde_json, camel/snake field access            (~150)
  testing.rs    neutral client behind fort-testkit's MockGateway (`testing` feature)    (~230)
  translate/{principal.rs, sandbox.rs, config.rs, provider.rs, analysis.rs, committed.rs}  (≤ 250 each)
```

---

## 7. Test vectors and acceptance tests

### 7.1 Test infrastructure

`fort-testkit::MockGateway` — drives our interceptor exactly like the gateway: takes a typed OpenShell request (vendored prost types), encodes it, converts to ProtoJSON with `prost-reflect` over the vendored descriptor set **omitting `(openshell.options.v1.secret)` fields** and default values, builds `InterceptorEvaluation{interceptor_name, binding_id, service, method, principal, phase}`, mints an extension JWT with a test Ed25519 key, and calls over a Unix socket in a temp dir (peer uid = test uid, configured as `gateway_user`). Helpers: `principal::operator(fp)`, `principal::sandbox(id)`, `principal::user(sub, provider)`, `jwt::with(|claims| …)`. `FakeLedger` records entries. `WriteIntents` is the real implementation with an injected clock.

### 7.2 Vectors (validate socket unless noted)

| # | Input | Expected | Contract |
|---|---|---|---|
| I1 | `CreateSandbox` from pinned operator, intent registered, well-formed | `allowed=true`; intent consumed | ICP-001, ICP-004 |
| I2 | I1 replayed with the same `request_id` (intent already consumed) | `allowed=false`, `no_write_intent` | ICP-004 |
| I3 | I1 from operator with a different fingerprint | deny `operator_not_pinned` | ICP-001 |
| I4 | I1 from `user` (`oidc`, roles admin) | deny `caller_not_fortd` | ICP-001 |
| I5 | I1 from `user` provider `local_dev` | deny `caller_not_fortd` | ICP-001 |
| I6 | I1 without `requestId` | deny `request_id_required` | ICP-004 |
| I7 | I1 with intent fingerprint ≠ annotation `fort.io/intent-hash` | deny `no_write_intent` | ICP-004 |
| I8 | I1 with `workloadTemplate: "t"` | deny `workload_template_forbidden` | ICP-009 |
| I9 | I1 with one `serviceExposures` entry | deny `service_exposure_forbidden` | ICP-002, ICP-009 |
| I10 | I1 with second middleware entry (`other`) or fort entry `onError: fail_open` | deny `middleware_binding_invalid` | ICP-009 |
| I11 | I1 with no `spec.policy` | deny `policy_missing` | ICP-009 |
| I12 | `UpdateConfig{global:true, policy}` from pinned operator with intent | deny `global_policy_forbidden` | ICP-002 |
| I13 | `UpdateConfig{settingKey:"proposal_approval_mode", settingValue:{stringValue:"auto"}}` sandbox scope, operator | deny `auto_approval_forbidden` | ICP-002 |
| I14 | `UpdateConfig{global:true, settingKey:"proposal_approval_mode"…auto}` | deny `global_policy_forbidden` | ICP-002 |
| I15 | `UpdateConfig{mergeOperations:[addRule]}` operator | deny `merge_operations_forbidden` | — |
| I16 | `UpdateConfig{sandbox, policy}` from `sandbox` principal | deny `sandbox_policy_sync_forbidden` | ICP-002 |
| I17 | `UpdateConfig{sandbox, policy, annotations{intent-hash}}` operator + intent | allow | ICP-001 |
| I18 | `SubmitPolicyAnalysis{summaries:[…]}` from sandbox | allow | ICP-002 |
| I19 | `SubmitPolicyAnalysis{proposedChunks:[…]}` from sandbox | deny `policy_proposals_forbidden` | ICP-002 |
| I20 | `SubmitPolicyAnalysis{}` from operator | deny `analysis_requires_sandbox` | ICP-002 |
| I21 | each of `ApproveDraftChunk`…`ClearDraftChunks` from pinned operator with any intent | deny `forbidden_<method>` | ICP-002 |
| I22 | `ExposeService`, `CreateSshSession`, `Attach/DetachSandboxProvider` from pinned operator | deny | ICP-002 |
| I23 | `CreateProvider` operator + intent; credentials map absent from JSON | allow; no secret in any log | ICP-001, SEC-002 |
| I24 | Guard sleeps 200 ms (fault injection) | deny `guard_timeout` within 110 ms | ICP-006 |
| I25 | Evaluate with `binding_id` not in manifest / wrong `interceptor_name` / `post_commit` on validate socket | deny | ICP-006 |
| I26 | Missing bearer / `alg: none` / wrong `typ` / wrong `aud` (audit audience on validate socket) / `caller_kind: supervisor` / expired by 31 s | `UNAUTHENTICATED` | ICP-005 |
| I27 | Connection from a uid other than `gateway_user` | connection closed before any frame | ICP-005 |
| I28 | `Describe` with protocol major 2 or without the contract capability | `FAILED_PRECONDITION` | — |
| I29 | Manifest snapshot vs vendored `INTERCEPTABLE` list | validate manifest = 25 bindings, audit = 12, ids stable | ICP-007 |
| I30 | Audit socket: `post_commit` for `CreateSandbox` response with our labels/annotations | `allowed=true`; ledger `agent:<id>` `runtime_sandbox_committed` | ICP-003 |
| I31 | Audit socket: `UpdateConfigResponse{version:3, policyHash, annotations{agent-id, op-id}}` | ledger `runtime_policy_committed` on the agent stream | ICP-003 |
| I32 | Audit socket: ledger `try_record` returns `LedgerUnavailable::QueueFull` | `allowed=true` (never blocks/denies); later `interceptor_observation_lost{count:1}` | ICP-003 |
| I33 | Audit socket: commit with op-id unknown to `runtime_ops` | `runtime_unattributed_commit` on `system` | ICP-008 |
| I34 | 1,000 denied evaluations in 1 s | ≤ 10 individual + 1 summary ledger entries; metric = 1,000 | ICP-008 |
| I35 | Config `require_bundle_signature = true` | start-up error `SignatureNotSupported` | ICP-010 |

### 7.3 Acceptance (e2e, Ubuntu 24.04 + OpenShell v0.1.9)

- `e2e_icp_gateway_starts_with_exact_bindings` — gateway starts with both registrations; `GetGatewayInfo` lists `fort` and `fort-audit` with `protocolMajor` 1 (it reports no minor version and no bindings — the binding count is checked from the gateway log line "gateway interceptors initialized bindings=41", 29 validate and 12 post_commit at OpenShell v0.1.9 (37 at v0.1.5); M0 L-F2, baseline B-3, M26a) (ICP-007).
- `e2e_icp_foreign_operator_denied` — a second `OU=operator` cert issued by a test-only CA trusted by a test gateway: `CreateSandbox` denied `operator_not_pinned` (ICP-001).
- `e2e_icp_copied_operator_cert_denied` — the real operator cert used by a test client without intents: denied `no_write_intent` (ICP-004).
- `e2e_icp_advisor_inert` — an agent submits proposals via `policy.local`: rejected; no draft chunk exists (ICP-002).
- `e2e_icp_fortd_down_writes_fail_closed` — stop `fortd`; a direct `UpdateConfig` with the operator cert is refused (ICP-006).
- `e2e_icp_post_commit_ledger` — `fort apply` of the SRE example produces `runtime_sandbox_committed` and `runtime_policy_committed` entries (ICP-003).
- `e2e_icp_no_supervisor_sync` — no sandbox-principal `UpdateConfig` appears in gateway logs during agent start (RTM-012).

---

## 8. Contracts

Implemented: ICP-001, ICP-002, ICP-003, plus SEC-002 (no secrets logged), ARC-001 (all OpenShell types stay in `fort-openshell`).

Proposed:

- **ICP-004** — An allowed operator write must match an unexpired, unconsumed write intent registered by `fortd`'s runtime adapter with the same kind, `request_id`, workspace, target and fingerprint; each intent allows exactly one `validate`. *Test:* MockGateway I1, I2, I6, I7.
- **ICP-005** — Every interceptor call must come from a Unix-socket peer with the gateway's uid and carry an extension JWT that verifies under the pinned Ed25519 key with `typ = openshell-ext+jwt`, `iss = openshell-gateway:<gateway_id>`, the exact per-socket audience, `caller_kind = gateway`, and a valid lifetime ≤ 1 h; otherwise the call is rejected. *Test:* I26, I27.
- **ICP-006** — In the validate role, every error, timeout, malformed or unexpected input yields `allowed = false`; no error path returns allow. *Test:* I24, I25 + fault injection.
- **ICP-007** — The `fort` registration binds `validate` (fail_closed) on every interceptable RPC of the pinned OpenShell version and `fort-audit` binds `post_commit` (fail_open) on the 12 audited RPCs, both with `binding_policy = "exact"`. *Test:* I29 + conformance diff of `routes.rs`.
- **ICP-008** — Validate denials are recorded in the `system` ledger stream (individually up to 10/s per method and caller kind, then summarised every 10 s), and any committed sandbox write without a matching Fort op is recorded as `runtime_unattributed_commit`. *Test:* I33, I34.
- **ICP-009** — `CreateSandbox` and sandbox-scoped `UpdateConfig` are allowed only if the policy contains exactly one `network_middlewares` entry naming `fort-mcp` with `on_error` fail_closed and no other middleware, and `CreateSandbox` uses no workload template, no service exposures and no main-process attachment. *Test:* I8–I11.
- **ICP-010** — v0 refuses to start with `require_bundle_signature = true`. *Test:* I35.

Applied rewordings (CONTRACTS.md): **ICP-001** now exempts `SubmitPolicyAnalysis` without proposals from a sandbox principal; **ICP-002** now also covers any `UpdateConfig` setting mutation or merge operation, `AttachSandboxProvider`/`DetachSandboxProvider`, sandbox-principal policy writes, and states that `ExposeService` is always denied in v0 with the A2A exception A2A-004 added by the A2A track (R27). **ICP-003** names the `fort-audit` registration. Related: PRV-007 (catalogue served by `SnapshotProviderProfiles`).

---

## 9. Open items

### [decision]

- **D1** Guard logic in `fort-warden-gate::control_plane`; shell in `fort-openshell`. Recommended.
- **D2** Two registrations on two sockets (`fort` validate/fail_closed; `fort-audit` post_commit/fail_open). Recommended — the only way to get both fail-closed validation and post-commit evidence under strict binding policies.
- **D3** Dedicated gateway client CA whose key is destroyed after issuing the one operator certificate; `mtls_auth.enabled = false`. Recommended.
- **D4** Dedicated `fort-icp` group for the sockets and the JWT public key. Recommended.
- **D5** Write-intent binding (ICP-004) on top of certificate pinning. Recommended (cheap; stops a copied certificate).
- **D6** Deny all `UpdateConfig` settings and merge operations, and `Attach/DetachSandboxProvider`, in v0. Recommended (Fort never needs them; providers change by recreation).
- **D7** Allow `SubmitPolicyAnalysis` without proposals from sandbox principals. Recommended (keeps supervisor telemetry; advisor inert).
- **D8** No `modify_operation` in v0. Recommended.

### [live] — resolved in M0 (`docs/spike/M0-report.md`; evidence under `spike/evidence/<L-id>/`)

- **L1** Bearer extension JWT is attached on `unix://` interceptor endpoints; header `typ`/`kid` as documented — confirmed (L-F1).
- **L2** Two registrations may bind the same RPC in different phases; `GetGatewayInfo` lists both — confirmed (37 bindings accepted); `GetGatewayInfo` shows `protocolMajor` only, no minor or bindings (L-F2, baseline B-3).
- **L3** `principal["certificate_sha256"]` for the operator equals our computed fingerprint — confirmed (L-B2).
- **L4** Post-commit is skipped on `request_id` replays; `committed_response` shapes captured for 9 of the 12 audited RPCs (`RotateProviderCredential`, `ConfigureProviderRefresh`, `DeleteProviderProfile` not captured: they failed before commit in the spike; owner 2026-10-30: the first two are captured in M09b, `DeleteProviderProfile` is not applicable because Fort always denies it; M09b captured both, each answering `{status: ProviderCredentialRefreshStatus}`, `spike/evidence/L-F3/m09b/`) — confirmed (L-F3). **New:** post_commit is cancelled when the caller disconnects — persist on arrival (§3.6, L-G3).
- **L5** Supervisor start-up sync — **differs**: it does not occur at all at v0.1.5 (Docker driver), with or without baseline paths; the fallback is not needed; row 18's deny stands (L-F4).
- **L6** Gateway reconnects to the Unix socket after `fortd` restarts without a gateway restart — confirmed (L-F5).
- **L7** Gateway refuses to start when `Describe` returns `UNAUTHENTICATED`/`FAILED_PRECONDITION` — confirmed: exit status 1, one clear log line each (L-A6).
- **L8** `SO_PEERCRED` uid seen by `fortd` is the `openshell` service user — confirmed (uid of `openshell`, gid its primary group; L-F6).

---

## 10. Issues for the lead

All resolved in the consolidation round (design/RESOLUTIONS.md):

1. Two interceptor registrations on `/run/fort/icp/validate.sock` and `/run/fort/icp/audit.sock` — resolved: R1 (architecture §A, ARC-007 and design/11 updated).
2. `SubmitPolicyAnalysis` vs ICP-001 — resolved: ICP-001 amended (sandbox principal without proposals allowed).
3. Supervisor policy sync — resolved: RTM-012 / R13 (baseline paths always compiled in).
4. Gateway mTLS user authentication — resolved: R2 (mTLS user auth disabled, `operator_enabled = true`, dedicated client CA whose key is destroyed; SEC-008).
5. Provider profiles through fortd — resolved: R20 (the `fort` registration serves the catalogue via `SnapshotProviderProfiles`; `fort up` imports nothing; PRV-007).
6. Gateway JWT material — resolved: R25/R37 (`/etc/openshell/jwt/{signing.pem,public.pem,kid}`, `gateway_id = "fort"`).
7. Root on the VM — resolved: stated in design/12 §3.5.
8. `network_middlewares` is a map — resolved: R32 (extension-points note corrected).
9. Upstream drift of interceptable RPCs — resolved: ICP-007 (weekly conformance diff of `routes.rs`).
