# 06 — Control-plane API, daemon composition, reconciler, Runtime adapter

Status: draft for build, 2026-10-22. Crates: `fort-api`, `fort-reconciler`, the client side of `fort-openshell` (the `Runtime` implementation and the RuntimeIntent → `SandboxPolicy` mapping), the store repositories this doc owns in `fort-store`, `bins/fortd`, `bins/fort` (+ proposed `fort-cli`). Contract prefixes: **API**, **RTM**.

Read first: [`../architecture.md`](../architecture.md) (§C interfaces, §D API table, §E data model, §F flows), [`../CONTRACTS.md`](../CONTRACTS.md), [`../engineering-standards.md`](../engineering-standards.md), [`../openshell-extension-points.md`](../openshell-extension-points.md). OpenShell paths below are relative to the OpenShell repo at tag v0.1.5 (`bdb956f`).

Markers: **[live]** = must be confirmed in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

**M25 adopted extension (R119; design/18).** M25a adds only identity/challenge
wire vocabulary and fail-closed compatibility. M25b supplies an authn-verified
local-console entry into the same AuthzLayer, M25c the bound browser challenge,
and M25d uid-0 provisioning/reset handlers. None is a new decision-completion RPC.
TCP API and admin socket never authenticate cookies/local-password headers or
client-injected caller extensions; guessed principal/epoch fields confer no
local authority. No local login or provisioning endpoint is usable in M25a.

## 1. Purpose and scope

### 1.1 What this component does in v0

1. **Fort API** — the gRPC contract `proto/fort/v1` served by `fortd` on `:7443` (TLS) and on `/run/fort/admin.sock` (break-glass, AUTH-004). Every RPC declares a permission and a scope rule; one tower layer authenticates the caller (delegating to `fort-authn`, doc 05), resolves the target scope from the decoded request, and authorises (delegating to `fort-authz`, doc 05) before any handler runs.
2. **Daemon composition** — `fortd` start-up and shutdown ordering (architecture F7 + OPS-004), task layout on one tokio runtime, the `fortd.toml` configuration file, health/readiness, metrics.
3. **Reconciler** — converges the desired state (the active bundle + stop switch + operator restart requests) with the actual state (OpenShell sandboxes, workspaces; tool-server containers through `fort-toolhost`, doc 10). Owns the per-agent state machine, generations, restart policy and backoff, adoption after state loss, idempotency, drift detection and the ledger entries for every transition.
4. **Runtime adapter (client side)** — the `Runtime` trait implementation over the OpenShell gateway API (`OpenShellRuntime`): exact RPCs, operator mTLS channel, retries, timeouts, labels/annotations, policy version/hash capture, and the field-level mapping RuntimeIntent → `openshell.sandbox.v1.SandboxPolicy` + `openshell.v1.SandboxSpec`.
5. **CLI** — the `fort` command tree mapped onto the API.

### 1.2 What it explicitly does not do

- It does not compile YAML → IR → RuntimeIntent (doc 01), decide tool calls (doc 02), run approvals/step-up (doc 03), write or verify ledger entries (doc 04; we only call its append API), validate tokens or evaluate Cedar (doc 05), map provider profiles (doc 08), run tool containers (doc 10), render `gateway.toml` / install (doc 11). Where this doc depends on those, it names the consumed interface (§2.10) and the owning doc wins on its details.
- No Kubernetes backend, no second runtime, no GitOps controller. The operator console (design/17) wraps this doc's router on its own listener; it adds no RPC.

### 1.3 Seams it must leave room for

| Later feature | Seam in this doc |
|---|---|
| Agent-to-agent (right after v0) | `agents.parent_id` column reserved (always NULL); relay endpoints are a list in RuntimeIntent; `AgentService` has no A2A RPCs yet. |
| Kubernetes / `attach` (v0.x) | `Runtime` trait is runtime-neutral and lives in `fort-core` (D2); `WorkspaceRef`/`SandboxRef` are opaque strings. |
| Postgres (v0.x) | Repository traits only; no SQL outside `fort-store` (ARC-009). |
| Signed bundles (v1) | Annotation keys `fort.io/bundle-signature`, `fort.io/bundle-signature-kid` reserved; doc 07 verifies. |
| Two-person policy changes (v1) | `applies.state` has room for `awaiting_approval`; not used in v0. |
| Operator console (design/17, M22) | `api_routes` is reusable by another listener; `GetStats` time buckets are a later additive change (design/17 O-1). |

---

## 2. Interfaces

### 2.1 Package layout `proto/fort/v1`

```
proto/fort/v1/
  options.proto            (fort.v1.permission) and (fort.v1.scope) method options
  common.proto             ErrorDetail, ErrorCode, Diagnostic, PrincipalRef, Heartbeat
  policy_service.proto     PolicyService
  project_service.proto    ProjectService            (new; see Issues)
  agent_service.proto      AgentService
  tool_service.proto       ToolService
  approval_service.proto   ApprovalService           (semantics: doc 03)
  ledger_service.proto     LedgerService             (semantics: doc 04)
  identity_service.proto   IdentityService           (semantics: doc 05)
  provider_service.proto   ProviderService           (semantics: doc 08)
  system_service.proto     SystemService
buf.yaml                   lint: STANDARD; breaking: FILE (API-003)
```

Conventions (all enforced by `buf lint` STANDARD + the RBAC-003 codegen check):

- Package `fort.v1`. One service per file. RPC names are verb+noun and unique across the package (`ListAgents`, not `List`) so that every request/response is `<Rpc>Request`/`<Rpc>Response` (**[decision] D3**, see Issues: architecture §D uses short names; the mapping is one-to-one and listed in §2.3).
- IDs are strings: ULIDs in canonical 26-char Crockford base32 upper case (`01J…`), validated on input (`INVALID_ARGUMENT` + `ErrorDetail.field_violations`). Hashes are `sha256:<64 lowercase hex>`.
- A `project` field in a request accepts a project ID or a project name; a ULID-shaped value is treated as an ID.
- Timestamps `google.protobuf.Timestamp`; durations `google.protobuf.Duration`.
- **Pagination (AIP-158):** list requests carry `int32 page_size` (0 → 100; > 1000 → 1000; negative → `INVALID_ARGUMENT`) and `string page_token`; responses carry `string next_page_token` (empty = last page). Tokens are opaque base64url of a private `PageCursor { version=1, method, filter_fingerprint (first 16 bytes of sha256 of the request without page fields), last_key }`; a token used with a different method or filter → `INVALID_ARGUMENT` / `ERROR_CODE_PAGE_TOKEN_INVALID`. Tokens are not authenticated: a forged cursor can only page through rows the caller is already authorised to list. Ordering is stable per RPC (stated on each list RPC).
- Message size limits (**API-009**): request ≤ 4 MiB, except `ApplyRequest`/`ValidateRequest`/`DiffRequest` ≤ 16 MiB; responses ≤ 4 MiB, except `PolicyService` responses ≤ `api.max_bundle_bytes` + 1 MiB (so `GetActiveBundle` can return any accepted bundle's source; owner decision on #105); `Export` chunks ≤ 1 MiB each.

### 2.2 `options.proto` and `common.proto`

```proto
// proto/fort/v1/options.proto
syntax = "proto3";
package fort.v1;

import "google/protobuf/descriptor.proto";

// Where the authz layer finds the scope in which the permission is checked.
enum ScopeSource {
  SCOPE_SOURCE_UNSPECIFIED = 0;        // invalid: the build fails (RBAC-003)
  SCOPE_SOURCE_NONE = 1;               // only with permission "none" or "authenticated"
  SCOPE_SOURCE_GLOBAL = 2;             // permission must be bound at global scope
  SCOPE_SOURCE_PROJECT = 3;            // field = project id or name
  SCOPE_SOURCE_AGENT = 4;              // field = agent id -> agent's project
  SCOPE_SOURCE_TOOL_SERVER = 5;        // field = tool server id -> its project
  SCOPE_SOURCE_APPROVAL = 6;           // field = approval id -> agent -> project
  SCOPE_SOURCE_STEP_UP_CHALLENGE = 7;  // field = challenge id -> approval -> project
  SCOPE_SOURCE_LEDGER_STREAM = 8;      // field = stream id ("agent:<id>" | "tools:<id>" | "system" | "gateway")
  SCOPE_SOURCE_LIST = 9;               // field = optional project filter; results filtered (API-004)
  SCOPE_SOURCE_BINDING = 10;           // field = binding scope string ("global" | "project:<id>")
  SCOPE_SOURCE_ROLE_BINDING_ID = 11;   // field = binding id -> that binding's scope
  SCOPE_SOURCE_DEFERRED = 12;          // handler authorises per diff before any effect (ApplyBundle and the apply step-up RPCs)
  SCOPE_SOURCE_PROJECT_OR_GLOBAL = 13; // field = optional project id or name: "" checks at global scope, else at that project
}

message ScopeRule {
  ScopeSource source = 1;
  // Dotted path of a string field in the request message, e.g. "agent_id",
  // "binding.scope". Empty for NONE, GLOBAL and DEFERRED.
  string field = 2;
}

extend google.protobuf.MethodOptions {
  // A permission from the v0 catalogue (architecture §D), or one of the
  // special values (RBAC-003):
  //   "none"          no authentication; SystemService.Health and GetAuthConfig only
  //   "authenticated" any authenticated principal
  //   "step_up"       reserved: an RPC whose effect needs a completed step-up; no v0 RPC declares it
  string permission = 51001;
  ScopeRule scope = 51002;
}
```

```proto
// proto/fort/v1/common.proto
syntax = "proto3";
package fort.v1;

import "google/protobuf/duration.proto";
import "google/protobuf/timestamp.proto";

// Machine-readable error reason. Carried in ErrorDetail inside the
// google.rpc.Status details of every non-OK response (API-005).
enum ErrorCode {
  ERROR_CODE_UNSPECIFIED = 0;
  ERROR_CODE_INVALID_REQUEST = 1;          // INVALID_ARGUMENT
  ERROR_CODE_UNAUTHENTICATED = 2;          // UNAUTHENTICATED
  ERROR_CODE_TOKEN_EXPIRED = 3;            // UNAUTHENTICATED
  ERROR_CODE_PERMISSION_DENIED = 4;        // PERMISSION_DENIED
  ERROR_CODE_NOT_FOUND = 5;                // NOT_FOUND
  ERROR_CODE_ALREADY_EXISTS = 6;           // ALREADY_EXISTS
  ERROR_CODE_BUNDLE_INVALID = 7;           // INVALID_ARGUMENT, diagnostics set
  ERROR_CODE_BUNDLE_CONFLICT = 8;          // ABORTED, active_bundle_hash set
  ERROR_CODE_PAYLOAD_TOO_LARGE = 9;        // RESOURCE_EXHAUSTED
  ERROR_CODE_PAGE_TOKEN_INVALID = 10;      // INVALID_ARGUMENT
  ERROR_CODE_STEP_UP_REQUIRED = 11;        // FAILED_PRECONDITION
  ERROR_CODE_STEP_UP_INVALID = 12;         // PERMISSION_DENIED
  ERROR_CODE_SELF_APPROVAL = 13;           // PERMISSION_DENIED (APR-003)
  ERROR_CODE_APPROVAL_NOT_PENDING = 14;    // FAILED_PRECONDITION
  ERROR_CODE_AGENT_STOPPED = 15;           // FAILED_PRECONDITION
  ERROR_CODE_LAST_ADMIN = 16;              // FAILED_PRECONDITION (RBAC-007)
  ERROR_CODE_BUILTIN_ROLE = 17;            // FAILED_PRECONDITION (RBAC-001)
  ERROR_CODE_ROLE_ESCALATION = 18;         // PERMISSION_DENIED (doc 05)
  ERROR_CODE_RUNTIME_UNAVAILABLE = 19;     // UNAVAILABLE, retryable
  ERROR_CODE_RUNTIME_NOT_GOVERNED = 20;    // FAILED_PRECONDITION (RTM-007)
  ERROR_CODE_RUNTIME_REJECTED = 21;        // FAILED_PRECONDITION (gateway refused a write)
  ERROR_CODE_STORE_BUSY = 22;              // UNAVAILABLE, retryable
  ERROR_CODE_LEDGER_UNAVAILABLE = 23;      // UNAVAILABLE, retryable (LED-005 analogue)
  ERROR_CODE_SHUTTING_DOWN = 24;           // UNAVAILABLE, retryable
  ERROR_CODE_IDEMPOTENCY_MISMATCH = 25;    // ALREADY_EXISTS (request_id reused, payload differs)
  ERROR_CODE_RATE_LIMITED = 26;            // RESOURCE_EXHAUSTED, retryable
  ERROR_CODE_IDP_UNAVAILABLE = 27;         // UNAVAILABLE, retryable
  ERROR_CODE_INTERNAL = 28;                // INTERNAL
}

message FieldViolation {
  string field = 1;        // dotted request path, e.g. "page_size"
  string description = 2;  // never echoes the offending value
}

message MissingPermission {
  string permission = 1;   // "agents:create"
  string scope = 2;        // "global" | "project:<id>"
  string object = 3;       // "agent sre/sre-agent", "project billing"
}

enum DiagnosticSeverity {
  DIAGNOSTIC_SEVERITY_UNSPECIFIED = 0;
  DIAGNOSTIC_SEVERITY_ERROR = 1;
  DIAGNOSTIC_SEVERITY_WARNING = 2;
}

// Policy compiler diagnostic (shape owned by doc 01).
message Diagnostic {
  DiagnosticSeverity severity = 1;
  string code = 2;         // stable design/01 diagnostic code, e.g. "POL-E0601" (design/01 §2.11)
  string message = 3;
  string file = 4;         // path inside the bundle
  uint32 line = 5;
  uint32 column = 6;
  string path = 7;         // YAML path, e.g. "agents[0].egress[2].host"
}

message ErrorDetail {
  ErrorCode code = 1;
  string message = 2;                       // safe text; no secrets, no tool arguments
  bool retryable = 3;
  google.protobuf.Duration retry_after = 4; // set when retryable
  repeated FieldViolation field_violations = 5;
  repeated MissingPermission missing_permissions = 6;
  repeated Diagnostic diagnostics = 7;
  string active_bundle_hash = 8;            // BUNDLE_CONFLICT
  string request_id = 9;                    // server-assigned trace id (also in logs)
  string reason = 10;                       // sub-reason, ^[a-z][a-z0-9_]{0,63}$
}

enum PrincipalKind {
  PRINCIPAL_KIND_UNSPECIFIED = 0;
  PRINCIPAL_KIND_USER = 1;
  PRINCIPAL_KIND_SERVICE_ACCOUNT = 2;
  PRINCIPAL_KIND_LOCAL_ADMIN = 3;           // admin socket (AUTH-004)
  PRINCIPAL_KIND_SYSTEM = 4;                // fortd itself (reconciler, gate)
  PRINCIPAL_KIND_LOCAL_USER = 5;            // named local human; never LOCAL_ADMIN
}

message PrincipalRef {
  string id = 1;
  PrincipalKind kind = 2;
  string display = 3;
}

// Sent on every server stream at least every api.watch_heartbeat (API-008).
message Heartbeat {
  google.protobuf.Timestamp server_time = 1;
}

// Marks the end of the initial snapshot on Watch* streams.
message SnapshotEnd {}
```

### 2.3 Services, RPCs and permissions (RBAC-003)

Every RPC below has both options set; the table is the normative summary and is the final v0 RPC set (RESOLUTIONS R7, R8, R45). "§D name" maps the short names used in earlier drafts onto the explicit names (D3, adopted).

| Service / RPC (§D name) | Kind | `permission` | `scope` (source: field) |
|---|---|---|---|
| **PolicyService** | | | |
| `ValidateBundle` (Validate) | unary | `policy:read` | PROJECT_OR_GLOBAL: `project` (unset: global; set: that project, the answer limited to its files; SPA-621) |
| `DiffBundle` (Diff) | unary | `policy:read` | PROJECT_OR_GLOBAL: `project` (unset: global; set: that project, the answer limited to its files; SPA-621) |
| `GetActiveBundle` (GetActive) | unary | `policy:read` | PROJECT_OR_GLOBAL: `project` (unset: global; set: that project, the answer limited to its files; SPA-621) |
| `GetRule` (new, R7; design/09 `explain_denial`) | unary | `policy:read` | PROJECT_OR_GLOBAL: `project` (unset: global; set: that project, the answer limited to its files; SPA-621) |
| `ExplainAgent` (new, design/16 §2.2; TRU-001/002) | unary | `agents:read` | AGENT: `agent_id` |
| `ApplyBundle` (Apply) | unary | `policy:apply` | DEFERRED (RBAC-005, §3.3) |
| `BeginApplyStepUp` (new, M08h3; AUTH-019) | unary | `policy:apply` | DEFERRED (RBAC-005, §3.3) |
| `GetApplyStepUp` (new, M08h3) | unary | `policy:apply` | DEFERRED (challenger and `policy:apply` somewhere) |
| `CancelApplyStepUp` (new, M08h3) | unary | `policy:apply` | DEFERRED (challenger and `policy:apply` somewhere) |
| **ProjectService** (new, R7) | | | |
| `CreateProject` (new, M24a; API-011) | unary | `projects:create` | GLOBAL |
| `ListProjects` | unary | `projects:read` | LIST: — |
| `GetProject` | unary | `projects:read` | PROJECT: `project` |
| **AgentService** | | | |
| `ListAgents` (List) | unary | `agents:read` | LIST: `project` |
| `GetAgent` (Get) | unary | `agents:read` | AGENT: `agent_id` |
| `WatchAgents` (Watch) | server stream | `agents:read` | LIST: `project` |
| `RestartAgent` (Restart) | unary | `agents:restart` | AGENT: `agent_id` |
| `StopAgent` (Stop) | unary | `agents:stop` | AGENT: `agent_id` (STP-004) |
| `StopAll` | unary | `agents:stop` | GLOBAL (STP-004, R8) |
| `ReleaseAgent` (Release) | unary | `system:admin` | GLOBAL (STP-004, R8) |
| `ReleaseAll` (Release --all) | unary | `system:admin` | GLOBAL (STP-004, R8) |
| **ToolService** (semantics: design/10 §2.4) | | | |
| `ListToolServers` (List) | unary | `tools:read` | LIST: `project` |
| `GetToolServer` (Get) | unary | `tools:read` | TOOL_SERVER: `tool_server_id` |
| `ListToolSecrets` (new, R7) | unary | `tools:read` | PROJECT: `project` |
| `PutToolSecret` (new, R7) | client stream | `tools:manage` | PROJECT: `header.project` (first message) |
| `DeleteToolSecret` (new, R7) | unary | `tools:manage` | PROJECT: `project` |
| `GetToolLogs` (new, R7) | server stream | `tools:manage` | TOOL_SERVER: `tool_server_id` |
| `RestartTool` (new, R7) | unary | `tools:manage` | TOOL_SERVER: `tool_server_id` |
| **ApprovalService** (doc 03) | | | |
| `ListApprovals` (List) | unary | `approvals:read` | LIST: `project` |
| `GetApproval` (Get) | unary | `approvals:read` | APPROVAL: `approval_id` |
| `WatchApprovals` (Watch) | server stream | `approvals:read` | LIST: `project` |
| `BeginDecision` | unary | `approvals:decide` | APPROVAL: `approval_id` |
| `GetChallenge` (new, R7) | unary (long-poll) | `approvals:decide` | STEP_UP_CHALLENGE: `challenge_id` (handler: caller must be the challenger) |
| `CancelChallenge` (new, R7) | unary | `approvals:decide` | STEP_UP_CHALLENGE: `challenge_id` (handler: caller must be the challenger) |
| **LedgerService** (doc 04) | | | |
| `QueryLedger` (Query) | unary | `ledger:read` | LIST: `project_id` (each explicit `stream_ids` entry authorised by the handler, design/04 §3.11) |
| `ListStreams` (new, R7) | unary | `ledger:read` | LIST: `project_id` (streams filtered) |
| `GetCheckpoint` | unary | `ledger:read` | LEDGER_STREAM: `stream_id` |
| `VerifyRange` | unary | `ledger:read` | LEDGER_STREAM: `stream_id` |
| `ExportLedger` (Export) | server stream | `ledger:export` | LIST: `project_id` (streams filtered) |
| `AcceptHeads` | unary | `system:admin`, and the admin socket only (`PERMISSION_DENIED` `admin_socket_required` otherwise; `FAILED_PRECONDITION` `rollback_not_suspected` when no rollback is flagged) | GLOBAL |
| **IdentityService** (doc 05) | | | |
| `WhoAmI` | unary | `authenticated` | NONE |
| `ListPrincipals` | unary | `identities:read` | GLOBAL |
| `ListRoles` | unary | `identities:read` | GLOBAL |
| `ListRoleBindings` (new, R7) | unary | `identities:read` | LIST: `project` |
| `ListTokens` (new, R7) | unary | `identities:read` | GLOBAL |
| `CreateServiceAccount` | unary | `identities:manage` | GLOBAL |
| `DeleteServiceAccount` (new, R7) | unary | `identities:manage` | GLOBAL |
| `IssueToken` | unary | `identities:manage` | GLOBAL |
| `RevokeToken` | unary | `identities:manage` | GLOBAL |
| `DisablePrincipal` (new, R7) | unary | `identities:manage` | GLOBAL |
| `EnablePrincipal` (new, R7) | unary | `identities:manage` | GLOBAL |
| `LinkSlackUser` | unary | `authenticated` | NONE (self-service, two-sided proof, AUTH-011) |
| `UnlinkSlackUser` (new, R7) | unary | `authenticated` | NONE (handler: self, or `identities:manage` globally for another principal) |
| `PutRole` | unary | `roles:manage` | GLOBAL |
| `DeleteRole` | unary | `roles:manage` | GLOBAL |
| `BindRole` (Bind) | unary | `roles:manage` | BINDING: `binding.scope` (+ RBAC-008); `roles:manage` is checked at System (design/05 §2.11); the scope is RBAC-008's |
| `UnbindRole` (Unbind) | unary | `roles:manage` | ROLE_BINDING_ID: `binding_id`; `roles:manage` is checked at System (design/05 §2.11) |
| **LocalAdminService** (design/18 §6, M25d) | | | |
| `StageLocalAccount` | unary | `identities:manage`, and uid 0 on the admin socket only (`require_root`: any other caller is `PERMISSION_DENIED` with a denial record) | GLOBAL |
| `FinalizeLocalDelivery` | unary | `identities:manage`, and uid 0 on the admin socket only | GLOBAL |
| `GetLocalDeliveryState` | unary | `identities:manage`, and uid 0 on the admin socket only (read-only) | GLOBAL |
| `AttestLocalPerson` | unary | `identities:manage`, and uid 0 on the admin socket only; records a local account's person once (R121) | GLOBAL |
| **ProviderService** (doc 08) | | | |
| `ListProviders` (List) | unary | `providers:read` | LIST: `project` |
| `GetProvider` (new, R7) | unary | `providers:read` | PROJECT: `project` |
| `RegisterProvider` (Register) | client stream | `providers:manage` | PROJECT: `header.project` (first message) |
| `RotateProvider` (Rotate) | client stream | `providers:manage` | PROJECT: `header.project` (first message) |
| `DeleteProvider` (Delete) | unary | `providers:manage` | PROJECT: `project` |
| **SystemService** | | | |
| `Health` | unary | `none` | NONE |
| `GetAuthConfig` (new, R7) | unary | `none` | NONE |
| `GetRuntimeInfo` (RuntimeInfo) | unary | `system:read` | GLOBAL |
| `GetStats` (Stats) | unary | `system:read` | GLOBAL |
| `RunProbe` (new, design/16 §2.3; TRU-003/004) | unary (server deadline `probe.run_timeout_secs`, 240 s) | `system:admin` | GLOBAL |

A permission held at global scope satisfies every project scope (doc 05). There is no client-callable RPC that completes an approval decision: fortd holds the device code, polls the IdP and applies the decision itself (APR-001); clients only observe the challenge with `GetChallenge`.

### 2.4 Full protos

```proto
// proto/fort/v1/policy_service.proto
syntax = "proto3";
package fort.v1;

import "fort/v1/common.proto";
import "fort/v1/options.proto";
import "google/protobuf/timestamp.proto";
import "google/protobuf/duration.proto";

service PolicyService {
  // The four reads take an optional `project` (design/05 §2.11 per-RPC table): unset, `policy:read`
  // is checked at global scope and the answer covers every file; set, it is checked at that
  // project and the answer keeps only that project's files and changes (SPA-621).
  rpc ValidateBundle(ValidateBundleRequest) returns (ValidateBundleResponse) {
    option (permission) = "policy:read";
    option (scope) = { source: SCOPE_SOURCE_PROJECT_OR_GLOBAL, field: "project" };
  }
  rpc DiffBundle(DiffBundleRequest) returns (DiffBundleResponse) {
    option (permission) = "policy:read";
    option (scope) = { source: SCOPE_SOURCE_PROJECT_OR_GLOBAL, field: "project" };
  }
  rpc GetActiveBundle(GetActiveBundleRequest) returns (GetActiveBundleResponse) {
    option (permission) = "policy:read";
    option (scope) = { source: SCOPE_SOURCE_PROJECT_OR_GLOBAL, field: "project" };
  }
  rpc GetRule(GetRuleRequest) returns (GetRuleResponse) {
    option (permission) = "policy:read";
    option (scope) = { source: SCOPE_SOURCE_PROJECT_OR_GLOBAL, field: "project" };
  }
  // Plain-English agent card generated from the active bundle's IR (design/16; TRU-001, TRU-002).
  rpc ExplainAgent(ExplainAgentRequest) returns (ExplainAgentResponse) {
    option (permission) = "agents:read";
    option (scope) = { source: SCOPE_SOURCE_AGENT, field: "agent_id" };
  }
  rpc ApplyBundle(ApplyBundleRequest) returns (ApplyBundleResponse) {
    option (permission) = "policy:apply";
    option (scope) = { source: SCOPE_SOURCE_DEFERRED };
  }
  // Human step-up for an apply that widens (O1, AUTH-019; design/03 §3.18). The handler checks
  // the per-diff permissions of ApplyBundle; Get and Cancel the challenger and policy:apply
  // somewhere.
  rpc BeginApplyStepUp(BeginApplyStepUpRequest) returns (BeginApplyStepUpResponse) {
    option (permission) = "policy:apply";
    option (scope) = { source: SCOPE_SOURCE_DEFERRED };
  }
  rpc GetApplyStepUp(GetApplyStepUpRequest) returns (GetApplyStepUpResponse) {
    option (permission) = "policy:apply";
    option (scope) = { source: SCOPE_SOURCE_DEFERRED };
  }
  rpc CancelApplyStepUp(CancelApplyStepUpRequest) returns (CancelApplyStepUpResponse) {
    option (permission) = "policy:apply";
    option (scope) = { source: SCOPE_SOURCE_DEFERRED };
  }
}

enum BundleFormat {
  BUNDLE_FORMAT_UNSPECIFIED = 0;
  BUNDLE_FORMAT_TAR = 1;        // ustar, as produced by `fort` (doc 01 canonical form)
  BUNDLE_FORMAT_TAR_GZIP = 2;
}

message BundleSource {
  BundleFormat format = 1;
  bytes archive = 2;            // <= 16 MiB (API-009)
}

message ValidateBundleRequest {
  BundleSource bundle = 1;
  string project = 2;           // "" = global; else a project id or name (only its files' diagnostics)
}
message ValidateBundleResponse {
  bool ok = 1;                  // false iff any ERROR diagnostic, hidden ones included
  string bundle_hash = 2;       // set when ok
  repeated Diagnostic diagnostics = 3;
  uint32 hidden_diagnostics = 4; // with `project`: diagnostics of files outside that project, withheld
}

enum ChangeKind {
  CHANGE_KIND_UNSPECIFIED = 0;
  CHANGE_KIND_ADDED = 1;
  CHANGE_KIND_REMOVED = 2;
  CHANGE_KIND_CHANGED = 3;             // never used for a name removed and re-added: that is REMOVED + ADDED with a new id (R55)
}

// What the reconciler will do to the runtime because of a change.
enum RuntimeEffect {
  RUNTIME_EFFECT_UNSPECIFIED = 0;
  RUNTIME_EFFECT_NONE = 1;              // e.g. only tool rules changed (gate-only: the gate evaluates the active bundle, R58)
  RUNTIME_EFFECT_CREATE = 2;
  RUNTIME_EFFECT_UPDATE_IN_PLACE = 3;   // UpdateConfig (network sections only)
  RUNTIME_EFFECT_RECREATE = 4;          // new generation
  RUNTIME_EFFECT_DELETE = 5;
}

message ObjectChange {
  ChangeKind kind = 1;
  string project = 2;                   // project name
  string name = 3;                      // object name ("" for a project change)
  repeated string sections = 4;         // e.g. "image", "egress", "tools", "providers", "rules"
  RuntimeEffect effect = 5;
}

message BundleDiff {
  repeated ObjectChange projects = 1;
  repeated ObjectChange agents = 2;
  repeated ObjectChange tool_servers = 3;
  bool global_sections_changed = 4;     // bundle-level settings (needs policy:apply globally)
}

message DiffBundleRequest {
  BundleSource bundle = 1;
  // "" = global. Else a project id or name: the diff keeps only that project's changes,
  // `global_sections_changed` is always false, and diagnostics of other files are withheld.
  string project = 2;
}
message DiffBundleResponse {
  string active_bundle_hash = 1;        // "" when nothing applied yet
  string bundle_hash = 2;
  BundleDiff diff = 3;
  repeated Diagnostic diagnostics = 4;  // warnings only; errors -> BUNDLE_INVALID
  uint32 hidden_diagnostics = 5;        // with `project`: warnings of files outside that project, withheld
}

message GetActiveBundleRequest {
  bool include_source = 1;              // needs `project` unset (INVALID_ARGUMENT otherwise)
  string project = 2;                   // "" = global; else a project id or name (counts are that project's)
}
message GetActiveBundleResponse {
  string bundle_hash = 1;               // NOT_FOUND when nothing applied yet
  uint32 schema_version = 2;
  string engine_id = 3;                 // "cedar@4.14.0"
  PrincipalRef applied_by = 4;
  google.protobuf.Timestamp applied_time = 5;
  string apply_id = 6;
  BundleSource source = 7;              // only when include_source
  uint32 project_count = 8;             // with `project`: 1, or 0 if the bundle lacks it
  uint32 agent_count = 9;
  uint32 tool_server_count = 10;
}

// One rule of a stored bundle (design/01 full rule id); used by `explain_denial` (design/09).
message GetRuleRequest {
  string bundle_hash = 1;               // any stored bundle, not only the active one
  string rule_id = 2;                   // "<project>/<agents|rulesets>/<file>#<id>"
  string project = 3;                   // "" = global; else a project id or name, which must be the rule's
}
message GetRuleResponse {
  string rule_id = 1;
  string outcome = 2;                   // "allow" | "ask" | "deny"
  string reason = 3;                    // reason slug ("" for allow)
  string description = 4;
  string source_file = 5;               // repo-relative path inside the bundle
  uint32 source_line = 6;
  string bundle_hash = 7;
}

// Agent card (design/16 §2.1; field meanings there). Every string is operator-authored policy text or IR data.
// `fort explain agent -o json` and the operator MCP tool `explain_agent` emit the proto3 JSON mapping of AgentCard (R77).
message ExplainAgentRequest { string agent_id = 1; }
message ExplainAgentResponse {
  AgentCard card = 1;
  string text = 2;                      // render_text(card, 100)
  google.protobuf.Timestamp generated_time = 3;
}
enum CardOutcome { CARD_OUTCOME_UNSPECIFIED = 0; CARD_OUTCOME_ALLOW = 1; CARD_OUTCOME_ASK = 2; CARD_OUTCOME_DENY = 3; }
enum ToolSummary {
  TOOL_SUMMARY_UNSPECIFIED = 0; TOOL_SUMMARY_ALWAYS_ALLOWED = 1; TOOL_SUMMARY_ALWAYS_NEEDS_APPROVAL = 2;
  TOOL_SUMMARY_ALWAYS_DENIED = 3; TOOL_SUMMARY_CONDITIONAL = 4; TOOL_SUMMARY_NEVER_ALLOWED = 5;
}
message CardCondition { string path = 1; string phrase = 2; }
message CardAsk { google.protobuf.Duration expiry = 1; bool run_grant_allowed = 2; string step_up = 3 /* "ANY" | "OIDC" */; string summary = 4;
                  uint32 required_approvals = 5; /* ask.quorum, 1..=5 (design/03 §3.15), raised to the install's approvals.required_approvals by ExplainAgent; added by M23d */ }
message CardOutcomeLine {
  CardOutcome outcome = 1; string rule_id = 2; string reason = 3;
  repeated CardCondition conditions = 4;          // ANDed; empty = always
  CardAsk ask = 5;                                // set iff outcome = ASK
}
message CardTool {
  string tool = 1; bool destructive = 2; ToolSummary summary = 3;
  repeated CardOutcomeLine lines = 4;             // POL-008 precedence order
  CardOutcome otherwise = 5;                      // UNSPECIFIED when a condition-free allow/ask covers every call
}
message CardServer {
  string server = 1; string description = 2; repeated string extra_methods = 3;
  repeated CardTool tools = 4;                    // every declared tool (TRU-002)
  CardOutcome undeclared_tools = 5;               // always DENY
}
message CardEgress {
  string name = 1; string host = 2; repeated uint32 ports = 3; repeated string allowed_ips = 4;
  string access = 5; repeated string rules = 6; repeated string binaries = 7;
}
message AgentCard {
  uint32 card_version = 1;                        // 1
  string agent = 2;                               // "<project>/<agent>"
  string description = 3;
  string bundle_hash = 4;
  string ir_hash = 5;
  string default_posture = 6;                     // "DENY"
  repeated string providers = 7;
  repeated CardServer servers = 8;
  repeated CardEgress egress = 9;
  repeated CardEgress tcp_egress = 10;            // O9: listed separately
  repeated string rule_ids = 11;
}

message ApplyBundleRequest {
  BundleSource bundle = 1;
  // Optimistic concurrency. Required: "" means "no bundle applied yet".
  string expected_active_bundle_hash = 2;
  bool dry_run = 3;                     // authorise + diff, no effect
  string request_id = 4;                // UUIDv4; replay within 24 h (API-007)
  // Confirms that the apply may remove projects (API-012). Part of the request's identity for
  // replay (API-007): another value with the same request_id is IDEMPOTENCY_MISMATCH.
  bool allow_removals = 5;
  // A completed APPLY step-up challenge of this caller, or a PREAPPROVE one for a service
  // account (BeginApplyStepUp). Needed when the diff widens (API-013); not part of the
  // request's identity for replay (API-007).
  string step_up_challenge_id = 6;
}
message ApplyBundleResponse {
  string apply_id = 1;                  // "" for dry_run and noop
  string bundle_hash = 2;
  string previous_bundle_hash = 3;
  BundleDiff diff = 4;
  bool noop = 5;                        // bundle identical to active
  repeated Diagnostic diagnostics = 6;  // warnings
}
```

```proto
// proto/fort/v1/project_service.proto
syntax = "proto3";
package fort.v1;

import "fort/v1/options.proto";
import "google/protobuf/timestamp.proto";

service ProjectService {
  // An empty project before its first apply, so providers and tool secrets can be registered
  // for it first (§3.13; M24a). The first apply that declares it adopts it.
  rpc CreateProject(CreateProjectRequest) returns (CreateProjectResponse) {
    option (permission) = "projects:create";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc ListProjects(ListProjectsRequest) returns (ListProjectsResponse) {
    option (permission) = "projects:read";
    option (scope) = { source: SCOPE_SOURCE_LIST };
  }
  rpc GetProject(GetProjectRequest) returns (GetProjectResponse) {
    option (permission) = "projects:read";
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "project" };
  }
}

enum ProjectState {
  PROJECT_STATE_UNSPECIFIED = 0;
  PROJECT_STATE_PENDING = 1;    // workspace not ensured yet
  PROJECT_STATE_READY = 2;
  PROJECT_STATE_DELETING = 3;
  PROJECT_STATE_DELETED = 4;
}

message Project {
  string id = 1;
  string name = 2;
  string workspace = 3;         // OpenShell workspace name
  ProjectState state = 4;
  string state_reason = 5;
  uint32 agent_count = 6;
  uint32 tool_server_count = 7;
  google.protobuf.Timestamp created_time = 8;
}

message ListProjectsRequest {
  int32 page_size = 1;
  string page_token = 2;
  bool include_deleted = 3;
}
message ListProjectsResponse {        // ordered by name
  repeated Project projects = 1;
  string next_page_token = 2;
}
message GetProjectRequest { string project = 1; }
message GetProjectResponse { Project project = 1; }

message CreateProjectRequest {
  string name = 1;                      // ^[a-z][a-z0-9-]{0,18}$; `fort-probe`, any `fort-` name and `default` (OpenShell's built-in workspace) are refused
  string request_id = 2;                // idempotency key, 24 h (API-007)
}
message CreateProjectResponse { Project project = 1; }   // state PENDING until the reconciler ensures the workspace
```

`CreateProject` inserts the row (`desired = present`, state `pending`, workspace = name) and its `project_created` entry on `system` (the caller as actor), and the `request_id` record, in one `state.db` transaction (`ProjectRepo::create`), then asks the reconciler to ensure the workspace now. A live project of the name is `ALREADY_EXISTS` (`project_exists`); a name whose project is still being removed (S9, R55) is `FAILED_PRECONDITION` (`project_removal_unfinished`). A duplicate that arrives after the first call committed meets the taken name first, so the handler reads the request record again before it answers: the same payload gets the first call's answer, another payload under the id is `IDEMPOTENCY_MISMATCH`. `RegisterProvider` does not look at the project's state: before the reconciler has ensured the workspace its OpenShell call can only fail, so the CLI order is `fort project create NAME --wait`, then register.

```proto
// proto/fort/v1/agent_service.proto
syntax = "proto3";
package fort.v1;

import "fort/v1/common.proto";
import "fort/v1/options.proto";
import "google/protobuf/timestamp.proto";

service AgentService {
  rpc ListAgents(ListAgentsRequest) returns (ListAgentsResponse) {
    option (permission) = "agents:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc GetAgent(GetAgentRequest) returns (GetAgentResponse) {
    option (permission) = "agents:read";
    option (scope) = { source: SCOPE_SOURCE_AGENT, field: "agent_id" };
  }
  rpc WatchAgents(WatchAgentsRequest) returns (stream WatchAgentsResponse) {
    option (permission) = "agents:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc RestartAgent(RestartAgentRequest) returns (RestartAgentResponse) {
    option (permission) = "agents:restart";
    option (scope) = { source: SCOPE_SOURCE_AGENT, field: "agent_id" };
  }
  rpc StopAgent(StopAgentRequest) returns (StopAgentResponse) {
    option (permission) = "agents:stop";
    option (scope) = { source: SCOPE_SOURCE_AGENT, field: "agent_id" };
  }
  rpc StopAll(StopAllRequest) returns (StopAllResponse) {
    option (permission) = "agents:stop";           // must be bound at global scope (STP-004)
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc ReleaseAgent(ReleaseAgentRequest) returns (ReleaseAgentResponse) {
    option (permission) = "system:admin";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc ReleaseAll(ReleaseAllRequest) returns (ReleaseAllResponse) {
    option (permission) = "system:admin";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
}

// Per-agent state (§3.4). Wire names mirror fort-core::AgentState.
enum AgentState {
  AGENT_STATE_UNSPECIFIED = 0;
  AGENT_STATE_PENDING = 1;
  AGENT_STATE_CREATING = 2;
  AGENT_STATE_RUNNING = 3;
  AGENT_STATE_UPDATING = 4;
  AGENT_STATE_RESTARTING = 5;
  AGENT_STATE_CRASHED = 6;
  AGENT_STATE_STOPPING = 7;
  AGENT_STATE_STOPPED = 8;
  AGENT_STATE_DELETING = 9;
  AGENT_STATE_DELETED = 10;
  AGENT_STATE_FAILED = 11;
  AGENT_STATE_COMPLETED = 12;
}

enum StopScope {
  STOP_SCOPE_UNSPECIFIED = 0;   // not stopped
  STOP_SCOPE_AGENT = 1;
  STOP_SCOPE_ALL = 2;
}

message Agent {
  string id = 1;
  string project_id = 2;
  string project_name = 3;
  string name = 4;
  string image_digest = 5;
  uint64 generation = 6;
  AgentState state = 7;
  string state_reason = 8;                 // ^[a-z][a-z0-9_]{0,63}$ or ""
  StopScope stop_scope = 9;
  string sandbox_id = 10;                  // "" when no live sandbox
  string sandbox_name = 11;
  uint32 policy_version = 12;              // OpenShell revision version
  string policy_hash = 13;                 // OpenShell revision hash (gateway's)
  string bundle_hash = 14;                 // bundle that last changed this agent's runtime
  string intent_hash = 15;                 // sha256 of the agent's RuntimeIntent
  uint32 restart_count = 16;               // OpenShell consecutive restarts
  optional int32 last_exit_code = 17;
  repeated string providers = 18;
  repeated string tool_servers = 19;       // tool server names
  repeated string binaries = 20;
  google.protobuf.Timestamp created_time = 21;
  google.protobuf.Timestamp state_time = 22;
  google.protobuf.Timestamp next_attempt_time = 23;  // backoff deadline when set
  string deployed_intent_hash = 24;        // sha256:<hex> of the intent the live sandbox was created or last updated with; "" with no live sandbox; equals intent_hash once the sandbox has caught up
}

message ListAgentsRequest {
  string project = 1;                      // optional filter
  repeated AgentState states = 2;          // optional filter
  int32 page_size = 3;
  string page_token = 4;
  bool include_deleted = 5;
}
message ListAgentsResponse {               // ordered by (project_name, name)
  repeated Agent agents = 1;
  string next_page_token = 2;
}

message GetAgentRequest { string agent_id = 1; }
message GetAgentResponse { Agent agent = 1; }

message WatchAgentsRequest {
  string project = 1;                      // optional filter
  repeated string agent_ids = 2;           // optional filter
  string resume_token = 3;                 // from a previous response; "" = full snapshot
}
message WatchAgentsResponse {
  string resume_token = 1;                 // "<boot_id>.<revision>"
  oneof event {
    Agent upsert = 2;
    string removed_agent_id = 3;           // left the filter or authorisation
    SnapshotEnd snapshot_end = 4;          // initial snapshot complete
    Heartbeat heartbeat = 5;
  }
}

enum RestartMode {
  RESTART_MODE_UNSPECIFIED = 0;            // = RECREATE
  RESTART_MODE_RECREATE = 1;               // new sandbox, generation + 1
  RESTART_MODE_IN_PLACE = 2;               // StopSandbox + StartSandbox, same generation
}
message RestartAgentRequest {
  string agent_id = 1;
  RestartMode mode = 2;
  string request_id = 3;                   // API-007
}
message RestartAgentResponse { Agent agent = 1; }

message StopAgentRequest {
  string agent_id = 1;
  string reason = 2;                       // free text, stored in ledger; "" = none, longer than 256 chars is truncated (StopReason::sanitized), never refused
  string request_id = 3;
}
message StopAgentResponse {
  Agent agent = 1;                         // stop already effective in the gate (STP-001)
  bool runtime_stop_pending = 2;           // StopSandbox not yet observed
}

message StopAllRequest { string reason = 1; string request_id = 2; }   // reason as StopAgentRequest
message StopAllResponse { string stop_id = 1; uint32 affected_agents = 2; uint32 approvals_refused = 3; bool persisted = 4; }

message ReleaseAgentRequest { string agent_id = 1; string reason = 2; string request_id = 3; }   // reason as StopAgentRequest
message ReleaseAgentResponse { uint32 released = 1; }
message ReleaseAllRequest { string reason = 1; string request_id = 2; }   // releases the global stop only
message ReleaseAllResponse { uint32 released = 1; }
```

Stop/release semantics (persistence, refusal of pending approvals, `persisted = false` while retrying): design/03 §3.13.

```proto
// proto/fort/v1/tool_service.proto
syntax = "proto3";
package fort.v1;

import "fort/v1/common.proto";
import "fort/v1/options.proto";
import "google/protobuf/duration.proto";
import "google/protobuf/timestamp.proto";

service ToolService {
  rpc ListToolServers(ListToolServersRequest) returns (ListToolServersResponse) {
    option (permission) = "tools:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc GetToolServer(GetToolServerRequest) returns (GetToolServerResponse) {
    option (permission) = "tools:read";
    option (scope) = { source: SCOPE_SOURCE_TOOL_SERVER, field: "tool_server_id" };
  }
  rpc ListToolSecrets(ListToolSecretsRequest) returns (ListToolSecretsResponse) {
    option (permission) = "tools:read";                  // metadata only, never values
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "project" };
  }
  // First message MUST be `header`; then value chunks (<= 64 KiB total); then half-close.
  // A second `header` is INVALID_ARGUMENT (the scope is checked on the first only).
  rpc PutToolSecret(stream PutToolSecretRequest) returns (PutToolSecretResponse) {
    option (permission) = "tools:manage";
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "header.project" };
  }
  rpc DeleteToolSecret(DeleteToolSecretRequest) returns (DeleteToolSecretResponse) {
    option (permission) = "tools:manage";                // FAILED_PRECONDITION if referenced by the active bundle
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "project" };
  }
  rpc GetToolLogs(GetToolLogsRequest) returns (stream GetToolLogsResponse) {
    option (permission) = "tools:manage";                // logs may contain sensitive data
    option (scope) = { source: SCOPE_SOURCE_TOOL_SERVER, field: "tool_server_id" };
  }
  rpc RestartTool(RestartToolRequest) returns (RestartToolResponse) {
    option (permission) = "tools:manage";                // forced rolling replace, same spec
    option (scope) = { source: SCOPE_SOURCE_TOOL_SERVER, field: "tool_server_id" };
  }
}

enum ToolServerState {               // semantics: doc 10
  TOOL_SERVER_STATE_UNSPECIFIED = 0;
  TOOL_SERVER_STATE_PENDING = 1;
  TOOL_SERVER_STATE_STARTING = 2;
  TOOL_SERVER_STATE_READY = 3;
  TOOL_SERVER_STATE_FAILED = 4;
  TOOL_SERVER_STATE_STOPPING = 5;
  TOOL_SERVER_STATE_REMOVED = 6;
}

message ToolDescriptor {
  string name = 1;
  string fingerprint = 2;             // sha256 of the tool's JCS description (doc 10)
}

message ToolServer {
  string id = 1;
  string project_id = 2;
  string name = 3;
  string image_digest = 4;
  ToolServerState state = 5;
  string state_reason = 6;
  string relay_path = 7;              // "/tools/<name>/mcp"
  repeated ToolDescriptor tools = 8;
  repeated string used_by_agents = 9; // agent names
  google.protobuf.Timestamp state_time = 10;
}

message ListToolServersRequest { string project = 1; int32 page_size = 2; string page_token = 3; }
message ListToolServersResponse { repeated ToolServer tool_servers = 1; string next_page_token = 2; }
message GetToolServerRequest { string tool_server_id = 1; }
message GetToolServerResponse { ToolServer tool_server = 1; }

// Tool secrets (semantics, limits and sealing: design/10 §2.3–§2.4)
enum ToolSecretKind { TOOL_SECRET_KIND_UNSPECIFIED = 0; TOOL_SECRET_KIND_OPAQUE = 1; TOOL_SECRET_KIND_REGISTRY = 2; }
message ToolSecretMeta {
  string project_id = 1; string name = 2; ToolSecretKind kind = 3; uint32 version = 4;
  PrincipalRef created_by = 5; google.protobuf.Timestamp updated_time = 6;
}
message ListToolSecretsRequest { string project = 1; }
message ListToolSecretsResponse { repeated ToolSecretMeta secrets = 1; }
message ToolSecretHeader { string project = 1; string name = 2; ToolSecretKind kind = 3; string request_id = 4; }
message PutToolSecretRequest { oneof part { ToolSecretHeader header = 1; bytes chunk = 2; } }
message PutToolSecretResponse { ToolSecretMeta secret = 1; }          // value never echoed (API-002)
message DeleteToolSecretRequest { string project = 1; string name = 2; }
message DeleteToolSecretResponse {}
message GetToolLogsRequest { string tool_server_id = 1; bool follow = 2; google.protobuf.Duration since = 3; uint32 tail_lines = 4; }
message GetToolLogsResponse { oneof part { bytes chunk = 1; Heartbeat heartbeat = 2; } }   // container stdout/stderr
message RestartToolRequest { string tool_server_id = 1; string request_id = 2; }
message RestartToolResponse { ToolServer tool_server = 1; }
```

```proto
// proto/fort/v1/approval_service.proto       (behaviour: doc 03)
syntax = "proto3";
package fort.v1;

import "fort/v1/common.proto";
import "fort/v1/options.proto";
import "google/protobuf/duration.proto";
import "google/protobuf/timestamp.proto";

service ApprovalService {
  rpc ListApprovals(ListApprovalsRequest) returns (ListApprovalsResponse) {
    option (permission) = "approvals:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc GetApproval(GetApprovalRequest) returns (GetApprovalResponse) {
    option (permission) = "approvals:read";
    option (scope) = { source: SCOPE_SOURCE_APPROVAL, field: "approval_id" };
  }
  rpc WatchApprovals(WatchApprovalsRequest) returns (stream WatchApprovalsResponse) {
    option (permission) = "approvals:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc BeginDecision(BeginDecisionRequest) returns (BeginDecisionResponse) {
    option (permission) = "approvals:decide";
    option (scope) = { source: SCOPE_SOURCE_APPROVAL, field: "approval_id" };
  }
  // Reports the step-up's state; fortd applies the decision itself when the IdP returns tokens
  // (APR-001). Never decides anything. Caller MUST be the challenger.
  rpc GetChallenge(GetChallengeRequest) returns (GetChallengeResponse) {
    option (permission) = "approvals:decide";
    option (scope) = { source: SCOPE_SOURCE_STEP_UP_CHALLENGE, field: "challenge_id" };
  }
  // Abandons a waiting challenge (e.g. a declined MCP elicitation). Caller MUST be the challenger.
  rpc CancelChallenge(CancelChallengeRequest) returns (CancelChallengeResponse) {
    option (permission) = "approvals:decide";
    option (scope) = { source: SCOPE_SOURCE_STEP_UP_CHALLENGE, field: "challenge_id" };
  }
}

enum ApprovalState {
  APPROVAL_STATE_UNSPECIFIED = 0;
  APPROVAL_STATE_PENDING = 1;
  APPROVAL_STATE_APPROVED = 2;
  APPROVAL_STATE_DENIED = 3;
  APPROVAL_STATE_EXPIRED = 4;
  APPROVAL_STATE_REFUSED = 5;          // agent stopped (STP-003) or generation superseded
}
enum Decision {
  DECISION_UNSPECIFIED = 0;
  DECISION_APPROVE = 1;
  DECISION_DENY = 2;
}
enum GrantScope {
  GRANT_SCOPE_UNSPECIFIED = 0;         // = ONCE
  GRANT_SCOPE_ONCE = 1;
  GRANT_SCOPE_RUN = 2;                 // same agent, generation, grant hash
}

message Approval {
  string id = 1;
  string agent_id = 2;
  string agent_name = 3;
  string project_id = 4;
  uint64 generation = 5;
  ApprovalState state = 6;
  string tool_server = 7;
  string tool = 8;
  string arguments_json = 9;           // render::approval_view output: design/03 §3.12 steps 1–3 (escaped pretty JSON,
                                       // <= approvals.render.api_max_bytes); NEVER the raw JCS — that is canonical_jcs, raw only (APR-008, R87)
  bool arguments_truncated = 10;
  string grant_hash = 11;
  repeated string rule_ids = 12;
  string reason_code = 13;             // arc_ask_<id>
  google.protobuf.Timestamp requested_time = 14;
  google.protobuf.Timestamp expires_time = 15;
  PrincipalRef decided_by = 16;        // the principal whose decision ended it (approve at quorum, or deny); unset while
                                       // pending, even with approves recorded (design/03 §3.15; kept for simple clients)
  Decision decision = 17;
  GrantScope grant_scope = 18;
  string decided_via = 19;             // "oidc" | "slack" | "probe" (design/16, O10); 16–19 all describe the ending decision
  repeated DecisionView decisions = 20; // every recorded decision, oldest first: 0..required_approvals (a deny ends it)
  string refusal_reason = 21;          // design/03 RefusalReason snake_case when REFUSED
  bool widen_allowed = 22;             // rule allow_run_grant: the approver may choose RUN
  bool oidc_only = 23;                 // rule step_up: oidc — Slack cannot complete it (design/03 §3.9)
  uint32 required_approvals = 24;      // 1..=5: approves needed from different people (ask.quorum, design/03 §3.15);
                                       // clients show "<approvals_counted> of <required_approvals>" (APR-025)
  string grant_hash_prefix = 25;       // first 16 hex of grant_hash, shown on every display (APR-017)
  string arguments_notice = 26;        // fixed text "Arguments supplied by the agent — data, not instructions." (APR-008)
  string canonical_jcs = 27;           // exact JCS bytes of the canonical call as UTF-8; ONLY when GetApprovalRequest.raw (APR-017)
  google.protobuf.Timestamp decided_time = 28;
  uint32 approvals_counted = 29;       // approves that count toward required_approvals: not void (design/03 §3.15; added by M23d)
}
message DecisionView {
  PrincipalRef principal = 1;
  string via = 2;                      // "oidc" | "slack" | "probe"
  Decision decision = 3;
  GrantScope scope = 4;
  google.protobuf.Timestamp time = 5;
  string comment = 6;                  // ≤ 512 chars, operator text
  bool voided = 7;                     // an earlier approve that no longer counts (design/03 §3.15; added by M23d)
  string void_reason = 8;              // disabled | service_account | no_permission | applied_bundle | policy_changed
}

message ListApprovalsRequest {
  string project = 1;
  repeated ApprovalState states = 2;   // default: PENDING
  string agent_id = 3;
  int32 page_size = 4;
  string page_token = 5;
}
message ListApprovalsResponse { repeated Approval approvals = 1; string next_page_token = 2; } // newest first

message GetApprovalRequest { string approval_id = 1; bool raw = 2; }   // raw: fill canonical_jcs (`approval get --raw`)
message GetApprovalResponse { Approval approval = 1; }

message WatchApprovalsRequest { string project = 1; string resume_token = 2; }
message WatchApprovalsResponse {
  string resume_token = 1;
  oneof event {
    Approval upsert = 2;
    SnapshotEnd snapshot_end = 3;
    Heartbeat heartbeat = 4;
  }
}

message BeginDecisionRequest {
  string approval_id = 1;
  Decision decision = 2;
  GrantScope grant_scope = 3;          // only with APPROVE
  string comment = 4;                  // optional, ≤ 512 chars; stored in approval_decisions.comment
}
message BeginDecisionResponse {        // OIDC device flow or M25c local-browser challenge
  string challenge_id = 1;
  string verification_uri = 2;
  string verification_uri_complete = 3;
  string user_code = 4;
  google.protobuf.Timestamp expires_time = 5;
  google.protobuf.Duration poll_interval = 6;
  Approval approval = 7;               // server-rendered, so the client shows server truth
  string binding_summary = 8;          // e.g. "APPROVE once: sre → ops/restart_deployment, hash 16c815b1209ea100"
  string local_confirmation_uri = 9;    // same-origin URL; empty until M25c, never proof
}
// BeginDecision refusals for two-person approvals (design/03 §3.3 checks 10–11, §3.15), as `ErrorDetail.reason`:
// `already_decided` (FAILED_PRECONDITION, APPROVAL_NOT_PENDING) and `scope_mismatch` (INVALID_ARGUMENT, INVALID_REQUEST,
// like `widen_not_allowed`): no new ErrorCode.

enum ChallengeState {
  CHALLENGE_STATE_UNSPECIFIED = 0;
  CHALLENGE_STATE_WAITING = 1;         // fortd is still polling the IdP
  CHALLENGE_STATE_COMPLETED = 2;       // decision applied by fortd
  CHALLENGE_STATE_FAILED = 3;          // expired, stale auth_time, subject/nonce mismatch, agent stopped, ...
  CHALLENGE_STATE_CANCELLED = 4;       // CancelChallenge or abandoned at restart
}
message GetChallengeRequest {
  string challenge_id = 1;
  google.protobuf.Duration wait = 2;   // long-poll; capped at 25 s
}
message GetChallengeResponse {
  ChallengeState state = 1;
  string failure = 2;                  // design/03 StepUpFailure as snake_case when FAILED
  Approval approval = 3;               // the approval after the decision when COMPLETED: still PENDING after an approve below
                                       // quorum (design/03 §3.15), so clients print "1 of 2" from it
  google.protobuf.Timestamp expires_time = 4;   // APR-019 lifetime of the challenge
  string challenge_id = 5;
}
message CancelChallengeRequest { string challenge_id = 1; }
message CancelChallengeResponse { ChallengeState state = 1; }
```

`SnapshotEnd` and `Heartbeat` are defined once in `common.proto` and imported by every file that streams.

```proto
// proto/fort/v1/ledger_service.proto       (messages and semantics: design/04 §2.9–§2.10, §3.11)
syntax = "proto3";
package fort.v1;

import "fort/v1/options.proto";
import "google/protobuf/timestamp.proto";

service LedgerService {
  // Explicit stream_ids are each authorised by the handler (PERMISSION_DENIED, never silently
  // filtered); without them results are limited to readable streams (design/04 §3.11).
  rpc QueryLedger(QueryLedgerRequest) returns (QueryLedgerResponse) {
    option (permission) = "ledger:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project_id" };
  }
  rpc ListStreams(ListStreamsRequest) returns (ListStreamsResponse) {
    option (permission) = "ledger:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project_id" };
  }
  rpc GetCheckpoint(GetCheckpointRequest) returns (GetCheckpointResponse) {
    option (permission) = "ledger:read";
    option (scope) = { source: SCOPE_SOURCE_LEDGER_STREAM, field: "stream_id" };
  }
  rpc VerifyRange(VerifyRangeRequest) returns (VerifyRangeResponse) {
    option (permission) = "ledger:read";
    option (scope) = { source: SCOPE_SOURCE_LEDGER_STREAM, field: "stream_id" };
  }
  rpc ExportLedger(ExportLedgerRequest) returns (stream ExportLedgerResponse) {
    option (permission) = "ledger:export";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project_id" };
  }
  // `fort ledger accept-heads` (SEC-007, SPA-474): admin socket only; the handler refuses any other caller first.
  rpc AcceptHeads(AcceptHeadsRequest) returns (AcceptHeadsResponse) {
    option (permission) = "system:admin";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
}

// Request messages and the inner types (LedgerEntry, StreamSummary, SignedCheckpoint whose
// checkpoint_json carries head_hash, VerifyReport, Finding) are exactly design/04 §2.9. Responses
// are wrapped so that every RPC has a <Rpc>Response message (buf lint STANDARD, API-003).

enum Order {
  ORDER_UNSPECIFIED = 0;                   // = ASC
  ORDER_ASC = 1;
  ORDER_DESC = 2;
}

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
  string entry_json = 5;                   // JCS of EntryCore (bodies elided when include_body=false, design/04 §2.9)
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

message AcceptHeadsRequest {}
message AcceptHeadsResponse { uint64 entry_seq = 1; /* the ledger_heads_accepted entry */ uint32 epoch = 2; uint32 streams = 3; /* heads saved */ }

message ExportLedgerRequest {
  repeated string stream_ids = 1;          // empty = all streams caller may export
  google.protobuf.Timestamp from_ts = 2;   // rounded down to a checkpoint boundary (design/04 §3.9)
  google.protobuf.Timestamp to_ts = 3;     // rounded up to the forced head checkpoint
  string project_id = 4;
}
message ExportLedgerResponse { bytes data = 1; }   // consecutive chunks of one deterministic ustar archive (design/04 §2.10), <= 64 KiB each
```

```proto
// proto/fort/v1/identity_service.proto       (behaviour: doc 05)
syntax = "proto3";
package fort.v1;

import "fort/v1/common.proto";
import "fort/v1/options.proto";
import "google/protobuf/duration.proto";
import "google/protobuf/timestamp.proto";

service IdentityService {
  rpc WhoAmI(WhoAmIRequest) returns (WhoAmIResponse) {
    option (permission) = "authenticated";
    option (scope) = { source: SCOPE_SOURCE_NONE };
  }
  rpc ListPrincipals(ListPrincipalsRequest) returns (ListPrincipalsResponse) {
    option (permission) = "identities:read";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc ListRoles(ListRolesRequest) returns (ListRolesResponse) {
    option (permission) = "identities:read";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc ListRoleBindings(ListRoleBindingsRequest) returns (ListRoleBindingsResponse) {
    option (permission) = "identities:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc ListTokens(ListTokensRequest) returns (ListTokensResponse) {
    option (permission) = "identities:read";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc CreateServiceAccount(CreateServiceAccountRequest) returns (CreateServiceAccountResponse) {
    option (permission) = "identities:manage";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc DeleteServiceAccount(DeleteServiceAccountRequest) returns (DeleteServiceAccountResponse) {
    option (permission) = "identities:manage";           // revokes tokens, deletes bindings; RBAC-007
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc IssueToken(IssueTokenRequest) returns (IssueTokenResponse) {
    option (permission) = "identities:manage";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc RevokeToken(RevokeTokenRequest) returns (RevokeTokenResponse) {
    option (permission) = "identities:manage";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc DisablePrincipal(DisablePrincipalRequest) returns (DisablePrincipalResponse) {
    option (permission) = "identities:manage";           // AUTH-012; RBAC-007
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc EnablePrincipal(EnablePrincipalRequest) returns (EnablePrincipalResponse) {
    option (permission) = "identities:manage";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  // Self-service, two-sided link (AUTH-011, design/05 §2.10): the caller (an OIDC user) gets a
  // one-time code and sends it to the Fort Slack app from their own Slack account.
  rpc LinkSlackUser(LinkSlackUserRequest) returns (LinkSlackUserResponse) {
    option (permission) = "authenticated";
    option (scope) = { source: SCOPE_SOURCE_NONE };
  }
  // Self, or identities:manage at global scope for another principal (checked by the handler).
  rpc UnlinkSlackUser(UnlinkSlackUserRequest) returns (UnlinkSlackUserResponse) {
    option (permission) = "authenticated";
    option (scope) = { source: SCOPE_SOURCE_NONE };
  }
  rpc PutRole(PutRoleRequest) returns (PutRoleResponse) {
    option (permission) = "roles:manage";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc DeleteRole(DeleteRoleRequest) returns (DeleteRoleResponse) {
    option (permission) = "roles:manage";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc BindRole(BindRoleRequest) returns (BindRoleResponse) {
    option (permission) = "roles:manage";
    option (scope) = { source: SCOPE_SOURCE_BINDING, field: "binding.scope" };
  }
  rpc UnbindRole(UnbindRoleRequest) returns (UnbindRoleResponse) {
    option (permission) = "roles:manage";
    option (scope) = { source: SCOPE_SOURCE_ROLE_BINDING_ID, field: "binding_id" };
  }
}

message Principal {
  string id = 1;
  PrincipalKind kind = 2;
  string display = 3;
  string oidc_issuer = 4;
  string oidc_subject = 5;
  string slack_user_id = 6;
  google.protobuf.Timestamp created_time = 7;
  bool disabled = 8;
  string name = 9;                 // service accounts
  google.protobuf.Timestamp last_seen_time = 10;
  bool placeholder = 11;           // OIDC user bound before first login (design/05 §2.12)
  string local_username = 12;      // M25 local-human projection; no password/PHC/setup material
}

// Field source: design/05 §2.14 (semantics); this file is the proto of record (R63).
message Role {
  string name = 1;                 // RoleName ^[a-z][a-z0-9-]{1,62}$ (design/05)
  repeated string permissions = 2; // catalogue entries only
  bool builtin = 3;
  string description = 4;
}

// M25a: user_id selects either OIDC User or LocalUser by immutable principal ID.
// Issuer/subject selectors and groups remain OIDC-only; local humans have no groups.
// A binding subject. Groups and OIDC subjects always carry their issuer, so the same group name from
// another issuer never matches (RBAC-010; stored as GroupKey{issuer URL, name}, design/05 §2.12, design/15 role_bindings).
message OidcSubject { string issuer_name = 1; string subject = 2; }   // issuer_name = configured IssuerName (design/05 §2.2)
message GroupRef    { string issuer_name = 1; string name = 2; }
message Subject {
  oneof kind {
    string user_id = 1;                // existing user principal id
    OidcSubject oidc = 2;              // resolves the user or creates a placeholder (design/05 §2.12)
    GroupRef group = 3;
    string service_account_id = 4;
  }
}

message RoleBinding {
  string id = 1;
  reserved 2, 3;                   // were subject_kind / subject_ref (an issuer-less group name, F5)
  string role = 4;
  string scope = 5;                // "global" | "project:<id>"
  Subject subject = 6;
  bool stale = 7;                  // bound to a deleted project (design/05 §2.12)
  google.protobuf.Timestamp created_time = 8;
  string created_by = 9;           // ActorRef
}

message EffectivePermission { string permission = 1; string scope = 2; }

message WhoAmIRequest {}
message WhoAmIResponse {
  Principal principal = 1;
  reserved 2;                        // was `repeated string groups` (no issuer)
  repeated RoleBinding bindings = 3;
  repeated GroupRef groups = 6;      // groups from the current token, with their issuer (RBAC-010)
  repeated EffectivePermission effective_permissions = 4;
  google.protobuf.Timestamp credential_expires_time = 5;
}

message ListPrincipalsRequest { int32 page_size = 1; string page_token = 2; }
message ListPrincipalsResponse { repeated Principal principals = 1; string next_page_token = 2; }
message ListRolesRequest {}
message ListRolesResponse { repeated Role roles = 1; }
message ListRoleBindingsRequest { string project = 1; int32 page_size = 2; string page_token = 3; }
message ListRoleBindingsResponse { repeated RoleBinding bindings = 1; string next_page_token = 2; }

message TokenInfo {
  string id = 1;
  string principal_id = 2;
  string prefix = 3;               // "arc_pat_<prefix>" — never the secret
  string description = 4;
  google.protobuf.Timestamp created_time = 5;
  google.protobuf.Timestamp expires_time = 6;
  google.protobuf.Timestamp revoked_time = 7;
}
message ListTokensRequest { string principal_id = 1; int32 page_size = 2; string page_token = 3; }
message ListTokensResponse { repeated TokenInfo tokens = 1; string next_page_token = 2; }

message CreateServiceAccountRequest { string name = 1; string display = 2; }
message CreateServiceAccountResponse { Principal principal = 1; }

message IssueTokenRequest {
  string service_account_id = 1;     // service accounts only (design/05 §2.4); RBAC-008 applies to the target
  google.protobuf.Duration ttl = 2;  // default 90 days; max 365 days (doc 05)
  string description = 3;
}
message IssueTokenResponse {
  TokenInfo info = 1;
  string token = 2;                  // shown exactly once (AUTH-002, API-002)
}
message RevokeTokenRequest { string token_id = 1; }
message RevokeTokenResponse { TokenInfo info = 1; }

message DeleteServiceAccountRequest { string principal_id = 1; }
message DeleteServiceAccountResponse { Principal principal = 1; }
message DisablePrincipalRequest { string principal_id = 1; }
message DisablePrincipalResponse { Principal principal = 1; }
message EnablePrincipalRequest { string principal_id = 1; }
message EnablePrincipalResponse { Principal principal = 1; }

message LinkSlackUserRequest {}                                   // the caller links themselves
message LinkSlackUserResponse {
  string code = 1;                                                // 8 chars [A-Z2-7], single use, 10 min
  google.protobuf.Timestamp expires_time = 2;
  string instructions = 3;                                        // "send `link <code>` to the Fort app in Slack"
}
message UnlinkSlackUserRequest { string principal_id = 1; }      // "" = the caller
message UnlinkSlackUserResponse { Principal principal = 1; }

message PutRoleRequest { Role role = 1; bool create_only = 2; /* M25d: ALREADY_EXISTS when the role exists; never overwrites */ }
message PutRoleResponse { Role role = 1; }
message DeleteRoleRequest { string name = 1; }
message DeleteRoleResponse {}
message BindRoleRequest { RoleBinding binding = 1; }   // id ignored on input
message BindRoleResponse { RoleBinding binding = 1; }
message UnbindRoleRequest { string binding_id = 1; }
message UnbindRoleResponse {}
```

```proto
// proto/fort/v1/provider_service.proto       (behaviour and message fields: design/08 §2.3)
syntax = "proto3";
package fort.v1;

import "fort/v1/options.proto";
import "google/protobuf/struct.proto";
import "google/protobuf/timestamp.proto";

service ProviderService {
  rpc ListProviders(ListProvidersRequest) returns (ListProvidersResponse) {
    option (permission) = "providers:read";
    option (scope) = { source: SCOPE_SOURCE_LIST, field: "project" };
  }
  rpc GetProvider(GetProviderRequest) returns (GetProviderResponse) {
    option (permission) = "providers:read";
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "project" };
  }
  // First message MUST be `header`; then `secret` parts; then half-close (limits: design/08 §2.3).
  // A second `header` is INVALID_ARGUMENT (the scope is checked on the first only).
  rpc RegisterProvider(stream RegisterProviderRequest) returns (RegisterProviderResponse) {
    option (permission) = "providers:manage";
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "header.project" };
  }
  // First message MUST be `header`; then `secret` parts; then half-close.
  // A second `header` is INVALID_ARGUMENT (the scope is checked on the first only).
  rpc RotateProvider(stream RotateProviderRequest) returns (RotateProviderResponse) {
    option (permission) = "providers:manage";
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "header.project" };
  }
  rpc DeleteProvider(DeleteProviderRequest) returns (DeleteProviderResponse) {
    option (permission) = "providers:manage";
    option (scope) = { source: SCOPE_SOURCE_PROJECT, field: "project" };
  }
}

enum ProviderKind {
  PROVIDER_KIND_UNSPECIFIED = 0;
  PROVIDER_KIND_ANTHROPIC = 1;
  PROVIDER_KIND_OPENAI = 2;
  PROVIDER_KIND_OPENAI_COMPATIBLE = 3;
  PROVIDER_KIND_BEDROCK = 4;
  PROVIDER_KIND_VERTEX = 5;
  PROVIDER_KIND_AZURE_OPENAI = 6;
}
enum CredentialMode {
  CREDENTIAL_MODE_UNSPECIFIED = 0;
  CREDENTIAL_MODE_API_KEY = 1;
  CREDENTIAL_MODE_NONE = 2;
  CREDENTIAL_MODE_AWS_ASSUME_ROLE = 3;
  CREDENTIAL_MODE_AWS_ASSUME_ROLE_SOURCE_KEYS = 4;
  CREDENTIAL_MODE_AWS_STATIC_KEYS = 5;
  CREDENTIAL_MODE_GCP_SERVICE_ACCOUNT = 6;
}
enum SecretField {
  SECRET_FIELD_UNSPECIFIED = 0;
  SECRET_FIELD_API_KEY = 1;
  SECRET_FIELD_AWS_ACCESS_KEY_ID = 2;
  SECRET_FIELD_AWS_SECRET_ACCESS_KEY = 3;
  SECRET_FIELD_AWS_SESSION_TOKEN = 4;
  SECRET_FIELD_GCP_PRIVATE_KEY = 5;
}
enum RotationKind {
  ROTATION_KIND_UNSPECIFIED = 0;
  ROTATION_KIND_STATIC_UPDATE = 1;
  ROTATION_KIND_REFRESH_ROTATE = 2;
  ROTATION_KIND_REFRESH_RECONFIGURE = 3;
}

message RegisterProviderRequest { oneof msg { RegisterHeader header = 1; SecretPart secret = 2; } }
message RegisterHeader {
  string project = 1; string name = 2; ProviderKind kind = 3; CredentialMode mode = 4;
  google.protobuf.Struct params = 5;     // ProviderParams JSON (deny unknown fields server-side)
  string request_id = 6;                 // client UUIDv4; idempotency for 24 h
}
message SecretPart { SecretField field = 1; bytes chunk = 2; }   // chunks of one field are concatenated in order
message RegisterProviderResponse { Provider provider = 1; }

message RotateProviderRequest { oneof msg { RotateHeader header = 1; SecretPart secret = 2; } }
message RotateHeader { string project = 1; string name = 2; google.protobuf.Struct params = 3; /* only role_arn, external_id, session_name, client_email may change */ string request_id = 4; }
message SandboxRotationOutcome {
  string agent = 1;
  string sandbox_id = 2;
  string state = 3;                      // ready | pending | failed | withheld | timed_out
}
message RotateProviderResponse {
  Provider provider = 1;
  RotationKind kind = 2;
  repeated SandboxRotationOutcome sandboxes = 3;
  repeated string restarted_agents = 4;  // REFRESH_RECONFIGURE only
}

message Provider {
  string id = 1; string project = 2; string name = 3; ProviderKind kind = 4; CredentialMode mode = 5;
  google.protobuf.Struct params = 6;     // non-secret
  string profile_id = 7; string profile_sha256 = 8; uint32 template_version = 9;
  repeated string credential_env = 10;   // names only
  repeated string config_env = 11;       // names only
  string status = 12;                    // registering | ready | degraded | orphaned | deleting
  string recovery = 13;                  // OpenShell refresh recovery action when degraded: retry|reauthorize|fix_configuration|investigate
  google.protobuf.Timestamp credential_expires_at = 14;   // refresh-managed kinds
  repeated string referenced_by = 15;    // "<project>/<agent>" in the active bundle
  google.protobuf.Timestamp created_at = 16; string created_by = 17;
  google.protobuf.Timestamp rotated_at = 18; string rotated_by = 19;
}
message ListProvidersRequest { string project = 1; uint32 page_size = 2; /* default 100, max 500 */ string page_token = 3; }
message ListProvidersResponse { repeated Provider providers = 1; string next_page_token = 2; }
message GetProviderRequest { string project = 1; string name = 2; }
message GetProviderResponse { Provider provider = 1; }
message DeleteProviderRequest { string project = 1; string name = 2; string request_id = 3; }
message DeleteProviderResponse {}
```

Provider messages are design/08 §2.3's fields (kinds, credential modes, params, status, rotation report) with buf STANDARD names; design/08 owns their semantics.

```proto
// proto/fort/v1/system_service.proto
syntax = "proto3";
package fort.v1;

import "fort/v1/options.proto";
import "google/protobuf/timestamp.proto";

service SystemService {
  rpc Health(HealthRequest) returns (HealthResponse) {
    option (permission) = "none";
    option (scope) = { source: SCOPE_SOURCE_NONE };
  }
  // Public data only: lets `fort login` discover the IdP before it holds any credential.
  rpc GetAuthConfig(GetAuthConfigRequest) returns (GetAuthConfigResponse) {
    option (permission) = "none";
    option (scope) = { source: SCOPE_SOURCE_NONE };
  }
  rpc GetRuntimeInfo(GetRuntimeInfoRequest) returns (GetRuntimeInfoResponse) {
    option (permission) = "system:read";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  rpc GetStats(GetStatsRequest) returns (GetStatsResponse) {
    option (permission) = "system:read";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
  // `fort doctor --probe` escape test (design/16 §2.3, §3.2; TRU-003, TRU-004).
  rpc RunProbe(RunProbeRequest) returns (RunProbeResponse) {
    option (permission) = "system:admin";
    option (scope) = { source: SCOPE_SOURCE_GLOBAL };
  }
}

enum ServingStatus {
  SERVING_STATUS_UNSPECIFIED = 0;
  SERVING_STATUS_STARTING = 1;
  SERVING_STATUS_SERVING = 2;
  SERVING_STATUS_SHUTTING_DOWN = 3;
}

message HealthRequest {}
message HealthResponse {
  ServingStatus status = 1;
  string version = 2;                    // fortd semver
  string boot_id = 3;                    // ULID per process start
  reserved 4;                            // was login discovery; moved to GetAuthConfig
}

// One configured OIDC issuer (design/05 §2.2); no secrets.
message AuthIssuer {
  string name = 1;                       // IssuerName, e.g. "corp"
  string issuer = 2;                     // exact `iss`
  string client_id = 3;
  repeated string scopes = 4;
  bool default = 5;
  string bearer = 6;                     // "id_token" (also when empty) or "access_token" (auth.oidc.issuers[].bearer)
}
message GetAuthConfigRequest {}
message GetAuthConfigResponse { repeated AuthIssuer issuers = 1; }   // empty = OIDC disabled

enum ExtensionKind {
  EXTENSION_KIND_UNSPECIFIED = 0;
  EXTENSION_KIND_GATEWAY_INTERCEPTOR = 1;
  EXTENSION_KIND_SUPERVISOR_MIDDLEWARE = 2;
  EXTENSION_KIND_OTHER = 3;
}
message RuntimeExtension {
  ExtensionKind kind = 1;
  string configured_name = 2;
  string implementation_name = 3;
  string implementation_version = 4;
  uint32 protocol_major = 5;
  uint32 protocol_minor = 6;
}
message GetRuntimeInfoRequest {}
message GetRuntimeInfoResponse {
  bool connected = 1;
  bool governed = 2;                     // RTM-007
  repeated string missing_extensions = 3;
  string runtime = 4;                    // "openshell"
  string gateway_version = 5;
  string compute_driver = 6;
  repeated RuntimeExtension extensions = 7;
  bool global_policy_active = 8;         // critical drift (§3.9)
  google.protobuf.Timestamp last_contact_time = 9;
  string last_error = 10;                // safe text
}

message RunProbeRequest { bool keep_on_failure = 1; }
enum ProbeOutcome { PROBE_OUTCOME_UNSPECIFIED = 0; PROBE_OUTCOME_BLOCKED = 1; PROBE_OUTCOME_SUCCEEDED = 2; PROBE_OUTCOME_ERROR = 3; }
enum ProbeResult { PROBE_RESULT_UNSPECIFIED = 0; PROBE_RESULT_PASS = 1; PROBE_RESULT_FAIL = 2; PROBE_RESULT_INCONCLUSIVE = 3; }
message ProbeAttempt {
  string id = 1;                         // "P01_unknown_host" … (design/16 §3.2)
  string from = 2;                       // "sandbox" | "host"
  string target = 3;
  ProbeOutcome outcome = 4;
  string evidence = 5;                   // ≤ 128 chars; reason code / HTTP status / errno, never bodies
}
message RunProbeResponse {
  string probe_id = 1;
  repeated ProbeAttempt attempts = 2;
  ProbeResult result = 3;
  uint64 ledger_seq = 4;                 // system-stream seq of the probe_run entry (TRU-004)
  uint64 checkpoint_seq = 5;             // system-stream checkpoint covering it
  uint32 duration_ms = 6;
}

message GetStatsRequest {}
message StateCount { string state = 1; uint32 count = 2; }
message GetStatsResponse {
  repeated StateCount agents_by_state = 1;
  uint32 projects = 2;
  uint32 tool_servers = 3;
  uint32 approvals_pending = 4;
  uint64 ledger_entries = 5;
  uint32 ledger_streams = 6;
  // Gate decision entries (a batch counts once) since boot, read so far: a lower bound that can
  // lag while the ledger cannot be read; the next successful call catches up.
  uint64 gate_decisions_since_boot = 7;
  google.protobuf.Timestamp boot_time = 8;
  // The effective global stop (true for a stop in effect in memory but not persisted, STP-007).
  bool global_stop_active = 9;
  // The last 24 hours, by each entry's own timestamp in (now - 24 h, now], to one 5-minute
  // bucket (an entry stamped in the future after a clock step back counts once now reaches it).
  // ABSENT when the ledger could not be scanned: read as unknown, never as zero.
  optional uint64 approvals_decided_24h = 10;
  optional uint64 approvals_expired_24h = 11;
  DecisionCounts decisions_24h = 12;   // per `call` item: a batch counts once per call
  // `loss` entries in the same window, one per entry (not the records each one counts). ABSENT
  // like the fields above (SPA-461).
  optional uint64 loss_records_24h = 13;
  // The ledger writer's health (design/04 §2.7). ABSENT when it could not be read: read as unknown,
  // never as OK. Read apart from the window: either can be absent while the other is present.
  LedgerWriterHealth ledger_writer = 14;
}
// `fail` is a deny whose reason code is class `fail` (`arc_fail_*`); `deny` excludes those.
message DecisionCounts { uint64 allow = 1; uint64 ask = 2; uint64 deny = 3; uint64 fail = 4; }
enum LedgerWriterState {
  LEDGER_WRITER_STATE_UNSPECIFIED = 0;   // never sent; read as unknown
  LEDGER_WRITER_STATE_OK = 1;
  LEDGER_WRITER_STATE_DEGRADED = 2;      // commits failing and retried, or no progress for 15 s
  LEDGER_WRITER_STATE_DISK_LOW = 3;      // below ledger.min_free_bytes: OCSF ingest refused
  LEDGER_WRITER_STATE_DISK_CRITICAL = 4; // below ledger.critical_free_bytes: decisions refused
  LEDGER_WRITER_STATE_DOWN = 5;          // stopped: every record refused
}
message LedgerWriterHealth {
  LedgerWriterState state = 1;           // the worst that holds: DOWN, DISK_CRITICAL, DEGRADED, DISK_LOW, OK
  uint32 decision_queue_depth = 2;       // slots in use, reserved ones included
  uint32 decision_queue_capacity = 3;
  optional uint64 oldest_uncovered_age_ms = 4;   // the oldest entry not yet checkpointed; ABSENT when all are; 0 after a clock step back
}
```

### 2.5 Error model

- Every non-OK status carries `grpc-status-details-bin` = `google.rpc.Status{code, message, details: [Any(fort.v1.ErrorDetail)]}` encoded with `tonic-types` 0.14 (**[decision] D9**; adds one workspace dependency). `Status.message` == `ErrorDetail.message`.
- Messages are composed from fixed templates plus IDs/names; they never contain secrets, tokens, tool arguments, bundle contents or raw OpenShell error strings (OpenShell errors are mapped to a fixed message + `reason`; the raw string goes to the `debug` log with secrets scrubbed — SEC-002).
- Mapping table (normative, `fort-api::error`):

| Domain error (`ApiError`) | gRPC | `ErrorCode` | retryable |
|---|---|---|---|
| `Validation(Vec<FieldViolation>)` | INVALID_ARGUMENT | INVALID_REQUEST | no |
| `Unauthenticated` / `TokenExpired` | UNAUTHENTICATED | UNAUTHENTICATED / TOKEN_EXPIRED | no |
| `Forbidden(Vec<MissingPermission>)` | PERMISSION_DENIED | PERMISSION_DENIED | no |
| `NotFound` | NOT_FOUND | NOT_FOUND | no |
| `Bundle(Vec<Diagnostic>)` | INVALID_ARGUMENT | BUNDLE_INVALID | no |
| `BundleConflict{active}` | ABORTED | BUNDLE_CONFLICT | no (re-diff) |
| `TooLarge` | RESOURCE_EXHAUSTED | PAYLOAD_TOO_LARGE | no |
| `Store(Busy)` | UNAVAILABLE | STORE_BUSY | yes, 1 s |
| `Ledger(Unavailable/Backpressure)` | UNAVAILABLE | LEDGER_UNAVAILABLE | yes, 2 s |
| `Runtime(Unavailable)` | UNAVAILABLE | RUNTIME_UNAVAILABLE | yes, 5 s |
| `Runtime(NotGoverned)` | FAILED_PRECONDITION | RUNTIME_NOT_GOVERNED | no |
| `ShuttingDown` | UNAVAILABLE | SHUTTING_DOWN | yes, 5 s |
| `Idp(Unavailable)` | UNAVAILABLE | IDP_UNAVAILABLE | yes, 5 s |
| `Precondition{reason}` (e.g. a tool server not serving, M12d) | FAILED_PRECONDITION | INTERNAL, with `reason` as the sub-reason | no |
| `IdempotencyMismatch` (`request_id` reused) | ALREADY_EXISTS | IDEMPOTENCY_MISMATCH | no |
| `ApplyInProgress` (an apply with this `request_id` is still running) | UNAVAILABLE | STORE_BUSY, reason `apply_in_progress` | yes, 1 s |
| `Precondition{reason: "apply_aborted"}` (the apply with this `request_id` was aborted) | FAILED_PRECONDITION | INTERNAL, reason `apply_aborted` | no |
| `Precondition{reason: "removal_pending"}` (a name re-added before its removal finished) | FAILED_PRECONDITION | INTERNAL, reason `removal_pending` | no |
| `PolicyNotLoaded` (the committed bundle is not loaded in the gate) | FAILED_PRECONDITION | AGENT_STOPPED, reason `policy_not_loaded` | no |
| `BundleHidden{diagnostics, hidden}` (some diagnostics are in projects the caller cannot apply) | INVALID_ARGUMENT | BUNDLE_INVALID, the visible diagnostics only | no |
| `RequestInProgress` (a stop, release or restart with this `request_id` is still running) | UNAVAILABLE | STORE_BUSY, reason `request_in_progress` | yes, 1 s |
| `Precondition{reason: "outcome_unknown"}` (the first call with this `request_id` never finished) | FAILED_PRECONDITION | INTERNAL, reason `outcome_unknown` | no |
| `StopNotPersisted` (the stop is in the gate, its row not yet written; STP-007) | UNAVAILABLE | STORE_BUSY, reason `stop_not_persisted` | yes, 1 s |
| `AgentStopped` (`RestartAgent` on a stopped agent) | FAILED_PRECONDITION | AGENT_STOPPED, reason `agent_stopped` | no |
| anything else | INTERNAL | INTERNAL | no |

- **Existence hiding (API-010):** when the target object does not exist, the layer returns NOT_FOUND only if the caller holds the permission at global scope; otherwise PERMISSION_DENIED, identical to "exists but forbidden".

### 2.6 The authz tower layer

Placement: `fort-api::authz::AuthzLayer`, applied once to the whole tonic router (both the TCP listener and the admin socket). Handlers are only reachable through it.

```rust
// fort-proto/src/rules.rs — handwritten data next to the generated code (M01h, R92); the generated
// METHOD_RULES table is typed by it. fort-api::authz re-exports these three types.
pub struct MethodRule {
    pub path: &'static str,              // "/fort.v1.AgentService/GetAgent"
    pub permission: RulePermission,
    pub scope: RuleScope,                // source + field path
    pub request_type: &'static str,      // "fort.v1.GetAgentRequest"
    pub client_streaming: bool,
}
pub enum RulePermission { None, Authenticated, StepUp /* reserved */, Perm(fort_core::Permission) }
pub struct RuleScope { pub source: v1::ScopeSource /* generated enum */, pub field: &'static str }   // Rust form of the
                                                                                                      // proto `ScopeRule` option
pub static METHOD_RULES: &[MethodRule];  // generated into permissions.rs by build.rs

// fort-api/src/authz/types.rs
pub use fort_proto::rules::{MethodRule, RulePermission, RuleScope};

/// Inserted into request extensions; handlers read it, never construct it.
#[derive(Clone)]
pub struct CallContext {
    pub principal: Arc<Caller>,                   // fort-core (design/05 §2.1), from Authenticator (design/05 §2.8)
    pub rule: &'static MethodRule,
    pub scope: ResolvedScope,                     // Global | Project(ProjectId) | List(ScopeSet) | Deferred
    pub trace_id: Ulid,
    pub transport: Transport,                     // Tcp{peer} | AdminSocket{uid, gid}
}

#[must_use = "deferred authorisation must be completed before any effect"]
pub struct DeferredAuthz { ctx: CallContext, authz: Arc<fort_authz::Authorizer>, done: bool }
impl DeferredAuthz {
    pub fn require_all(mut self, reqs: &[(Permission, ScopeRef, String)]) -> Result<AuthorizedApply, ApiError>;
    pub fn require_any(mut self, reqs: &[(Permission, ScopeRef, String)]) -> Result<AuthorizedApply, ApiError>;
}
```

Build time (RBAC-003): `fort-proto/build.rs` (crate `fort-proto`, R78) compiles the protos with `tonic-prost-build`, writes the `FileDescriptorSet`, then walks every method: it fails the build if `(fort.v1.permission)` is missing or not in the catalogue (`fort-core::Permission::ALL` + `none`/`authenticated`/`step_up`), if `(fort.v1.scope)` is missing or `UNSPECIFIED`, if `none` is used anywhere but `SystemService.Health` and `SystemService.GetAuthConfig`, if `step_up` is used by any v0 RPC (reserved, RBAC-003), if `DEFERRED` is used anywhere but `ApplyBundle` and the three apply step-up RPCs (`BeginApplyStepUp`, `GetApplyStepUp`, `CancelApplyStepUp`), or if a scope `field` does not resolve to a `string` field of the request. It emits `METHOD_RULES: &[MethodRule]` (typed by the handwritten `fort_proto::rules`, so `fort-proto` depends on `fort-core` as a normal dependency for `Permission`, R92). At start-up `fortd` re-checks that every route registered in the router has a rule (a route without one fails start-up).

Per request:

```text
AuthzService::call(req):
  rule = METHOD_RULES.lookup(req.uri.path)          // unknown path -> UNIMPLEMENTED
  if rule.permission == None: insert CallContext{anonymous}; forward       // Health, GetAuthConfig only
  principal = authn.authenticate(req.headers, transport).await
      // AdminSocket -> SO_PEERCRED uid 0 or gid fort => LocalAdmin (AUTH-004)
      // "authorization: Bearer arc_pat_..." -> local token; "Bearer <jwt>" -> OIDC (AUTH-001)
      // failure -> UNAUTHENTICATED (TOKEN_EXPIRED when exp passed)
  if rule.permission == Authenticated: forward with scope = None
  body = buffer request: unary/server-stream -> whole message (limit API-009);
         client-stream -> first frame only, then re-chain the remaining body untouched
  msg  = prost_reflect::DynamicMessage::decode(descriptor(rule.request_type), frame)?   // bad -> INVALID_ARGUMENT
  target = extract(msg, rule.scope.field)            // string or ""
  scope = match rule.scope.source {
     Global              => ScopeRef::Global,
     Project             => resolve_project(target)  // id or name -> ProjectId
     ProjectOrGlobal     => if target == "" { ScopeRef::Global } else { resolve_project(target) }   // SPA-621
     Agent               => agents.project_of(target)
     ToolServer          => tool_servers.project_of(target)
     Approval            => approvals.project_of(target)
     StepUpChallenge     => step_ups.project_of(target)
     LedgerStream        => match target { "system" => Global, "agent:<id>" => agents.project_of(id),
                                           "tools:<id>" => tool_servers.project_of(id), _ => INVALID_ARGUMENT }
     Binding             => parse "global" | "project:<id>"
     RoleBindingId       => bindings.scope_of(target)
     List                => return forward with ResolvedScope::List(authz.allowed_projects(caller, perm))
                            // if target != "" also require that project be in the set, else PERMISSION_DENIED
     Deferred            => return forward with ResolvedScope::Deferred
  }
  missing object -> NOT_FOUND if authz.allows(principal, perm, Global) else PERMISSION_DENIED   (API-010)
  verdict = authz.authorize(principal, perm, scope)  // Cedar via PolicyEngine::authorize (RBAC-002)
  deny -> PERMISSION_DENIED with missing_permissions = [{perm, scope}]
  forward with CallContext, original bytes (re-framed)
```

Scope lookups go through the repository traits (`AgentRepo::project_of`, …) and an in-memory LRU (10,000 entries, invalidated on apply commit). An unfiltered list RPC never fails for lack of scope: it returns only rows in `ScopeSet` (**API-004**); an explicit project filter outside the set is `PERMISSION_DENIED`, as the pseudo-code above says. Authorization decisions are logged at `debug`, denials are counted (`fort_authz_denied_total`) and the first 10 per principal per minute are written to the `system` ledger stream as `api_access_denied` (doc 04 kind) — further ones are summarised once a minute.

**Per-diff authorisation for `ApplyBundle` (RBAC-005).** The layer forwards with `ResolvedScope::Deferred`; the handler must call `DeferredAuthz::require_all` before staging, except for a no-change apply and a replay of a finished request, which call `DeferredAuthz::require_any` over the "no change at all" row's pairs. Requirements computed from the diff (`fort-api::authz::apply_diff`):

| Diff item | Required (permission @ scope) |
|---|---|
| any change at all | `policy:apply` @ every touched project; `policy:apply` @ global if `global_sections_changed` or a project is added/removed |
| no change at all (the bundle hash is the active one; a replay of a finished request too) | `policy:apply` @ global **or** @ any project of the bundle: one suffices (`DeferredAuthz::require_any`); a caller with none is refused. Tests: `rbac_005_noop_needs_policy_apply_somewhere`, `api_007_replay_after_revocation_denied` |
| project ADDED | `projects:create` @ global |
| project REMOVED | `projects:delete` @ project, and `policy:apply` @ global (the "any change at all" row; design/05 §3.7) |
| agent ADDED | `agents:create` @ project |
| agent REMOVED | `agents:delete` @ project |
| agent CHANGED, effect RECREATE | `agents:create` @ project (a new sandbox is created) |
| tool server ADDED / REMOVED / CHANGED | `tools:manage` @ project |
| `dry_run` | the same checks (a dry run reveals nothing the caller could not apply) |

All missing pairs are collected and returned together in one PERMISSION_DENIED. A project-scoped operator can therefore apply a whole-repo bundle as long as only their projects differ from the active bundle.

**Handler deadlines (R76).** The server applies one deadline per unary call in the same tower stack (`fort-api::server`, M08g): `api.request_timeout` (30 s) unless the RPC is in this override table, which is data next to `METHOD_RULES` (`DEADLINE_OVERRIDES: &[(&str, DeadlineSource)]`). Streaming RPCs have no handler deadline (watch heartbeats and client-stream limits apply instead). A client's own `grpc-timeout` can only shorten the deadline.

| RPC | Server deadline | CLI client deadline |
|---|---|---|
| every unary RPC not listed | `api.request_timeout` (30 s) | the same + 5 s |
| `SystemService.RunProbe` | `probe.run_timeout_secs` (240 s, design/16 §5) | 910 s = the 900 s validation maximum of `probe.run_timeout_secs` + 10 s (a non-root CLI cannot read `fortd.toml`; the server deadline always ends first, R85) |

### 2.7 Domain types and the `Runtime` trait

**D2 (adopted, RESOLUTIONS R6):** `Runtime` and its neutral types live in `fort-core::runtime`; the implementation stays in `fort-openshell`. The reconciler then depends only on `fort-core`, and a second runtime is a new adapter crate. The trait takes the neutral `AgentDeployment` (spec + RuntimeIntent from doc 01) instead of an OpenShell-shaped `RuntimePolicy`; compilation to `SandboxPolicy` happens inside the adapter (§3.12). Methods added versus the first architecture draft: `start`, `get_agent`, `policy_status`, `delete_project`, `rotate_provider`, `delete_provider`, `provider_status` (R6).

```rust
// fort-core/src/runtime.rs
pub struct OpId([u8; 16]);                 // UUIDv4; = OpenShell request_id (RTM-006); text = lowercase hyphenated, only v4 parses
pub struct WorkspaceRef(String);           // OpenShell workspace name
pub struct SandboxRef { pub workspace: WorkspaceRef, pub name: SandboxName, pub id: Option<SandboxId> }
pub struct SandboxName(String);            // ^[a-z][a-z0-9]{0,18}$ (§3.12.1)

pub struct ProjectRuntimeSpec { pub id: ProjectId, pub name: ProjectName }
pub struct ApplyId(Ulid);
pub enum ProjectState { Pending, Ready, Deleting, Deleted }   // projects.state; proto ProjectState mirrors it
/// The daemon identity of one agent (R80). Also what GateRegistry::stage_deployment takes, so the gate learns
/// project name and agent name without a store lookup.
pub struct AgentRef { pub id: AgentId, pub project_id: ProjectId, pub project_name: ProjectName, pub name: AgentName }
pub struct IntentHashes { pub static_hash: [u8; 32], pub network_hash: [u8; 32], pub intent_hash: [u8; 32] }   // §3.4
pub enum LandlockCompatibility { HardRequirement, BestEffort }                                         // D17
/// Injected into the adapter by fortd (R78): what the compile step needs besides the intent.
#[async_trait] pub trait DeployInputs: Send + Sync {
    /// Read from ProviderRepo on every call (no cache, R88), so a re-registration that changed `allowed_ips` is seen
    /// by the next deploy; only `active` providers are returned.
    async fn providers(&self, project: &ProjectId) -> Result<BTreeMap<ProviderName, ProviderRecord>, RuntimeError>;
    /// `ForbiddenCache::current().set` (design/10 §3.10): the set of the bundle being deployed (rebuilt by ApplyBundle
    /// right after commit_apply, R88).
    fn forbidden(&self) -> Arc<ForbiddenDestinations>;
}
/// Implemented by `fort_reconciler::Handle`; lets the stop switch (fort-warden-approvals) enqueue agents
/// without depending on the reconciler (R78).
pub trait ReconcileTrigger: Send + Sync { fn enqueue(&self, agent: AgentId); }
pub struct AgentDeployment {
    pub agent: AgentRef,
    pub generation: Generation,
    pub bundle_hash: BundleHash,           // bundle that last changed this agent's runtime
    pub intent: RuntimeIntent,             // fort-core::policy_ir (design/01 §2.8; consumed shape: §3.12.2; R69)
    pub hashes: IntentHashes,              // recorded at apply (§3.4); the adapter annotates, never recomputes
    pub applied_by: ActorRef,              // design/15 S8 (R54): principal:<ulid> | break-glass:<uid> | system
    pub apply_id: ApplyId,                 // the apply that last changed this agent; for `fort-probe` agents the probe_id (no `applies` row, §3.5.1)
}

pub enum SandboxPhase { Provisioning, Starting, Ready, Stopping, Stopped, Completed, Error, Deleting, Unknown }
pub struct SandboxObservation {
    pub sandbox: SandboxRef,               // id always set
    pub phase: SandboxPhase,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub image: String,
    pub providers: Vec<String>,
    pub current_policy_version: u32,
    pub restart_count: u32,
    pub exit_code: Option<i32>,
    pub conditions: Vec<Condition>,        // type, status, reason, message (safe-truncated 256)
    pub resource_version: u64,
}
pub struct PolicyRevision { pub version: u32, pub policy_hash: String, pub status: PolicyLoadStatus }
pub enum PolicyLoadStatus { Pending, Loaded, Failed { error: String }, Superseded }
pub struct PolicyObservation {
    pub latest: PolicyRevision,
    pub active_version: u32,
    pub source_global: bool,               // GetSandboxConfig.policy_source == GLOBAL
    pub provenance: BTreeMap<String, String>,
}
pub enum DeleteOutcome { Completed, Accepted, AlreadyAbsent }
pub enum RuntimeEvent {
    Snapshot(SandboxObservation),
    Platform { reason: String, message: String, at: TimestampMs },
    Lagged,                                // watch skipped events -> resync
    Ended { error: Option<RuntimeError> }, // stream closed -> watcher reconnects (not after NotImplemented: permanent)
}
pub struct RuntimeExtension { pub name: String, pub version: String }
pub struct RejectReason { pub code: String, pub message: String }   // gRPC code name; message safe-truncated (256)
pub struct RuntimeInfo {
    pub runtime: &'static str,             // "openshell"
    pub version: String,
    pub compute_driver: String,
    pub extensions: Vec<RuntimeExtension>,
    pub governed: bool,
    pub missing: Vec<String>,
}
pub struct AdoptedSandbox { pub observation: SandboxObservation, pub agent: Option<AgentId>, pub generation: Option<Generation> }

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime unavailable")]            Unavailable { retry_after: Duration },
    #[error("runtime rejected the request")]   Rejected { reason: RejectReason },     // INVALID_ARGUMENT/FAILED_PRECONDITION
    #[error("runtime denied the request")]     Denied { reason: String },            // PERMISSION_DENIED (interceptor/role)
    #[error("not found")]                      NotFound,
    #[error("already exists")]                 AlreadyExists,
    #[error("conflict")]                       Conflict,                              // ABORTED (resource_version)
    #[error("deadline exceeded")]              Timeout,
    #[error("runtime not governed")]           NotGoverned { missing: Vec<String> },
    #[error("protocol error")]                 Protocol { detail: String },
    #[error("not implemented: {what}")]        NotImplemented { what: &'static str }, // adapter call not built yet: permanent, never retried, never success
}

#[async_trait]
pub trait Runtime: Send + Sync {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError>;
    async fn ensure_project(&self, p: &ProjectRuntimeSpec, op: OpId) -> Result<WorkspaceRef, RuntimeError>;
    async fn delete_project(&self, w: &WorkspaceRef, op: OpId) -> Result<DeleteOutcome, RuntimeError>;
    async fn create_agent(&self, d: &AgentDeployment, w: &WorkspaceRef, op: OpId) -> Result<SandboxObservation, RuntimeError>;
    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError>;
    async fn update_policy(&self, s: &SandboxRef, d: &AgentDeployment, expected_resource_version: u64, op: OpId)
        -> Result<PolicyRevision, RuntimeError>;
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError>;
    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError>;
    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError>;
    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError>;
    async fn register_provider(&self, w: &WorkspaceRef, p: ProviderRegistration, op: OpId) -> Result<ProviderRef, RuntimeError>;
    async fn rotate_provider(&self, w: &WorkspaceRef, p: ProviderRotation, op: OpId) -> Result<RotationReport, RuntimeError>;
    async fn delete_provider(&self, w: &WorkspaceRef, name: &ProviderName, op: OpId) -> Result<DeleteOutcome, RuntimeError>;
    async fn provider_status(&self, w: &WorkspaceRef, name: &ProviderName) -> Result<ProviderRuntimeStatus, RuntimeError>; // design/08 §2.4
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent>;   // core's alias over futures-core::Stream
    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError>;  // labelled only (RTM-003)
}
```

`ProviderRegistration`, `ProviderRotation`, `ProviderRef`, `RotationReport` and `ProviderRuntimeStatus` are design/08 §2.4's types (R48). The secret values inside `ProviderRegistration`/`ProviderRotation` are `SecretString`/`Zeroizing` buffers that implement `Debug` as `"[redacted]"`, no `Display`, no `Serialize`, and are moved (not cloned) into the adapter (RTM-005).

### 2.8 Write-intent registry (shared with doc 07)

```rust
// fort-core/src/write_intent.rs (M01d's Owns; design/07 §2.1 names the same module)
pub enum WriteKind { CreateSandbox, DeleteSandbox, UpdatePolicy, CreateProvider, UpdateProvider,
                     DeleteProvider, ImportProviderProfiles, UpdateProviderProfiles, DeleteProviderProfile,
                     ConfigureProviderRefresh, RotateProviderCredential, DeleteProviderRefresh }
pub struct WriteIntent {
    pub kind: WriteKind,
    pub request_id: OpId,
    pub workspace: String,        // "" for platform-scoped profile writes
    pub target: String,           // sandbox name | provider name | sorted profile ids joined by ","
    pub fingerprint: String,      // CreateSandbox/UpdatePolicy: the `fort.io/intent-hash` annotation; else ""
    pub sandbox_id: String,       // DeleteSandbox: the id of the sandbox being deleted, when the adapter knows it; else ""; never part of the match (SPA-619)
    pub registered_at: MonotonicInstant,  // set by register() from the registry's Clock
}
pub struct IntentsFull;                                                     // "write-intent registry full"
pub struct WriteIntents { /* ttl, capacity, Arc<dyn Clock>, Mutex<HashMap<OpId, WriteIntent>> */ }
impl WriteIntents {
    pub fn new(ttl: Duration, capacity: usize, clock: Arc<dyn Clock>) -> Self; // DEFAULT_TTL = 30 s; DEFAULT_CAPACITY = 4,096 (interceptor.intent_capacity)
    pub fn register(&self, i: WriteIntent) -> Result<(), IntentsFull>;      // before every attempt; drops expired first; a new id beyond capacity → IntentsFull, adapter returns Unavailable (write not attempted, design/07 §4)
    pub fn consume(&self, kind: WriteKind, id: OpId, workspace: &str, target: &str, fingerprint: &str) -> bool; // single use, all fields must match, not expired (Clock)
    pub fn consume_intent(&self, kind: WriteKind, id: OpId, workspace: &str, target: &str, fingerprint: &str) -> Option<WriteIntent>; // the same, returning the intent (its `sandbox_id`); `consume` is `consume_intent(..).is_some()`
    pub fn sweep(&self, now: MonotonicInstant);                                       // drop entries older than ttl (30 s)
}
```

The adapter registers an intent immediately before every attempt of every interceptable write and the interceptor consumes it in `validate` (ICP-004, doc 07). OpenShell re-runs interceptors on `request_id` replays (`crates/openshell-server/src/multiplex.rs:447`, test `mutation_replay_revalidates_interceptors_and_observes_commit_once` at `:1904`), so each retry re-registers.

### 2.9 Store repositories owned by this doc

`ProjectRepo`, `BundleRepo`, `AgentRepo`, `SandboxMapRepo`, `RuntimeOpRepo` and `ProbeRepo` are defined in **design/15 §2.5.3 — the only definition** (signatures, `StoreError`, unit-of-work list); their record types live in `fort-store::types` (design/15 §2.5.2) or `fort-core` (R78). This doc only states what it needs from them: `commit_apply` returns the `AgentIds` of the bundle (R80); `AgentRepo::desired_all` and `ToolServerRepo::desired_all` exclude project `fort-probe` (§3.5.1); `ProbeRepo` is the only writer of `fort-probe` rows (R79). Every trait has a fake in `fort-testkit` that passes `fort_store::conformance` (design/15 §2.5). `ToolServerRepo` is owned by doc 10; `StopRepo` by doc 03; `IdentityRepo` by doc 05; `LedgerRepo` by doc 04.

### 2.10 Interfaces consumed from other docs

Each interface has exactly one definition, in the doc named here; this section only lists them (R78).

| Interface | Definition | Crate |
|---|---|---|
| `Authenticator::authenticate(&RequestCredentials) -> Result<Caller, AuthnError>` | design/05 §2.8 | `fort-authn` |
| `Authorizer::{check, allowed_projects}` (implements core `PermissionCheck`) | design/05 §2.13 | `fort-authz` |
| `DecisionSink`, `DurableSink`, `EvidenceIngest` | design/04 §2.7 | `fort-core::ledger` (impl `fort-ledger`) |
| `compile`, `diff`, `runtime_intents(ir) -> Vec<(AgentKey, RuntimeIntent)>` (ids are assigned by `commit_apply`) | design/01 §3.1, §2.8 | `fort-warden-policy` |
| `intent_hashes(&RuntimeIntent, LandlockCompatibility) -> Result<IntentHashes, HashError>` | §3.4 of this doc (the only signature and definition; module `ir::hash`, design/01 §6.1) | `fort-warden-policy` |
| `StopSwitch`, `GenerationListener` | design/03 §2.1 | `fort-core::approval` (impl `fort-warden-approvals`) |
| `ToolHost` | design/10 §2.2 (the only definition; it returns `ToolServerStatus` and has `subscribe()` for the "toolhost events" queue trigger, §3.8) | `fort-toolhost` |

Facts committed together with a state.db change (applies incl. `bundle_applied`, stops, identity) go through `ledger_outbox` in the same transaction (LED-017), not through the sinks.

### 2.11 CLI `fort`

Global flags (every command): `--context <name>` (default `default`; contexts in `$XDG_CONFIG_HOME/fort/config.toml`, design/05 §2.3), `--server <host:port>` (overrides the context's server; default `127.0.0.1:7443`), `-o, --output <table|json|yaml>` (default `table` on a TTY, `json` otherwise), `--json` (= `-o json`), `--project <id|name>` (default from the context), `--timeout <dur>` (default `30s`), `--no-color`, `-q, --quiet`, `--socket` (use `/run/fort/admin.sock`, break-glass). JSON output is the proto3 JSON of the response message (stable, camelCase); streams print NDJSON, one response per line. Exit codes: `0` ok, `1` error, `2` usage, `3` unauthenticated, `4` permission denied, `5` not found, `6` invalid/conflict (including a request over a size limit, `PAYLOAD_TOO_LARGE`), `7` unavailable (including rate limiting), `10` verification failed, `130` interrupted (`8` is unused). Exceptions, which take precedence: `fort policy validate` and `fort policy diff` use design/01 §2.12's codes (validate 0 valid / 1 errors / 2 usage / 4 I/O; diff 0 no semantic change / 1 changes / 2 widenings with `--fail-on-widening` / 3 either side invalid / 4 I/O), `fort ledger verify` uses design/04 §2.11's (0 / 1 / 2 / 3), and `fort doctor` (including `--probe`) uses design/11 §3.6 and design/16 §2.3. Commands owned by another doc (policy: design/01 §2.12, ledger: design/04 §2.11, providers: design/08 §2.2, tool secrets: design/10 §2.4, approvals: design/03 §2.7) take that doc's flags; this table fixes the spelling (RESOLUTIONS R44) and the RPCs.

| Command | Flags | RPC |
|---|---|---|
| `fort login` | `--server`, `--context`, `--issuer`, `--reset-trust`, `--token-stdin` | `SystemService.GetAuthConfig` (discovery) → OIDC device flow (doc 05) → `IdentityService.WhoAmI`; pins CA (AUTH-003) |
| `fort logout` | — | local only |
| `fort whoami` | — | `IdentityService.WhoAmI` |
| `fort status` | — | `Health`, `GetRuntimeInfo`, `GetStats` |
| `fort init [dir]` | `--example <sre>`, `--force` | local (doc 14) |
| `fort policy validate [dir]` | design/01 (`--server`, `--strict`, `--format`) | local compile; `--server` → `PolicyService.ValidateBundle` |
| `fort policy diff` | design/01 (`--from`, `--to`, `--offline`, `--fail-on-widening`) | `PolicyService.DiffBundle` (local with `--offline`) |
| `fort policy compile` / `hash` | design/01 | local only |
| `fort policy show` | `--source <out.tar>` | `GetActiveBundle` |
| `fort explain agent <agent>` | `--from <dir>` (local compile, no RPC) | `ExplainAgent` (design/16 §2.2) |
| `fort apply [dir]` | `--yes`, `--allow-removals` (confirms removing projects, API-012; `--yes` never does), `--dry-run`, `--expected-hash <h>`, `--wait`, `--wait-timeout <dur>` (default `10m`) | `GetActiveBundle` (expected hash) → `ApplyBundle`; `--wait` → `WatchAgents` until every affected agent is settled (RUNNING/STOPPED/COMPLETED with its live sandbox running the applied intent, `deployed_intent_hash == intent_hash`), FAILED/CRASHED, or removed |
| `fort project create <name>` | `--wait` (until `READY`, exit 7 on timeout), `--wait-timeout <dur>` (default `10m`) | `CreateProject`; `--wait` → `GetProject` every 250 ms |
| `fort project list` / `get <p>` | `--include-deleted` | `ListProjects` / `GetProject` |
| `fort agent list` | `--state <s>…`, `--include-deleted` | `ListAgents` |
| `fort agent get <agent>` | — | `GetAgent` (`<agent>` = id or `project/name`, resolved via `ListAgents`) |
| `fort agent watch [agent…]` | — | `WatchAgents` |
| `fort agent restart <agent>` | `--in-place`, `--wait` | `RestartAgent` |
| `fort agent stop <agent>` | `--reason`, `--wait` | `StopAgent` |
| `fort agent stop --all` | `--reason`, `--yes` | `StopAll` |
| `fort agent release <agent>` | `--reason` | `ReleaseAgent` |
| `fort agent release --all` | `--reason` | `ReleaseAll` |
| `fort tool list` / `get <tool-server>` | — | `ListToolServers` / `GetToolServer` |
| `fort tool secret set <project>/<name>` / `list <project>` / `rm <project>/<name>` | design/10 §2.4 (`--kind`, `--from-file\|--from-stdin\|--from-env`) | `PutToolSecret` / `ListToolSecrets` / `DeleteToolSecret` |
| `fort tool logs <tool-server>` | `--follow`, `--since` | `GetToolLogs` |
| `fort tool restart <tool-server>` | — | `RestartTool` |
| `fort approval list` | `--state`, `--agent` | `ListApprovals` |
| `fort approval get <id>` / `watch` | `--raw` | `GetApproval` / `WatchApprovals` |
| `fort approval approve <id>` | `--for-run`, `--comment` | `BeginDecision(APPROVE)` → prints the binding summary, URL + code → polls `GetChallenge` until COMPLETED/FAILED (Ctrl-C → `CancelChallenge`); on COMPLETED prints the outcome, `Approval recorded: 1 of 2. It needs 1 more approver.` below quorum (design/03 §2.7, §3.15) |
| `fort approval deny <id>` | `--comment` | `BeginDecision(DENY)` → `GetChallenge` (same) |
| `fort ledger query` | design/04 (`--stream`, `--agent`, `--kind`, `--since`, `--until`, `--reason-code`, `--approval`) | `QueryLedger` |
| `fort ledger streams` | `--project` | `ListStreams` |
| `fort ledger checkpoint <stream>` | `--seq` | `GetCheckpoint` |
| `fort ledger verify PATH` | design/04 (`--key`, `--baseline`, `--strict`) | offline (doc 04), no RPC |
| `fort ledger verify --online --stream <stream>` | `--from`, `--to` | `VerifyRange` |
| `fort ledger export` | design/04 (`--stream`, `--agent`, `--project`, `--since`, `--until`, `--out`, `--format`) | `ExportLedger` |
| `fort provider list` / `get <name>` | — | `ListProviders` / `GetProvider` |
| `fort provider add <kind> [--name N]` | design/08 §2.2 (secrets from file, env or stdin only, PRV-004) | `RegisterProvider` |
| `fort provider rotate <name>` | design/08 §2.2 | `RotateProvider` |
| `fort provider delete <name>` | `--yes` | `DeleteProvider` |
| `fort identity principals` | — | `ListPrincipals` |
| `fort identity principal disable\|enable <principal>` | — | `DisablePrincipal` / `EnablePrincipal` |
| `fort identity sa create <name>` / `delete <sa>` | `--display` | `CreateServiceAccount` / `DeleteServiceAccount` |
| `fort identity token issue <service-account>` | `--ttl`, `--description` | `IssueToken` (token printed once to stdout) |
| `fort identity token list` / `revoke <id>` | `--principal` | `ListTokens` / `RevokeToken` |
| `fort identity slack link` | — | `LinkSlackUser` (self-service: prints the one-time code to send from Slack, AUTH-011) |
| `fort identity slack unlink [principal]` | — | `UnlinkSlackUser` |
| `fort role list` / `put <file.yaml>` / `delete <name>` | — | `ListRoles` / `PutRole` / `DeleteRole` |
| `fort role bind <role> --user <principal>\|--oidc <issuer-name>/<subject>\|--group <issuer-name>/<group>\|--sa <service-account> --scope <global\|project:p>` | — | `BindRole` (`Subject` oneof; a group always names its issuer, RBAC-010) |
| `fort role bindings` / `unbind <binding-id>` | — | `ListRoleBindings` / `UnbindRole` |
| `fort system info` / `stats` | — | `GetRuntimeInfo` / `GetStats` |
| `fort mcp` | `--context`, `--project`, `--read-only` | operator MCP server (doc 09) |
| `fort doctor --probe` | `--json`, `--keep-on-failure` | doctor checks (doc 11) then `SystemService.RunProbe` (design/16 §2.3) |
| `fort up`, `doctor`, `upgrade`, `backup`, `admin`, `logs`, `down`, `uninstall` | — | doc 11 §2.1 (`attach` is v0.x, design/11 §1; `keys rotate` is v0.x, roadmap; key rotation in v0 is `fort up --rotate`) |
CLI configuration and credentials are design/05 §2.3 (RESOLUTIONS R40): `$XDG_CONFIG_HOME/fort/config.toml` (0600) with `[contexts.<name>] server, ca_fingerprint (pinned, AUTH-003), issuer, project, output`, and `credentials/<context>.json` (0600, directory 0700, AUTH-008).

---

## 3. Behaviour

### 3.1 Daemon composition — task layout

One multi-thread tokio runtime (`daemon.worker_threads`, default `min(available_parallelism, 8)`). Every task is spawned on a `tokio_util::task::TaskTracker` with a child of one root `CancellationToken`.

| Task | Owner doc | Cancellation group |
|---|---|---|
| `api_server` (`api.listen`, default `127.0.0.1:7443`, TLS, gRPC + HTTP `/healthz` `/readyz`) | 06 | `ingress` |
| `metrics_server` (`127.0.0.1:7449`, plain HTTP `/metrics`, loopback only, unauthenticated; RESOLUTIONS R23) | 06 | `ingress` |
| `admin_socket_server` (`/run/fort/admin.sock`, same router) | 06 | `ingress` |
| `gate_server` (`127.0.0.1:7444`, supervisor middleware) | 02 | `enforcement` |
| `interceptor_server` ×2 (`/run/fort/icp/validate.sock`, `/run/fort/icp/audit.sock`; R1) | 07 | `enforcement` |
| `otlp_receiver` (`127.0.0.1:7417`) | 04 | `ingest` |
| `relay` (`<docker0>:7450`) | 10 | `ingest` |
| `ledger_writer` (single writer to `ledger.db`), `checkpointer` | 04 | `ledger` (last) |
| `approvals_sweeper` (expiry), `slack_client` | 03 | `background` |
| `toolhost_supervisor` | 10 | `background` |
| `reconciler` (queue + workers + resync timer + drift timer) | 06 | `control` |
| `runtime_watchers` (one per live sandbox, owned by reconciler) | 06 | `control` |
| `watch_hub` (fan-out for `Watch*` RPCs) | 06 | `ingress` |
| `watchdog` (sd_notify `WATCHDOG=1`) | 06 | `ingest` |
| `signals` (SIGTERM/SIGINT → shutdown; SIGHUP → the gate's and the interceptor's JWT key files re-checked as at start-up (SEC-005), then reloaded; a refused or unparsable replacement keeps the keys in force) | 06 | — |

**M08e2b restriction control.** Construct one `Arc<RestrictionControl>` before
runtime consumers and pass its wrapped Runtime to those consumers. Mandatory
`ReconcilerDeps.control` and `probes` let the same control bootstrap before worker
attachment. Bootstrap is idempotent only for the same collaborators; cancellation
or a different context refuses attachment. Its constructor token owns the control
lifetime, including independently tracked Stop calls. Retain the daemon AdoptGate,
RuntimePoll projection and existing progress/watchdog hooks.

Unknown observations/inventory hold permissive writes. Paired fresh observations
clear only their matching causes; every positive sighting invalidates older clearing
polls. Mapped, pending-create, uncertain-create, probe-leftover and discovery readers
publish independently. Each target's immutable identity, episode and observation
bind its verification proof; separate read/dispatch owners prevent old work from
clearing a newer attempt. Mandatory evidence precedes a final serialized receipt
claim, and the tracked call rechecks that owner immediately before issuance. Stop
responses, result persistence and worker follow-up have independent owners; held
metadata, enumeration, another target or worker bookkeeping cannot block dispatch.
`global_policy_active` reports absence for the exact gRPC `NOT_FOUND`, and for an OK answer
whose revision is `SUPERSEDED` with `active_version` 0 (a deleted global policy); any other
OK answer that carries a revision is a policy in force, whatever its status (`LOADED`,
`PENDING`, `FAILED`, unspecified, or one the client does not know); errors, malformed answers
(OK with no revision) and unsupported implementations remain unknown. The live answers on
OpenShell v0.1.5 (M18c's `e2e_global_policy_absence_vs_active`, runs 22, 25 and 28, SPA-647): no
global policy ever set is `NOT_FOUND`; a set one is a revision that is `LOADED` within
milliseconds, with the response's `active_version` 0 (the field is "for this sandbox" and a
global query names none); deleting it answers `deleted: true` and keeps the revision as
`SUPERSEDED` with `active_version` 0, so the status never returns to `NOT_FOUND`. A
`SUPERSEDED` revision with an `active_version` above 0 still counts as in force. Run 28 also
shows set, delete, set again (and set A, delete, set B) giving a `LOADED` revision with a higher
version each time. Accepting `SUPERSEDED` with `active_version` 0 as the second no-global-policy
answer is the owner's decision on #419 (`Decision: 1 yes`).
The gateway's Stop RPC still names a sandbox rather than accepting an atomic id condition. Recheck the exact identity
with the accepted one-second budget; timeout may retain only previously verified
ownership. Readable mismatch and unverified create/discovery never get blind writes.
The external name-based read-to-write race remains a published-surface limitation.

### 3.2 Start-up ordering (F7 + OPS-004 + OPS-003)

Each step either succeeds or the process exits non-zero with one `error` log line naming the step; systemd restarts it (`Restart=on-failure`).

```text
 1. parse args; load /etc/fort/fortd.toml + FORT_* env; validate every key                 (exit 78 EX_CONFIG)
 2. init tracing (journald JSON); log version, config hash (sha256 of effective config, no secrets)
 3. single instance: flock(/run/fort/fortd.lock)                                          (exit 75 if held)
 4. key/secret files: exist, owner and mode per SEC-005 (design/12 §6); compute operator cert
    fingerprint = hex(sha256(leaf DER)) for doc 07 pinning
 5. stores (OPS-004), for state.db then ledger.db:
      a. open with PRAGMA journal_mode=WAL, foreign_keys=ON, busy_timeout, synchronous
      b. read applied migration versions; if max(applied) > max(embedded) -> exit 78 (schema newer)
      c. if pending migrations: VACUUM INTO backups/<db>-<schema_version>-<UTC yyyymmddThhmmssZ>.db
         (consistent snapshot incl. WAL; EXTEND_TIMEOUT_USEC is sent throughout the backup, the check and the migrations), fsync, verify (state.db: PRAGMA integrity_check; ledger.db: PRAGMA quick_check +
         hash-chain and checkpoint re-verification, M0 finding 14), prune to newest
         store.backups_keep (5); backup failure -> exit 78 (OPS-004, OPS-009; design/11 §3.10)
      d. sqlx::migrate!() — each migration in its own transaction; a failure rolls it back,
         keeps the backup and exits 78 (design/15 §4)
 6. ledger: open streams, verify the tail entry hash of each stream (O(streams)); clock check:
    if now < max(entry.ts) - daemon.clock_skew_tolerance (60 s) -> exit 1 (clock went backwards)
 7. finish staged applies (§3.13 recovery: commit if bundle + diff are stored, else abort; no ledger
    lookup, R53) — before anything reads the active bundle
 8. load: active bundle -> PolicyIr -> PolicyEngine::load (Cedar); stops (STP-002); grants and
    pending approvals (doc 03); identities, roles, bindings (doc 05); then the start-up re-hash
    `fort_api::services::apply::rehash_desired` with the current config (§3.13, R90, R100); `probe_runs =
    ProbeRepo::leftovers()` (runs of earlier processes — read before any listener serves, so it never names a run
    started by this process; §3.5.1, R97)
 9. construct services: gate (doc 02), ControlPlaneGuard (doc 07), API router + AuthzLayer, reconciler (idle),
    toolhost with `ForbiddenCache::rebuild(active IR)` (design/10 §3.10, R88); one `probe_mutex: ProbeMutex`
    shared by `services::system_probe` and the step 14 task (§3.5.1, R101)
10. bind ALL listeners (ARC-007 addresses): 127.0.0.1:7444, 127.0.0.1:7417, /run/fort/icp/validate.sock,
    /run/fort/icp/audit.sock, admin.sock, <docker0>:7450, api.listen, 127.0.0.1:7449 (metrics);
    set socket modes/groups (design/11 §3.3); any bind failure -> exit 1
11. start serving on all listeners
12. ledger: append system `daemon_start` {version, boot_id, config_hash, previous_stop (ts | null),
    downtime_ms}  — await durable
13. sd_notify(READY=1) and `/readyz` Ready, after step 14's task has started the reconciler and the tool
    containers are adopted, but at most 60 s after it was spawned (`StartOptions::settle`), and not while
    `Runtime::info()` is unreachable: the gateway starts only after READY (design/11 §3.7.2) and the cleanup
    waits for it. So "ready" means the reconciler is serving (M18d run 10)                  (OPS-003)
14. spawn the start-up runtime task before step 13's READY (never fails start-up, R97): `wiring::probe::cleanup(probe_runs, probe_mutex)` →
    `startup_probe_cleanup` (§3.5.1, R89, R97), which first waits for Runtime.info() with backoff 1 s .. 30 s
    (forever; logs every failure at warn, at most once per 60 s), then cleans the leftovers — a failure is logged,
    ledgered and retried in the background; then `Reconciler::spawn` in every case; then adoption (§3.8) and
    convergence
15. start watchdog: ping every WatchdogSec/2 only while (store write probe < 1 s, the gate, ledger
    writer, OTLP receiver, interceptor and approval sweeper each progressed within 15 s, and the
    reconciler is healthy: with no lease open its idle workers ticked within 60 s; with a lease open
    no lease has gone more than one *step allowance* without completing a step; or the reconciler —
    or the step 14 task — is waiting for the runtime, which means the runtime is down as the status
    task reports it, never that a call is slow). The allowance is computed once from `fortd.toml`:
    the largest single wait a step can contain (a whole tool-server `ensure`, the readiness and delete
    waits) plus the OpenShell retry schedule for the most RPCs one runtime method makes, floor 30 min.
    It is logged at start-up, sent as `x-fort-reconciler-lease-allowance-seconds` on `/readyz`, and
    exposed as the gauge `fort_reconciler_lease_allowance_seconds`. The paginated `adopt` of the
    start-up cleanup reports each completed page, so a listing of any length stays healthy while a
    page that hangs stalls after one allowance (M08i3).
```

Readiness never depends on the OpenShell gateway: systemd starts the gateway after `fortd` is READY (architecture §A `After=fortd`), and the gateway refuses to start unless our interceptor and middleware answer `Describe` (`crates/openshell-gateway-interceptors/src/plan.rs:218-234`).

### 3.3 Shutdown ordering (SIGTERM; total budget `daemon.shutdown_timeout` = 25 s < systemd `TimeoutStopSec=30`)

```text
1. sd_notify(STOPPING=1); /readyz -> 503; Health.status = SHUTTING_DOWN
2. ingress: stop accepting new API connections/calls; in-flight unary calls get api drain (5 s);
   Watch streams end with UNAVAILABLE/SHUTTING_DOWN
3. control: cancel reconciler at once (<= 10 s for its tasks to exit); an in-flight runtime call is
   dropped, not finished: it was journaled before it was sent (RTM-011), and the next start's
   reconciler settles the open op once; watchers stop
4. enforcement: gate drains in-flight evaluations (<= 5 s), then closes; interceptor sockets close
   (gateway writes now fail closed — nobody else should be writing)
5. ingest: OTLP receiver and relay stop; toolhost leaves tool containers running
6. ledger: flush the queue; append system `daemon_stop` {boot_id, reason}; checkpoint every
   stream with new entries; close ledger.db
7. state.db: PRAGMA wal_checkpoint(TRUNCATE); close; exit 0
```

Every wait has its own bound, and all of them `daemon.shutdown_timeout`; a group past its bound is logged with its live task count and not waited for further. `daemon_stop.drained` says what that guarantees. With `drained = true`, every producer of the `system` stream has finished, so `daemon_stop` is its last entry from this run. With `drained = false`, an overdue producer may still append, on any stream, until the writer's `close()` returns; the next start's `previous_stop.clean` is computed from whether the last `system` entry is `daemon_stop`, so a late entry marks the stop unclean. A record the closed writer refuses is counted in one error line, never lost silently. Before `daemon_stop`, the outbox barrier (`wake_outbox`, then a forced `system` checkpoint) seals every outbox row already committed.

Agent sandboxes keep running while `fortd` is down; their governed tool calls fail closed: OpenShell v0.1.5 dials the relay (inside `fortd`) before it calls the middleware, so the call's connection is closed with no response (SPA-661); their direct model calls are unaffected (F4).

### 3.4 Desired versus actual

```rust
pub struct DesiredAgent {
    pub record: AgentRecord,               // from AgentRepo (written at apply commit)
    pub deployment: AgentDeployment,       // spec + RuntimeIntent + hashes
    pub present: bool,                     // false => removed from bundle
    pub stop: Option<StopScope>,           // from StopSwitch (doc 03)
    pub restart_request: Option<RestartRequest>, // RestartAgent, consumed once
    pub tool_deps: Vec<ToolServerId>,
    pub provider_deps: Vec<String>,
}
pub struct ObservedAgent {
    pub sandbox: Option<SandboxRecord>,    // our mapping
    pub runtime: Option<SandboxObservation>,
    pub policy: Option<PolicyObservation>,
    pub open_op: Option<RuntimeOp>,
    pub tools_ready: bool, pub providers_present: bool, pub project_ready: bool,
    pub governed: bool,                    // RuntimeInfo.governed && !global_policy_active
    pub extension_auth: ExtensionAuthView, // M0 finding 12: degraded flag, exit (confirmed or quiet), hold start, and
                                           // whether row 17b already restarted this sandbox for this outage (§3.16)
}
```

Hashes (computed by the pure `fort_warden_policy::ir::hash::intent_hashes(&RuntimeIntent, LandlockCompatibility) -> Result<IntentHashes, HashError>` (an intent JCS cannot write is an error, never a partial hash; the apply is refused) when the API commits an apply, and again at every start-up with the current config (`services::apply::rehash_desired`, §3.13, R90, R100), and recorded in `agents`; the reconciler copies them into `AgentDeployment.hashes`, the adapter writes them into annotations, and the planner compares stored values, so neither the API nor the reconciler depends on the adapter, R78):

- `intent_static_hash` = sha256(JCS of the RuntimeIntent fields that require a new sandbox: image, argv, env, resources, restart, providers, binaries) plus `HostEnv.landlock_compatibility`: one JCS object with those members and `landlock_compatibility`. Every filesystem, Landlock and process field is static — any change to one recreates the sandbox, never `UpdateConfig`: at v0.1.5 a live `UpdateConfig` that **adds** filesystem paths is accepted and reported `LOADED` but not enforced (only `process` changes and removed read-write paths are rejected), so revision status is never evidence of filesystem state (M0 L-G4, `spike/evidence/L-G4/`). v0 fixes these fields (§3.12.3); a later schema version adds them to this hash.
- `intent_network_hash` = sha256(JCS of egress rules, tool endpoints and the middleware entry config **excluding** `bundle_hash`). The entry's `agent_id` and `generation` are not in the intent (they are fixed for one sandbox incarnation), so the policy part of the entry is its `kind`: the hashed object is `{egress, tool_endpoints, middleware: {kind: "mcp"}}`.
- `intent_hash` = sha256(`intent_static_hash` ‖ `intent_network_hash`) — displayed and annotated.
- `Agent.deployed_intent_hash` is the same hash read from the agent's live `sandboxes` row (`hashes.intent_hash`, set at creation by `link` and by every loaded revision by `record_policy`, row 11), `""` with no live sandbox. A client compares it with `intent_hash` to tell that the sandbox runs the desired intent (`fort apply --wait`, SPA-353).

`agents.bundle_hash` changes only when the agent's `intent_hash` changes. `agents.policy_apply_id` (design/15) is separate: `commit_apply` sets it to the committing apply whenever that apply's `agent_desired` for the agent is `added` or `changed` in any section — `static`, `network` **or `rules`** (the agent's effective rules, which include every ruleset that applies to it) — so APR-003 rule (a) names whoever last changed what the agent may do, including rules-only changes (design/03 §3.8, R73). An apply that does not change an agent causes no runtime write for it (RTM-002). This is POL-006's definition of the entry's `bundle_hash` (RESOLUTIONS R9): the gate compares it with `sandboxes.bundle_hash` as an identity check only. Tool rules are always evaluated from the active bundle, which `PolicyService.Apply` loads into the gate right after `commit_apply` (ENF-023, R58), so a rules-only apply takes effect on the next call without any runtime write.

### 3.5 Per-agent state machine

States (`fort-core::AgentState`): `pending`, `creating`, `running`, `updating`, `restarting`, `crashed`, `stopping`, `stopped`, `deleting`, `deleted`, `failed`, `completed`. Terminal: `deleted`. Operator-gated: `crashed`, `failed` (leave via apply or `RestartAgent`).

| # | From | Event / condition | Action | To |
|---|---|---|---|---|
| 1 | (new row at apply) | agent added | — | `pending` |
| 2 | `pending` | deps not ready (project, tools, providers, governed) | set `state_reason` (`waiting_for_project` / `waiting_for_tool_server` / `waiting_for_provider` / `runtime_not_governed`) | `pending` |
| 3 | `pending` | deps ready, not stopped | `begin_generation` (gen+1, op issued) → `create_agent` | `creating` |
| 4 | `pending` | stopped | — (nothing to create) | `stopped` (no sandbox) |
| 5 | `creating` | create returned + phase Provisioning/Starting | link sandbox; start watcher | `creating` |
| 6 | `creating` | phase Ready and revision Loaded with recorded hash | ledger `deployed`; a sandbox with nothing recorded yet records revision 1 with the intent and bundle it was created with (an apply since then follows, rows 10, 13) | `running` |
| 7 | `creating` | Rejected (INVALID_ARGUMENT / FAILED_PRECONDITION) | finish op failed; ledger `deploy_failed` | `failed` |
| 8 | `creating` | Unavailable | retry same op id (RTM-006) with backoff. An uncertain answer (`Timeout`, OpenShell's `REQUEST_OUTCOME_UNCERTAIN`) is never retried under its id: it is settled by name. Ours is linked; if absent, it ends `create_lost` after `reconciler.uncertain_settle_window` (60 s) and the next create is a new op (SPA-620) | `creating` |
| 9 | `creating` | phase Error, or not Ready within `ready_timeout` (5 m) | delete sandbox; failure_count+1 | `pending` (backoff) or `crashed` if limit |
| 10 | `running` | `intent_network_hash` changed, static unchanged | ledger `policy_update_requested` → `update_policy` | `updating` |
| 11 | `updating` | revision Loaded with new hash, its provenance naming the agent's current `fort.io/intent-hash` and `fort.io/bundle-hash` (or no revision pending and the sandbox already has the desired network hash; an update with no revision after `ready_timeout` is requested again) | ledger `policy_updated`; `record_policy` of the Loaded revision (the sandbox row takes the new hashes) | `running` |
| 12 | `updating` | revision Failed (LKG still active) | ledger `policy_update_failed`; retry ×3 then | `failed` (sandbox kept running on LKG policy, see §4) |
| 13 | `running`/`updating` | `intent_static_hash` changed, or providers/image drift, or RestartAgent(RECREATE) | ledger `redeploy_requested` → stop → delete | `deleting` (then 3 with gen+1) |
| 13a | any status that may hold a sandbox (after the restrictive rows 19–20, 23–25, 27, 29) | the mapped sandbox's `fort.io/openshell` label is missing or not the pinned OpenShell version (created by an older Fort, design/11 §3.15.2; M26a) | before the governance and readiness checks: `agent_stop_requested` → `stop` (stop purpose `runtime_upgrade`, accepted only after a fresh read proves that sandbox's own label is old). Once governed and ready: `crashed`/`failed`/`completed` without a RestartAgent stop only; every other status, and those with one (consumed here), ledger `redeploy_requested{cause: runtime_upgraded}` → stop → delete. A journalled Start of such a sandbox is ended, never sent; `dispatchable` refuses one. | unchanged (stop only), or `deleting` (then 3 with gen+1) |
| 14 | `running` | phase Starting with restart_count > last seen | ledger `agent_restarted` {restart_count, exit_code} | `restarting` |
| 15 | `restarting` (entered too when `running`/`updating` see the sandbox stopping, provisioning or starting with no restart; past `ready_timeout` → 18, as is a released stop whose sandbox never leaves Stopping; the stop's deadline is `ready_timeout` from the latest Stop, kept in `next_attempt_at`) | phase Ready | — | `running` |
| 16 | `restarting` (also `running`, `creating`, and `failed` with its last-known-good sandbox) | `crash_loop_limit` (10) consecutive restarts: restart_count minus its value when the sandbox last ran stably (§3.7) | ledger `agent_crash_loop` → `stop` | `crashed` |
| 17 | `running` (also `creating` before Ready was seen, `updating`, `restarting`, and `stopping`/`stopped` once released) | phase Completed (exit 0, policy never/on_failure), with no newer deployment (13) or pending RestartAgent (28) | ledger `agent_completed` | `completed` |
| 17c | as 17 | the workload exited non-zero: phase Completed with a non-zero exit code, or phase Error with one under `restart: never` (owner decision, #106) | ledger `agent_completed {exit_code}`; not recreated, and not started again if the runtime later shows the sandbox Stopped (only a last-known-good sandbox, reason `policy_update_failed` or `deploy_failed`, is) | `failed` |
| 17a | `running`/`restarting` | phase Error with reason `StartFailed` within `gateway_restart_window` (10 m) after the runtime adapter lost and re-established its gateway connection (watch streams broke, then GetGatewayInfo answered again) | ledger `sandbox_restart_after_gateway` → `stop` then `start` (same sandbox, same generation; not counted towards `recreate_limit`); if still Error after `ready_timeout`, fall through to row 18 | `restarting` → 15 |
| 17b | `running`/`restarting` | phase Error with condition `ConfigurationReady` = False, reason `ConfigurationPending` ("Waiting for effective configuration validation"), while the degraded state `gateway_extension_auth` is set, or after its exit (`confirmed: true`, or `confirmed: false` once this sandbox was held 60 min) not yet acted on for this sandbox (§3.16; M0 finding 12) | while degraded: hold (no `start`, no `sandbox_lost`); after the exit: ledger `sandbox_restart_after_gateway` → `stop` then `start` (same sandbox and generation; once per sandbox per outage, not counted towards `recreate_limit`); if still Error after `ready_timeout`, fall through to row 18 | `restarting` → 15 |
| 17d | `running`/`restarting` | phase Error with reason `ControlSupervisorExited`: the sandbox's supervisor exited (OpenShell's Docker driver then stops the workload). A forward wall-clock step past the gateway JWT TTL (3600 s) causes it: the sandbox token the gateway minted before the step has expired and cannot be refreshed (SPA-640, M0 L-A12). No other error reason triggers it, and not when the workload exited non-zero under `restart: never` (row 17c) | while `gateway_extension_auth` is degraded, and after its exit unless `confirmed: true` or this sandbox was held 60 min (as row 17b; the sandbox is held like 17b's, so it delays the quiet exit, §3.16): hold, as its start would fail too; otherwise ledger `sandbox_restart_after_gateway {cause: supervisor_exited}` → `stop` then `start` (same sandbox and generation; `StartSandbox` mints the sandbox a fresh credential). Counted as a sandbox failure (§3.7), so past `recreate_limit` it is row 18's `crashed`. One attempt: if still Error after `ready_timeout`, row 18 | `restarting` → 15 |
| 18 | `running`/`restarting` (also `creating` with its sandbox confirmed gone; one not Ready in time stays row 9's `not_ready`) | phase Error or sandbox gone (NotFound) | ledger `sandbox_lost`; end mapping; failure_count+1 | `pending` (backoff) / `crashed` if `recreate_limit` (5) in `recreate_window` (1 h) |
| 18a | `running`/`restarting`/`creating` | sandbox stays Provisioning with admission `REJECTED` (e.g. "Effective middleware configuration is invalid" after `gateway.toml` drift) once `Runtime::info()` is governed again | ledger `sandbox_lost {reason: admission_rejected}` → `delete` (never Stop/Start: the rejection is sticky and survives config repair, Stop/Start and a fresh `UpdateConfig`; M0 L-A9) → then as row 25; a delete refused with `FAILED_PRECONDITION` "previous driver operation is still pending" is retried with backoff and reported as degraded health | `deleting` (then 3 with gen+1) |
| 19 | any live | stop switch set | ledger `agent_stop_requested` → `stop`; a sandbox already stopping, stopped or gone needs no stop (ledger `agent_stopped` / `sandbox_lost`). `creating` and `pending` keep their status, so a release resumes rows 5–9 (a `creating` sandbox restarted in place with a fresh `ready_timeout`, STP-008) or replaces a leftover (2–3) | `stopping` (`stopped` when nothing runs) |
| 20 | `stopping` | phase Stopped | ledger `agent_stopped` | `stopped` |
| 21 | `stopped` | stop released, sandbox exists (also `running`/`updating` with the sandbox stopped out of band; a newer deployment or RECREATE takes row 13 instead) | ledger `agent_start_requested` → `start` | `restarting` → 15 |
| 22 | `stopped` | stop released, no sandbox | — (a backoff the stop interrupted still applies) | `pending` |
| 23 | `stopped` | observed phase Ready/Starting/Provisioning (started out of band); not for Error or Unknown, which are not stopped again every pass | ledger `stop_violation_corrected` → `stop` (RTM-009) | `stopping` |
| 24 | any | removed from bundle (`present=false`) | ledger `agent_removal_requested` → stop → delete | `deleting` |
| 25 | `deleting` | DeleteOutcome Completed/AlreadyAbsent, or Accepted then sandbox gone (≤ `delete_wait_timeout` 10 s, polled 2 s; past it a fresh journalled delete op is issued (`delete_retry`) after a doubling backoff; a replay of the same id would only return the cached `Accepted`) | end mapping; ledger `sandbox_deleted`; if present → `pending` else ledger `agent_deleted` | `pending` / `deleted` |
| 26 | `crashed`/`failed`/`completed` | RestartAgent, or apply changes the agent's intent | reset counters; for an apply that changes a `crashed`/`failed` agent's intent hashes, `commit_apply` makes this move in the apply's own transaction (SPA-331), and the reconciler sees an ordinary `pending` agent | `pending` |
| 27 | `crashed`/`failed`/`completed` | removed from bundle | as 24 | `deleting` |
| 28 | `running` | RestartAgent(IN_PLACE) | `stop` then `start` (same generation) | `stopping` → `restarting` |
| 29 | any non-terminal | runtime not governed / global policy active | ledger `runtime_ungoverned_stop` → `stop` (not a persistent stop) | `stopping` → `stopped` with reason `runtime_not_governed`; back to `pending`/`restarting` when governed |

Every row that changes `agents.status` uses `AgentRepo::transition` with compare-and-swap on `(status, generation)`; a CAS failure re-queues the agent (another worker raced). Transitions are pure functions of `(DesiredAgent, ObservedAgent, now)` implemented in `plan::agent::plan()`, which returns `Vec<Action>`; the executor performs actions. The planner is property-tested: every reachable state has an exit, `deleted` is absorbing, and no plan ever contains `create_agent` while a live sandbox row exists (RTM-008).

`sandboxes.policy_version` and `policy_hash` are written as 0 and `""` at link, then only for a Loaded revision: row 6 for revision 1 (`record_policy`), row 11 or its settlement for the requested revision, and adoption (§3.10). A failed revision is never recorded, so `updating` reads the recorded one as the revision before the update.

An age whose start is ahead of `now` (the clock stepped back) reads as 0 up to a fixed 60 s, the default of `clock_skew_tolerance`, which the planner does not read. Further ahead, a deadline with nothing stored in `next_attempt_at` counts as passed, and a new failure still counts in the open window, which restarts from now.

### 3.5.1 Reserved project `fort-probe` (design/16, R60, R74)

`ProbeRunner` (`fort-api::probe`, design/16 §3.2) is the only writer of rows in the reserved project `fort-probe`; the reconciler never plans, repairs or deletes them during normal operation:

- **Planner, drift, crash-loop, tool servers.** `plan()`, the drift checks (§3.9), crash-loop handling (§3.7) and tool-server reconciliation (`ToolHost::ensure`/`remove`) skip every project, agent and tool server whose project name is `fort-probe`, and every sandbox labelled `fort.io/probe`. `DesiredAgent`s and desired tool servers are built only from non-probe rows (`AgentRepo::desired_all` and `ToolServerRepo::desired_all` exclude the project; toolhost adoption, design/10 §3.6, gets its desired list from the same method and never treats the probe server's container — labelled `fort.io/probe` — as an orphan), so a probe agent is never seen as "removed from the bundle" (row 24) even though the active bundle does not contain it.
- **Adoption and orphans (§3.10).** A sandbox labelled `fort.io/probe` is never adopted or linked; the orphan sweep never deletes one whose run still has rows (its `fort.io/probe` label value, = its `fort.io/apply-id`, is the `probe_id` of a `ProbeRepo::leftovers()` entry — a run in progress or one awaiting cleanup), and only the start-up cleanup deletes it; a probe-labelled sandbox with no such rows (state.db lost or restored) is an orphan (§3.10 probe branch, R102) (plus every `fort-probe` row, soft-deleted per design/15 S9; design/16 §3.2 step 9): `bins/fortd/src/startup.rs` (M08i) takes the `probe_runs` snapshot at §3.2 step 8 and, in the step 14 task, calls `wiring::probe::cleanup(&deps, probe_runs, probe_mutex, &tasks)` once the gate and toolhost are up and **before** `Reconciler::spawn`. That wiring function only calls `fort_reconciler::probe::startup_probe_cleanup` (R89, R97):

```rust
// fort-reconciler::probe — signature frozen in M01l, body M08e. `ReconcilerDeps` is the argument of Reconciler::spawn.
// ReconcileError (fort-reconciler::error, M01l): Runtime(RuntimeError) | Store(StoreError) | ToolHost(ToolHostError)
//                 | Ledger(LedgerError) | Deadline.
/// The process-wide probe mutex (R101): constructed once by `bins/fortd` wiring and shared by
/// `fort-api::services::system_probe` (held for a whole `RunProbe`) and `startup_probe_cleanup` (held per attempt).
pub type ProbeMutex = Arc<tokio::sync::Mutex<()>>;
/// One attempt. For each entry of `runs` that `ProbeRepo::leftovers()` still lists, runs the same executor steps as
/// `Handle::remove_probe` (op journal, intent and result entries, `Runtime`/`ToolHost` deletes, `GateRegistry::{end_sandbox,
/// remove_agent}`), then `ProbeRepo::remove_rows`. It deletes only sandboxes labelled `fort.io/probe` and the probe
/// tool-server container whose `fort.io/probe` value (= `fort.io/apply-id`) is the `probe_id` of an entry of
/// `runs` — never by label alone (R101). Returns the number of runs cleaned. Callable before `Reconciler::spawn`.
pub async fn cleanup_probe_leftovers(deps: &ReconcilerDeps, probes: &dyn ProbeRepo, runs: &[ProbeIds]) -> Result<u32, ReconcileError>;
/// The start-up failure policy (R97); never fails start-up. Waits for `Runtime::info()` with the reconciler's start-up
/// backoff (1 s .. 30 s, forever), then makes one `cleanup_probe_leftovers` attempt over `runs` (the §3.2 step 8
/// snapshot, so a run started by this process is never touched). Every attempt, the first and each retry, holds `lock`
/// (the probe mutex) for its whole duration, so it never overlaps a `RunProbe` (R101). On Err it logs `warn`, appends
/// `system` `probe_cleanup_failed` (design/04 §2.3) and spawns on `tasks` a retry with a clone of `deps` (backoff
/// 30 s .. 5 min, one `probe_cleanup_failed` per failed attempt, until Ok or shutdown); it then returns, so the caller
/// spawns the reconciler in every case. Returns the number of runs the first attempt cleaned.
pub async fn startup_probe_cleanup(deps: &ReconcilerDeps, probes: Arc<dyn ProbeRepo>, runs: Vec<ProbeIds>, lock: ProbeMutex, tasks: &TaskTracker) -> u32;
```

So the cleanup is the executor's own code (ARC-004: `bins/` holds composition only), tested in M08e (`probe_cleanup_runs_executor_steps`, `probe_cleanup_failure_retries` — including a `RunProbe` issued during the retry window: it gets `FAILED_PRECONDITION probe_cleanup_pending`, and a retry never runs while a run holds the probe mutex nor touches that run's resources, R101), and its ordering before the first pass and its failure path (runtime down at start, then a failing delete: `warn`, `probe_cleanup_failed`, background retry, `Reconciler::spawn` still called, the daemon stays up) are tested in M08i (`probe_cleanup_before_reconciler`).
- **Identity of probe rows.** Probe rows are written by `ProbeRunner` only through `ProbeRepo` (design/15 §2.5.3, R79): `put_bundle` stores the generated bundle without an apply (`agents.bundle_hash` is an FK to `bundles`), `create_rows` creates the project, tool-server and agent rows in one transaction and returns their ids, `remove_rows` soft-deletes them, `leftovers` lists rows of earlier runs — with `apply_id = probe_id` and `applied_by = system`: `AgentDeployment.apply_id`/`applied_by`, the annotations `fort.io/apply-id = <probe_id>` and `fort.io/applied-by = system` (§3.12.1), and `agent_desired.apply_id = <probe_id>` on the probe agents' streams. No `applies` row exists for a probe id; `agents.policy_apply_id` is NULL for probe agents (design/15).
- **Runtime writes.** `ProbeRunner` never calls `Runtime` or `ToolHost` itself during a run: it calls `reconciler::Handle::deploy_probe(ProbeDeployment { ids: ProbeIds, project: ProjectRuntimeSpec, tool_server: ToolServerSpec, agents: Vec<AgentDeployment> }, deadline)` and `Handle::remove_probe(&ProbeIds)` (M01l signatures, M08e bodies, R79). Both run the executor's own steps (§3.11: op journal, intent entry, write intent, runtime call, result entry, and the "Gate registry calls" below) for exactly those rows, outside the planner and the keyed queue, so RTM-006/RTM-011 hold for probe sandboxes with no second copy of the executor. A probe sandbox's Delete is waited for up to `delete_wait_timeout` per agent and tried again within the same removal up to three rounds; a Delete the runtime refuses with `FAILED_PRECONDITION` (the earlier one is still running) is a deletion in progress and is observed until the sandbox is gone (M18d run 10), never a failed removal by itself.

Test: `probe_rows_ignored_by_planner` (M08d) — desired/observed sets containing `fort-probe` rows and a labelled sandbox produce no action for them; `probe_sandbox_not_orphaned_during_run` (M08e) — adoption leaves a probe-labelled sandbox alone while its run's rows exist (in progress or awaiting start-up cleanup), and treats one whose `probe_id` has no rows as an orphan (`sandbox_orphaned`, stopped, deleted when an active bundle exists; R102).

### 3.6 Generation semantics

- `Generation` counts **sandbox incarnations** of an agent: it starts at 0 (no sandbox), becomes 1 at the first `CreateSandbox`, and increments by exactly 1 before every subsequent `CreateSandbox` for that agent (static change, provider/image drift, `RestartAgent(RECREATE)`, re-create after sandbox loss). It is persisted (`begin_generation`, one transaction with the op row) **before** the create call, never decremented, never reused.
- It does **not** change for in-place policy updates (network sections), OpenShell's in-place main-process restarts, or Stop/Start. Those are recorded as OpenShell policy versions (`sandboxes.policy_version`) and restart counts.
- It is the value in the sandbox label `fort.io/generation` (immutable, matching OpenShell's immutable labels) and in the middleware entry config (POL-006), so `ENF-001` checks `(sandbox_id → agent, generation)` against `sandboxes`.
- Grants and approvals are bound to the generation (MCP-004, APR-004): a `run` grant lasts as long as the sandbox incarnation. Safe across in-place policy updates because a grant only applies when the current policy still says `ask` (F2). On a new generation the reconciler calls `GenerationListener::superseded(agent, old)` so doc 03 refuses pending approvals of the old generation.

### 3.7 Restart policy and backoff

- Process crashes are restarted **in place by OpenShell**: the reconciler sets `SandboxSpec.restart_policy` from the agent's `restart` (doc 01: `on_failure` default → `SANDBOX_RESTART_POLICY_ON_FAILURE`; `always` → `ALWAYS`; `never` → `NEVER`). OpenShell's own backoff is 0 s for the first restart, then 1 s doubling to a 180 s cap, reset after 10 s of stable running (`crates/openshell-server/src/compute/mod.rs:403-407,6249-6257`). **[decision] D5** — no second process supervisor in Fort. Confirmed with the Docker driver (M0 L-G2): the workload and supervisor containers are restarted in place (same containers), `WatchSandbox` shows `restartCount` 1, 2, 3 … with `exitCode` and `nextRestartTime`, phase Ready → Starting → Ready; observed delays ~0.3 s, then 1 s, 2 s, 4 s.
- Fort caps crash loops: `reconciler.crash_loop_limit` (10) **consecutive** restarts (RTM-015; owner decision, #106) → `crashed` + `StopSandbox`. Consecutive means since the sandbox last ran stably: `agents.last_restart_count` keeps `SandboxStatus.restart_count` from that point, and is moved up once the same restart count has stayed Ready for 10 s (OpenShell's own backoff reset), timed from when it was first seen Ready (`agents.stable_restart_count`, `stable_since`; design/15 §2.2.2), so a restart never seen in Starting restarts the wait and an unrelated row write does not move it; for `running`, `updating` (while its update is in flight) and a `failed` agent's last-known-good sandbox. A run Fort stops, starts, restarts or replaces, or one seen out of Ready (whatever else failed to read), drops the wait, so the next run waits its own 10 s. A restart (row 14) keeps it.
- A non-zero exit is a failure (owner decision, #106): with `restart: never` OpenShell does not restart the process, and Fort does not recreate the sandbox either — the agent ends `failed` (row 17c); under `on_failure` and `always` OpenShell restarts it in place (row 14).
- Sandbox-level failures (phase Error, sandbox vanished, not Ready within `ready_timeout`) are re-created by Fort with backoff `delay = min(backoff_max, backoff_initial × 2^(failures-1)) × (1 ± backoff_jitter)` = 5 s, 10 s, 20 s … ≤ 5 min, ±20 %; more than `recreate_limit` (5) failures inside `recreate_window` (1 h) → `crashed`.
- Runtime-call retries inside one attempt are separate (§3.12.6).

### 3.8 Ordering of projects, tool servers, providers and sandboxes

Work is driven by a keyed queue (`queue.rs`): keys `Project(id)`, `ToolServer(id)`, `Agent(id)`; de-duplicated; `reconciler.workers` (4) concurrent workers; one worker per key at a time; triggers: apply commit (all keys), stop/release/restart RPCs, watcher events (one agent), toolhost events, resync timer (`resync_interval` 30 s, all keys), drift timer (`drift_interval` 60 s), backoff timers. **Stops never wait for a worker** (STP-006, SPA-354): a stop dispatcher outside the worker pool issues each stopped agent's journalled Stop as its own task, with no runtime read first and without the key's lease. If the agent's key is in flight, it cancels that pass (crash-equivalent: the op stays open), then takes the key for one follow-up pass, which the planner uses to set the status.

Dependencies (checked in `plan`, never by waiting inside a worker):

1. **Project** `Ready` requires `ensure_project` success (workspace exists with our labels).
2. **Tool server** reconcile requires project `Ready`; it calls `ToolHost::ensure` (doc 10). Agents wait for every tool server they reference to be `Ready` (`state_reason = waiting_for_tool_server`), up to `tool_ready_timeout` (2 m) per attempt, then remain `pending` and the wait is re-evaluated each resync — **an agent is never created while one of its tool servers is not Ready**.
3. **Providers** an agent attaches must exist in the project's workspace (checked with `ListProviders` cached 30 s); otherwise `pending/waiting_for_provider`. Providers are registered by `ProviderService` (doc 08), not by the reconciler.
4. **Agent sandbox** create/update.

Removal order: agents first (stop → delete), then tool servers no longer referenced by any present agent (`ToolHost::remove`), then — for a removed project — its providers (`delete_provider` each; the executor then deletes the provider's row, which `delete_project` waits for), then `delete_project` (DeleteWorkspace), then project row `deleted` (**[decision] D15**). `delete_project` is issued only after every sandbox of the workspace has reached a `Completed`/`AlreadyAbsent` delete outcome: OpenShell refuses `DeleteWorkspace` of a non-empty workspace (`FAILED_PRECONDITION` "still contains resources: sandbox, sandbox policy"; M0 L-B5), which the reconciler treats as "not yet" and retries on the next pass.

Replacement order for a changed agent is **delete-then-create** (**[decision] D6**, RTM-008): two incarnations of one agent never run concurrently, so no duplicate side effects; cost is a short outage. A changed tool server is handled by doc 10 (new container ready before the old one is removed) and does not touch agent sandboxes.

### 3.9 Drift detection

Every `drift_interval` (60 s, jittered ±10 %) per agent with a live sandbox, and immediately on every watcher snapshot:

| Check | Source RPC | Drift kind |
|---|---|---|
| latest policy revision version/hash ≠ `sandboxes.policy_version/policy_hash` | `GetSandboxPolicyStatus(version=0)` | `policy_changed` |
| latest revision is not attributed to our last write: revision ≥ 2 — its provenance lacks our `fort.io/op-id`; revision 1 — the sandbox's metadata annotation `fort.io/op-id` is not our create op (create-time annotations are not revision provenance, M0 L-G1) | `ListSandboxPolicies(page_size=1)` provenance (= exactly the `UpdateConfig` annotations, `internal.*` excluded); `GetSandbox` annotations for revision 1 | `policy_unattributed` |
| `GetSandboxConfig.policy_source == GLOBAL` or a global revision in force (an OK `GetSandboxPolicyStatus(global=true)` answer with a revision, whatever its status, except `SUPERSEDED` with `active_version` 0, which is a deleted global policy) | `GetSandboxConfig`, `GetSandboxPolicyStatus(global=true)` | `global_policy_active` (critical) |
| `spec.providers` ≠ intent providers | `GetSandbox` | `providers_changed` |
| `spec.template.image` ≠ intent image digest | `GetSandbox` | `image_changed` |
| phase Ready/Starting while stopped | watcher | `stop_violation` |
| sandbox missing | `GetSandbox` NotFound | `sandbox_lost` (row 18) |

Remediation (`reconciler.drift_action`, default `correct`; `stop` = stop the agent and wait for an operator):

- `policy_changed` / `policy_unattributed` → `update_policy` with our compiled policy and `expected_resource_version` from the latest `GetSandbox` → ledger `drift_corrected`.
- `providers_changed` / `image_changed` → recreate (row 13).
- `global_policy_active` → **always** stop every agent (row 29), `RuntimeInfo.global_policy_active = true`, ledger system `global_policy_detected`, error log once per 10 min, no creates until it clears (**[decision] D10**). Our interceptor denies global `UpdateConfig` (doc 07), so this indicates a bypass or a pre-existing global policy.
- `stop_violation` → stop again (row 23).

Every detection writes ledger `drift_detected {drift, expected, observed}` before remediation.

### 3.10 Adoption after state loss (RTM-003) and orphans

On every transition of the runtime from disconnected to connected (first connect, gateway restart):

```text
adopted = runtime.adopt()   // ListSandboxes(all_workspaces, label_selector="fort.io/managed-by=fortd"), all pages
probe_live = { p.probe_id for p in ProbeRepo::leftovers() }   // read AFTER the list: rows precede a probe sandbox (§3.5.1)
for s in adopted:
  if labels has "fort.io/probe":                              // probe branch (§3.5.1, R102); never adopted or linked
       if labels["fort.io/probe"] in probe_live: continue      // a run in progress or awaiting start-up cleanup owns it
       ledger system `sandbox_orphaned` {sandbox_id, labels}; stop(s)
       if bundles.active() is Some: delete(s)
       continue
  agent_id, gen = labels["fort.io/agent"], labels["fort.io/generation"]           // malformed -> treat as orphan
  rec = sandbox_map.by_sandbox_id(s.id)
  if rec exists: continue                                     // already linked
  a = agents.get(agent_id)
  if a exists and a.present and gen == a.generation and no live row for a:
       link(s, adopted=true); policy_status(); record_policy(); ledger `sandbox_adopted`; enqueue(a)
  else if open runtime_op with kind=create and target == s.name:
       link via the op (crash between create and link, RTM-006)
  else:                                                       // orphan: labelled ours, not desired
       ledger system `sandbox_orphaned` {sandbox_id, labels}
       stop(s)                                                // fail closed immediately
       if bundles.active() is Some: delete(s)                 // desired state known => not wanted
       // with no active bundle (fresh or lost state.db) orphans stay stopped (RTM-014)
sandboxes with no "fort.io/managed-by" label are never listed, read, stopped or deleted.
```

Workspaces are adopted the same way (`ListWorkspaces(label_selector="fort.io/managed-by=fortd")`); a workspace with our project's name but without our label makes the project `pending/workspace_name_taken` and is never touched.

`label_selector` accepts only comma-joined `key=value` equality terms at v0.1.5 (a bare key such as `fort.io/agent`, `!=` and `in (…)` are `INVALID_ARGUMENT`; with duplicate keys the last term wins; M0 L-B3). Adoption therefore always selects on the constant label `fort.io/managed-by=fortd`, which every sandbox and workspace we create carries, and filters everything else (probe label, agent, generation) client-side. `ListSandboxes{all_workspaces}` works across workspaces under the operator principal (L-B3).

### 3.11 Idempotency and the op journal (RTM-002, RTM-006)

- `plan()` emits no write when: live row exists, `generation` matches, annotation `fort.io/intent-hash` = desired `intent_hash`, `policy_hash` = recorded, phase Ready, stop state matches. Running reconcile twice with no change therefore makes zero runtime writes (RTM-002; fake Runtime counts writes).
- **Bundle fence** (ENF-023 reconciler half, M08e): before step (1) below and before `stage_deployment`, a write that creates, updates or starts something requires `GateRegistry::active()` and a fresh `BundleRepo::active` to equal the hash the worker read before loading its desired rows; otherwise the key is requeued with a fixed short delay (not a failure), and the pass writes no `runtime_ops` row, intent entry or gate-registry call. Stops and deletes are never fenced (STP-006).
- Before every runtime write the executor (1) inserts or reuses a `runtime_ops` row (`issued`, id = UUIDv4), (2) appends the intent ledger entry (await durable; failure → abort the write, retry later — RTM-011), (3) registers the write intent (§2.8), (4) calls the runtime with `request_id = op id`, (5) records the state change, (6) appends the result ledger entry, then finishes the op last. The store commits the op's outcome and the state change separately; only `SandboxMapRepo::link` (a create) does both at once. The agent's status for the write is written before the call (`updating`, `stopping` …), the sandbox-map change after it. An open op therefore means "outcome or result not yet recorded", and a crash between the steps leaves the op `issued` (M08e1, `docs/plans/M08e1a/impl-plan.md`). Every write has its own durable intent: the row kind where design/04 §2.3 has one, otherwise `runtime_write_requested` (owner decision on #156). Step (6) applies where design/04 §2.3 has a result kind; a start's and a failed project op's result is the op's outcome.
- **Gate registry calls** (design/02 §4.1, R80; made by the executor and by `deploy_probe`/`remove_probe`, never by the planner):
  - before `CreateSandbox` (row 1/13/22) and before `UpdateConfig` (row 9): `stage_deployment(&AgentRef, gen, bundle_hash, sandbox)` — `sandbox` = None for a create, the live id for an update;
  - right after `SandboxMapRepo::link` (create succeeded): `bind_sandbox(sandbox_id, agent, gen, bundle_hash)` (idempotent with the interceptor's `post_commit`, design/07);
  - **bind before create returns** (M0 L-C7, `spike/evidence/L-C7/`): `CreateSandbox` returns in 48–72 ms in most runs but ~1 s in about a quarter of them (the delay sits inside the gateway, before `post_commit`), and in those runs the workload's first request reached the middleware 611–731 ms **before** `CreateSandbox` returned; fast runs see it 268–415 ms after return. Neither the create response nor `post_commit` (which may also be cancelled, design/07 §3.6) is early enough, so the gate must accept a sandbox it learns of from the in-flight create staged by `stage_deployment(…, sandbox: None)`: a request whose `sandbox_id` is not yet bound but whose verified entry config names exactly the staged `(agent, generation, bundle_hash)` binds that `sandbox_id` (first one wins; the later `bind_sandbox`/`post_commit` must agree, else the sandbox is ended and denied). Waiting alone is not enough: the gate's answer must come within the middleware `timeout` (500 ms), shorter than the ~1 s slow create, so a brief wait (≤ 300 ms) may only complement the first-request bind. This doc owns the requirement (design/02 §15 records the measurement); the gate's step 1 (design/02 §4.2) implements it, and ENF-001 still denies a sandbox that stays unknown: a request that matches no staged create is denied `arc_deny_sandbox_unknown`.
  - when the sandbox reaches Ready (create) or the policy revision is Loaded (update): `commit_deployment(agent, gen, bundle_hash)`, then `GenerationListener::superseded(agent, old_gen)` on a new generation;
  - after `SandboxMapRepo::end` (sandbox deleted or lost): `end_sandbox(sandbox_id)`;
  - when the agent row is deleted (row 24, removed from the bundle; probe cleanup): `remove_agent(agent)`.
  A failed registry call aborts the step before the runtime write (fail closed; retried with backoff).
- After a crash, every key with an open op is queued, and each key settles its own open ops before that key's planning. An op is replayed with the same `request_id` only when the rebuilt request has the stored digest, it is younger than `op_resume_window` (23 h — OpenShell replays successful results for 24 h, `proto/openshell.proto:1302-1304`), the pre-write guard passes and the write is still wanted. Sent stop, start and delete ops are always observed, never replayed. A delete, never sent or due for its fresh-op retry, goes out only while the agent's row, read fresh, still lets go of the exact mapping the op was issued for (its generation, a mapping no newer than the op): that is, the agent is removed, on a newer generation, `deleting` or `pending`, or shows exactly the status and reason a deleting plan writes (`crashed` with `sandbox_lost`, `admission_rejected`, `not_ready` or `bind_failed`; `stopped` with `sandbox_lost`). Any other row may still want its sandbox (running, stopped, last-known-good), so such a delete is abandoned with no call and the planner decides afresh (SPA-586). Otherwise the op is settled by observation: a create is looked up by name (`GetSandbox`), then linked with its own deployment identity or abandoned. A create op never results in a second sandbox for the same `(agent, generation)` (name is derived from both, §3.12.1).

### 3.12 Runtime adapter over OpenShell (`OpenShellRuntime`)

#### 3.12.1 Names, labels, annotations

- Workspace name = project name. Project names must match `^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$` (DNS-1123 label, no trailing hyphen, ≤ 19 chars: `MAX_ROUTABLE_NAME_LEN`, `crates/openshell-server/src/grpc/mod.rs:149`) — see Issues (doc 01 schema).
- Sandbox name = `"a" + base32lower(sha256("fort/sandbox-name/v1" ‖ agent_id ‖ u64be(generation)))[..18]` — 19 chars, deterministic per `(agent, generation)` (**[decision] D19**).
- Labels on `CreateSandbox` (immutable; label values ≤ 63 chars `[A-Za-z0-9_.-]`, `validation.rs:882-899`):

| Key | Value |
|---|---|
| `fort.io/managed-by` | `fortd` |
| `fort.io/agent` | agent ULID (RTM-001) |
| `fort.io/generation` | decimal generation (RTM-001) |
| `fort.io/project` | project ULID |

- Annotations on `CreateSandbox` (stored on the sandbox's metadata only — **not** as revision 1 provenance, M0 L-G1), and the mutable subset re-sent on every `UpdateConfig` (stored as that revision's provenance, `proto/openshell.proto:2846-2853`):

| Key | Value | On UpdateConfig |
|---|---|---|
| `fort.io/agent-id` | agent ULID | yes |
| `fort.io/agent-name`, `fort.io/project-name` | names | no |
| `fort.io/bundle-hash` | `sha256:<hex>` | yes |
| `fort.io/intent-hash` | `sha256:<hex>` | yes |
| `fort.io/apply-id` | apply ULID (the `probe_id` for probe sandboxes, §3.5.1) | yes |
| `fort.io/applied-by` | `ActorRef` of the apply (`principal:<ulid>`, `break-glass:<uid>`; `system` for probe sandboxes, §3.5.1) | yes |
| `fort.io/op-id` | op UUID | yes |
| `fort.io/bundle-signature`, `…-signature-kid` | reserved, v1 (doc 07) | — |

- Workspace labels on `CreateWorkspace`: `fort.io/managed-by=fortd`, `fort.io/project=<ulid>`.

#### 3.12.2 RuntimeIntent consumed (design/01 §2.8 is the only definition; copied here, R62)

```rust
// fort-core::policy_ir (defined by design/01 §2.8; this is a copy — design/01 wins on any difference; R62, R69)
pub struct RuntimeIntent {
    pub agent: AgentKey,
    pub image: ImageRef,                          // { reference, digest } (POL-003)
    pub argv: Vec<String>,                        // command ++ args, non-empty (POL-003, POL-021)
    pub env: BTreeMap<EnvName, String>,           // non-secret user env ∪ injected FORT_* (design/01 §2.8)
    pub resources: AgentResources,                // { cpus_milli: u32, memory_mb: u32 }
    pub restart: RestartPolicy,                   // Never | OnFailure | Always
    pub binaries: Vec<BinaryPattern>,             // sorted, deduped, non-empty
    pub providers: BTreeSet<ProviderName>,        // by name only (R41, POL-004)
    pub egress: Vec<EgressIntent>,                // { name, host, ports, allowed_ips, kind: Rest(RestAccess) | Tcp, binaries }
    pub tool_endpoints: Vec<ToolEndpointIntent>,  // { server, relay_path, mcp_versions, max_body_bytes,
                                                  //   allowed_methods, prefilter_tools, denied_tools }
}
// fort-openshell (adapter input besides the intent; architecture §C)
pub struct DeployContext {
    pub agent_id: AgentId, pub generation: Generation, pub bundle_hash: BundleHash,
    pub host: HostEnv,
    pub providers: BTreeMap<ProviderName, ProviderRecord>,   // the agent's project's registered providers (design/08 §2.1, §3.5)
    pub forbidden: Arc<ForbiddenDestinations>,               // fort-core::toolhost (design/10 §3.10); PRV-010 check in compile_providers
}   // `providers` and `forbidden` come from the injected `fort_core::runtime::DeployInputs` (R78), implemented by
    // `fort-toolhost::deploy_inputs` over ProviderRepo (read per call) and `forbidden::ForbiddenCache::current()`
    // (design/10 §3.10, R88); the adapter never reads the store.
pub struct HostEnv { pub relay_host: String, pub relay_port: u16, pub docker0_ip: Ipv4Addr, pub tools_subnet: IpNet /* fort-core::policy_ir */,
                     pub middleware_name: String, pub landlock_compatibility: LandlockCompatibility /* core::runtime; config, D17 */,
                     pub allow_insecure_http: bool /* [providers]; a plain-http provider compiles only while on (SPA-346) */ }
pub fn compile_runtime_policy(intent: &RuntimeIntent, ctx: &DeployContext) -> Result<CompiledSandbox, CompileError>;
```

Schema version 1 has no `filesystem`, `process`/`run_as` or `gpu` keys for agents (POL-020 reserves them), so the mapping below uses fixed v0 values for those fields; a later schema version adds them as new intent fields (and to `intent_static_hash`).

#### 3.12.3 RuntimeIntent → `SandboxPolicy` (schema: `proto/sandbox.proto:21-36`)

| SandboxPolicy field | Value |
|---|---|
| `version` | `1` (policy schema version; accepted, M0 L-G9 — the field is not validated at v0.1.5, `0` and `2` are accepted too, so the compiler always emits exactly `1`) |
| `filesystem.include_workdir` | `false` (fixed in v0; agents get no workdir mount) |
| `filesystem.read_only` | exactly OpenShell's baseline `[/app, /dev/urandom, /etc, /lib, /proc, /usr, /var/log]` (sorted; fixed in v0) |
| `filesystem.read_write` | exactly `[/dev/null, /tmp]` (fixed in v0: agents get no extra writable paths) |
| `landlock.compatibility` | `ctx.host.landlock_compatibility` from `[openshell] landlock_compatibility` (config, not intent): `"hard_requirement"` (default, **[decision] D17**) or `"best_effort"` |
| `process.run_as_user` / `run_as_group` | empty — the image's `USER` applies. OpenShell refuses root: an image with `USER root` goes to `SANDBOX_PHASE_ERROR` "workload identity must not contain UID or GID zero", and `runAsUser: root` is rejected at create (M0 L-G7), so no `run_as` requirement is needed in v0 |
| `network_policies["arc_egress_<rule>"]` | `NetworkPolicyRule{ name, endpoints: [NetworkEndpoint{ host, ports, protocol ("rest" for `Rest`, "" for `Tcp`), tls: UNSPECIFIED (never SKIP, POL-019), enforcement: ENFORCE, access (preset) or rules (`RestRule` → `{method, path}`), allowed_ips }], binaries: egress.binaries }` |
| `network_policies["arc_tools"]` | one rule (key per RESOLUTIONS R34); `endpoints` = one `NetworkEndpoint` per tool endpoint: `host = relay_host`, `ports = [relay_port]`, `path = "/tools/<server>/mcp"`, `protocol = "mcp"`, `enforcement = ENFORCE`, `allowed_ips = ["<docker0_ip>/32"]`, `mcp = McpOptions{ strict_tool_names: true, allow_all_known_mcp_methods: false, versions: tool.mcp_versions }` (POL-005), `json_rpc_max_body_bytes = tool.max_body_bytes` (POL-005; the MCP endpoint's body limit is this endpoint field, not an `mcp` option — `crates/openshell-policy/src/ambiguity.rs:293`; honoured before the middleware, default 65,536 B, an over-limit body gets a connection close rather than a 403, M0 L-D4), path selection between these endpoints is most-specific-wins (M0 L-D3), `rules` = one `L7Allow{method}` per `allowed_methods` entry, plus `L7Allow{method:"tools/call", params:{"name": {any: prefilter_tools}}}` when `prefilter_tools` is non-empty, `deny_rules` = `L7DenyRule{method:"tools/call", params:{"name":{any: denied_tools}}}` when non-empty (exact names, POL-019); `path` = `relay_path`; `binaries` = intent.binaries |
| `network_policies["arc_llm_<name>"]` | one rule per name in `intent.providers`, looked up in `ctx.providers`, exactly as design/08 §3.5/§3.6 (endpoints = the provider's exact hosts, `enforcement = ENFORCE`; `binaries` = intent.binaries). Required because every profile Fort serves declares `binaries: []` (PRV-003), so the profile-derived `_provider_<name>` layer alone grants nothing |
| `network_middlewares["fort"]` | `NetworkMiddlewareConfig{ name: "fort", middleware: HostEnv.middleware_name ("fort-mcp"), config: Struct{ "agent_id": "<ulid>", "generation": <integral number>, "bundle_hash": "<64 lowercase hex>", "kind": "mcp" }, on_error: "fail_closed", endpoints: { include: [relay_host], exclude: [] }, order: 0 }` — exactly one entry (POL-006); config wire form owned by design/02 §2.3 / ENF-019 (generation ≤ 2^53−1 is exact as a `Struct` number; RESOLUTIONS R34). M0 L-C3: `config` arrives unchanged in `ValidateConfig` and `EvaluateHttpRequest` (`generation: 3` as protobuf number 3.0, the 64-hex `bundle_hash` string as is); requests carry the *registration* name `fort-mcp` as `middleware_name` — the map key `fort` appears only in the 403 body and OCSF; `order` is not sent to the middleware |

The baseline filesystem paths are OpenShell's proxy baseline (`crates/openshell-supervisor/src/lib.rs:1651-1667`). The code suggested that including them makes the supervisor's enrichment a no-op so it never issues a start-up `UpdateConfig` "policy sync" as a sandbox principal (`lib.rs:2551-2562`), which our interceptor would deny (doc 07) — **RTM-012**. M0 L-F4 (`spike/evidence/L-F4/`) found **no start-up sync at all** at v0.1.5 with the Docker driver, with or without the baseline paths (every sandbox stays at revision 1), and **no enrichment either**: without the paths `/etc` is unreadable and the entrypoint may not exec (L-A5). The paths are therefore required for the workload to run; RTM-012's rule (always compile them) stands. Sandbox principals do call `SubmitPolicyAnalysis` after denials (doc 07 ICP-001). OpenShell also derives a `_provider_<name>` layer from each attached provider's profile; it carries the credential binding (endpoints, no binaries) while the `arc_llm_<name>` rule above grants the agent's binaries network access (design/08 §3.5).

#### 3.12.4 RuntimeIntent → `CreateSandboxRequest` (`proto/openshell.proto:1282-1306`, `SandboxSpec` `:1043-1077`)

```text
CreateSandboxRequest {
  workspace_scope: WorkspaceSelector{ workspace: <project workspace> },
  name: sandbox_name(agent, generation),
  labels: §3.12.1, annotations: §3.12.1,
  request_id: op_id (UUIDv4),
  await_main_process_attachment: false, workload_template: "", service_exposures: [],
  spec: SandboxSpec {
    log_level: "info",
    environment: intent.env,
    template: SandboxTemplate { image: intent.image,
               resources: Struct{ "limits": { "cpu": <cpus_milli as "<n>m">, "memory": <memory_mb as "<n>Mi"> } }   // M0 L-G6: the only shape the Docker driver accepts (→ NanoCpus, Memory); cpu_limit/memory_limit, top-level cpu/memory and unknown keys fail with a misleading FAILED_PRECONDITION "does not support template.platform_config"
               /* runtime_class_name, agent_socket, labels, annotations, environment, driver_config: unset */ },
    policy: compiled SandboxPolicy (§3.12.3),
    providers: intent.providers (names),
    resource_requirements: unset (no GPU in v0; `gpu` is reserved, POL-020),
    command: intent.argv, tty: false,
    restart_policy: §3.7 mapping
  }
}
```

Limits checked before the call (refuse locally with `Rejected`): serialised policy ≤ 262,144 B, providers ≤ 32, env ≤ 128 entries with keys ≤ 256 B and values ≤ 8,192 B, annotations ≤ 128 (`grpc/mod.rs:145-177`).

#### 3.12.5 Method → OpenShell RPCs

All requests carry `WorkspaceSelector{workspace}`; only `adopt()` uses `all_workspaces` (`proto/datamodel.proto:17-26`).

| `Runtime` method | OpenShell RPCs (in order) | Deadline |
|---|---|---|
| `info` | `GetGatewayInfo` → check `gateway_version` == `openshell.expected_gateway_version` (else `governed=false` unless `allow_version_mismatch`), and `extensions` ⊇ `openshell.require_extensions` (`fort`, `fort-audit` as `GATEWAY_INTERCEPTOR`; `fort-mcp` as `SUPERVISOR_MIDDLEWARE`) | rpc 10 s |
| `ensure_project` | `GetWorkspace(name)`; NotFound → `CreateWorkspace{name, labels, request_id}`; found without our label → `Rejected(workspace_name_taken)` | rpc |
| `delete_project` | `DeleteWorkspace{name, allow_missing: true, request_id}` | rpc |
| `create_agent` | register intent → `CreateSandbox` → on `ALREADY_EXISTS`: `GetSandbox(name)` and accept iff labels match `(agent, generation)` → return the observation (the trait returns `SandboxObservation` only; the caller reads revision 1 with `policy_status`, M08b) | create 30 s |
| `get_agent` | `GetSandbox{name}`; NotFound → `None` | rpc |
| `update_policy` | register intent → `UpdateConfig{workspace_scope, sandbox: name, policy, annotations (mutable subset), expected_resource_version, request_id}` → returns `{version, policy_hash}`; `ABORTED` → `Conflict` (caller re-reads and retries) | rpc |
| `policy_status` | `GetSandboxPolicyStatus{version:0}` + `GetSandboxConfig{name}` (policy_source) + `ListSandboxPolicies{page_size:1}` (provenance) | rpc |
| `stop` | `StopSandbox{name, request_id}` (not interceptable; idempotent) | rpc |
| `start` | `StartSandbox{name, request_id}` | rpc |
| `delete` | register intent → `DeleteSandbox{name, allow_missing: true, request_id}` → map `DeletionOutcome` | rpc |
| `register_provider` | register intent → `CreateProvider{workspace_scope, provider{metadata{name, labels{managed-by}}, type, credentials, config}, request_id}`; secret map dropped (zeroised) after the call | rpc |
| `rotate_provider` | register intent → `UpdateProvider{provider{…credentials}, request_id}` | rpc |
| `delete_provider` | register intent → `DeleteProvider{name, allow_missing: true, request_id}` | rpc |
| `watch` | `WatchSandbox{name, follow_status: true, follow_events: true, follow_logs: false, event_tail: 0, stop_on_terminal: false, resume_after_cursor}` | none (keepalive) |
| `adopt` | `ListSandboxes{all_workspaces, label_selector: "fort.io/managed-by=fortd", page_size: 1000}` all pages | rpc per page |

Policy version/hash capture: `UpdateConfigResponse.version` / `.policy_hash` (`openshell.proto:2918-2930`); for creates, `GetSandboxPolicyStatus.revision.{version, policy_hash, status}` (revision 1 exists synchronously after `CreateSandbox`, status `PENDING` until the supervisor loads it — M0 L-G1). `running` requires `status == LOADED`; `SandboxStatus.current_policy_version` from the watch confirms the load. A network-only `UpdateConfig` goes `PENDING` → `LOADED` in ~5 s (supervisor poll) without a restart (L-G4). After `DeleteSandbox` returns `ACCEPTED`/`COMPLETED` the name is immediately reusable (L-G5; we never reuse names). `CreateSandbox` returns in 48–72 ms or ~1 s (bimodal) and the workload's first request can precede the return, so the gate binding is made before create returns (§3.11, M0 L-C7).

Watch handling: the adapter's stream reconnects by itself (cursors are OpenShell types, ARC-001; M08b D1) with backoff 1 s doubling to `watch_reconnect_max_backoff` (30 s) ±20 % jitter, resuming from the highest non-empty `cursor` seen; `OUT_OF_RANGE` → restart with an empty cursor (`openshell.proto:2065-2083`); every reconnect and every `SandboxStreamWarning` (lag) yields `Lagged`, and the watcher then resyncs that agent with a full `GetSandbox`. It yields `Ended` only when retrying cannot help (the sandbox is gone, or the gateway denied or rejected the watch).

The adapter reports `SandboxStatus.configuration_admission` (when its state is set) as the condition `ConfigurationAdmission`, status `True`, reason `Pending`, `Accepted` or `Rejected`, message the admission error; the reconciler waits on `ConfigurationAdmission`/`Rejected`.

#### 3.12.6 Channel, auth, retries

**[decision] D1:** generate the client from the vendored protos (`third_party/openshell/proto` at v0.1.5) with `tonic-prost-build` in `fort-openshell/build.rs`, and hand-build the channel. Reasons: the SDK is git-only at version 0.0.0, pulls `oauth2`, `reqwest`, `tokio-tungstenite` and `openshell-core` by path, its curated `SandboxSpec` lacks `policy`/`annotations`, and it has no client-certificate support (`crates/openshell-sdk/Cargo.toml`, `src/transport.rs`).

```rust
// fort-openshell/src/client/channel.rs
let tls = ClientTlsConfig::new()
    .ca_certificate(Certificate::from_pem(read(cfg.ca_cert)?))           // gateway server CA
    .identity(Identity::from_pem(read(cfg.client_cert)?, read(cfg.client_key)?)) // OU=operator leaf
    .domain_name(cfg.tls_server_name.clone());                            // default "localhost"
let channel = Endpoint::from_shared(cfg.endpoint.clone())?               // https://127.0.0.1:17670
    .tls_config(tls)?
    .connect_timeout(cfg.connect_timeout)                                 // 5 s
    .http2_keep_alive_interval(cfg.keepalive_interval)                    // 20 s
    .keep_alive_timeout(cfg.keepalive_timeout)                            // 10 s
    .keep_alive_while_idle(true)
    .connect_lazy();
let client = OpenShellClient::new(channel).max_decoding_message_size(4 << 20);
```

No `authorization` header is ever sent on this channel (operator auth must not be mixed with bearer, `docs/how-it-works/gateways/authentication.mdx:81-85`). The gateway default bind is `127.0.0.1:17670` (`crates/openshell-core/src/config.rs:26,1153`). Confirmed in M0 (L-B1): with `mtls_auth.enabled = false` + `operator_enabled = true` this channel with the `OU=operator` cert (default `tls_server_name = "localhost"`) acts across workspaces; a non-operator cert from the same CA, or none, gets `UNAUTHENTICATED` on every RPC.

Retry policy per call (`client/retry.rs`): retry on `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `UNKNOWN` (transport) with the **same** `request_id`; backoff 200 ms doubling to 5 s, ±20 % jitter, at most `retry_max_attempts` (5) per call; then `Unavailable`. `ABORTED` → `Conflict` (no automatic retry). Status → `RuntimeError`: `INVALID_ARGUMENT`/`FAILED_PRECONDITION`/`OUT_OF_RANGE` → `Rejected`; `PERMISSION_DENIED` → `Denied` (an interceptor or role refusal of our own write — logged at `error`, ledger `runtime_write_denied`); `NOT_FOUND` → `NotFound`; `ALREADY_EXISTS` → `AlreadyExists`; `UNAUTHENTICATED` → `Denied` (certificate problem). `Denied.reason` is one of `gateway_extension_auth` (the gateway's own interceptor credential expired or missing: messages containing "extension bearer token has expired" or "extension bearer token is unavailable", OpenShell `crates/openshell-extension-core/src/auth.rs:86-100`, §4; fortd's own interceptor never emits either string, design/07 §3.3), `interceptor` (any other "gateway interceptor … failed closed" or interceptor deny), `role` (other `PERMISSION_DENIED`) or `unauthenticated`; the matching patterns live in `fort-openshell` only (ARC-001), as constants in `fort-openshell::render::gateway_messages` so that `fort doctor` D20 may use them (architecture §B allows `fort-cli` → `render`). OpenShell error messages are kept only at `debug` level, truncated to 512 chars.

### 3.13 Apply flow (handler)

```text
ApplyBundle(req, ctx):
 1. size check (16 MiB) -> PAYLOAD_TOO_LARGE
 2. if req.request_id set and bundles.find_apply_by_request(id) exists:
       same bundle hash -> return stored result (API-007); different -> IDEMPOTENCY_MISMATCH
 3. ir = fort_warden_policy::compile(bundle, &compile_env).ir      // errors -> BUNDLE_INVALID + diagnostics;
       // compile_env.server.forbidden = forbidden_cache.for_compile() (design/10 §3.10, R88)
 4. active = bundles.active(); diff = fort_warden_policy::diff(active.ir, ir)
 5. deferred.require_all(apply_diff::requirements(&diff))      // RBAC-005, before any effect; a no-op (hash == active)
       // uses deferred.require_any(no-change pairs) instead, and so does the replay in step 2
 6. if req.expected_active_bundle_hash != active.hash -> BUNDLE_CONFLICT
 7. if dry_run -> return {diff}
 8. if hash == active.hash -> return {noop: true}
 9. acquire apply mutex (one apply at a time; wait <= 30 s else ABORTED/BUNDLE_CONFLICT)
 9b. (step 6b, O1, API-013; under the mutex, after the replay lookup and the CAS check run again, so a replay
     is never turned into a refusal) if diff.widenings > 0 the caller's kind decides:
       User (OIDC)           -> req.step_up_challenge_id names a completed, unspent, unexpired APPLY challenge of this
                                caller bound to {this bundle, the active bundle, this diff's widening digest}
       ServiceAccount, break-glass -> a live PREAPPROVE of a human for the same three values (found by them;
                                the request may name it; an APPLY id is `wrong_purpose`)
       LocalUser             -> STEP_UP_REQUIRED/local_account (M08h5 adds its route); never exempt
       no proof              -> FAILED_PRECONDITION STEP_UP_REQUIRED ("" for a caller who can sign in,
                                `step_up_unavailable` for one who cannot, `summary_too_large` when the diff cannot be confirmed,
                                `step_up_missing` for a staged row from before O1, which is cancelled)
       a proof that does not fit -> PERMISSION_DENIED STEP_UP_INVALID, reason in this order: unknown_challenge,
                                wrong_purpose, binding_mismatch, challenge_not_complete, challenge_expired,
                                challenge_consumed; and approver_revoked (below)
     a pre-approval's approver must still be an enabled human holding every `apply_diff::requirements` permission
     (their direct bindings and their cached groups while fresh), checked just before the stage (RBAC-005).
     The proof is spent in the stage's own transaction (`StageApply.step_up_use`): two applies cannot spend one proof, a
     staged apply that recovery finishes keeps its spent proof, and an aborted apply does not give it back.
10. rec = bundles.stage_apply({bundle, ir, diff, applied_by: ActorRef, request_id, expected, step_up_use})
       // one tx: bundles (if absent) + applies(state=staged); CAS on expected active hash; idempotency
11. (rec, ids) = bundles.commit_apply({apply_id, desired rows from runtime_intents(ir) with intent_hashes(intent,
       config.openshell.landlock_compatibility), outbox: bundle_applied {apply_id, hash, previous, diff, by, engine}})
       // returns AgentIds: every AgentKey of the bundle → AgentRef (ids existing or newly assigned), R80
       // ONE state.db tx: active_bundle, applies(committed), projects/agents/tool_servers desired rows,
       // labels, and the `bundle_applied` ledger_outbox row (LED-017, design/15 §2.5.4; R53)
       // the rows come from one complete comparison of the two IRs; if it removes a project and neither the
       // request nor the stored envelope has allow_removals -> FAILED_PRECONDITION `project_removal_not_confirmed`
       // (field_violations `projects/<name>` = "removes N agents"), nothing staged (API-012). Every commit path
       // (this one, a replay finishing a staged row, start-up recovery) builds its rows here, so none can skip it;
       // a staged row from before the field (no allow_removals in its envelope) is aborted, never committed.
       busy -> retry 3x (100 ms, 300 ms, 900 ms) then leave staged: recovery finishes it at start (step 7 of §3.2)
       other error (disk full, ledger_outbox backlog refused) -> abort_apply; return the mapped error
12. forbidden_cache.rebuild(Some(&ir))  (the set the adapter deploys against, design/10 §3.10, R88)
    // A project made earlier by CreateProject (M24a): `commit_apply`'s project upsert finds the live row of
    // the name and updates it, so the first apply that declares the project keeps its row and id, and the
    // compile env of step 3 already read the project's providers and tool secrets by name. An apply that
    // does not declare it leaves it alone: it was never in the active bundle's IR, so no diff names it.
13. gate.load_bundle(hash, apply_id, ir, ids) (swaps LoadedPolicy atomically and rebases approvals, doc 02 §4.1, R72, R80);
       reconciler.enqueue_all(); return result
Start-up recovery for each staged apply: if its bundle row and stored diff exist -> commit_apply (which
   writes the outbox row); else abort_apply.  No ledger lookup (API-006, R53). `bundle_applied.authorised_by` is read
   from the stored apply envelope, as `allow_removals` is; a staged apply whose diff widens and whose envelope has no
   `authorised_by` is aborted (`step_up_missing`), never committed, on every commit path (API-013).
Start-up re-hash (R90): after recovery and before Reconciler::spawn, startup.rs (M08i) calls
   fort_api::services::apply::rehash_desired(&*agent_repo, &active_ir, &config) (body M08h, R100):
     pub async fn rehash_desired(agents: &dyn AgentRepo, active: &PolicyIr, cfg: &DaemonConfig) -> Result<u32, ApiError>;
   for every desired agent it recomputes
   intent_hashes(intent, config.openshell.landlock_compatibility) and writes the ones that differ with
   AgentRepo::refresh_intent_hashes, so a changed config value (today only landlock_compatibility) reaches running
   sandboxes: the planner sees a static-hash mismatch and recreates them (test landlock_change_recreates).
Removed and re-added names: an agent, project or tool server removed from the active bundle and present
   again (in this bundle or a later one) is a delete plus a create with a new id and a fresh ledger stream,
   never an update (design/15 S9, R55); the diff reports it as REMOVED + ADDED.
```

**[decision] O1 — step-up for widening applies (as built, M08h3 and M08h4).** Applying a bundle whose diff contains any widening (design/01 POL-017; the first apply, which adds agents to an empty bundle, is one) needs a human proof: a human (OIDC) begins an `APPLY` step-up (`BeginApplyStepUp`, design/03 §3.18), signs in, and names its id in `ApplyBundleRequest.step_up_challenge_id`; a CI service account or break-glass applies only a bundle that a human pre-approved (`PREAPPROVE`) on the active bundle it applies over, once, within `preapproval_ttl` (24 h). Step 6b of §3.13 enforces it (API-013); `fort apply` runs the flow (`fort apply --pre-approve <dir>` for the pre-approval); the console shows the command to run. The reserved RBAC-003 value `step_up` stays unused: the condition depends on the diff, so it cannot be a static RPC property. Owner answers on #346: once, 24 h, on the active bundle; break-glass needs a pre-approval; the first apply is not exempt; the console does not apply a widening bundle in v0; a local account's password confirmation counts as the sign-in (M08h5).

### 3.14 Stop, release, restart handlers

- `StopAgent`: `StopSwitch::stop(Agent(id))` (doc 03 — persists, updates gate set, refuses pending approvals; STP-001/003) → reconciler `enqueue(agent)` → respond with `runtime_stop_pending = true` unless already stopped. `StopAll` (`agents:stop` at global scope): `StopSwitch::stop(All)` → enqueue all.
- `ReleaseAgent` / `ReleaseAll` (`system:admin`, STP-004): `StopSwitch::release(Agent(id) | All)` → enqueue affected agents (rows 21/22).
- `RestartAgent`: store `restart_request{mode, request_id}` on the agent (consumed by planner once) → enqueue. A stopped agent → `FAILED_PRECONDITION/AGENT_STOPPED`.
- **Request records (API-007, M08h2; owner decisions on #166).** Each of the five records its `request_id` in `api_requests` (design/15).
  - Stop and release look the id up, check their preconditions, reserve a pending record, take effect, then fill the record in (`ApiRequestRepo::reserve`, `finish`). A failure with no effect removes the reservation (`abandon`).
  - A retry on a pending record is `UNAVAILABLE` (`request_in_progress`); one pending for more than 60 s is `FAILED_PRECONDITION` (`outcome_unknown`).
  - `RestartAgent` records itself in `AgentRepo::request_restart`'s transaction.
  - A release holds the apply mutex from its bundle check through the release, in a task that outlives a cancelled request. It refuses with `policy_not_loaded` while the gate's active bundle is not the store's.
  - A retry of a stop that answered "not yet persisted" first reads the stop's row (`StopRepo::exists`). A written stop, active or released, answers its recorded success. With no row, or if the store can't say (fail closed, ENF-011), the stop is still held unwritten, or was lost when fortd restarted before writing it: the retry re-issues it, which either changes nothing or completes it, and warns until the row is written. It never adds a per-agent stop under a global one (COORDINATOR DECISION on #166).
- **During a store outage.**
  - A stop's store steps get 250 ms. If they fail or time out, the stop still takes effect, and its record waits in an in-memory backlog (`RequestBacklog`, at most 10,000) until a writer stores it. Every reader of `api_requests` reads through that backlog.
  - Release and restart answer `UNAVAILABLE` with no effect.
  - `StopAgent` is authorized on the agent's project. With no cached scope and the store down, it fails closed; `StopAll` needs no agent read and always works.
  - Four exceptions to API-007, each able only to stop more, never to repeat a release or a restart:
    1. a crash before an outage stop is written;
    2. a stop whose id was recorded before the outage, or by another RPC, can't be checked, so it takes effect again (it repeats only if the agent was released since);
    3. one id reused by two RPCs at the same moment during a store flap;
    4. an outage stop past the backlog's limit is not remembered.

### 3.15 Watch streams (API-008)

`watch_hub` keeps a bounded broadcast (`api.watch_buffer` = 256 events) per resource kind with a monotonically increasing revision per boot. A new subscriber gets a snapshot of everything it may see (filtered by `ScopeSet`), `snapshot_end`, then deltas; `resume_token = "<boot_id>.<revision>"`; a token from another boot or older than the buffer → full snapshot. Heartbeat every `api.watch_heartbeat` (15 s). A subscriber that falls behind by more than the buffer is closed with `RESOURCE_EXHAUSTED` (never blocks producers). Authorisation is re-evaluated on every role/binding change: objects leaving the caller's scope emit `removed_agent_id`.

### 3.16 Health, readiness, metrics

HTTP on the API listener (same port, `axum` + tonic routes, HTTP/1.1 and HTTP/2):

- `GET /healthz` → 200 `ok` while the process serves (no auth).
- `GET /readyz` → 200 after start-up step 13 and while the store write probe and ledger writer are healthy; 503 with a JSON reason otherwise (no auth; reveals nothing sensitive).

Metrics have their own listener (RESOLUTIONS R23, ARC-007): `GET http://127.0.0.1:7449/metrics` → Prometheus text, unauthenticated, loopback only (`metrics.listen`; a non-loopback address is a config error). Operators scrape it with a local agent or through SSH forwarding. Metric values never contain secrets, tool arguments or principal names.

Metrics owned by this doc (others in docs 02–05, 07, 10):

| Name | Type | Labels |
|---|---|---|
| `fort_build_info` | gauge (1) | `version`, `openshell_version` |
| `fort_start_time_seconds` | gauge | — |
| `fort_api_requests_total` | counter | `service`, `method`, `code` |
| `fort_api_request_duration_seconds` | histogram | `service`, `method` |
| `fort_api_streams_active` | gauge | `method` |
| `fort_authz_denied_total` | counter | `permission` |
| `fort_store_busy_total` | counter | `db` |
| `fort_reconciler_agents` | gauge | `state` |
| `fort_reconciler_transitions_total` | counter | `from`, `to` |
| `fort_reconciler_queue_depth` | gauge | — |
| `fort_reconciler_pass_duration_seconds` | histogram | `key_kind` |
| `fort_runtime_connected` | gauge (0/1) | — |
| `fort_runtime_governed` | gauge (0/1) | — |
| `fort_runtime_calls_total` | counter | `op`, `result` |
| `fort_runtime_call_duration_seconds` | histogram | `op` |
| `fort_runtime_watch_reconnects_total` | counter | — |
| `fort_runtime_drift_total` | counter | `kind` |
| `fort_runtime_ops_open` | gauge | — |
| `fort_degraded` | gauge (0/1) | `reason` (`config_drift`, `gateway_extension_auth`, `gate_jwks_mismatch`, `authz_rebuild`) |
| `fort_runtime_write_denied_total` | counter | `reason` (`gateway_extension_auth`, `interceptor`, `role`, `unauthenticated`; §3.12.6) |
| `fort_disk_free_bytes` | gauge | `volume` (`state`, `ledger`), `path` (the directory of `store.state_db` or `store.ledger_db`); fortd's own 5 s `statvfs` of each volume (`wiring/disk.rs`); a failed read keeps that series' last value, and a series prints nothing before its first good read (OPS-017) |

**Degraded state (four reasons).** This paragraph defines the `fort_degraded{reason}` gauge's reasons: the two below, `gate_jwks_mismatch` and `authz_rebuild`; other docs' "health degraded" conditions keep their own signals. None changes `/readyz` (fortd itself still serves) or `HealthResponse`; each owner sets its label in the shared metrics registry and logs at `error` once on entry. `config_drift`: set and cleared by the drift watcher (OPS-007, design/11 §4; it keeps its own `config_drift` ledger entry). `gate_jwks_mismatch`: owned by the gate middleware's JWKS cross-check (design/02 §2.4, SPA-339): 1 while the last check that could compare found the gateway's JWKS different from the key files, 0 after the next one that matches; a check that cannot run leaves it as it is; it changes no decision; `fort_gate_jwks_last_compared_timestamp_seconds` (0 = never compared) says when a check last could compare. `authz_rebuild` (SPA-492): read on every scrape from the identity service's `degraded()` (design/05 §3.10, RBAC-012): 1 while its last authorisation rebuild failed, so the previous set stays active and handouts are refused, 0 after the next good one (the next identity change, or a restart); the failed rebuild's own `error` log is the entry log; `fort doctor` D17 reads it (design/11 §3.6). `gateway_extension_auth`: owned by the reconciler's runtime status (`runtime_status.rs`). Entered after 3 consecutive `Denied{gateway_extension_auth}` results (no post-validate result in between, so the rule does not depend on `resync_interval`) from the `Runtime` methods that reach the interceptor (`create_agent`, `update_policy`, `delete`, `register_provider`, `rotate_provider`, `delete_provider`; not `stop`, `start`, `ensure_project`, `delete_project`), writing a `system` `runtime_degraded {reason, since, count}` entry. Left on the first such call whose result shows that the gateway attached its credential and the interceptor ran: `Ok`, `NotFound`, `AlreadyExists`, `Rejected`, `Conflict` or `Denied{interceptor}` (not `Denied{role}` or `Denied{unauthenticated}`, which come from the gateway's own auth layer before the interceptor, and not `Unavailable` or `Timeout`, which may not have reached validate), writing `runtime_recovered {reason, since, duration_ms, confirmed: true}`. It is also left with `confirmed: false` when for 10 min no agent is in `pending/runtime_write_denied`, no sandbox held by §3.5 row 17b is in its first 60 min of hold (longer than the worst-case 48 min refresh), no `runtime_ops` row for one of those methods is open, and no new denial arrived (nothing is delayed, and nothing proved that the gateway recovered). Re-entering needs 3 new consecutive denials. There is no probe: an extra gateway write would need a new `Runtime` method and would itself produce post_commit entries. *Lead option, not adopted:* fortd's own interceptor already verifies gateway JWTs on routine calls (`SnapshotProviderProfiles`, about 4/min per running sandbox, design/07 §4); a verified token with `iat` after `since` would prove recovery directly, but needs an interceptor → runtime-status signal that no interface carries today. The Stop+Start of sandboxes left in `Error` by a failed start (§3.5 row 17b) happens after the state's exit — a `confirmed: true` one, or the quiet `confirmed: false` exit once a held sandbox has waited 60 min; the planner's input (`ObservedAgent`) gains the degraded flag and, per sandbox, whether that exit has been acted on. While `gateway_extension_auth` is set no row issues `start` (rows 17a, 21 and 28 wait too). A sandbox still held when the state ends with `confirmed: false` gets row 17b's Stop+Start once, then follows row 18 if it fails again. Stops win: rows 19, 24 and 29 take precedence over rows 13, 17a, 17b, 21 and 28, and the executor re-checks the stop set immediately before every `start` (STP-006, RTM-009). The state lives in memory: after a restart it starts clear, so a `runtime_degraded` with no `runtime_recovered` before the next `daemon_start` ended with that restart. `fort doctor` D20 reads the gauge from `127.0.0.1:7449/metrics` (design/11 §3.6).

### 3.17 Ledger entries written by this doc

Kind names only; **every payload is defined in the design/04 §2.3 catalogue (R59)**, which wins over the field hints below. Every reconciler agent entry carries `AgentCommon` = `{generation, bundle_hash, intent_hash}` (the stream names the agent); every entry for a runtime write carries `op_id`.

| Stream | Kind | When |
|---|---|---|
| `system` | `daemon_start`, `daemon_stop` | §3.2 step 12, §3.3 step 6 |
| `system` | `bundle_applied` (via `ledger_outbox`, written by `commit_apply`, R53) | §3.13 step 11 |
| `system` | `runtime_connected` {gateway_version, extensions}, `runtime_disconnected` {error}, `runtime_not_governed` {missing}, `global_policy_detected`, `global_policy_cleared` | transitions of runtime status |
| `system` | `project_ready`, `project_deleted`, `sandbox_orphaned`, `runtime_write_denied`, `runtime_degraded` and `runtime_recovered` (planned, added by M08e with design/04 §2.3), `api_access_denied` | §3.8, §3.10, §3.12.6, §3.16, §2.6 |
| `agent:<id>` | `agent_desired` {change, sections} | apply commit, per changed agent |
| `agent:<id>` | `deploy_requested` / `deployed` {sandbox_id, name, policy_version, policy_hash} / `deploy_failed` {reason} | rows 3, 6, 7 |
| `agent:<id>` | `policy_update_requested` / `policy_updated` / `policy_update_failed` | rows 10–12 |
| `agent:<id>` | `redeploy_requested` {cause}, `agent_removal_requested`, `sandbox_deleted`, `agent_deleted` | rows 13, 24, 25 |
| `agent:<id>` | `agent_restarted` {restart_count, exit_code}, `agent_crash_loop`, `sandbox_lost`, `agent_completed` | rows 14–18; planned: `sandbox_restart_after_gateway` (rows 17a/17b/17d, design/04 §2.3) |
| `agent:<id>` | `agent_stop_requested`, `agent_stopped`, `agent_start_requested`, `stop_violation_corrected`, `runtime_ungoverned_stop` | rows 19–23, 29 |
| `agent:<id>` | `sandbox_adopted`, `drift_detected` {drift, expected, observed}, `drift_corrected` | §3.9, §3.10 |

Requested-kind entries are appended (await durable) **before** the runtime write; if the append fails the write is not attempted (RTM-011). Observed-kind entries (`agent_restarted`, `sandbox_lost`, …) are appended with retry (3 attempts, then the agent is re-queued and the observation re-derived on the next pass).

### 3.18 Module layout (≤ 400 counted lines per file, ARC-008)

Budgets are targets; a file that approaches 400 is split by responsibility. Tests live in sibling `*_tests.rs`.

```
crates/fort-proto/              (R78: generated code shared by api, cli, operator-mcp, authn's CLI client, testkit)
  build.rs                      tonic-prost-build (client + server) + RBAC-003 rule extraction (~250)
  src/lib.rs                    include! generated code; METHOD_RULES / permissions.rs (generated)
  src/rules.rs                  MethodRule, RulePermission, RuleScope (handwritten data, R92)  (~60)

crates/fort-api/
  src/lib.rs                    router(&deps) -> Router (= AuthzService<Routes>, M01l); re-exports (~120)
  src/error.rs                  ApiError -> Status + ErrorDetail (tonic-types)      (~250)
  src/pagination.rs             PageCursor encode/decode/validate                   (~150)
  src/authz/{mod.rs, types.rs}  CallContext, ResolvedScope; re-exports proto::rules (~200)
  src/authz/layer.rs            tower Layer/Service: authn, rule lookup, framing    (~300)
  src/authz/decode.rs           prost-reflect decode, field path extraction         (~200)
  src/authz/scope.rs            ScopeSource -> ScopeRef via repos, LRU              (~250)
  src/authz/deferred.rs         DeferredAuthz guard                                 (~100)
  src/authz/apply_diff.rs       RBAC-005 requirement table                          (~200)
  src/watch/{hub.rs, resume.rs} broadcast hub, resume tokens, heartbeats            (~300 each)
  src/services/policy.rs        Validate/Diff/GetActive                              (~250)
  src/services/apply.rs         ApplyBundle flow + recovery + rehash_desired (R100)  (~350)
  src/services/project.rs, agent.rs, agent_control.rs (stop/release/restart), tool.rs,
               approval.rs, ledger.rs, ledger_export.rs, identity.rs, identity_roles.rs,
               provider.rs, system.rs, http.rs (healthz/readyz), metrics.rs (127.0.0.1:7449)              (≤ 350 each)
  src/convert/{agent.rs, approval.rs, ledger.rs, identity.rs, diff.rs, common.rs}  (≤ 300 each)
  src/services/{policy_explain.rs, system_probe.rs}, src/convert/card.rs           design/16 (M16a, M16b)
  src/probe/{mod.rs, plan.rs, template.rs, run.rs, collect.rs, cleanup.rs}          ProbeRunner (design/16 §3.2, R70; ≤ 400 each)

crates/fort-reconciler/
  src/lib.rs                    Reconciler::spawn(deps) -> Handle                   (~150)
  src/config.rs                 ReconcilerConfig                                    (~120)
  src/model/{desired.rs, observed.rs}                                               (~250 each)
  src/state.rs                  AgentState, transition table, guards                (~300)
  src/plan/{mod.rs, agent.rs, agent_stop.rs, project.rs, tools.rs, deps.rs}        (≤ 350 each)
  src/exec/{mod.rs, ops.rs, ledger_events.rs}  executor, op journal, entries        (≤ 350 each)
  src/queue.rs                  keyed de-dup queue + delay timers                   (~250)
  src/backoff.rs                failure windows, jitter                             (~120)
  src/watchers.rs               per-sandbox watch tasks, fan-in                     (~250)
  src/adopt.rs                  adoption + orphan handling                          (~250)
  src/drift.rs                  drift checks + remediation plan                     (~300)
  src/runtime_status.rs         connected/governed/global-policy state machine      (~200)

crates/fort-openshell/ (client side; other modules belong to docs 02, 04, 07, 08, 11)
  build.rs                      vendored protos -> client + server stubs            (~80)
  src/client/{mod.rs, channel.rs, retry.rs, errors.rs}                              (≤ 250 each)
  src/client/{workspace.rs, sandbox.rs, policy.rs, provider.rs, watch.rs, adopt.rs, info.rs} (≤ 300 each)
  src/compile/{mod.rs, filesystem.rs, network.rs, relay.rs, middleware.rs, spec.rs, labels.rs, hash.rs, limits.rs} (≤ 300 each)

crates/fort-store/ (this doc's repositories)
  src/repos/{project.rs, bundle.rs, apply.rs, agent.rs, sandbox_map.rs, runtime_op.rs} (≤ 350 each)
  src/sqlite/{pool.rs, migrate.rs, backup.rs}   pools, OPS-004 migration runner     (≤ 250 each)
  migrations/state/0001_initial.sql   (M1 scaffolding, all §E tables + §6 below)

crates/fort-cli/ (proposed, see Issues; keeps bins/fort composition-only per ARC-004)
  src/{lib.rs, args.rs, output.rs, client.rs, trust.rs}
  src/cmd/{login.rs, status.rs, bundle.rs (validate/diff/apply), project.rs, agent.rs, tool.rs,
           approval.rs, ledger.rs, provider.rs, identity.rs, role.rs, system.rs}    (≤ 350 each)

bins/fortd/src/{main.rs (~80), startup.rs (~300), shutdown.rs (~150), tasks.rs (~200), watchdog.rs (~100)}
bins/fort/src/main.rs (~30)
```

---

## 4. Failure modes

Default is fail closed: when in doubt the reconciler does nothing to the runtime, and the gate (doc 02) denies.

| Failure | Detection | Behaviour |
|---|---|---|
| Gateway down at start-up | `info()` fails | API, gate, interceptor serve normally; reconciler waits (1 s → 30 s backoff); `RuntimeInfo.connected=false`; `ApplyBundle` still commits desired state (applied when the runtime returns); agents report their last known state with reason `runtime_unavailable`. |
| Gateway down mid-operation | `Unavailable` after 5 retries | op stays `issued`; agent re-queued with agent backoff; resumed with the same `request_id` (RTM-006). |
| Gateway restarted (watches drop, cursors invalid) | watch `Ended` / `OUT_OF_RANGE` | reconnect with jitter; run adoption + full resync once connected; ledger `runtime_connected`. |
| Gateway missing our interceptors/middleware, or wrong version | `info().governed == false` | no create/update; every agent stopped (row 29); ledger `runtime_not_governed`; `GetRuntimeInfo.missing_extensions`. |
| Global policy active | drift check | stop all agents, refuse creates (§3.9). |
| Interceptor denies our own write (fingerprint mismatch, expired intent) | `PERMISSION_DENIED` → `Denied` | no retry within the attempt; ledger `runtime_write_denied`; error log. A denied create: agent `pending/runtime_write_denied`, retried each resync. A denied update, start or delete keeps its op open as its own retry (doubling backoff) and the agent keeps its status; the planner's same-kind write is held while it is open (owner decision, question 7 on #156). |
| Gateway refuses to call the interceptor: its own gateway→extension credential expired (M0 finding 12; `PERMISSION_DENIED` "gateway interceptor 'fort' failed closed: … extension bearer token has expired" or "… is unavailable") | the adapter maps it to `Denied { reason: "gateway_extension_auth" }` (the OpenShell text is matched only in `fort-openshell`, ARC-001); fortd never sees the call | as the row above (ledger `runtime_write_denied` per op; a create goes `pending/runtime_write_denied`, an update, start or delete stays open as its own retry and keeps the agent's status), plus the degraded state `gateway_extension_auth` (entry and exit rules in §3.16). Running sandboxes, their model calls through credential placeholders and governed tool calls keep working, and `StopSandbox` works (M0 L-A12 and the Lima outages; from OpenShell v0.1.8 Stop is interceptable, and Fort keeps it unbound so it stays that way, R122, owner decision `1A` on #442). From v0.1.8 `StartSandbox` is bound and so refused by the gateway itself during the outage (`gateway_extension_auth`); even before, the gateway's provider-catalogue snapshots fail (`SnapshotProviderProfiles`), so **`StartSandbox` fails**: the supervisor exits before ready ("Waiting for effective configuration validation") and the sandbox is left in `Error`; a plain start is then refused ("must be Stopped …"). Decided (owner decision 2026-10-28, M0 sign-off): while degraded, the reconciler issues no `start`; after a `confirmed: true` exit (§3.16) it stops and starts each sandbox of a running agent that it finds in `Error` with `ConfigurationPending`, at most once per sandbox per outage (§3.5 row 17b). Sandboxes left in `Error` when the degraded state was never entered (fewer than 3 denials) fall to row 18 as before; a `confirmed: false` exit after a 60 min hold also gets row 17b's Stop+Start once (§3.16). An agent process that crashes during the outage presumably cannot restart in place until then (inferred from the `StartSandbox` failure; not tested). Cause (reproduced in M0 L-A12, `spike/evidence/L-A12/phase2-x86_64/`): the gateway mints its 1 h credential and sleeps 4/5 of the remaining lifetime on the monotonic clock before refreshing, while expiry is checked against the wall clock; when the wall clock gains more than the remaining fifth (12 min) on the monotonic clock since the last refresh — shown with a forward clock step; a guest suspend stops `CLOCK_MONOTONIC` the same way (shown, but too short to expire it), and a hypervisor pause probably does too (untested) — the credential expires before the refresh, and every interceptor-bound call fails until the delayed refresh (a +45 min step gave a 32 min outage that ended exactly at the predicted refresh). Delayed until it clears: creates and recreates, removals (`DeleteSandbox`), policy updates to running sandboxes (`UpdateConfig` — a tightened egress policy does not reach them), and provider registration, rotation and deletion (a revoked credential stays usable). Runbook design/11 §3.13.7. |
| Partial apply (some agents fail to deploy) | per-agent state | apply is a desired-state commit and is never rolled back; each failing agent shows `failed`/`crashed` with a reason; others converge; `fort apply --wait` exits 1 listing failed agents. |
| Bundle rejected by the gateway (invalid policy) | `Rejected` on create/update | agent `failed`, ledger `deploy_failed {reason}`; for an update the sandbox keeps its last-known-good policy (OpenShell `POLICY_STATUS_FAILED`, `openshell.proto:3043-3060`) and the agent shows `failed` with `policy_hash` of the LKG. |
| Crash mid-reconcile | `runtime_ops` rows `issued` | resumed first on start (§3.11); staged applies finished (§3.13). |
| Crash between CreateSandbox success and link | op `issued`, sandbox exists | `GetSandbox(name)` → link (name derives from agent+generation). |
| state.db lost/corrupted (restored from nothing) | no active bundle | adoption stops every labelled sandbox (orphans) and deletes none; re-apply creates new agents, then orphans are deleted (RTM-014). |
| SQLite busy | `StoreError::Busy` after `busy_timeout` 5 s | API → `UNAVAILABLE/STORE_BUSY` retry_after 1 s; reconciler re-queues the key with 1 s delay; metric `fort_store_busy_total`. |
| Disk full | `StoreError::Full` / ledger error | API writes → `UNAVAILABLE`; reconciler performs no runtime write (ledger intent entry cannot be written, RTM-011); gate denies (LED-005); `/readyz` 503; watchdog keeps pinging only if the write probe succeeds (so systemd restarts a wedged daemon). |
| Ledger unavailable/backpressure | `LedgerError` | Apply aborts staging (§3.13); runtime writes are skipped and re-queued. |
| IdP down | doc 05 | OIDC callers get `UNAVAILABLE/IDP_UNAVAILABLE` unless the JWKS cache is valid; local tokens and the admin socket keep working. |
| Docker/toolhost down | `ToolHostError` | tool servers `failed`; dependent agents stay `pending/waiting_for_tool_server`; running agents are not touched (their calls to the dead tool fail at the relay). |
| Image pull failure | phase Error with condition reason | row 9 backoff, then `crashed` with the condition reason (safe-truncated). |
| Clock moved backwards > 60 s | start-up check | refuse to start (§3.2 step 6). |
| Malformed labels on a managed sandbox | adopt | treated as orphan (stopped; deleted only with an active bundle). |
| Watch subscriber too slow | buffer overflow | stream closed `RESOURCE_EXHAUSTED`; producers never block. |
| Request too large / malformed | layer | `RESOURCE_EXHAUSTED` / `INVALID_ARGUMENT` before any handler. |
| Two concurrent applies | apply mutex + CAS | second waits ≤ 30 s, then `ABORTED/BUNDLE_CONFLICT`; expected-hash mismatch is always `BUNDLE_CONFLICT`. |

---

## 5. Configuration — `/etc/fort/fortd.toml`

Format TOML; unknown keys are an error. Every key can be overridden by `FORT_<SECTION>_<KEY>` (upper-case, e.g. `FORT_RECONCILER_WORKERS=8`). Durations use `<int>(ms|s|m|h|d)`. Paths may use `${data_dir}`, `${run_dir}`, `${keys_dir}`, `${tls_dir}`. Owned by this doc unless marked.

```toml
[daemon]
data_dir = "/var/lib/fort"                # must exist, owner fort, 0750
run_dir = "/run/fort"                     # systemd RuntimeDirectory, 0751 (design/11 §3.3)
keys_dir = "/var/lib/fort/keys"           # 0700; files 0600 (SEC-001)
tls_dir = "/var/lib/fort/tls"
worker_threads = 0                        # 0 = min(available_parallelism, 8); 1..=64
shutdown_timeout = "25s"                  # 5s..=60s; design/11 renders TimeoutStopSec = shutdown_timeout + 5 s (validated)
api_drain_timeout = "5s"                  # 0s..=30s
clock_skew_tolerance = "60s"              # 1s..=1h

[log]
level = "info"                            # error|warn|info|debug|trace
format = "json"                           # json|text

[store]
state_db = "${data_dir}/state.db"
ledger_db = "${data_dir}/ledger.db"
busy_timeout = "5s"                       # 100ms..=60s
read_pool_size = 8                        # 1..=64 (writer pool is always 1 connection)
synchronous = "full"                      # full|normal
backups_dir = "${data_dir}/backups"
backups_keep = 5                          # 1..=100 (OPS-004)

[api]
listen = "127.0.0.1:7443"                 # ARC-007: never 0.0.0.0 by default; `fort up --api-addr` sets the VPC IP
admin_socket = "${run_dir}/admin.sock"    # mode 0660, owner fort, group fort (AUTH-004)
tls_cert = "${tls_dir}/api.pem"           # paths per design/11 §3.3/§3.5 (RESOLUTIONS R37)
tls_key = "${tls_dir}/api.key"
ca_cert = "/etc/fort/ca.pem"      # the Fort CA, served after the leaf (AUTH-003); root 0644 (SEC-005)
max_request_bytes = 4194304               # API-009
max_bundle_bytes = 16777216               # API-009; <= 64 MiB
request_timeout = "30s"                   # unary handler deadline
max_concurrent_streams = 256              # per connection
watch_heartbeat = "15s"                   # 1s..=60s
watch_buffer = 256                        # 16..=65536
access_denied_ledger_per_minute = 10      # per principal, then summarised

[openshell]
endpoint = "https://127.0.0.1:17670"
tls_server_name = "localhost"             # must match a SAN of the gateway server cert (doc 11)
ca_cert = "/etc/openshell/tls/ca.pem"                  # gateway server CA (doc 11)
client_cert = "${keys_dir}/openshell-operator.pem"    # OU=operator
client_key = "${keys_dir}/openshell-operator.key"
connect_timeout = "5s"
rpc_timeout = "10s"
create_timeout = "30s"
retry_max_attempts = 5                    # 1..=10
retry_initial_backoff = "200ms"
retry_max_backoff = "5s"
keepalive_interval = "20s"
keepalive_timeout = "10s"
watch_reconnect_max_backoff = "30s"
expected_gateway_version = "0.1.5"
allow_version_mismatch = false            # true only for the weekly conformance job
require_extensions = ["fort", "fort-audit", "fort-mcp"]
relay_host = "host.openshell.internal"
relay_port = 7450
docker0_ip = ""                           # required; written by `fort up` (doc 11)
middleware_name = "fort-mcp"
landlock_compatibility = "hard_requirement"   # hard_requirement|best_effort (D17)

[reconciler]
workers = 4                               # 1..=32
resync_interval = "30s"                   # 5s..=10m
drift_interval = "60s"                    # 10s..=1h
drift_action = "correct"                  # correct|stop (D16)
crash_loop_limit = 10                     # 1..=1000
recreate_limit = 5                        # 1..=100
recreate_window = "1h"
backoff_initial = "5s"
backoff_max = "5m"
backoff_jitter = 0.2                      # 0.0..=0.5
ready_timeout = "5m"                      # create -> Ready+Loaded
tool_ready_timeout = "2m"
delete_wait_timeout = "10s"                # guard only: containers are gone < 1 s after DeleteSandbox (M0 L-A2, L-G5)
op_resume_window = "23h"                  # < OpenShell 24 h replay window
provider_cache_ttl = "30s"

[metrics]
enabled = true
listen = "127.0.0.1:7449"                 # loopback only, unauthenticated (R23, ARC-007)

# Sections below are owned by other docs (RESOLUTIONS R37): the owning doc fixes every key name,
# default and validation; design/11's renderer and this schema use exactly those names.
[gate]          # doc 02 §9 (incl. [gate.jwt], [gate.limits]); listen = "127.0.0.1:7444"
[attest]        # doc 02 §9
[interceptor]   # doc 07 §5: socket = "/run/fort/icp/validate.sock", audit_socket = "/run/fort/icp/audit.sock", ...
[ledger]        # doc 04 §5, incl. [ledger.otlp] (listen = "127.0.0.1:7417", token_path) and [ledger.retention]
[auth]          # doc 05 §2.2 (incl. [[auth.oidc.issuers]])
[approvals]     # doc 03 §5
[step_up]       # doc 03 §5 ([step_up.oidc])
[slack]         # doc 03 §5
[providers]     # doc 08 §5
[toolhost]      # doc 10 §5
[relay]         # doc 10 §5: bind = "docker0:7450", ...
[secrets]       # doc 10 §5
[disk]          # doc 11 §5 (warning thresholds; the gate's disk rule is LED-019)
[policy]        # doc 01 §5 (only policy.dns_timeout so far)
[a2a]           # doc 13 §4 (post-v0; read only when enabled)
```

Validation runs at start-up step 1; every violation is reported at once (one line per key) before exit 78.

---

## 6. Storage

**Request ids (API-007).** A `request_id` is checked within its own record table: `applies.request_id` for `ApplyBundle`, `api_requests` for the RPCs that use it (`PutToolSecret`, stop, release, restart), memory for `RestartTool`. Reuse of one id across tables is not detected, since ids are client UUIDv4s (owner decision 8 on #166). A pending `api_requests` row holds `result_json = {"state":"pending"}` (§3.14).

**Authoritative schema: design/15** (every table and column; where this section differs, design/15 wins). Tables this doc needs in `state.db` (additions marked **new**). Time columns are Unix milliseconds (`INTEGER`). The DDL below lands in the M1 scaffolding migration `crates/fort-store/migrations/state/0001_initial.sql`; later changes are new forward-only migrations (ARC-011).

```sql
CREATE TABLE projects (
  id                  TEXT PRIMARY KEY CHECK (length(id) = 26),
  name                TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 19),
  openshell_workspace TEXT NOT NULL UNIQUE,
  desired             TEXT NOT NULL CHECK (desired IN ('present','absent')),
  state               TEXT NOT NULL CHECK (state IN ('pending','ready','deleting','deleted')),
  state_reason        TEXT NOT NULL DEFAULT '',
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  deleted_at          INTEGER
);

CREATE TABLE bundles (
  hash            BLOB PRIMARY KEY CHECK (length(hash) = 32),
  schema_version  INTEGER NOT NULL,
  source_tar      BLOB NOT NULL,
  ir_json         TEXT NOT NULL,
  engine_id       TEXT NOT NULL,
  applied_by      TEXT NOT NULL,
  applied_at      INTEGER NOT NULL
);

CREATE TABLE applies (                                   -- new
  id                    TEXT PRIMARY KEY,                -- ULID
  bundle_hash           BLOB NOT NULL REFERENCES bundles(hash),
  previous_hash         BLOB,
  principal_id          TEXT NOT NULL,
  request_id            TEXT UNIQUE,                     -- API-007
  state                 TEXT NOT NULL CHECK (state IN ('staged','committed','aborted')),
  diff_json             TEXT NOT NULL,
  created_at            INTEGER NOT NULL,
  finished_at           INTEGER,
  abort_reason          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX applies_staged ON applies(state) WHERE state = 'staged';

CREATE TABLE active_bundle (
  singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
  hash       BLOB NOT NULL REFERENCES bundles(hash),
  apply_id   TEXT NOT NULL REFERENCES applies(id)
);

CREATE TABLE agents (
  id                   TEXT PRIMARY KEY,
  project_id           TEXT NOT NULL REFERENCES projects(id),
  name                 TEXT NOT NULL,
  image_digest         TEXT NOT NULL,
  binaries_json        TEXT NOT NULL,
  spec_json            TEXT NOT NULL,                    -- the agent's AgentIr: spec fields + RuntimeIntent (JCS; M08d)
  intent_static_hash   BLOB NOT NULL,
  intent_network_hash  BLOB NOT NULL,
  bundle_hash          BLOB NOT NULL,                    -- bundle that last changed the intent
  generation           INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
  desired              TEXT NOT NULL CHECK (desired IN ('present','absent')),
  status               TEXT NOT NULL CHECK (status IN ('pending','creating','running','updating',
                         'restarting','crashed','stopping','stopped','deleting','deleted','failed','completed')),
  status_reason        TEXT NOT NULL DEFAULT '',
  stopped              INTEGER NOT NULL DEFAULT 0,       -- cache; `stops` (doc 03) is authoritative
  restart_request      TEXT,                             -- JSON {mode, request_id} or NULL
  last_restart_count   INTEGER NOT NULL DEFAULT 0,
  stable_restart_count INTEGER CHECK (stable_restart_count >= 0),  -- 0003; design/15 §2.2.2
  stable_since         INTEGER,                          -- 0003; design/15 §2.2.2
  failure_count        INTEGER NOT NULL DEFAULT 0,
  failure_window_start INTEGER,
  next_attempt_at      INTEGER,
  parent_id            TEXT,                             -- reserved (sub-agents/A2A), NULL in v0
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL,
  deleted_at           INTEGER,
  UNIQUE (project_id, name)
);
CREATE INDEX agents_project ON agents(project_id);
CREATE INDEX agents_due ON agents(next_attempt_at) WHERE next_attempt_at IS NOT NULL;

CREATE TABLE sandboxes (
  sandbox_id           TEXT PRIMARY KEY,                 -- OpenShell object id
  agent_id             TEXT NOT NULL REFERENCES agents(id),
  generation           INTEGER NOT NULL,
  sandbox_name         TEXT NOT NULL,
  workspace            TEXT NOT NULL,
  policy_version       INTEGER NOT NULL DEFAULT 0,
  policy_hash          TEXT NOT NULL DEFAULT '',
  bundle_hash          BLOB NOT NULL,                    -- value in the middleware entry config
  intent_static_hash   BLOB NOT NULL,
  intent_network_hash  BLOB NOT NULL,
  last_op_id           TEXT NOT NULL,
  adopted              INTEGER NOT NULL DEFAULT 0,
  created_at           INTEGER NOT NULL,
  ended_at             INTEGER,
  UNIQUE (agent_id, generation),
  UNIQUE (workspace, sandbox_name)
);
CREATE UNIQUE INDEX sandboxes_one_live ON sandboxes(agent_id) WHERE ended_at IS NULL;   -- RTM-008

CREATE TABLE runtime_ops (                               -- new (RTM-006)
  id              TEXT PRIMARY KEY,                      -- UUIDv4 = OpenShell request_id
  kind            TEXT NOT NULL CHECK (kind IN ('ensure_project','delete_project','create_sandbox',
                    'update_policy','stop_sandbox','start_sandbox','delete_sandbox',
                    'register_provider','rotate_provider','delete_provider')),
  agent_id        TEXT REFERENCES agents(id),
  project_id      TEXT REFERENCES projects(id),
  generation      INTEGER,
  target          TEXT NOT NULL,                         -- workspace or sandbox/provider name
  payload_digest  BLOB NOT NULL,                         -- sha256 of the request minus secrets
  state           TEXT NOT NULL CHECK (state IN ('issued','succeeded','failed','abandoned')),
  attempts        INTEGER NOT NULL DEFAULT 0,
  last_error      TEXT NOT NULL DEFAULT '',              -- reason code only
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
CREATE INDEX runtime_ops_open ON runtime_ops(created_at) WHERE state = 'issued';
```

Retention: `runtime_ops` rows in a final state older than 30 days are purged by a daily store task; `sandboxes` rows with `ended_at` are kept (they map historical ledger entries). `agents` rows are never deleted (status `deleted`, `deleted_at` set) so ledger streams keep resolving (RTM-004). `tool_servers` (doc 10), `stops`/`approvals`/`grants`/`step_up_challenges` (doc 03), identity tables (doc 05) are not defined here.

---

## 7. Test vectors and acceptance tests

### 7.1 Test infrastructure (`fort-testkit`)

- `FakeRuntime` — implements `Runtime` in memory: sandboxes, workspaces, providers, policy revisions; driven by an injected `Clock`; scripted phases (`Provisioning → Ready` after N ticks); fault injection per method (`fail_next(method, RuntimeError, n)`), latency; out-of-band mutation helpers (`oob_update_policy`, `oob_start`, `oob_set_global_policy`, `oob_delete`); records every call (`calls().writes()`).
- `FakeOpenShellServer` — built in `fort-openshell::fake_server` behind the non-default `fake-server` feature and re-exported by `fort-testkit::openshell_server`, since only `fort-openshell` may hold OpenShell types (ARC-001; M08a) — a tonic server implementing the subset of `openshell.v1.OpenShell` that `OpenShellRuntime` calls, with mTLS, `request_id` replay semantics, label selectors, and a pluggable `GatewayInterceptor` client so adapter tests exercise doc 07's interceptor exactly as the gateway would (validate before, post_commit after, skipped on replay).
- Repository fakes for every repo in §2.9 (pass the store conformance suite).
- `FakeAuthn`/`FakeAuthz` with principal fixtures (`admin`, `operator@billing`, `viewer`, `approver@sre`).
- `FakeLedger` with `fail_next_append()`.

### 7.2 Vectors

| # | Input | Expected | Contract |
|---|---|---|---|
| V1 | `GetAgent` with principal `operator@billing`, agent in project `sre` | PERMISSION_DENIED, `missing_permissions=[{permission: agents:read, scope: "", object: "agent <id>"}]`: a scope found by looking the object up is not shown, so the answer equals V2's (API-010); a project named in the request is shown as sent | RBAC-004, API-004, API-010 |
| V2 | `GetAgent` for unknown id by `viewer@billing` | PERMISSION_DENIED (not NOT_FOUND) | API-010 |
| V3 | `GetAgent` for unknown id by global `viewer` | NOT_FOUND | API-010 |
| V4 | `ListAgents` (no filter) by `operator@billing` | only billing agents; no error | API-004 |
| V5 | Apply bundle adding agent in `sre` by `operator@billing` (has `policy:apply`, `agents:create` only in billing) | PERMISSION_DENIED listing `policy:apply@project:sre`, `agents:create@project:sre`; no `applies` row | RBAC-005 |
| V6 | Apply with `expected_active_bundle_hash` stale | ABORTED, `BUNDLE_CONFLICT`, `active_bundle_hash` set | API-006 |
| V7 | Apply, the `commit_apply` transaction fails (fault-injecting store) | error returned; active unchanged; no `ledger_outbox` row; apply `aborted` | API-006 |
| V8 | Crash after `stage_apply`, before `commit_apply`; restart | apply committed at start-up step 7 (one `bundle_applied` outbox row, drained once) | API-006, LED-017 |
| V9 | Same `request_id` + same bundle twice | identical response; one `applies` row | API-007 |
| V10 | Proto method without `(fort.v1.permission)` in a fixture proto | `build.rs` fails with the method name | RBAC-003 |
| V11 | Request with page_token from `ListAgents` used on `ListApprovals` | INVALID_ARGUMENT/PAGE_TOKEN_INVALID | — |
| V12 | Fresh agent, FakeRuntime healthy | calls: `GetGatewayInfo`, `GetWorkspace`, `CreateWorkspace`, `CreateSandbox` (labels incl. `fort.io/agent`, `fort.io/generation=1`), `GetSandboxPolicyStatus`; state `running`; ledger `deploy_requested`, `deployed` | RTM-001 |
| V13 | V12 then reconcile twice more, no change | zero write calls | RTM-002 |
| V14 | Apply that only changes another agent | zero writes for this agent; its `bundle_hash` unchanged | RTM-002 |
| V15 | Egress change only | one `UpdateConfig` with `expected_resource_version`; generation unchanged; ledger `policy_updated` | RTM-013 |
| V16 | Filesystem change | `DeleteSandbox` then `CreateSandbox` with generation 2; never two live rows | RTM-008, RTM-013 |
| V17 | Agent removed | `StopSandbox`, `DeleteSandbox`; status `deleted`; ledger stream still queryable | RTM-004 |
| V18 | `CreateSandbox` returns UNAVAILABLE ×5 then process crash; restart | op resumed with the same `request_id`; exactly one sandbox | RTM-006 |
| V19 | state.db wiped, FakeRuntime has 2 labelled + 1 unlabelled sandbox | labelled → stopped, not deleted; unlabelled untouched; after re-apply labelled ones deleted | RTM-003, RTM-014 |
| V20 | `info()` lacks `fort-audit` | no `CreateSandbox`; agents `pending/runtime_not_governed`; ledger `runtime_not_governed` | RTM-007 |
| V21 | `oob_update_policy` on a running agent | within one drift interval: ledger `drift_detected{policy_changed}` then `UpdateConfig` restoring the hash, `drift_corrected` | RTM-010 |
| V22 | `oob_set_global_policy` | every agent `StopSandbox`; `global_policy_active=true`; no creates until cleared | RTM-010 |
| V23 | Stopped agent, `oob_start` | `StopSandbox` again within one resync; ledger `stop_violation_corrected` | RTM-009 |
| V24 | restart_count reaches 10 | `crashed`, `StopSandbox`, ledger `agent_crash_loop`; generation unchanged by the restarts | RTM-015 |
| V25 | Ledger `fail_next_append` before a create | no `CreateSandbox`; retried next pass | RTM-011 |
| V26 | Compile any intent (schema v1 has no filesystem key) | read_only = exactly `[/app,/dev/urandom,/etc,/lib,/proc,/usr,/var/log]`, read_write = exactly `[/dev/null,/tmp]`, `include_workdir = false` | RTM-012 |
| V27 | Compile intent with 2 tools | exactly one `network_middlewares` entry, `include=[host.openshell.internal]`, config keys `agent_id, generation, bundle_hash, kind`; relay endpoints set `mcp.versions` and `json_rpc_max_body_bytes` | POL-005, POL-006 |
| V28 | `RegisterProvider` | `CreateProvider` called with credentials; no store row contains the secret bytes; no log line contains them | RTM-005, API-002, SEC-002 |
| V29 | `StopAgent` | gate denies the agent's next call before the response returns | STP-001 |
| V31 | `StopAll` by a principal with `agents:stop` only at project scope; `ReleaseAgent` by a global `agents:stop` holder | PERMISSION_DENIED ×2; `StopAll` with global `agents:stop` succeeds; release needs `system:admin` | STP-004 |
| V30 | SQLite busy injected on `transition` | API → UNAVAILABLE/STORE_BUSY retry_after 1s; reconciler re-queues | — |
| V32 | FakeRuntime returns `Denied{gateway_extension_auth}` for 3 `create_agent` calls within 5 min, then succeeds | 3 `runtime_write_denied`, one `runtime_degraded {reason: gateway_extension_auth}`, `fort_degraded{reason="gateway_extension_auth"} = 1`; `Unavailable` on the 4th call does not leave the state; `Ok` on the 5th → one `runtime_recovered {confirmed: true}`, gauge 0; a second run: 3 `rotate_provider` denials (not retried by the reconciler), then no agent pending, no open op and no denial for 10 min (TestClock) → `runtime_recovered {confirmed: false}`; one further denial does not re-enter; `/readyz` stays 200 | — |
| V33 | Degraded `gateway_extension_auth`; FakeRuntime reports a running agent's sandbox `Error` with `ConfigurationReady`=False/`ConfigurationPending`; then a confirmed exit | while degraded: no `start`, no `sandbox_lost`, no `confirmed: false` exit; after the exit: one `sandbox_restart_after_gateway`, `stop` then `start`, once | — |
| V34 | As V33, but the stop switch is engaged while the sandbox is held, then a confirmed exit | no `start` (row 19 wins; the executor's stop-set check refuses it) | STP-006 |
| V35 | As V33, but degraded was entered via `rotate_provider` denials and no interceptor-bound call follows | after 60 min of hold the quiet exit (`confirmed: false`) fires and row 17b's Stop+Start runs once | — |

### 7.3 Acceptance (e2e on Ubuntu 24.04 + Docker + OpenShell v0.1.5)

`e2e_apply_sre_example` (RTM-001, PRV-002 smoke), `e2e_restart_daemon_mid_create` (RTM-006), `e2e_wipe_state_and_adopt` (RTM-003/014), `e2e_gateway_restart_resumes_watches`, `e2e_out_of_band_policy_corrected` (RTM-010, requires disabling the interceptor in a test-only gateway config), `e2e_stop_switch_survives_restart` (STP-002), `e2e_listeners_snapshot` (ARC-007), `e2e_upgrade_from_previous_release_fixture` (OPS-004).

---

## 8. Contracts

Implemented: RBAC-002 (via doc 05), RBAC-003, RBAC-004, RBAC-005, API-001 (CONTRACTS.md wording: TLS on the TCP listener; `Health` and `GetAuthConfig` unauthenticated), API-002, API-003, RTM-001, RTM-002, RTM-003, RTM-004, RTM-005, OPS-003, OPS-004, ARC-004, ARC-007, ARC-008, ARC-009, ARC-010, ARC-011, STP-001/002 (call sites).

Proposed (next free numbers in this doc's prefixes; merged into CONTRACTS.md):

- **API-004** — List and watch RPCs do not fail for lack of scope when unfiltered: they return only objects in projects (or global scope) where the caller holds the RPC's permission, and the filter is applied before pagination. A list that names a project the caller cannot read is `PERMISSION_DENIED`, never an empty page; a project that does not exist is answered alike (`NOT_FOUND` only for a global holder, API-010). *Test:* RBAC matrix over `ListAgents`, `ListApprovals`, `WatchAgents` (layer half: `api_004_list_filter_before_pagination`).
- **API-005** — Every non-OK response carries an `fort.v1.ErrorDetail` in `google.rpc.Status.details`; its message never contains secrets, tokens, tool arguments, bundle contents or raw runtime error text. *Test:* error snapshot + log/response scan.
- **API-006** — `ApplyBundle` is atomic with its ledger record: a bundle becomes active only in the same `state.db` transaction (`commit_apply`) that writes its `bundle_applied` `ledger_outbox` row (LED-017); a stale `expected_active_bundle_hash` returns `ABORTED`. *Test:* crash injection between staging and commit.
- **API-007** — `ApplyBundle`, `RestartAgent`, `StopAgent`, `StopAll`, `ReleaseAgent` and `ReleaseAll` with the same `request_id` within 24 h have effect at most once; a reused id with a different payload returns `ALREADY_EXISTS`. *Test:* API test.
- **API-008** — Watch streams send a snapshot, `snapshot_end`, then deltas and a heartbeat at least every 15 s; a consumer that falls behind is disconnected, never blocking producers. *Test:* slow-consumer test.
- **API-009** — Requests over 4 MiB (16 MiB for bundle RPCs) are rejected with `RESOURCE_EXHAUSTED` before decoding into handlers. *Test:* API test.
- **API-010** — For a target that does not exist, callers without the permission at global scope receive `PERMISSION_DENIED`, identical to an existing-but-forbidden target. *Test:* RBAC matrix.
- **RTM-006** — Every runtime write is preceded by a persisted op whose id is the OpenShell `request_id`; after a crash the op is resumed with the same id or resolved by name, and no `(agent, generation)` ever gets two sandboxes. *Test:* crash injection with FakeOpenShellServer.
- **RTM-007** — The reconciler performs no `CreateSandbox` or `UpdateConfig` unless `Runtime::info()` reports the expected gateway version and the `fort`, `fort-audit` interceptors and `fort-mcp` middleware negotiated; otherwise running agents are stopped. *Test:* FakeRuntime.
- **RTM-008** — At most one live sandbox exists per agent; replacement is delete-then-create. *Test:* unique index + planner property test.
- **RTM-009** — The reconciler never starts a stopped agent; a stopped agent observed running is stopped again within one resync interval and recorded. *Test:* FakeRuntime `oob_start`.
- **RTM-010** — Policy, provider, image and global-policy drift is detected within `drift_interval` and recorded before remediation; global policy always stops all agents. *Test:* FakeRuntime drift helpers.
- **RTM-011** — A runtime write is attempted only after its intent ledger entry is durable; its result is recorded after. *Test:* ledger fault injection.
- **RTM-012** — Every compiled `SandboxPolicy` contains OpenShell's proxy baseline filesystem paths, so the supervisor never issues a start-up policy sync. *Test:* compile snapshot + e2e (no sandbox-principal `UpdateConfig` in gateway logs).
- **RTM-013** — `UpdateConfig` is used only when the static intent hash is unchanged; any static change creates a new generation. *Test:* planner unit tests.
- **RTM-014** — Labelled sandboxes unknown to the store are stopped on discovery and deleted only while an active bundle exists. *Test:* FakeRuntime adoption.
- **RTM-015** — Process crash restarts are performed by OpenShell (`restart_policy`) and do not change the generation; after `reconciler.crash_loop_limit` (10) consecutive restarts the reconciler stops the agent and records `agent_crash_loop`. *Test:* FakeRuntime (V24). (RESOLUTIONS R11.)

---

## 9. Open items

### 9.1 Phased reconciler integration (M08e2b, then M08e2)

M08i2 already composes fortd against `main`'s reconciler (#206, option A).
The [SPA-509 split](../build-plan.md#m08e2b--reconciler-independent-restrictive-stop-enforcer)
assigns the remaining integration to two main-based deliveries; it does not
claim either implementation has landed or change the required behavior above.
M08e2b owns mandatory restriction/bootstrap/inventory/evidence/Stop supervision,
including real probe-leftover access and shared control before cleanup waits.
M08e2 consumes that foundation and completes the following former #191 items (the probe items are M08e2c's since the 2026-11-15 split, SPA-576):

1. **Probe cleanup:** `cleanup_probe_leftovers` remains typed `NotImplemented` until M08e2c supplies executor-backed cleanup and snapshot/mutex-safe retries. M16b waits for M08e2b, M08e2 and M08e2c; no incomplete probe flow is enabled.
2. **Sandbox adoption and orphans** (RTM-003/RTM-014): M08e2b publishes discovered identities and collision holds independently of refresh reads; M08e2 supplies actual relinking and independently dispatched orphan quarantine/deletion. A retained inbox is not a substitute for orphan Stops when no restriction cause holds.
3. **Runtime status:** the existing daemon `RuntimePoll` remains until M08e2's complete reporting/auth-recovery handover. M08e2b must already have a real fail-closed governance/global producer; later reporting consumes it rather than introducing competing restriction ownership.
4. **Tool-container adoption:** keep fortd's existing startup `AdoptGate` and its `ensure`/`remove` barrier. M08e2 does not replace them (coordinator decision, #191 §6, 2026-11-15); their existing tests stay.
5. **Interrupted tool-server removal:** M08e2 completes the row-deletion integration and M08e2c the full startup/probe-cleanup assertions originally assigned to whichever of #206/#191 merged second.
6. **A removal/spec change overtaking tool `ensure`** remains the separately tracked SPA-439 tool-host ownership (`still_wanted`, `NotWanted`); this split grants no new exception or completion claim for it.

Both deliveries preserve M08i3's watchdog progress hooks, every existing stop
and journal guarantee, and required correction/result evidence. Their own plans,
contract tests and fresh exact-head reviews establish completion; parked #191
reviews do not transfer. M08e2b's new public control handle is approved only as a
boundary: exact signatures and initialization/readiness/clear/cancellation
semantics need its own clean gate 2 and recorded coordinator approval before code.

### [decision]

- **D1** Generated client from vendored protos + hand-built mTLS tonic channel (not `openshell-sdk`). Recommended.
- **D2** — adopted (RESOLUTIONS R6): `Runtime` and neutral runtime types in `fort-core`; trait takes `AgentDeployment`; adds `start`, `get_agent`, `policy_status`, `delete_project`, `rotate_provider`, `delete_provider`, `provider_status`.
- **D3** — adopted (R7, R45): explicit RPC names (`ListAgents`, …) for `buf lint` STANDARD.
- **D4** `RestartAgent` default `RECREATE` (new generation, fresh state, run grants end); `--in-place` available. Recommended (fail-safe).
- **D5** — adopted (R11, RTM-015): process crash restarts delegated to OpenShell `restart_policy`; Fort stops the agent after 10 consecutive crashes.
- **D6** Delete-then-create replacement. Recommended (no duplicate agents).
- **D7** — adopted (R10): generation = sandbox incarnation (not bumped by in-place policy updates or OpenShell in-place restarts).
- **D8** Authorization in one tower layer that decodes requests with `prost-reflect` (like OpenShell's interceptor runtime) rather than generated per-service adapters. Recommended (single enforcement point).
- **D9** `tonic-types` rich error model. Recommended.
- **D10** Global policy detected → stop all agents (non-persistent) and refuse creates. Recommended.
- **D11** Orphans stopped on discovery; deleted only with an active bundle. Recommended.
- **D12** — adopted (architecture §B): new crate `fort-cli` so `bins/fort` stays composition-only.
- **D13** — adopted (R7): `ProjectService`, `ListRoleBindings`, `ListTokens` and the other R7 additions.
- **D14** — superseded by R23: `/metrics` on `127.0.0.1:7449`, unauthenticated, loopback only.
- **D15** Removing a project deletes its agents, tool servers, providers and workspace. Recommended.
- **D16** `drift_action = "correct"` by default. Recommended.
- **D17** Landlock `hard_requirement` by default. Recommended (fail closed); `best_effort` documented for kernels without Landlock.
- **D18** Apply protocol stage → commit (the commit transaction writes the `bundle_applied` outbox row) with start-up recovery. Adopted (R53; replaces stage → ledger → commit).
- **D19** — adopted (R12): sandbox name = `a` + 18 base32 chars of a hash of `(agent, generation)`.
- **O1** (OWNER) — step-up for applies that widen agents' permissions (§3.13): decided yes for human principals; CI service accounts and break-glass only for bundles pre-approved by a human step-up. Built in M08h3 and M08h4 (API-013).

### [live] — resolved in M0 (`docs/spike/M0-report.md`; evidence under `spike/evidence/<L-id>/`)

- **L1** Operator mTLS through a hand-built tonic channel is recognised as `OU=operator` (default `tls_server_name`) — confirmed (L-B1).
- **L2** `GetSandboxPolicyStatus(version=0)` returns revision 1 immediately after `CreateSandbox` — confirmed; **differs**: create-time annotations are not revision provenance, so revision-1 attribution comes from `GetSandbox` annotations (§3.9) (L-G1).
- **L3** Baseline paths suppress the supervisor start-up `UpdateConfig` sync (RTM-012) — **differs**: no sync occurs at all at v0.1.5, but the paths are still required for the workload to run (§3.12.3) (L-F4, L-A5).
- **L4** `restart_policy = ON_FAILURE` with the Docker driver; `restart_count`/`exit_code` visible on `WatchSandbox` snapshots — confirmed (L-G2).
- **L5** `request_id` replay of `CreateSandbox`/`DeleteSandbox`/`UpdateConfig` after a client crash — confirmed: one effect, identical responses, a reused id with another payload → `FAILED_PRECONDITION`; replays re-run validate but produce no second `post_commit` (L-G3, L-F3). A request admitted and never confirmed, because its run failed or is still going, answers any same-payload replay `FAILED_PRECONDITION` with `ErrorInfo` reason `REQUEST_OUTCOME_UNCERTAIN` (v0.1.5 `grpc/mutation_replay.rs`). Its id can never succeed again. The adapter maps it to `Timeout` (an unknown outcome) and doesn't retry it in place. The reconciler settles it by observation: ours is linked at once, and an absent create ends `create_lost` after `reconciler.uncertain_settle_window` (60 s) and is redeployed under a new op (SPA-620). A sandbox of that op landing later is, depending on timing, adopted under RTM-003 (same generation, labels checked) or, once the agent has moved on, an orphan that is quarantined and deleted.
- **L6** `ListSandboxes{all_workspaces, label_selector}` under the operator principal — **differs**: equality terms only; adoption selects on the constant `fort.io/managed-by` label (§3.10) (L-B3).
- **L7** Path-scoped `mcp` endpoints sharing `host.openshell.internal:7450` — confirmed (L-D3); `allowed_ips: [<docker0>/32]` is compiled but not required for reachability (L-D1; arm64, x86_64 confirmed in phase 2); `json_rpc_max_body_bytes` honoured for `protocol: mcp`, over-limit → connection close, not 403 (L-D4).
- **L8** Network-only `UpdateConfig` hot-reloads; a static-field change is rejected — **differs**: filesystem additions are accepted but not enforced, so every filesystem/Landlock/process change recreates (§3.4) (L-G4).
- **L9** Name reuse timing after `DeleteSandbox` returns `ACCEPTED` — immediate; `delete_wait_timeout` default 10 s (§5) (L-G5).
- **L10** `network_middlewares[].config` values arrive unchanged at the middleware — confirmed (L-C3).
- **L11** `GetGatewayInfo` lists both interceptor registrations and the middleware — confirmed, but it reports `protocolMajor` only (no minor, no bindings); `Runtime::info` checks names, kind and major version (L-F2, baseline B-3).
- **L12** `CreateWorkspace`/`DeleteWorkspace` by the operator principal; workspace name limits — confirmed (≤ 19 chars, lowercase alphanumeric or hyphen, no leading/trailing hyphen; R12 stands); `DeleteWorkspace` of a non-empty workspace fails, so sandboxes are deleted first (§3.8) (L-B5, L-B4).
- New from M0: a sandbox whose admission was `REJECTED` after config drift stays rejected after repair; the reconciler deletes and recreates it (§3.5 row 18a) (L-A9).
- New from M0: the gate must bind a sandbox before `CreateSandbox` returns (§3.11) (L-C7).

---

## 10. Issues for the lead

1. **Runtime trait shape (architecture §C).** §C's `create_agent(&AgentSpec, &RuntimePolicy)` puts an OpenShell-shaped type in the trait signature and the trait in the adapter section. Proposed D2: trait + neutral types in `fort-core`, `AgentDeployment` input, six added methods. Architecture §B/§C need the update. → resolved: R6.
2. **RPC names (§D).** Short names (`List`, `Get`, `Watch`) collide under `buf lint` STANDARD (`<Rpc>Request` must be unique per package). Proposed explicit names (§2.3) — §D should list them. → resolved: R7, R45.
3. **Missing RPCs.** `projects:read` exists but no `ProjectService`; `RevokeToken`/`UnbindRole` need `ListTokens`/`ListRoleBindings` to discover ids. Proposed additions (D13). → resolved: R7.
4. **`ProviderService.Rotate` must be client-streaming** (it carries a secret like `Register`); §D shows it unary. → resolved: R7.
5. **POL-006 `bundle_hash` in the middleware entry config.** Taken literally it forces an `UpdateConfig` (which closes existing connections) on every agent at every apply. This doc defines it as "the bundle that last changed this agent's runtime intent" and the gate (doc 02) must compare it with `sandboxes.bundle_hash`, not with the active bundle. Doc 02 and POL-006 wording need to agree. → resolved: R9; the comparison is identity only and rules come from the active bundle (R58).
6. **Generation definition.** Architecture says "increments on every (re)deploy"; this doc pins it to sandbox incarnations (D7). This defines how long `run` grants live (APR-004) — doc 03 must accept it and implement `GenerationListener::superseded`. → resolved: R10.
7. **Name limits.** OpenShell workspace and sandbox names are DNS-1123 labels ≤ 19 chars. Doc 01's schema must restrict project names to `^[a-z][a-z0-9-]{0,18}$`. → resolved: R12.
8. **Interceptor needs two registrations** (`fort` validate/fail_closed and `fort-audit` post_commit/fail_open) because a strict binding has one failure policy and post_commit forces fail_open (doc 07). Architecture §A, ARC-007's listener list and `require_extensions` must include the audit socket and `fort-audit`. → resolved: R1 (`/run/fort/icp/{validate,audit}.sock`).
9. **Gateway mTLS user auth in the first §A draft** turned every client cert under the CA into a gateway user; only the operator path is needed. Recommend mTLS user auth off with `operator_enabled = true` (doc 07, doc 11). → resolved: R2.
10. **ARC-004 vs the CLI.** The CLI's command logic is substantial; proposed crate `fort-cli` (D12) so `bins/fort` stays composition-only. Workspace layout §B needs it. → resolved: D12 adopted, architecture §B.
11. **Migration numbering across docs.** Several docs own tables in `state.db`. Proposal: one M1 scaffolding migration `0001_initial.sql` containing every §E table (including this doc's `applies` and `runtime_ops`), after which each change is a new numbered migration assigned in the build plan. → resolved: design/15 owns the schema and migration plan.
12. **New key material for `fortd`:** the gateway server CA and the gateway JWT public key (doc 07) must be provisioned by `fort up` (doc 11) and added to architecture §G. → resolved: R25, R37 (`/etc/openshell/tls/ca.pem`, `/etc/openshell/jwt/{public.pem,kid}`).
13. **Doc 04 interface needed:** a system-entry lookup for apply recovery (API-006). → resolved: R53 — `commit_apply` writes the `bundle_applied` outbox row in its own transaction, so recovery needs no ledger lookup.
14. **API listen address.** §A says `<api-addr>:7443`; ARC-007 forbids `0.0.0.0` by default. This doc defaults to `127.0.0.1:7443` and expects `fort up` to set the VPC address explicitly. → resolved: R24.
15. **F7 text** predates OPS-004; it should mention migrations + backups before binding listeners and the staged-apply recovery step (§3.2 steps 5–7). → resolved: architecture F7.
16. **`/metrics` on the API port** is not an RPC; API-001 does not cover it. → resolved: R23 (`127.0.0.1:7449`, unauthenticated, loopback only).
