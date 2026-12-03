# 02 — MCP inspection and the gate (model gate reserved)

Status: draft for build, 2026-10-22. Crates: `fort-warden-inspect` (pure), `fort-warden-gate` (the `ToolCallGate` implementation), the supervisor-middleware gRPC shell in `fort-openshell` (module `middleware/`). Contract prefixes owned: **MCP**, **ENF**.

Read first: [`../architecture.md`](../architecture.md) §A (topology, relay attestation), §C (interfaces), §F2 (governed tool call); [`../CONTRACTS.md`](../CONTRACTS.md) MCP-*, ENF-*, LED-005, APR-*; [`../openshell-extension-points.md`](../openshell-extension-points.md) §2–3. Related designs: 01 (policy language, IR, Cedar model), 03 (approvals, grants, stop switch), 04 (ledger), 10 (relay), 13 (agent-to-agent).

OpenShell facts below that are not already in the extension-points note carry a `path:line` citation into the v0.1.5 source tree.

Markers: **[live]** = must be confirmed in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

### 1.1 What this component does in v0

1. **Middleware shell** (`fort-openshell::middleware`): implements OpenShell's `openshell.middleware.v1.SupervisorMiddleware` gRPC service on `127.0.0.1:7444` (TLS, local CA). It authenticates every call (extension JWT), translates OpenShell protobuf types to Fort's neutral `EgressRequest`, calls the injected `ToolCallGate`, and translates the `GateDecision` back to `HttpRequestResult`. It is the only code that touches OpenShell middleware types (ARC-001).
2. **MCP inspection** (`fort-warden-inspect`): pure parsing of MCP Streamable-HTTP requests (JSON-RPC 2.0 single messages, 2025-03-26 batches, notifications, responses, GET receive streams, DELETE session termination), strict JSON with no parser differentials, RFC 8785 canonicalisation, and the grant hash. No I/O, no async runtime (ARC-003), fuzzed (MCP-005).
3. **The gate** (`fort-warden-gate`): the decision pipeline — sandbox lookup → stop switch → parse → signals → limiter → policy → grants/approvals → attestation → ledger enqueue — over in-memory state only, with two bounded write-through store operations (open approval, consume grant).

### 1.2 What it explicitly does not do in v0

- No response inspection (`HTTP_RESPONSE/PRE_RETURN` is not declared). Tool-list filtering, tool pinning and result scanning are later (seam: §11.3).
- No WebSocket binding (MCP over HTTP only; OpenShell's MCP L7 path is HTTP/1.1, extension-points §3).
- No request body transformation (`has_body` is always false). Leak masking is later (seam: `GateDecision::Transform`, architecture §I).
- No model-call enforcement. `ModelCallGate` and the `fort-model` registration are reserved; §11 sketches the seam only.
- No agent-to-agent routing. Requests to `/agents/<id>/mcp` are denied with `arc_deny_a2a_not_enabled` in v0; doc 13 designs the feature.

### 1.3 Later features it must leave room for

Signals (detectors, SIEM alarms) and limiters (rate/count/spend) plug into the pipeline at fixed points (§4.2). Model gate (§11). A2A caller chains in `DecisionContext` (doc 13). Two-person approvals (doc 03; gate is quorum-agnostic). The `tools/call` JSON-RPC deny variant (post-v0, §8.4 O8).

---

## 2. Interfaces

### 2.1 OpenShell contract we implement (v0.1.5, vendored at `third_party/openshell/proto/supervisor_middleware.proto`)

Only these RPCs are implemented. `EvaluateWebSocketSession` returns `UNIMPLEMENTED` (never selected, because Describe does not declare the binding; an undeclared binding fails closed in OpenShell with `binding_not_described`, `crates/openshell-supervisor-middleware/src/lib.rs:1734-1748`). `HttpResponsePreReturn` is not served.

#### Describe

Callers: the gateway at startup (`caller_kind = gateway`) and **every supervisor at startup** (`caller_kind = supervisor`, carries `sandbox_id`) — supervisors connect their own middleware registry and call Describe themselves (`crates/openshell-supervisor/src/lib.rs:3816-3831`, `crates/openshell-supervisor-middleware/src/lib.rs:1220-1240`). If Describe fails, the gateway refuses to start and the supervisor cannot build its chain, so the sandbox's governed traffic fails closed.

Response (exact values):

```text
MiddlewareManifest {
  name:              "fort-mcp"                           // diagnostic only
  service_version:   ""                                   // deprecated field, left empty
  bindings: [
    MiddlewareBinding {
      operation:         SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST
      phase:             SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS
      max_payload_bytes: <gate.max_payload_bytes>         // default 1_048_576
      request_timeout:   unset                            // operator timeout (500 ms) applies
    }
  ]
  expected_audience: <gate.jwt.audience>                  // default "urn:openshell:extension:middleware:fort-mcp"
  extension: PeerMetadata {
    protocol_version:       { major: 1, minor: 0 }
    implementation_name:    "fort/mcp-gate"
    implementation_version: env!("CARGO_PKG_VERSION")
    supported_capabilities: ["openshell.supervisor-middleware.contract"]
    required_capabilities:  ["openshell.supervisor-middleware.contract"]
  }
}
```

Facts this rests on: the contract capability string is `openshell.<family>.contract` with family `supervisor-middleware` (`crates/openshell-core/src/extension_protocol.rs:45,50-52`); protocol 1.0 (`extension_protocol.rs:12-13`); both peers must advertise every capability the other requires (`extension_protocol.rs:194-200`); the gateway rejects a registration whose `max_payload_bytes` exceeds the advertised binding limit or is zero (`lib.rs:921-930`), and an `expected_audience` that differs from the configured audience after authenticated Describe (`lib.rs:979-995`).

Before answering, Describe validates `request.gateway` (our side of negotiation, mirroring the example's `validate_gateway_metadata`):

| Check | On failure |
|---|---|
| `gateway` present | `FAILED_PRECONDITION "gateway metadata missing"` |
| `gateway.protocol_version.major == 1` | `FAILED_PRECONDITION "unsupported middleware protocol <maj>.<min>"` |
| `gateway.supported_capabilities` contains `openshell.supervisor-middleware.contract` | `FAILED_PRECONDITION "gateway lacks capability …"` |
| every entry of `gateway.required_capabilities` is in our `supported_capabilities` | `FAILED_PRECONDITION "gateway requires unsupported capability …"` |
| JWT valid with `caller_kind ∈ {gateway, supervisor}` (§2.4) | `UNAUTHENTICATED` |

A minor version above 0 is accepted (minor versions are compatible when capabilities are satisfied, `proto/extension.proto:8-12`).

#### ValidateConfig

Caller: the gateway on every sandbox policy write that contains a `network_middlewares` entry naming our registration (`crates/openshell-server/src/middleware.rs:14`, `crates/openshell-supervisor-middleware/src/lib.rs:1282-1300`). If fortd is down, policy writes fail — intended (fail closed).

Algorithm (all checks; first failure answers `valid=false` with the stated `reason`; reasons contain no secrets and are shown to the operator in the failing `CreateSandbox`/`UpdateConfig` error):

1. JWT valid with `caller_kind = gateway` (§2.4); else gRPC `UNAUTHENTICATED`. Confirmed at v0.1.5: only the gateway calls ValidateConfig (one call per `CreateSandbox`); Describe is called by the gateway once at startup and by each supervisor at sandbox start (M0: L-C2).
2. `middleware_name == gate.registration_name` (default `fort-mcp`); else `"unknown middleware registration"`. (`fort-model` → `"model gate is not enabled"`, §11.)
3. `config` parses as `EntryConfig` (§2.3) with no unknown keys; else `"entry config: <field> <problem>"`.
4. `bundle_hash` is a bundle stored by fortd (`BundleRepo` row exists); else `"bundle <hash12> unknown"`. The hash is a deployment identity only (POL-006, R58): no policy is loaded or looked up by it.
5. `agent_id` is an agent of that bundle; else `"agent not in bundle"`.
6. `(agent_id, generation, bundle_hash)` equals the agent's **staged** deployment or a **live** sandbox binding (§4.1 `AgentView.staged`, `SandboxBinding`). The reconciler stages before every `CreateSandbox`/`UpdateConfig` (design/06 §3.11 "Gate registry calls"). Else `"deployment not staged"`.

`ValidateConfig` never mutates state. It runs off the hot path; budget 50 ms.

#### EvaluateHttpRequest

The hot path. §3 (mapping) and §4 (pipeline).

### 2.2 Registration this doc requires (rendered by design 11)

```toml
[[openshell.supervisor.middleware]]
name = "fort-mcp"
grpc_endpoint = "https://127.0.0.1:7444"
tls_ca_cert_path = "/etc/fort/ca.pem"
audience = "urn:openshell:extension:middleware:fort-mcp"
allow_insecure_transport = false
max_payload_bytes = 1048576          # MUST equal fortd gate.max_payload_bytes
timeout = "500ms"
```

`[openshell.gateway.gateway_jwt]` MUST be configured (it is what makes OpenShell attach extension JWTs; without it, or with `allow_insecure_transport = true`, no bearer is sent — `crates/openshell-supervisor-middleware/src/lib.rs:1204-1218`). fortd refuses to start when `gate.jwt.required = true` and the JWT key files are missing.

The compiled sandbox policy entry (design 01 / POL-006):

```yaml
network_middlewares:
  fort:                          # entry key: appears as "middleware" in the 403 body
    middleware: fort-mcp
    order: 0
    on_error: fail_closed        # REQUIRED; compiler asserts it (proposed POL check, §12)
    endpoints: { include: ["host.openshell.internal"] }   # selection is by host only (R34)
    config: { agent_id: "<ulid>", generation: <n>, bundle_hash: "<64 hex>", kind: "mcp" }
```

### 2.3 Neutral types (`fort-core`) — additions and exact shapes

Architecture §C is normative in shape; this section fixes field lists. Additions are marked `// NEW` and listed in Issues for the lead. This section owns the middleware entry-config **wire form** (R34); design/06 §3.12.3 emits exactly the entry shown in §2.2 and the four keys below.

```rust
// ───────────── fort-core::gate ─────────────
pub struct EgressRequest {
    pub sandbox_id: SandboxId,          // RequestContext.sandbox_id (authoritative)
    pub request_id: String,             // OpenShell UUIDv4, correlation only (not in OCSF or the 403 body)
    pub entry: EntryConfig,
    pub target: Target,
    pub headers: Vec<(String, String)>, // lowercase names, wire order, repeats preserved
    pub body: Bytes,
    pub display: SandboxDisplay,        // NEW: {sandbox_name, workspace} — logging only, never authz
    pub received_at: MonotonicInstant,  // NEW: start of the 400 ms internal deadline (§6.3)
}

pub struct EntryConfig {
    pub agent_id: AgentId,
    pub generation: Generation,
    pub bundle_hash: BundleHash,
    pub kind: EntryKind,
}
pub enum EntryKind { Mcp /* "mcp" */, /* reserved: */ Model /* "model", rejected in v0 */ }

pub struct Target {
    pub scheme: Scheme,                 // Http | Https (ws/wss rejected: arc_deny_http_method)
    pub host: String,                   // lowercased, no trailing dot
    pub port: u16,
    pub method: HttpMethod,             // Get | Post | Delete | Other(String)
    pub path: String,                   // as admitted by OpenShell (already canonicalised by its path module)
    pub query: String,                  // raw, without '?'
}

pub enum GateDecision {
    Allow { stamp: Option<Attestation> },        // stamp MUST be Some on the relay host (ENF-005); also a handshake denial (vd = deny, ENF-024)
    Deny  { code: DenyCode },                     // DenyCode::new maps an arc_ask_* code to arc_fail_internal
    Ask   { approval: ApprovalId },               // code derived: arc_ask_<approval>
}
impl GateDecision { pub fn ask(ApprovalId) -> Self; pub fn deny(ReasonCode) -> Self; pub fn code(&self) -> Option<ReasonCode> }
pub struct DenyCode(ReasonCode);                  // never class Ask, so Deny and Ask cannot be confused

pub struct Attestation { pub header_value: String }  // the full x-fort-attest value (§7)

pub struct DecisionId(Ulid);            // NEW: one per EvaluateHttpRequest; in ledger, attestation, logs

#[async_trait] pub trait ToolCallGate: Send + Sync {
    async fn evaluate(&self, r: EgressRequest) -> GateDecision;
}
pub struct SandboxDisplay { pub sandbox_name: String, pub workspace: String }
pub enum Scheme { Http, Https }
pub enum HttpMethod { Get, Post, Delete, Other(String) }
pub struct MonotonicInstant(u64);       // ns from the Clock's monotonic source (core::clock)

// ───────────── fort-core::signal / ::limiter / ::attest — named by core traits, so declared in core (R78) ─────────────
pub struct DecisionContext {            // core-only fields; the gate builds it at step 4 (§4.2) from its own state
    pub agent: AgentId, pub generation: Generation, pub bundle_hash: BundleHash, pub server: ServerRef,
    pub calls: Vec<CanonicalCall>,      // one per tools/call item; empty for transport ops
    pub chain: Vec<AgentId>,            // A2A caller chain, empty in v0 (doc 13)
}
pub struct SignalId(String);
pub enum SignalOutcome { None, Ask { reason: String }, Stop { reason: Option<StopReason> }, Error }   // never Allow (ENF-004); StopReason: design/03 §2.1
pub enum LimitOutcome { Within(Reservation), Ask { reason: String }, Deny { reason: String } }
pub struct Reservation(u64);
pub struct AttestKeys { pub current: AttestKey, pub previous: Option<AttestKey> }   // §7; AttestKey = {kid, 32-byte HMAC-SHA256 secret}: not Clone,
                                                                                    // secret boxed and zeroed on drop, new(Zeroizing<[u8; 32]>)
```

`EntryConfig` wire form (protobuf `Struct`, ≤ 64 KiB): exactly four keys.

| Key | Struct kind | Rule |
|---|---|---|
| `agent_id` | string | 26-char Crockford ULID, uppercase (`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`) |
| `generation` | number | integral, `1 ≤ g ≤ 9007199254740991` (Struct numbers are f64) |
| `bundle_hash` | string | `^[0-9a-f]{64}$` |
| `kind` | string | `"mcp"` (v0); `"model"` reserved → invalid in v0 |

Any other key, a missing key or a wrong kind → invalid (ValidateConfig) / `arc_deny_entry_config` (Evaluate).

### 2.4 Extension JWT verification (`fort-openshell::middleware::jwt`)

OpenShell mints EdDSA JWTs with header `typ = "openshell-ext+jwt"` and a `kid` (`crates/openshell-server/src/auth/sandbox_jwt.rs:449-454`, `crates/openshell-extension-core/src/jwt.rs:21`), claims `iss, aud, sub, iat, exp, jti, caller_kind, sandbox_id?` (`jwt.rs:36-46`). `iss = "openshell-gateway:<gateway_id>"` (`sandbox_jwt.rs:366`; upstream `gateway_id` default `openshell`, `crates/openshell-core/src/config.rs:908-910`; `fort up` sets `gateway_id = "fort"`, design/11, R37). Supervisor tokens carry `sub = "spiffe://openshell/sandbox/<sandbox_id>"` and `sandbox_id`; gateway tokens carry no `sandbox_id` (`sandbox_jwt.rs:49,422-437`). TTL default 15 min, max 1 h (`config.rs:896-899`, `jwt.rs:12`); the same supervisor token is reused for many requests until refresh, so **`jti` is not a replay nonce** and the verifier does not track it. M0 (L-C1, spike/evidence/L-C1/): header, claims and `sub` exactly as stated; one supervisor reuses the same `jti` for every request until its token rotates; `exp − iat` equals the configured `gateway_jwt.ttl_secs` (3600 s in the spike).

**Key source.** The verification key set is the gateway's JWKS. Because the gateway starts after fortd (architecture §F7) and calls Describe at startup, fortd cannot fetch `/.well-known/jwks.json` first. It therefore loads the same key from the files `fort up` generates for `[openshell.gateway.gateway_jwt]` — `/etc/openshell/jwt/public.pem` (SPKI PEM) and `/etc/openshell/jwt/kid`, both root 0644 (design/11 §3.3, R37; `public_key_path`/`kid_path`, `crates/openshell-core/src/config.rs:876-892`) — byte-identical to what the gateway's JWKS publishes (`crates/openshell-server/src/auth/http.rs:62,142-157`). After `Runtime.info()` first succeeds, fortd fetches `https://<gateway>/.well-known/jwks.json` once (and every `gate.jwt.jwks_check_interval`) and compares `{kid, x}` (`fort_openshell::middleware::jwks`, SPA-339). The fetch is one HTTPS GET with the gateway CA as the only trust root and the certificate checked for the configured TLS server name, no redirect followed, status 200 only, a body of at most 64 KiB, and one deadline, `gate.jwt.jwks_check_timeout_ms`, over connect, handshake, request and body together. The JWKS agrees with the key files when it lists the current key (same `kid` and `x`) and every other entry it lists is the previous key while `gate.jwt.rotation_overlap` lasts; an empty list, a missing current key, an extra or malformed entry, or a previous key past its overlap is a mismatch. A mismatch logs `error` (the `kid`s, never a key), sets health `degraded` (the gauge `fort_degraded{reason="gate_jwks_mismatch"}`, design/06 §3.16: 1 until a later check matches), increments `fort_gate_jwks_mismatch_total`, and does **not** add the JWKS key (fail closed: an unexpected signing key is never trusted). A check that cannot run (connect, TLS, timeout, a status other than 200, an over-size body, a document that is not a JWKS) is not a mismatch: it logs `warn`, increments `fort_gate_jwks_check_failed_total`, and neither sets nor clears `degraded`. No outcome changes a decision or `/readyz`; the check only compares, and it compares with the key set in force now, after any reload. fortd starts the check once `Runtime.info()` first answers and renders its signals on `/metrics` (SPA-467): `fort_gate_jwks_mismatch_total`, `fort_gate_jwks_check_failed_total`, the gauge above and `fort_gate_jwks_last_compared_timestamp_seconds`, the Unix time of the last check that could compare (a match or a mismatch), **0 meaning never**: a `degraded` of 0 says "no mismatch seen", and means "verified" only beside a recent non-zero last-compared time. The JWKS endpoint (`/.well-known/jwks.json`, also `/.well-known/openid-configuration`) is reachable with the OpenShell CA only, no client certificate, while `mtls_auth` is off; it publishes one OKP Ed25519 key whose `kid` equals `/etc/openshell/jwt/kid` and whose `x` is the raw key of `public.pem`; issuer `openshell-gateway:fort` (M0: L-B6). fortd may still present its operator client cert.

Key reload: on `SIGHUP` or `fort keys rotate gateway-jwt` (design 11) the key set is rebuilt atomically (`ArcSwap<KeySet>`); during rotation both old and new keys are accepted for `gate.jwt.rotation_overlap` (default 1 h ≥ max token TTL).

**Verification algorithm** (every RPC; `tonic` interceptor reads `authorization: Bearer <jwt>`):

```text
verify(token, rpc) -> Result<VerifiedCaller, AuthError>:
  1. exactly one authorization value, scheme "Bearer", token ≤ 8 KiB          else Missing/Malformed
  2. header: alg == "EdDSA", typ == "openshell-ext+jwt", kid ∈ KeySet          else BadHeader
  3. Ed25519 signature over signing input with KeySet[kid]                     else BadSignature
  4. iss == gate.jwt.issuer                                                     else BadIssuer
  5. aud == gate.jwt.audience (string, exact)                                   else BadAudience
  6. iat ≤ now + leeway ; exp > now − leeway ; exp − iat ≤ 3600                 else Expired/BadLifetime
  7. caller_kind ∈ allowed(rpc):
        Describe          → {gateway, supervisor}
        ValidateConfig    → {gateway}
        EvaluateHttpRequest → {supervisor}                                      else WrongCaller
  8. caller_kind == supervisor ⇒ sandbox_id present, non-empty,
                                 sub == "spiffe://openshell/sandbox/" + sandbox_id   else BadSubject
     caller_kind == gateway    ⇒ sandbox_id absent                              else BadSubject
  → VerifiedCaller { kind, sandbox_id: Option<SandboxId>, exp }
```

Leeway `gate.jwt.leeway` default 30 s. Failure of steps 1–8 → gRPC `UNAUTHENTICATED` (no decision is returned to an unauthenticated caller; OpenShell turns it into `middleware_failed`, fail closed). Logged at `warn` with the failure kind only (never the token).

**Sandbox cross-check (ENF-002, tightened by ENF-014).** For `EvaluateHttpRequest`, after JWT verification: `VerifiedCaller.sandbox_id == RequestContext.sandbox_id`, else the request is answered `DENY arc_deny_sandbox_mismatch` (the caller is an authenticated supervisor, so a reason code is useful for diagnosis). The JWT is required (ENF-002, R5): `fort up` always configures `gateway_jwt`. Only when `gate.jwt.required = false` (development only, `FORT_DEV=1`; fortd logs `error` at startup and `fort doctor` fails) is a missing JWT accepted and only the context sandbox id used.

### 2.5 `fort-warden-inspect` public API

The architecture signature `parse_mcp(headers, body)` lacks the HTTP method, which is needed to recognise GET streams and DELETE (Issues §I-1). Normative signatures:

```rust
// ───────────── fort-warden-inspect ─────────────
pub struct HttpView<'a> {
    pub method: &'a str,                       // "GET" | "POST" | "DELETE" | …
    pub headers: &'a [(String, String)],       // lowercase names
    pub body: &'a [u8],
}

pub struct ParseLimits {                       // all from config §9; defaults shown
    pub max_body_bytes: usize,                 // 1_048_576
    pub max_depth: u16,                        // 64 (array/object nesting, root = 1)
    pub max_batch: usize,                      // 64
    pub max_string_bytes: usize,               // 1_048_576
    pub max_members: usize,                    // 100_000 total values in one body
    pub max_method_len: usize,                 // 128
    pub max_tool_name_len: usize,              // 128
    pub max_id_len: usize,                     // 256 (string ids)
}

pub fn parse_mcp(req: &HttpView<'_>, limits: &ParseLimits) -> Result<McpMessage, ParseError>;
pub fn canonical_call(server: &ServerRef, call: &McpToolCall) -> Result<CanonicalCall, ParseError>;   // Err: a value JCS cannot hold exactly (MCP-007)
pub fn grant_hash(agent: &AgentId, gen: Generation, c: &CanonicalCall) -> GrantHash;
/// sha256("fort/call/v1" ‖ 0x00 ‖ jcs) — the ledger's per-item `call_hash` (`McpItem`, design/04 §2.3, §3.1).
pub fn call_hash(c: &CanonicalCall) -> Hash32;

pub enum McpRevision { V2025_03_26, V2025_06_18, V2025_11_25, V2026_07_28 }

pub enum McpMessage {
    ReceiveStream { revision: McpRevision },     // GET, empty body, Accept includes text/event-stream
    SessionDelete { revision: McpRevision },     // DELETE, empty body (legacy revisions only)
    Single  { revision: McpRevisionSel, item: JsonRpcItem },
    Batch   { revision: McpRevision, items: Vec<JsonRpcItem> },   // 1..=64; only V2025_03_26
}
pub enum McpRevisionSel { Initialization, Selected(McpRevision) }

pub enum JsonRpcItem {
    Request      { id: JsonRpcId, method: String, call: Option<McpToolCall>, params: Option<JsonValue> },
    Notification { method: String, params: Option<JsonValue> },
    Response     { id: JsonRpcId, is_error: bool },   // client replying to a server-initiated request
}
pub enum JsonRpcId { Int(i64), Str(String) }

pub struct McpToolCall { pub name: String, pub arguments: JsonValue /* always Object: absent → {}, null/non-object → ToolCallShape (§5.4) */ }

/// Strict JSON value: object member order preserved, duplicates impossible by construction.
pub enum JsonValue { Null, Bool(bool), Number(f64), String(String), Array(Vec<JsonValue>), Object(Vec<(String, JsonValue)>) }

// declared in fort-core::mcp (core's Approval names them, R69) and re-exported here; this crate computes them
pub struct ServerRef { pub scheme: String, pub host: String, pub port: u16, pub path: String }
pub struct CanonicalCall(Vec<u8>);   // RFC 8785 bytes of {"arguments","server","tool"}; from_jcs refuses any
                                     // bytes that are not their own JCS re-serialisation (one byte form per call)
pub struct GrantHash([u8; 32]);      // hex lowercase in text forms

#[derive(thiserror::Error)]
pub enum ParseError {
    TooLarge, Utf8, Bom, TrailingData, Syntax { offset: usize },
    DuplicateKey, DepthExceeded, TooManyMembers, StringTooLong,
    NumberOutOfRange, NonFiniteNumber, LoneSurrogate,
    NotJsonRpc, BadJsonRpcVersion, BadId, MethodTooLong,
    EmptyBatch, BatchTooLarge, BatchNotAllowed, InitializeInBatch,
    VersionHeader /* duplicate/empty/comma-separated */, UnsupportedVersion(String),
    ContentType, BodyOnBodylessMethod, HttpMethod,
    ToolCallShape /* params not an object, name missing/not string, arguments not object */,
    ToolName, ToolCallParamsUnsupported /* keys other than name, arguments, _meta */,
    ToolCallNotification,
}
```

`ParseError → ReasonCode` mapping is in §8.2.

---

## 3. Mapping OpenShell ↔ Fort

### 3.1 `HttpRequestEvaluation` → `EgressRequest`

Field references: `proto/supervisor_middleware.proto:110-131,585-616`.

| OpenShell field | Fort | Rule |
|---|---|---|
| `phase` | — | MUST be `PRE_CREDENTIALS`; else gRPC `INVALID_ARGUMENT` (OpenShell bug; fails closed) |
| `context.request_id` | `request_id` | copied; correlation in logs and ledger only |
| `context.sandbox_id` | `sandbox_id` | authoritative; cross-checked with JWT (§2.4) |
| `context.sandbox`, `context.workspace` | `display` | logging only; never used for authorisation (proto comment `:592-599`) |
| `context.originating_process` | — | ignored; always `None` at v0.1.5 (`crates/openshell-supervisor-middleware/src/lib.rs:1710`) |
| `config` | `entry` | parsed per §2.3; invalid → `DENY arc_deny_entry_config` |
| `target.scheme/host/port/method/path/query` | `target` | host lowercased; port must fit `u16` else `arc_deny_entry_config`; method uppercased |
| `headers[]` | `headers` | copied in order; OpenShell already removed `authorization`, `cookie`, hop-by-hop, credential headers |
| `body` | `body` | zero-copy `Bytes`; OpenShell already rejected bodies over the registration limit (`lib.rs:1750-1765`) |
| `middleware_name` | — | MUST equal `gate.registration_name`; else `DENY arc_fail_internal` (misregistration) |
| JWT (metadata) | — | §2.4; produces `VerifiedCaller` |

### 3.2 `GateDecision` → `HttpRequestResult`

Field references: `proto/supervisor_middleware.proto:655-722`.

| `GateDecision` | `decision` | `reason_code` | `header_mutations` | `reason` | `has_body`/`body` | `findings`/`metadata` |
|---|---|---|---|---|---|---|
| `Allow{stamp: Some(a)}` | `DECISION_ALLOW` | `""` | (1) `Remove{name}` for every **distinct** request header name starting `x-fort-` other than `x-fort-attest`, in first-seen order; (2) `Write{name:"x-fort-attest", value:a.header_value, on_existing: EXISTING_HEADER_ACTION_OVERWRITE}` | `""` | `false`/empty | empty |
| `Allow{stamp: None}` | converted by the shell to `Deny{arc_fail_internal}` on the relay host (ENF-005) | | | | | |
| `Deny{code}` | `DECISION_DENY` | `code` (never `arc_ask_*`) | none (ENF-005) | `""` | `false` | empty |
| `Ask{approval}` | `DECISION_DENY` | `arc_ask_<approval>` (`GateDecision::code`) | none | `""` | `false` | empty |

A handshake denial (ENF-024, §8.4 item 6) leaves `finish` as `Allow{stamp: Some(a)}` with `vd = "deny"` in `a`, so it maps like the first row; the ledger records the `Deny{code}` it replaced.

Notes:

- `on_existing` MUST be set: OpenShell rejects a write without it (`header_mutation_missing_existing_action`, `crates/openshell-supervisor-middleware/src/headers.rs:32,50`). `x-fort-*` is not protected (`headers.rs:288-303`); values are base64url and ASCII (safe per `headers.rs:282-287`). Confirmed (M0: L-C5): with `OVERWRITE` the relay receives exactly one `x-fort-attest` (ours) even when the agent sent two forged ones, and no agent-supplied `x-fort-sandbox`.
- At most 64 mutations and 32 KiB per result (`headers.rs:11-12`). If the agent sent more than 63 distinct `x-fort-*` header names, the gate answers `Deny{arc_deny_header_abuse}` instead.
- `reason` stays empty: OpenShell discards and normalises it for operator-run services (`lib.rs:1001-1031`). Diagnostics live in our ledger and logs.
- `reason_code` is validated by OpenShell against `^[a-z][a-z0-9_]{0,63}$`; an invalid code is treated as a middleware failure (`lib.rs:824-830,1064-1066`). ENF-010's pattern is a strict subset, so every code we emit is valid.
- Internal errors never surface as gRPC errors (they would become an anonymous `middleware_failed`); they become `Deny{arc_fail_*}` (ENF-011). Only authentication failures and protocol misuse (`phase`) return gRPC status errors.

---

## 4. Behaviour — the gate

### 4.1 In-memory state

All hot-path reads are lock-free snapshots (`arc_swap::ArcSwap`) or short sharded locks. Nothing on the hot path performs network I/O. Store writes on the hot path: opening an approval and consuming a grant (§4.4), the store request of each bounded by `gate.store_timeout` (250 ms), and an open's wait for the agent's open lock bounded by the decision deadline, not by `store_timeout` (SPA-617).

```rust
// fort-warden-gate::state
pub struct GateState {
    pub sandboxes: ArcSwap<HashMap<SandboxId, SandboxBinding>>,
    pub agents:    ArcSwap<HashMap<AgentId, AgentView>>,
    pub active:    ArcSwapOption<LoadedBundle>,            // the ACTIVE bundle; every tool-call decision evaluates it (R58, ENF-023)
    pub probe:     ArcSwapOption<ProbeSlot>,               // ephemeral `doctor --probe` slot, ONLY for agents of project `fort-probe` (design/16, R60, R70)
    pub stops:     Arc<dyn StopSwitch>,                    // core trait (R78), fortd passes fort-warden-approvals::Stops, which owns the StopSet (doc 03 §3.13); read here
    pub book:      Arc<fort_warden_approvals::ApprovalBook>,      // pending approvals, grants, declined cooldowns (doc 03)
    pub inflight:  InflightLimits,                         // per-sandbox counts + total (§6.2)
    pub ledger:    Arc<dyn DecisionSink>,                  // core trait (design/04 §2.7), implemented by fort-ledger; the gate never depends on it
    pub signals:   Vec<Arc<dyn Signal>>,                   // empty in v0
    pub limiter:   Arc<dyn Limiter>,                       // NoopLimiter in v0
    pub engine:    Arc<dyn PolicyEngine>,
    pub attest:    ArcSwap<AttestKeys>,                    // core::attest (current + previous key, §7)
}

pub struct ProbeSlot {                              // one ArcSwapOption::store swaps all three together (R70)
    pub project: ProjectId,                         // the `fort-probe` project of this run; selects the slot at step 1
    pub bundle: LoadedBundle,                       // the generated probe bundle (never the active one)
    pub tap: Arc<dyn ProbeTap>,                     // receives allowed `report` calls of probe agents (design/16 §3.2)
}

pub struct SandboxBinding {
    pub agent_id: AgentId,
    pub generation: Generation,
    pub bundle_hash: BundleHash,                    // deployment identity (POL-006): compared with the entry config, never used to pick rules
    pub staged: Option<(Generation, BundleHash)>,  // an UpdateConfig in progress (design/06 §3.11 "Gate registry calls")
}
pub struct AgentView {                              // filled from the AgentRef of stage_deployment, or from AgentRepo at start-up (R80)
    pub project_id: ProjectId,
    pub project_name: ProjectName,                  // `fort-probe` selects the probe slot at step 1 (R74)
    pub name: AgentName,
    pub current_generation: Generation,
    pub staged: Option<(Generation, BundleHash)>,  // a CreateSandbox in progress
    pub ancestors: Vec<AgentId>,                    // empty in v0 (doc 13 sub-agents)
}
pub struct LoadedBundle {
    pub hash: BundleHash,
    pub engine_id: EngineId,                        // "cedar@4.14.0"
    pub policy: LoadedPolicy,                       // PolicyEngine::load output
    pub agents: HashSet<AgentId>,                   // agents of this bundle (step 1): built at load from the `ids` argument (R80)
    pub ir: Arc<PolicyIr>,                          // the IR it was loaded from; also serves PolicyService.ExplainAgent (TRU-001)
    pub servers: HashMap<(AgentId, String /*path*/), ServerBinding>,  // IR's per-AgentKey tool access mapped through `ids` at load
}
pub struct ServerBinding {
    pub server: ToolServerRef,                      // {project, name} (A2A later: Agent{id})
    pub transport: McpTransportRules,               // from IR (doc 01), defaults §4.3
    pub methods: MethodAllowlist,                   // ENF-006
}
pub struct McpTransportRules {
    pub allow_receive_stream: bool,                 // default true
    pub allow_session_delete: bool,                 // default true
    pub allow_client_responses: bool,               // default true
}
```

Refresh sources (each is a single `ArcSwap::rcu` of a new map; writers are serialised by one `tokio::sync::Mutex<()>` per map):

| State | Written by | When |
|---|---|---|
| `active` | `PolicyService.Apply` (design 06) via `GateRegistry::load_bundle` | right after `commit_apply` succeeds and **before** the reconciler acts (`PolicyEngine::load` already ran during the apply, so a bundle that cannot load is rejected before commit); a single `ArcSwapOption::store`, so in-flight decisions finish on the bundle they loaded at step 1 and every later decision of every agent uses the new one (R58). There is no per-sandbox bundle map: the gate holds exactly one active `LoadedPolicy`. Right after the swap `load_bundle` calls `ApprovalBook::rebase(&CurrentAskImpl(new), now)` — the gate's implementation of design/03's `CurrentAsk` over the new bundle and its engine (design/03 §3.10.1, R72) — which answers `NotGoverned` for an agent whose `AgentView.project_name` is `fort-probe` (R84) — and returns only when it finished, so a tightened ask also reaches pending approvals and live grants. |
| `probe` | `ProbeRunner` (design/16 §3.2) via `GateRegistry::{load_probe_bundle, unload_probe_bundle}` | for the duration of one `doctor --probe` run, after the probe rows exist and before any probe sandbox is created; consulted only for agents of the slot's `project` (R60) |
| `agents` | reconciler executor (and `deploy_probe`) via `GateRegistry::{stage_deployment, commit_deployment, remove_agent}`; `stage_deployment` carries the full `AgentRef` (id, project id and name, agent name), so a new agent's `AgentView` exists before its sandbox does (R80) | per deployment step (design/06 §3.11 "Gate registry calls") |
| `sandboxes` | reconciler (`bind_sandbox`, `end_sandbox`) **and** the interceptor's `post_commit` of `CreateSandbox` (design 07), whichever is first; idempotent. Also the gate itself at step 1, for the first request of a staged create (§4.2, ENF-001) | design/06 §3.11 "Gate registry calls" |
| `stops` | stop switch (doc 03) | before the Stop RPC returns (STP-001) |
| `book` | fort-warden-approvals (doc 03) | write-through on every change |
| `attest` | key rotation | `fort keys rotate attest` |

```rust
// fort-core::gate — implemented by fort-warden-gate, called by reconciler, API, interceptor shell
/// IR names → daemon identities of one bundle (R80). The IR is keyed by `AgentKey` (design/01 §2.7: ids are assigned
/// by the daemon), so every load carries the map: from `BundleRepo::commit_apply` (apply), `ProbeRepo::create_rows`
/// (probe), or `AgentRepo` (start-up). Every agent of the IR must be in it, every entry's names must equal its key, and
/// no two entries may share an `AgentId`; `check_agent_ids` checks all three, else `GateError::IdsMismatch`.
pub type AgentIds = BTreeMap<AgentKey, AgentRef>;          // AgentRef: fort-core::runtime (design/06 §2.7)
#[derive(thiserror::Error, Debug)]
pub enum GateError { #[error("policy load failed")] Load { detail: String }, #[error("agent ids missing")] IdsMismatch { missing: Vec<AgentKey> },
                     #[error("unknown agent")] UnknownAgent, #[error("internal")] Internal }
#[async_trait] pub trait GateRegistry: Send + Sync {
    async fn load_bundle(&self, hash: BundleHash, apply_id: ApplyId, ir: Arc<PolicyIr>, ids: Arc<AgentIds>) -> Result<(), GateError>;
                                                           // apply_id: the apply that made `hash` active, recorded as every
                                                           // approval's opening_apply (APR-003 b; owner decision on #136)
                                                           // builds LoadedBundle.agents/servers from ids, replaces `active` (R58),
                                                           // inserts/refreshes AgentView for every id, then book.rebase (R72)
    async fn load_probe_bundle(&self, project: ProjectId, hash: BundleHash, ir: Arc<PolicyIr>, ids: Arc<AgentIds>,
                               tap: Arc<dyn ProbeTap>) -> Result<(), GateError>;   // design/16 (R60, R70, R80);
                                                           // also book.set_probe_project(Some(project)) (R84)
    async fn unload_probe_bundle(&self);                   // also book.set_probe_project(None)
    /// The active bundle's hash and IR, exactly what step 1 evaluates; None before the first apply.
    /// Serves PolicyService.ExplainAgent (design/16 §2.2, TRU-001). Never returns the probe slot.
    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)>;
    async fn stage_deployment(&self, agent: &AgentRef, gen: Generation, bundle: BundleHash, sandbox: Option<SandboxId>) -> Result<(), GateError>;
    async fn bind_sandbox(&self, sandbox: SandboxId, agent: AgentId, gen: Generation, bundle: BundleHash) -> Result<(), GateError>;
    async fn commit_deployment(&self, agent: AgentId, gen: Generation, bundle: BundleHash);
    async fn end_sandbox(&self, sandbox: SandboxId);
    async fn remove_agent(&self, agent: AgentId);
}

// fort-core::gate — implemented by ProbeRunner's collector (fort-api::probe), called by the gate (R70)
pub trait ProbeTap: Send + Sync {
    /// Non-blocking (the gate calls it on the hot path after the decision is final): copies the canonical
    /// `arguments` of an allowed `report` call into a bounded buffer; keeps only the first report per agent
    /// and drops the rest. Never fails, never awaits.
    fn deliver(&self, agent: AgentId, report: serde_json::Value);
}
```

`PolicyIr` here is `fort-core::policy_ir::PolicyIr` (R69): the trait lives in core and names only core types.

**Startup** (before `:7444` is bound — OPS-003, STP-002): load the `active_bundle` with the `AgentIds` built from `AgentRepo::list` of its non-deleted agents (only; older bundles named by open `sandboxes` rows are identities, not policies — R58) → `agents` → `sandboxes` (open rows) → stops → `ApprovalBook::rebuild()` (pending approvals, active grants, declined cooldowns; doc 03) → `ApprovalBook::rebase` against the active bundle (R72) → attest keys → JWT key set → bind. Any failure aborts startup (systemd restarts; the gateway cannot start without us — fail closed).

### 4.2 Pipeline

`evaluate()` runs inside `tokio::time::timeout(gate.deadline − elapsed_since(received_at))` (default 400 ms, §6.3). Pseudo-code (production code splits this over `pipeline/{admit,lookup,inspect,decide,grant,finish}.rs`, each < 400 lines):

```text
evaluate(req) -> GateDecision:
  did   = DecisionId::new()
  // 0. admission
  admission = inflight.try_acquire(req.sandbox_id)          else return deny_unrecorded(arc_fail_overloaded)    // §6.2
  slot      = ledger.try_reserve()                          else return deny_unrecorded(code_for(err))  // LED-005, LED-019:
              //   LedgerUnavailable::QueueFull → arc_fail_ledger_backpressure, Stopped → arc_fail_ledger_unavailable,
              //   DiskCritical → arc_fail_ledger_disk (R35)
  rec       = Record::new(did, req.meta())                  // accumulates the ledger entry

  // 1. sandbox lookup, then ONE bundle snapshot (ENF-001, ENF-023; order fixed by R74)
  b = sandboxes.load().get(req.sandbox_id)
      or bind_staged_create(req.sandbox_id, &req.entry)    else return finish(rec, Deny(arc_deny_sandbox_unknown))
           // bind before create returns (ENF-001; design/06 §3.11, M0 L-C7): the first request can precede
           // CreateSandbox's return. An unbound sandbox_id binds only if agents[req.entry.agent].staged ==
           // Some((req.entry.gen, req.entry.bundle)) and no sandbox is bound to that agent and generation yet (first
           // request wins; one sandboxes.rcu, no I/O). The later bind_sandbox / post_commit must name the same sandbox,
           // else the reconciler ends it (end_sandbox) and its requests are denied. Anything else stays unknown.
  // the entry's bundle_hash is an identity check only (POL-006, R58)
  if !(req.entry == (b.agent, b.gen, b.bundle) || Some((req.entry.gen, req.entry.bundle)) == b.staged
       && req.entry.agent == b.agent)                       { return finish(rec, Deny(arc_deny_sandbox_mismatch)) }
  agent  = agents.load().get(b.agent)                        else return finish(rec, Deny(arc_deny_sandbox_unknown))
  bundle = if agent.project_name == "fort-probe" {
               probe.load_full().filter(|s| s.project == agent.project_id).map(|s| s.bundle)
                                                             else return finish(rec, Deny(arc_deny_sandbox_unknown))
           } else { active.load_full()                       else return finish(rec, Deny(arc_fail_policy_unloaded)) }
           // a probe agent never falls through to the active bundle, and no other agent ever reaches the probe slot
           // (R60). ONE snapshot for the whole request; rec.bundle(&bundle). A probe agent's decisions record the probe
           // bundle and never need an active one, so `doctor --probe` works on a fresh install (design/16 §4, R74).
           // A deny before this point, and arc_fail_policy_unloaded, record the active bundle current at finish(), i.e.
           // BundleHash::NONE / engine "none" when there is none (design/04 §2.2).
  if !bundle.agents.contains(&agent.id)                      { return finish(rec, Deny(arc_deny_sandbox_unknown)) }
           // agent removed by the active bundle, sandbox not yet deleted by the reconciler
  if req.entry.kind != Mcp                                   { return finish(rec, Deny(arc_deny_entry_config)) }

  // 2. stop switch (ENF-003) — the stop alone decides, before any other evaluation
  if let Some(s) = stops.is_stopped(agent.id)              { rec.items = inspect_for_record(&req);   // SPA-645, design/04 §2.3
                                                               return finish(rec, Deny(code_for(s))) }  // arc_stop_all | arc_stop_agent
           // inspect_for_record runs step 3 for the record only: an error or a panic leaves items: [], it is
           // skipped when the deadline is within twice the finish margin, and it never changes the verdict or code
           // tree stops (doc 13 ancestors, arc_stop_tree) are reserved: they need StopSet::covering with ancestors

  // 3. target + parse
  server = route(&req.target, agent.id, &bundle)?           // §4.3; deny codes arc_deny_target_unknown / arc_deny_server_unknown / arc_deny_mcp_query / arc_deny_a2a_not_enabled
  msg    = parse_mcp(&HttpView::from(&req), &limits)        // on Err(e) → finish(rec, Deny(code_for(e)))  §8.2
  items  = classify(&msg, &server)                          // Vec<ItemCtx>: per JSON-RPC item, or one transport op
  rec.items(items)

  // 4. signals (ENF-004) — may only raise
  ctx    = DecisionContext { agent: agent.id, generation: b.gen, bundle_hash: bundle.hash, server: server.server.server_ref(),
                             calls: items.canonical_calls(), chain: vec![] }   // core::signal: core-only fields (R78)
  raise  = Raise::None
  for s in signals (config order):
      match timeout(gate.signal_budget, s.assess(&ctx)):
        Ok(SignalOutcome::None)        → {}
        Ok(SignalOutcome::Ask{reason}) → raise = max(raise, Raise::Ask(s.id, reason))
        Ok(SignalOutcome::Stop{reason})→ { engage_signal_stop(agent.id, s.id, reason) /* async, doc 03 */;
                                           return finish(rec, Deny(arc_stop_signal_<sid>)) }
        Err(_timeout) | Ok(Error)      → raise = max(raise, Raise::Ask(s.id, "unavailable"))  // fail closed = raise to ask (architecture §Plugin model)
  // 5. limiter
  res = limiter.check_and_reserve(&ctx)
  match res: Within(r) → rec.reservation(r) | Ask{reason} → raise = max(raise, Ask(limiter, reason))
           | Deny{reason} → return finish(rec, Deny(arc_deny_limit_<reason>))
  // 6. policy (per item)
  for it in items:
      it.verdict = match it.kind:
         Transport(op)       → transport_verdict(op, &server.transport)        // Allow | Deny(arc_deny_transport_not_allowed)
         Call{tools/call,c}  → v = engine.decide_tool_call(&bundle.policy, &ToolCallContext::from(&ctx, c))
                               it.rule_ids = v.rule_ids
                               // Deny{reason} → arc_deny_<reason>; Error{failure} → arc_fail_policy_<failure> (R33)
                               v.verdict.max(raise)                            // a raise can turn Allow→Ask, never Deny→anything weaker
         Call{m} | Notification{m} | Response → methods_verdict(m, &server.methods) // ENF-006
  combined = combine(items)          // any Deny → first Deny (item order); else any Ask → Ask; else Allow   (ENF-012, POL-008)

  // 7. grants / approvals (only reached when combined == Ask)
  if combined is Deny(code)          → return finish(rec, Deny(code))
  if combined is Ask:
      asks = items.filter(Ask)                                   // each has a grant_hash
      if let Some(d) = asks.find(|a| book.declined(key(a)))      { return finish(rec, Deny(arc_deny_declined_<d.approval>)) }  // ENF-018
      grants = asks.map(|a| book.lookup_grant(key(a), now)
                             .filter(|g| g.scope == Once || a.verdict.ask_options.allow_run_grant)   // a run grant needs the
                             // CURRENT ask to still allow run grants (R72)
                             .filter(|g| !(a.verdict.ask_options.step_up == Oidc && g.step_up == Any))
                             // and no grant from an `any` approval is used once the CURRENT ask requires OIDC (R83);
                             .filter(|g| g.required_approvals >= a.verdict.ask_options.required_approvals))
                             // and no grant whose approval needed fewer approvers than the CURRENT ask (design/03 §3.15);
                             // together these close the window between the bundle swap and ApprovalBook::rebase
      if grants.all(Some):
          match timeout(store_timeout, book.consume_all(grants, did, now)):   // all-or-none, durable (ENF-007, ENF-017)
             Ok(Consumed(ids)) → rec.grants(ids); combined = Allow
             Ok(LostRace)      → fallthrough to open (a concurrent retry consumed it)
             Err/timeout       → return finish(rec, Deny(arc_fail_store))
      if combined is still Ask:
          first = None
          for a in asks where grant missing:
              // the whole call (the agent's open lock, then the store request) is cut at the decision deadline less the finish margin;
              // the store request alone gets store_timeout once the lock is held (SPA-617)
              match timeout(deadline.remaining() - FINISH_MARGIN, book.open_or_reuse_within(OpenApproval::from(&ctx, a, did, now), store_timeout)):   // carries ask_options.required_approvals (design/03 §3.15)
                 Ok(Opened(id) | Reused(id)) → first.get_or_insert(id); rec.approval(a, id)
                 Ok(CapReached)              → return finish(rec, Deny(arc_deny_approval_cap))     // APR-007
                 Ok(RateLimited)             → return finish(rec, Deny(arc_deny_approval_rate))    // APR-010
                 Ok(AgentStopped(code))      → return finish(rec, Deny(code))
                 Err (the store request failed or outlasted store_timeout) → return finish(rec, Deny(arc_fail_store))
                 timeout (the lock wait or the call outlasted the deadline) → return finish(rec, Deny(arc_fail_timeout))
          return finish(rec, Ask(first, arc_ask_<first>))

  // stop again (STP-001): a stop engaged while this call was decided wins over any allow or ask
  if let Some(s) = stops.is_stopped(agent.id)              { return finish(rec, Deny(code_for(s))) }

  // 8. attestation (ENF-005)
  stamp = attest::stamp(&attest.load(), did, &req, b.agent, b.gen)            // §7
  if bundle came from the probe slot && the single item is tools/call `report`: probe_slot.tap.deliver(agent.id, canonical arguments)  // design/16 §3.2
  return finish(rec, Allow(Some(stamp)))

finish(rec, d):
  if d is not Allow: limiter.release(rec.reservation)
  slot.send(rec.into_entry(d, latency))   // 9. ledger enqueue — cannot fail: slot reserved at step 0.
          // decision.bundle_hash/engine_id = the ACTIVE bundle snapshot of step 1;
          // payload.deployment_bundle_hash = req.entry.bundle_hash (design/04 §2.3 McpDecision)
  metrics.observe(d, latency)
  return handshake_answer(&req, d)        // ENF-024 (§8.4 item 6): a Deny{code} becomes Allow(deny stamp: vd = deny, rc = code,
          // ids = request ids) only if: the target passed the §4.3 relay check; method POST; query empty; path matches
          // /tools/{server}/mcp or /agents/{id}/mcp with the §4.3 / design/10 §2.5 patterns; entry.kind == Mcp; the body (parse_mcp, same limits) holds >= 1
          // JSON-RPC item and every item is initialize / notifications/initialized / tools/list; the header fits 2048
          // bytes. Never for arc_deny_target_unknown, arc_deny_entry_config or arc_deny_mcp_query. Else d unchanged.

deny_unrecorded(code):   // only when no ledger slot / admission: counted in metrics and in the next `gate_overload` ledger summary (§6.2)
  metrics.inc(code)
  if code is arc_fail_ledger_*: return handshake_answer(&req, Deny(code))   // ENF-024; stamp without aid/gen, needs no ledger slot
  return Deny(code)                                                          // arc_fail_overloaded stays 403: the cheap path stays cheap
```

Ordering guarantees:

- **Ledger first.** The ledger slot is reserved before any state changes; the entry is sent after. Every decision that reaches step 1 is recorded (LED-005). Decisions refused at step 0 are not individually recorded — the only cases are overload and ledger backpressure, both counted and summarised (§6.2). **[decision]** recommended; the alternative (blocking on the ledger) would turn ledger slowness into timeouts with no reason code.
- **Stop before everything else** that reads the request (ENF-003): even a malformed body from a stopped agent gets `arc_stop_*`.
- **The active bundle decides** (ENF-023, R58). Steps 3 and 6 (routing, rules) and every approval opened at step 7 use the active-bundle snapshot taken at step 1; the approval and the ledger entry record that bundle's hash (APR-003 b). An apply that changes only tool rules therefore reaches every running agent on its next call with no `UpdateConfig`; the entry's `bundle_hash` changes only when the agent's runtime intent changes (POL-006) and is checked, never evaluated.
- **Policy is always evaluated; grants only convert `Ask` into `Allow`** (ENF-017). A grant never overrides `Deny` (including a deny introduced by a later bundle), and a retry whose verdict became `Allow` (rule relaxed) does not consume the grant.
- **Batches consume all-or-none** (ENF-017): if any ask lacks a live grant, no grant in the batch is consumed.

### 4.3 Routing and MCP classification

**Target check.** `target.host == relay.advertised_host` (default `host.openshell.internal`) and `target.port == relay.port` (default 7450), else `arc_deny_target_unknown` (POL-006 selects only the relay host; this is defence in depth). `target.scheme` must be `http` (the relay listens plaintext on docker0; TLS to the relay is not used in v0) else `arc_deny_target_unknown`. Non-empty `target.query` → `arc_deny_mcp_query`.

**Path → server** (`target.path` exact match, ASCII):

| Path pattern | Server | v0 |
|---|---|---|
| `^/tools/([a-z0-9][a-z0-9-]{0,62})/mcp$` | tool server `$1` in the agent's project; MUST be bound to the agent in `bundle.servers` | `arc_deny_server_unknown` if unbound |
| `^/agents/([0-7][0-9A-HJKMNP-TV-Z]{25})/mcp$` | agent `$1` (doc 13) | `arc_deny_a2a_not_enabled` |
| anything else | — | `arc_deny_server_unknown` |

Tool-server names follow design 01's `name` type (`^[a-z0-9][a-z0-9-]{0,62}$`); the route pattern matches it exactly.

**Classification** of a parsed `McpMessage` into items:

| Message / item | Item kind | Verdict source |
|---|---|---|
| `ReceiveStream` | `Transport(ReceiveStream)` | `transport.allow_receive_stream` |
| `SessionDelete` | `Transport(SessionDelete)` | `transport.allow_session_delete` |
| `Request{method:"tools/call", call: Some(c)}` | `Call{c, grant_hash}` | Cedar (`decide_tool_call`) |
| `Request{method:m}` other | `Method(m)` | `methods` allowlist |
| `Notification{method:m}` | `Method(m)` | `methods` allowlist |
| `Response{..}` | `Transport(ClientResponse)` | `transport.allow_client_responses` |

Selection by host delivers every request of a session to the gate — `initialize`, `notifications/initialized`, `tools/list`, `tools/call` and the GET receive stream (empty body) — for the Python/TS SDKs, the LangGraph adapter and Claude Code (M0: L-C10). **DELETE never arrives at v0.1.5 or v0.1.9** (re-checked in M26a, spike/evidence/v019/mcp-vectors/): OpenShell L7 refuses it on a `protocol: mcp` endpoint with 400 `invalid_mcp_request` ("invalid JSON; selected MCP revision …") before the middleware and the tool server (M0: L-D5, spike/evidence/L-D5/). `SessionDelete` stays in the parser and classifier (MCP-009 vectors); e2e tests must not expect a DELETE at the gate, and tool servers run stateless JSON-response mode (design/14).

**Default method allowlist** (ENF-006, amended — see §12): `initialize`, `notifications/initialized`, `notifications/cancelled`, `tools/list`, `ping`. Everything else (`resources/*`, `prompts/*`, `completion/complete`, `logging/setLevel`, `tasks/*`, extension methods) is denied unless the tool server's policy lists it. A listed method other than `tools/call` is a plain allow (no argument policy).

`grant_hash` is computed for every `tools/call` item (needed for asks, and recorded for allows and denies so the ledger can be replayed).

`ToolCallContext` handed to the policy engine is **design/01 §2.9's type — the only definition (R91)**; this crate declares no copy. `ToolCallContext::from(&ctx, c)` above is a gate-private helper (`pipeline::decide::tool_call_context`) that fills it as follows:

| design/01 field | Filled from |
|---|---|
| `agent: &AgentKey` | `AgentKey { project: AgentView.project_name, agent: AgentView.name }` of the sandbox's agent (step 1) |
| `server: &ServerName` | `&binding.server.name` (`ServerBinding.server: ToolServerRef`, §4.1) |
| `tool: &str` | `params.name` of the `tools/call` item |
| `arguments: Option<&Value>` | Always `Some(&v)`, where `v` is `c.arguments` (`McpToolCall.arguments`, §2.5) converted once from inspect's `JsonValue` to `serde_json::Value` (`pipeline::decide::to_serde_value`, member order kept; numbers are already range-checked finite `f64`, so the conversion is total). Inspect has already turned an absent member into `{}` and rejected `null` and every other non-object as `ToolCallShape` (§5.4), so `v` is always an object. The gate never passes `None`; `None` exists for direct engine callers (reference vectors, `fort policy test`) (R94) |
| `caller_chain: &[AgentId]` | `AgentView.ancestors` — empty in v0 (design/13) |

The generation and the agent's ids are not engine inputs; they stay in the gate's `DecisionContext` and the grant key. Test (M04b): `enf_tools_call_without_arguments_evaluates_as_empty_object` — a `tools/call` with no `arguments` member to a tool whose rules match `{}` is evaluated as `Some({})` and allowed, while `"arguments": null` is denied `arc_deny_mcp_tool_call` at parse (§4.2 step 3, `ToolCallShape` → §8.2) and never reaches the engine (R94).

### 4.4 Write-through operations on the hot path

Both are implemented by `fort_warden_approvals::ApprovalBook` (doc 03) over `fort-store` repository unit-of-work methods. The gate only calls them:

- `consume_all(grants, decision_id, now)`: lock the grants' shards in ascending shard index; verify each is `active`, unexpired, not being written by another consume (`pending_write`, design/03 §3.4) and has a use left for each time the batch names it; decrement provisionally; call `GrantRepo::consume_many(&[(id, expected_remaining)], decision_id, now)` (one transaction, conditional updates); on success commit the in-memory change; on a store error restore and return `Err` (→ `arc_fail_store`); on `Conflict` drop the stale grants from the index and return `LostRace` (design/03 §3.4).
- `open_or_reuse(open, now)`: per-agent lock; reuse an existing pending approval for `(agent, generation, grant_hash)` (ENF-008); else enforce caps (APR-007, APR-010) and the agent's stop; then `ApprovalRepo::open(new, outbox)`; insert into the index; fan out notifications asynchronously (never on the hot path).

### 4.5 Concurrency of identical retries

Two concurrent retries of an approved `once` call: both find the grant; shard lock serialises; the first consumes (allow), the second sees `remaining_uses == 0` → `LostRace` → `open_or_reuse` opens a **new** pending approval (the old one is `approved`, not pending) → `arc_ask_<new>`. One approval, one execution (ENF-007, APR-004).

A `run` grant behaves differently in one window. While a call's use of the grant is being written to the store, the grant is hidden (`pending_write`, design/03 §3.4), so an identical concurrent call finds no grant and is answered `ask` (`open_or_reuse`, ENF-008), even though the grant has uses left. v0 keeps this: it fails closed, never spends a use twice, and costs at most one extra approval prompt until the write finishes. Pinned by `run_grant_race_identical_call_asks_while_a_use_is_written`. A smoother design, which reserves a use instead of hiding the grant, is post-v0 (SPA-449).

---

## 5. Behaviour — MCP inspection

### 5.1 HTTP-level rules (`parse_mcp`)

Applied in order; the first failure returns its `ParseError`.

1. `method == "GET"`: body MUST be empty (else `BodyOnBodylessMethod`); `accept` header MUST include media type `text/event-stream` (case-insensitive, parameters ignored, comma lists split; mirrors `crates/openshell-supervisor-network/src/l7/jsonrpc.rs:374-399`) else `HttpMethod`; revision from §5.3 MUST NOT be `V2026_07_28` (GET streams are legacy-only, `crates/openshell-supervisor-network/src/l7/mcp.rs:144-149`) else `HttpMethod` → `ReceiveStream`.
2. `method == "DELETE"`: body MUST be empty; revision MUST NOT be `V2026_07_28` → `SessionDelete`.
3. `method == "POST"`: continue. Any other method → `HttpMethod`.
4. `content-type` MUST be present exactly once with media type `application/json` (case-insensitive); a `charset` parameter, if present, MUST be `utf-8` (case-insensitive, quotes allowed) and appear once, and no RFC 2231 form (`charset*`, `charset*0`, …) may appear; other parameters are ignored; else `ContentType`. The body is parsed as UTF-8, and a server honouring another charset (`utf-7`) could decode different bytes (owner decision on #116).
5. `body.len() ≤ limits.max_body_bytes` else `TooLarge`. (OpenShell already applied `mcp.max_body_bytes`, default 64 KiB, `jsonrpc.rs:23`, and our registration limit; this is defence in depth.)
6. Strict JSON parse (§5.2).
7. JSON-RPC shape (§5.4), revision rules (§5.3).

### 5.2 Strict JSON (`fort-warden-inspect::json`)

The tool server parses the original bytes; policy evaluates our parse. Every ambiguity between the two is a policy bypass, so the parser rejects anything a mainstream JSON parser could read differently (MCP-006, MCP-007):

| Input | Result |
|---|---|
| invalid UTF-8; UTF-8 BOM; bytes after the top-level value other than JSON whitespace | `Utf8` / `Bom` / `TrailingData` |
| duplicate key in any object, compared after unescaping and Unicode simple case folding (`env`/`ENV`, `k`/Kelvin sign); any key containing U+0000 (owner decision on #102, SPA-329) | `DuplicateKey` |
| `\uD800`–`\uDFFF` escape not forming a valid surrogate pair | `LoneSurrogate` |
| nesting depth > 64 | `DepthExceeded` |
| > 100,000 values in the body; any string > 1 MiB | `TooManyMembers` / `StringTooLong` |
| number with magnitude > 9007199254740991 (2^53 − 1), integer or not, or overflowing f64 | `NumberOutOfRange` / `NonFiniteNumber` |
| other numbers | stored as IEEE-754 double (`-0` → `0`) |

Implementation (M03a): a hand-written parser over the bytes producing `JsonValue`, with an explicit stack instead of recursion, a value count, and duplicates detected with a per-object key set. A serde visitor would see numbers only after `serde_json` rounded them to doubles, so `9007199254740991.4` would pass, and its errors are text; the hand-written parser gives typed errors with byte offsets and checks the 2^53 − 1 bound on the exact decimal. `mcp_006_differential_serde_json` checks that everything it accepts, `serde_json` accepts with an equal value. The workspace MUST NOT enable `serde_json/arbitrary_precision` (feature unification would change every crate); `check-deps` asserts it.

*Known gap: key folding.* Keys are compared under Unicode simple case folding, as Go's `encoding/json` matches field names. A tool server that folds further can still merge keys Fort accepts as distinct: Java `toLowerCase` (`{"İ":1,"i̇":2}`), Python `casefold` or Java `toUpperCase` (`{"ß":1,"ss":2}`), and possibly Go `encoding/json/v2` with `case:ignore`, which may also ignore `_` and `-`. Whether to widen the comparison is an owner question (SPA-564). The folding is tested against the vendored `third_party/unicode/CaseFolding.txt`, and a test fails when the toolchain's Unicode version no longer matches that file.

*Why the 2^53 rule.* RFC 8785 serialises numbers as doubles. Without the rule, `{"order_id":9007199254740993}` and `{"order_id":9007199254740992}` canonicalise identically, so a grant approved for one would execute the other. Non-integer decimals are compared as doubles (residual: `0.1` and `0.1000000000000000055511151231257827` are equal to the gate — documented in design 12).

### 5.3 Revision selection (`MCP-Protocol-Version`)

Mirrors OpenShell's selection (`crates/openshell-supervisor-network/src/l7/mcp.rs:124-152`) so the two layers never disagree; supported revisions are the four in `crates/openshell-policy-schema/src/lib.rs:28-41`.

```text
header values = all `mcp-protocol-version` headers
  0 values             → V2025_03_26 (legacy fallback)
  1 value, exact match → that revision ("2025-03-26" | "2025-06-18" | "2025-11-25" | "2026-07-28")
  1 value, other       → UnsupportedVersion(value)
  ≥2 values, empty, or contains ',' → VersionHeader
if body is a standalone `initialize` request and revision != V2026_07_28 → McpRevisionSel::Initialization
```

Rules by revision:

| Rule | 2025-03-26 | 2025-06-18 / 2025-11-25 | 2026-07-28 |
|---|---|---|---|
| batch (JSON array) | allowed, 1..=64 items, MUST NOT contain `initialize` | `BatchNotAllowed` | `BatchNotAllowed` |
| GET stream / DELETE | allowed | allowed | `HttpMethod` |
| body `params._meta["io.modelcontextprotocol/protocolVersion"]` | if present MUST equal revision | same | same (OpenShell also requires `params._meta`) |

The **endpoint's allowed revisions** (`mcp.versions`) are enforced by OpenShell before us (extension-points §3); the gate does not re-check the allowlist (the compiler sets it explicitly, POL-005). Observed clients (M0: L-D6, spike/evidence/L-D6/):

| Client | `initialize` | every later request (incl. GET streams) |
|---|---|---|
| MCP Python SDK 1.30.0 | no header | `2025-11-25` |
| MCP TypeScript SDK 1.32.1 | no header | `2025-11-25` |
| `langchain-mcp-adapters` 0.3.2 | no header | `2025-11-25` |
| Claude Code 2.1.308 | no header | `2025-11-25` |

OpenShell does not version-check `initialize`, so the compiled `mcp.versions` must contain `2025-11-25` (design/01 §2.8 default does); keeping `2025-03-26` for header-less clients is harmless.

### 5.4 JSON-RPC rules

Per item (top-level object, or each batch element):

- MUST be an object with `"jsonrpc": "2.0"` (else `NotJsonRpc` / `BadJsonRpcVersion`) and no member other than `jsonrpc`, `id`, `method`, `params`, `result`, `error` (else `NotJsonRpc`: a server matching `Method` without case could read another call; owner decision on #116).
- **Request**: has `method` (string, 1..=128 bytes) and `id` (string ≤ 256 bytes, or integer within ±2^53−1; `null`, fractional, bool, object → `BadId`). `params`, if present, MUST be object or array.
- **Notification**: has `method`, no `id`. A `tools/call` notification → `ToolCallNotification`.
- **Response**: has `id` and exactly one of `result` / `error`, no `method`.
- Anything else → `NotJsonRpc`.
- `tools/call` request: `params` MUST be an object; `params.name` string matching `^[A-Za-z0-9_.-]{1,128}$` (MCP tool-name rule; else `ToolName`); `params.arguments` absent (→ `{}`) or an object (else `ToolCallShape`); **`params` MUST contain no key other than `name`, `arguments`, `_meta`** (else `ToolCallParamsUnsupported` — closes the gap where e.g. a 2025-11-25 `task` field would change server behaviour without changing the grant hash; ENF-021).
- Batch: empty array → `EmptyBatch`; > 64 → `BatchTooLarge` (OpenShell's bound, `crates/openshell-policy-schema/src/lib.rs:23`).

### 5.5 Canonical call and grant hash (MCP-002, MCP-003, MCP-004)

```text
server  = ServerRef { scheme: target.scheme, host: target.host (lowercase), port: target.port, path: target.path }
          // from the request target, never from the body (MCP-002)
value   = { "arguments": <params.arguments or {}>, "server": { "host", "path", "port", "scheme" }, "tool": <params.name> }
          // JSON-RPC id, params._meta (progressToken, protocolVersion meta, …) are excluded (MCP-003).
          // A key named "_meta" INSIDE arguments is part of the arguments and is kept.
jcs     = RFC 8785 serialisation of value:
            - object members sorted by UTF-16 code units of the (unescaped) key
            - strings: escape only '"', '\\', and U+0000–U+001F (\b \t \n \f \r short forms, others \u00XX lowercase hex);
              everything else literal UTF-8 (incl. U+2028/2029, non-ASCII)
            - numbers: ECMAScript Number.prototype.toString of the double; -0 → 0
            - no whitespace
grant_hash = SHA-256( "fort/grant/v1" ‖ 0x00 ‖ agent_id (26 ASCII bytes, uppercase Crockford)
                      ‖ 0x00 ‖ generation (u64 big-endian, 8 bytes) ‖ jcs )
```

The separators and fixed-width fields make the preimage unambiguous; this is the exact byte encoding of MCP-004's `"fort/grant/v1" ‖ agent_id ‖ generation ‖ jcs`. Text form: 64 lowercase hex. Implementation: `serde_jcs` is acceptable only if it passes every vector below byte-for-byte (§10.1); otherwise use the in-crate serialiser (`canonical.rs`, ~200 lines) that operates on `JsonValue` directly.

---

## 6. Concurrency and timeouts

### 6.1 OpenShell side (facts)

- Per **supervisor process** (one per sandbox): 32 concurrently admitted middleware work items (`MAX_CONCURRENT_MIDDLEWARE_WORK`, `crates/openshell-core/src/middleware.rs:294`) plus 64 waiters (`MAX_QUEUED_MIDDLEWARE_WORK = 2 × 32`, `crates/openshell-supervisor-middleware/src/lib.rs:224`). Calls 33–96 **queue**; they are not refused (M0: L-C8 — 40, 80, 130 and 150 concurrent calls with a 450 ms middleware all returned 200). Both full would give **503** `admission_exhausted` (`crates/openshell-supervisor-network/src/l7/rest.rs:2852-2860`), but a sandbox has only **96 network relay streams** (`MAX_NETWORK_STREAMS = 96`, shared with model egress and exec), exactly 32 + 64, so a 97th concurrent request from one sandbox stalls at connect before it can reach the admission queue: the 503 path is effectively unreachable from a single sandbox. Saturation shows as connect stalls (shared with the agent's model calls), not as an error; neither reaches our gate or ledger (spike/evidence/L-C8/).
- Per call: our registration timeout (500 ms; range 10 ms–30 s, `crates/openshell-core/src/middleware.rs:284-290`); whole chain ≤ 30 s. Timeout → `middleware_timeout` → `middleware_failed` 403 under `fail_closed` (`lib.rs:1815-1830`); confirmed: a 600 ms answer against `timeout = "500ms"` gave 403 `middleware_failed` after ~507 ms (M0: L-C8).

### 6.2 Fort side

| Limit | Key | Default | Over the limit |
|---|---|---|---|
| in-flight evaluations per sandbox | `gate.max_inflight_per_sandbox` | 32 (matches OpenShell's per-supervisor admission) | `Deny arc_fail_overloaded` (unrecorded, §4.2) |
| in-flight evaluations total | `gate.max_inflight_total` | 1024 | `Deny arc_fail_overloaded` |
| HTTP/2 streams per connection | `gate.grpc.max_concurrent_streams` | 256 | tonic back-pressure |
| gRPC message size | — | 5 MiB decode (4 MiB body + envelopes, `lib.rs:329-337`) | `RESOURCE_EXHAUSTED` |

Unrecorded denials (overload, ledger backpressure) are counted per sandbox; every 10 s with a non-zero count, fortd appends one `gate_overload` entry per affected agent stream with the counts (doc 04 coordination) — so the ledger still shows that calls were refused even when it could not record each.

Per-sandbox in-flight counts live in a map whose entry is created on a sandbox's first admitted call and removed when its count returns to 0, so calls from sandbox ids the gate never learns cannot grow it.

### 6.3 Time budget inside the 500 ms registration timeout

| Stage | Budget | Enforcement |
|---|---|---|
| whole `EvaluateHttpRequest` (from tonic receipt) | **400 ms** (`gate.deadline`) — leaves 100 ms for TLS/HTTP2/serialisation before OpenShell's 500 ms | `tokio::time::timeout` in the shell → `Deny arc_fail_timeout` |
| JWT verification | < 1 ms (Ed25519 verify, no I/O) | — |
| parse + canonicalise (1 MiB worst case) | < 10 ms | fuzz/bench |
| signals (each) | `gate.signal_budget` 50 ms | timeout or error → the call is raised to ask (architecture, Plugin model) |
| Cedar evaluation | < 2 ms | bench |
| grant consume / approval open (the store request: SQLite write, WAL) | `gate.store_timeout` 250 ms (an open's wait for the agent's open lock is bounded by the decision deadline instead) | timeout → `arc_fail_store`; a lock wait past the deadline → `arc_fail_timeout` |
| **p99 end to end (reference load)** | **< 20 ms** (ENF-009) | bench job |

**Operator note (SPA-617).** An ask answered `arc_fail_timeout` can mean a slow store, not only a slow signal or policy: an approval open waits for the agent's open lock behind the opens ahead of it, each of which waits for the store, and that wait is bounded by the decision deadline (`arc_fail_timeout`), not by `gate.store_timeout`. A store request that itself outlasts `gate.store_timeout` is `arc_fail_store`. On a host whose CPUs are saturated a burst of in-flight calls queues on the single store writer; check CPU pressure and the store's write latency before raising either value.

Timeout cleanup: if the deadline fires during `consume_all`, the in-memory provisional change is restored by a drop guard; if the database commit already happened the grant stays consumed and the agent sees `arc_fail_timeout` — it retries, finds no grant and gets a new approval (fail closed; recorded via the ledger entry the guard still sends with verdict `deny`, code `arc_fail_timeout`, `grant_consumed_without_allow: true`). The gate keeps a 10 ms finish margin: a verdict reached with less than that left before its deadline is replaced by `arc_fail_timeout` before the answer is stamped and recorded (a spent grant still recorded with `grant_consumed_without_allow: true`), so the shell, whose deadline starts a few microseconds earlier, never times out a call the ledger records as allowed.

### 6.4 Shutdown

On SIGTERM: the shell stops accepting new streams and answers new evaluations `Deny arc_fail_draining` for up to `gate.drain_timeout` (5 s) while in-flight ones finish; then the server closes (OpenShell → `middleware_failed`).

---

## 7. Relay attestation (shared with design 10; normative here)

This section is the **authoritative** attestation format (R3); architecture §A and design/10 reference it instead of restating it. It adds the claims the relay and doc 13 need (Issues §I-3). Gate (signer) and relay (verifier) share one pure implementation in `fort-core::attest` (`hmac` + `sha2`, no I/O).

### 7.1 Format

```text
x-fort-attest: v1.<claims_b64>.<mac_b64>
  claims_b64 = base64url-nopad( JCS(claims) )
  mac_b64    = base64url-nopad( HMAC-SHA256( k_attest, "fort/attest/v1." ‖ claims_b64 ) )
claims (all required unless noted):
  v    : 1
  kid  : first 16 hex chars of SHA-256("fort/attest-kid/v1" ‖ k_attest)
  ts   : unix seconds (integer) at stamping
  did  : DecisionId (ULID)
  sid  : sandbox_id
  aid  : agent_id
  gen  : generation (integer)
  m    : HTTP method, uppercase
  p    : target.path
  q    : target.query ("" in v0)
  bh   : lowercase hex SHA-256 of the exact request body bytes (empty body → SHA-256 of "")
  vd   : "allow" | "deny"   ("deny" only for a handshake denial, ENF-024, §8.4 item 6; "ask" reserved)
  rc   : reason code (ENF-010); present if and only if vd = "deny"
  ids  : present if and only if vd = "deny": the request id (string or number) of a single request, an array of the
         request ids in body order for a batch, null when every item is a notification
  aid and gen may be absent only in a deny stamp (a sandbox the gate does not know, the L-C7 race, or a step-0 ledger
  denial before the sandbox lookup); sign and verify
  reject (Malformed): a vd value other than "allow"/"ask"/"deny", vd = "deny" without rc or ids, rc or ids with
  vd = "allow", vd = "allow" without aid and gen; in a deny stamp, only one of aid and gen, an empty ids array,
  an arc_ask_* rc, or an x claim; vd = "ask" (reserved) → VerdictNotAllow (step 7). Claims type: aid: Option<AgentId>, gen: Option<Generation>, rc: Option<ReasonCode>,
  ids: Option<JsonRpcIds> with JsonRpcIds = One(id) | Batch(Vec<id>) | Null, so "ids": null (notifications only)
  is Some(Null), distinct from an absent claim (M01c).
  x    : (optional) object — extension claims; doc 13 defines {"a2a": {...}}; absent in v0
```

`k_attest` = 32 random bytes in `/var/lib/fort/keys/attest.key` (architecture §G). Header length ≈ 450 bytes in v0 (limit we accept at the relay: 2048).

`sign` also refuses (`Malformed`) claims whose JCS bytes do not parse back to the same claims. JCS writes numbers as doubles, so an integer beyond ±2^53 may be rounded and an integral float would read back as an integer. Every signed header is therefore one that step 2 accepts unchanged.

### 7.2 Verification at the relay (TLH-001)

```text
verify(req) -> Result<Verified, AttestError>:   // the relay's procedure; the codec `attest::verify` is steps 1–7
  1. exactly one x-fort-attest header, ≤ 2048 bytes, three '.'-separated parts, parts[0] == "v1"
  2. claims = b64url-decode(parts[1]) ; parse strict JSON (and the §7.1 claims-shape rules → Malformed) ; re-serialise with JCS and require byte-equality
     with the decoded bytes (single canonical encoding)
  3. key = attest_keys.by_kid(claims.kid)  (current, or previous within the rotation window)   else UnknownKey
  4. constant-time compare HMAC(key, "fort/attest/v1." ‖ parts[1]) with b64url-decode(parts[2])      else BadMac
  5. now − 30 s ≤ claims.ts ≤ now + 5 s                                                        else Stale
     (the codec's `verify` and the gate use this window; the relay calls `verify` with a window that accepts
     any ts and judges freshness itself, step 8, against max(now, high-water mark): design/10 §3.7 step 7)
  6. claims.m == req.method ; claims.p == req.path ; claims.q == req.query ;
     claims.bh == hex(SHA-256(received body))                                                  else Mismatch
  7. claims.vd == "allow", or claims.vd == "deny" (a handshake deny stamp, ENF-024; its rc and ids were
     checked with the claims shape at step 2); "ask" is reserved                              else VerdictNotAllow
  8. under the cache lock: freshness (step 5, against the high-water mark, upper bound on the real clock),
     the start guard, then atomically insert claims.did into the replay cache unless present (kept until
     ts + max_skew_past + 5 s and a monotonic hold; capacity attest.replay_cache_capacity; full → 503; the
     reserved horizon is written first; design/10 §3.7 step 7, "Clock steps and restarts")
                                                                                                else Replay
  8a. Verified::HandshakeDenial(DenyStamp{did, ts, sid, rc, ids}) → never forwarded; design/10
      §3.7 step 7a answers it (ENF-024). Step 9 applies only to vd == "allow".
  9. sandbox map (shared in-process with the gate): claims.sid → (aid, gen) matches            else Mismatch
  then: strip every x-fort-* request header; forward.
```

The relay adds `x-fort-agent: <aid>`, `x-fort-project: <project name>` and `x-fort-request: <did>` towards the tool server (TLH-008; informational, trusted only because the tools network is private, TLH-002). Design 10 owns the relay's HTTP behaviour and error responses.

Why the agent cannot forge or replay: it does not hold `k_attest`; any header it sends is removed or overwritten (§3.2); the header is added after the request leaves the sandbox and the agent never receives it; each `did` is single-use at the relay. Confirmed (M0: L-C6, spike/evidence/L-C6/, 1,000 calls incl. chunked, unicode and 5 KB bodies): the body the relay receives is byte-identical to `HttpRequestEvaluation.body` (chunked bodies are forwarded de-chunked with Content-Length, `crates/openshell-supervisor-network/src/l7/jsonrpc.rs:139-145`), and the relay's request-target equals `target.path` + `?query`. OpenShell **normalises the path before L7 and the middleware** (`%6D` → `m`, `..`, `./`, `//` resolved) and forwards the normalised path; the query is passed raw.

### 7.3 Test vector

```text
k_attest  = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
kid       = ccf3e4034b96b7d8
body      = {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}
bh        = aef0ac23bdb1cfcc3091d6132210885212f2ae1b98337bd473f41183cc103f12
claims    = {"aid":"01JB8Z5Q3W4X6Y7Z8A9BCDEFGH","bh":"aef0ac23bdb1cfcc3091d6132210885212f2ae1b98337bd473f41183cc103f12","did":"01JBA0000000000000000000AT","gen":3,"kid":"ccf3e4034b96b7d8","m":"POST","p":"/tools/ops/mcp","q":"","sid":"5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90","ts":1792656000,"v":1,"vd":"allow"}
header    = v1.eyJhaWQiOiIwMUpCOFo1UTNXNFg2WTdaOEE5QkNERUZHSCIsImJoIjoiYWVmMGFjMjNiZGIxY2ZjYzMwOTFkNjEzMjIxMDg4NTIxMmYyYWUxYjk4MzM3YmQ0NzNmNDExODNjYzEwM2YxMiIsImRpZCI6IjAxSkJBMDAwMDAwMDAwMDAwMDAwMDAwMEFUIiwiZ2VuIjozLCJraWQiOiJjY2YzZTQwMzRiOTZiN2Q4IiwibSI6IlBPU1QiLCJwIjoiL3Rvb2xzL29wcy9tY3AiLCJxIjoiIiwic2lkIjoiNWYwYzJhOWUtNmIxZC00YzNlLTlhN2YtMmQ4ZTFiNGM2YTkwIiwidHMiOjE3OTI2NTYwMDAsInYiOjEsInZkIjoiYWxsb3cifQ.JAkw4pq_WkRBxbFStwBlDM9a0RAv_GOfcpkYTCdiUJE
```

`verify` covers steps 1–7 and returns `Verified` (owner decision on PR #107, SPA-328): `Verified::Allow(AllowClaims{did, ts, sid, aid, generation, x})` for `vd == allow`, or `Verified::HandshakeDenial(DenyStamp{did, ts, sid, rc, ids})` for a well-formed deny stamp (ENF-024). A relay must `match` it (step 8a): no allow-shaped value exists for a stamp, so forwarding one does not compile. `Verified::did()` and `ts()` serve the replay cache for both. `ask` stays a `VerdictNotAllow`. Steps 5–7 are `attest::check_claims`, which returns the `Verified`, and step 5 is `Freshness::accepts(ts, now)` (computed without overflow).

Negative cases (each MUST fail with the named error): `vd = "ask"` with a valid MAC (`VerdictNotAllow`); `vd = "deny"` without `rc` or `ids` (`Malformed`; a well-formed deny stamp returns `Ok`, ENF-024); flip one body byte (`Mismatch`); `ts = now − 31` (`Stale`); change `p` to `/tools/db/mcp` in the request (`Mismatch`); reuse the same `did` within 60 s (`Replay`); second `x-fort-attest` header (`Malformed`); claims re-encoded with a space after `:` (`NonCanonical`); unknown `kid` (`UnknownKey`).

---

## 8. Reason codes and what the agent sees

### 8.1 Vocabulary (ENF-010)

Pattern: `^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$` (≤ 64 bytes total). Class semantics: `deny` = policy or protocol refusal, retrying unchanged will not help; `ask` = human approval pending, retry the identical call after approval; `stop` = the agent is stopped; `fail` = Fort could not decide, retry later with backoff.

| Code | Meaning | Emitted at |
|---|---|---|
| `arc_ask_<approval_id>` | approval opened or reused; `<approval_id>` = ULID lowercase (26 chars) | §4.2 step 7 |
| `arc_deny_<reason>` | a deny rule matched; `<reason>` is the rule's `reason` slug (design/01 §2.4, ≤ 55 chars); the matched rule ids are in the ledger entry | step 6 |
| `arc_deny_no_matching_rule` | no rule matched (POL-008) | step 6 |
| `arc_deny_unknown_tool` | tool not declared for this server in the bundle (POL-023) | step 6 |
| `arc_deny_tool_server_not_allowed` | server not in the agent's `tool_access` (POL-023) | step 6 |
| `arc_deny_arguments_not_object` | `arguments` not an object — engine step 1; unreachable through the gate, whose parser already denies it as `ToolCallShape` (R94); kept for direct engine callers | step 6 |
| `arc_deny_method_not_allowed` | MCP method not in the allowlist (ENF-006) | step 6 |
| `arc_deny_transport_not_allowed` | GET stream / DELETE / client response disabled by policy | step 6 |
| `arc_deny_declined_<approval_id>` | identical call was denied by a human within the cooldown (ENF-018) | step 7 |
| `arc_deny_approval_cap` | pending approvals cap reached (APR-007, APR-009) | step 7 |
| `arc_deny_approval_rate` | approval open rate exceeded (APR-010) | step 7 |
| `arc_deny_limit_<limiter_reason>` | limiter refused (reserved; none in v0) | step 5 |
| `arc_deny_sandbox_unknown` | sandbox id not bound (ENF-001) | step 1 |
| `arc_deny_sandbox_mismatch` | entry config ≠ binding, or JWT sandbox ≠ context (ENF-001/002) | step 1, §2.4 |
| `arc_deny_entry_config` | entry config malformed / unsupported kind | §3.1 |
| `arc_deny_target_unknown` | host/port/scheme is not the relay | step 3 |
| `arc_deny_server_unknown` | path does not name a server bound to this agent | step 3 |
| `arc_deny_a2a_not_enabled` | `/agents/<id>/mcp` in v0 | step 3 |
| `arc_deny_header_abuse` | > 63 distinct `x-fort-*` request headers | §3.2 |
| `arc_deny_http_method` | HTTP method/scheme not usable for MCP | parse |
| `arc_deny_mcp_query` | query string on an MCP endpoint | step 3 |
| `arc_deny_mcp_content_type` | missing/non-JSON content type | parse |
| `arc_deny_mcp_too_large` | body over gate limit | parse |
| `arc_deny_mcp_json` | invalid JSON: syntax, UTF-8, BOM, trailing data, lone surrogate | parse |
| `arc_deny_mcp_duplicate_key` | duplicate object key (MCP-006) | parse |
| `arc_deny_mcp_depth` | depth / member / string limits | parse |
| `arc_deny_mcp_number_range` | number magnitude > 2^53−1 or non-finite (MCP-007) | parse |
| `arc_deny_mcp_jsonrpc` | not JSON-RPC 2.0, bad id, bad method | parse |
| `arc_deny_mcp_batch` | empty, too large, or not allowed under the selected revision; initialize in a batch | parse |
| `arc_deny_mcp_version` | unsupported or malformed `MCP-Protocol-Version`; body/header revision mismatch | parse |
| `arc_deny_mcp_tool_call` | bad `tools/call` shape, tool name, notification form, or unsupported params keys (ENF-021) | parse |
| `arc_stop_agent` | agent stopped (ENF-003) | step 2 |
| `arc_stop_all` | global stop | step 2 |
| `arc_stop_tree` | an ancestor is stopped (reserved, doc 13) | step 2 |
| `arc_stop_signal_<signal_id>` | a signal engaged a stop (reserved) | step 4 |
| `arc_fail_internal` | invariant violated / unexpected error (ENF-011) | any |
| `arc_fail_timeout` | 400 ms deadline exceeded | shell |
| `arc_fail_overloaded` | in-flight caps (§6.2) | step 0 |
| `arc_fail_ledger_backpressure` | ledger queue full (LED-005) | step 0 |
| `arc_fail_ledger_unavailable` | ledger writer stopped | step 0 |
| `arc_fail_ledger_disk` | free disk below `ledger.critical_free_bytes` (LED-019, R35) | step 0 |
| `arc_fail_policy_eval` / `_request` / `_internal` / `_unsupported` | policy engine `Error{failure}` (POL-018, ENF-011) | step 6 |
| `arc_fail_policy_unavailable` | no policy could be loaded at startup (design/01 §4) | step 6 |
| `arc_fail_store` | store write failed or timed out | step 7 |
| `arc_fail_policy_unloaded` | no active bundle loaded (nothing applied yet) | step 1 |
| `arc_fail_draining` | daemon shutting down | §6.4 |

Design/01 E0505 reserves every fixed suffix above and the prefixes `mcp_`, `a2a_`, `limit_`, `declined_`, so no rule's `reason` can collide with a gate code (R33). As a second line, `ReasonCode::deny` and `ReasonCode::compose` turn every reserved form into `arc_fail_internal`: any `arc_ask_*`, a deny under a reserved prefix, `arc_stop_signal_*`, `arc_fail_a2a_*` and `arc_fail_policy_*` (only `ReasonCode::ask`, `declined`, `limit`, `stop_signal` and the constants build those; `ReasonCode::new` stays open because it reads codes back from the store, the ledger and the wire), so `arc_deny_declined_<id>` only ever names a human denial. A reason equal to a fixed suffix (`http_method`) still composes `arc_deny_http_method`: the engine needs that for its fixed reasons, so E0505 is the only guard there. The codes an agent sees when it retries after a human decision, an expiry, a stop or a new generation are listed in design/03 §3.17. Doc 13 reserves `arc_deny_a2a_*`, `arc_fail_a2a_*` and `arc_stop_tree`. Signal and limiter ids are constrained to `[a-z0-9_]{1,40}`. `ReasonCode::new` validates the pattern; constructing an invalid code is a compile-time-tested impossibility for fixed codes and returns `arc_fail_internal` for composed ones (property test, ENF-010).

### 8.2 `ParseError` → reason code

`TooLarge`→`arc_deny_mcp_too_large`; `Utf8|Bom|TrailingData|Syntax|LoneSurrogate`→`arc_deny_mcp_json`; `DuplicateKey`→`arc_deny_mcp_duplicate_key`; `DepthExceeded|TooManyMembers|StringTooLong`→`arc_deny_mcp_depth`; `NumberOutOfRange|NonFiniteNumber`→`arc_deny_mcp_number_range`; `NotJsonRpc|BadJsonRpcVersion|BadId|MethodTooLong`→`arc_deny_mcp_jsonrpc`; `EmptyBatch|BatchTooLarge|BatchNotAllowed|InitializeInBatch`→`arc_deny_mcp_batch`; `VersionHeader|UnsupportedVersion`→`arc_deny_mcp_version`; `ContentType`→`arc_deny_mcp_content_type`; `BodyOnBodylessMethod|HttpMethod`→`arc_deny_http_method`; `ToolCallShape|ToolName|ToolCallParamsUnsupported|ToolCallNotification`→`arc_deny_mcp_tool_call`.

### 8.3 What the agent receives

OpenShell's canonical denial (`crates/openshell-supervisor-network/src/l7/rest.rs:2871-2950`, body built at `:2913-2950`), e.g. for an ask:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json
X-OpenShell-Policy: fort-relay
Connection: close

{"error":"middleware_denied","detail":"Request rejected by configured middleware","policy":"fort-relay",
 "middleware":"fort","reason_code":"arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3","layer":"l7","method":"POST",
 "path":"/tools/ops/mcp","host":"host.openshell.internal","port":7450,"binary":"/usr/local/bin/sre-agent"}
```

`Connection: close` follows every denial; the MCP client must reconnect. The request never reached the tool server, so the server-side MCP session (`Mcp-Session-Id`) is unaffected. Gate failures (`arc_fail_*`) arrive the same way; OpenShell's own failures (the gate unreachable while the relay is up, timeout, an invalid `reason_code`) arrive as `{"error":"middleware_failed",…}` with no `middleware`/`reason_code` keys; with fortd down the relay is down too, and OpenShell v0.1.5 dials it before calling the middleware, so the client's connection is closed with no response (SPA-661); per-sandbox saturation shows as connect stalls rather than a 503 (§6.1). Real bodies, headers and the invalid-code case are fixtures in `spike/fixtures/http403/` (M0: L-C4).

### 8.4 Agent-integration guidance (published in the agent integration guide, design 14)

1. Treat HTTP 403 with `error == "middleware_denied"` from an MCP endpoint as a tool-call outcome, not a transport crash. Read `reason_code`.
2. `arc_ask_<id>`: tell the operator (log it; the approval is already visible in Slack/CLI), then **retry the byte-equivalent call** — same tool, same arguments (JSON-RPC `id`, whitespace, key order and `params._meta` may differ) — with backoff: 15 s, 30 s, 60 s, then every 60 s until `approvals.default_ttl` (15 min) has passed. While pending, retries return the same `arc_ask_<id>` and open nothing new. After approval, the next retry executes once.
3. `arc_deny_declined_<id>`: a human said no. Do not retry the same call; choose another plan.
4. `arc_deny_*`: do not retry unchanged. `arc_stop_*`: stop work. `arc_fail_*` and 503: retry with exponential backoff (1 s → 30 s, jitter).
5. Reconnect the MCP transport after any 403 (the connection is closed); keep the session id.
6. **The decision pipeline never answers `initialize`, `notifications/initialized` or `tools/list` with a 403 (ENF-024, owner decision 2026-10-23; the residual error statuses are listed below).** Claude Code treats a 403 on `initialize` as "server needs OAuth" and caches that in `~/.claude/mcp-needs-auth-cache.json`; the tool stays unavailable in later runs until the file is cleared (M0: L-E2, `spike/evidence/L-E2/first-attempt-initialize-denied/`, `second-attempt-cached-auth-state/`). Policies cannot remove these methods (ENF-006 defaults), so only the gate's own denials reach them. Converted by `handshake_answer` (§4.2 `finish`) into an allow with a deny stamp (`vd = "deny"`, `rc`, `ids`, §7.1): every `Deny{code}` from the decision pipeline for a POST to a relay route (empty query, routable path) whose body holds at least one JSON-RPC item and only handshake methods (exact preconditions in §4.2 `finish`) — in practice `arc_deny_sandbox_unknown` (the L-C7 race; the stamp then has no `aid`/`gen`), `arc_deny_sandbox_mismatch`, `arc_stop_*`, `arc_fail_policy_unloaded`, the step-3 routing denials for a routable path (`arc_deny_server_unknown`, `arc_deny_a2a_not_enabled`) and the step-0 ledger denials `arc_fail_ledger_backpressure`/`_unavailable`/`_disk` (no `aid`/`gen`; a low disk can last long, and every Claude Code agent would otherwise cache "needs OAuth"). Denials before the body is parsed classify it with `parse_mcp` (same limits); a body that does not parse is not a handshake request. The relay verifies the stamp, never forwards it and answers from the claims (design/10 §3.7 step 7a, no body parsing): for each request id HTTP 200 `application/json`
   ```json
   {"jsonrpc":"2.0","id":<request id>,"error":{"code":-32050,"message":"Fort Warden: <short text> (<rc>)","data":{"reason_code":"<rc>"}}}
   ```
   (an array for a batch), or `202 Accepted` with no body when `ids` is null. `-32050` is Fort's own code in the JSON-RPC server-error range (the MCP SDKs use −32000/−32001 for connection closed and request timeout). The gate's decision record is the evidence (verdict deny, `rc`); the relay writes no `tool_call_result`. OpenShell's OCSF event for such a request says `Allow` (it saw `DECISION_ALLOW`), while the ledger records the deny (design/04 §3.6).

   Not converted — these still answer with an error status, and the cache-clear remedy (delete `~/.claude/mcp-needs-auth-cache.json`) is part of this guidance: the shell's own denials (JWT-sandbox mismatch §2.4, entry config and misregistration §3.1, `arc_deny_header_abuse` §3.2, `Allow{stamp: None}` → `arc_fail_internal`, `arc_fail_timeout` §6.3, `arc_fail_draining` §6.4), admission overload (`arc_fail_overloaded`), a query string (`arc_deny_mcp_query`), an unroutable path and a stamp over 2048 bytes — OpenShell 403 `middleware_denied`; the gate unreachable while the relay is up, or an evaluation rejected `UNAUTHENTICATED` (ENF-014) — 403 `middleware_failed` (with fortd down the relay dial is refused first and the connection closes with no response, SPA-661); OpenShell L7 denials before the middleware — 403 `policy_denied`; the GET receive stream and session DELETE (no JSON-RPC item) — 403; relay steps 4, 6, 7 — 401 `relay_attest_*` (e.g. `relay_attest_stale` after a clock jump); relay steps 8–14 failing after the gate allowed — 403/503, except a stop: a handshake-only POST the relay refuses for its agent's stop gets the JSON-RPC error above with the stop's code (design/10 §3.7 step 9, the owner's decision on #446 (`Decision: 1 yes`, https://github.com/getfort/fort/pull/446#issuecomment-7236028528)).

   Client behaviour (M0, `spike/evidence/ENF-024/` with code −32001 and `round2/` with −32050, a stub relay answering as above; Claude Code 2.1.308):
   - JSON-RPC error on `initialize`: the server is "failed" for that run and the model sees `ops (-32050): "Fort Warden: … (arc_stop_agent)"`. Claude Code does not retry `initialize` within the run, so a transient denial loses the tool for that run.
   - Error on `tools/list`: the server is "connected" with no tools (4 `tools/list` attempts), and the model sees no reason.
   - 401 on `initialize`: Claude Code starts OAuth discovery and client registration, which OpenShell's MCP prefilter refuses; the server is "failed" for that run.
   - 403 on the GET receive stream (after a good `initialize`; emitted by the stub with a short `middleware_denied` body and `Connection: close`, not by OpenShell): the server stays "connected" (the stub's `tools/list` is empty, so tool calls after it were not exercised).
   - In every case no `mcp-needs-auth-cache.json` was written and the next run used the server normally. Of the answers tested, only a 403 on `initialize` writes the cache (L-E2).

   *Known gap (v0): a stop during Claude Code's version fallback.* Claude Code 2.1.310 opens every connection with MCP 2026-07-28's `server/discover`. Fort doesn't allow that revision, so OpenShell's L7 answers it with a 403 before the gate (`policy_denied`; with the revision allowed, it refuses the method instead), and Claude Code falls back to `initialize` on an older revision about 20–30 ms later. If the stop lands between the two, or after the gate allowed the fallback `initialize` but before the handshake finished, the 403 stands and Claude Code may cache "needs auth" for that server. The tool then needs reconnecting by hand after release (deleting the cache, above). Nothing gets through after the stop either way. A request sent after OpenShell has ended the stopped sandbox's session (from about 0.1 s after `stop_applied` on the build VM) gets no HTTP answer at all: the supervisor's proxy stops accepting and the connection ends, which writes no cache (the `stale_identity` refusals in the journal are the supervisor's own gateway calls, not the agent's requests; SPA-646). So the cache comes only from a 403 sent earlier: OpenShell's, above (asked of OpenShell as `docs/spike/upstream-drafts.md` report 7, ai-openshell/openshell#6048). The relay's `403 relay_agent_stopped` for a handshake the gate allowed just before the stop was the other source (SPA-658); since the owner's decision on #446 (`Decision: 1 yes`, https://github.com/getfort/fort/pull/446#issuecomment-7236028528) the relay answers such a handshake with the `-32050` stop error instead (design/10 §3.7 step 9). The owner accepted this as a v0 gap on #418. ENF-024's e2e reports such a cycle as SPA-646 and removes the cache before the released sandbox's first run; it checks for none just before every stop, so only a cache that appears across a stop after which nothing reached the gate, with no gate denial or refusal of the attempt run and OpenShell's own L7 refusal of its opening in OCSF, counts, and the cycle whose stop landed, and the end of the step, must have none. Gate-inspected support for `server/discover` is SPA-650 (post-v0).

Observed client behaviour (M0: L-E2, L-E3, spike/evidence/L-E2/, L-E3/):

| Client | What the model sees on a 403 `tools/call` | After `Connection: close` | Retried `tools/call` |
|---|---|---|---|
| Claude Code 2.1.308 | the full 403 JSON body as an error `tool_result` (`Error POSTing to endpoint: {…"reason_code":"arc_ask_…"…}`); the model quotes the reason code and treats it as a policy block | reconnects keeping `Mcp-Session-Id`; no re-`initialize` | canonical `{server, tool, arguments}` identical 10/10; raw body differs every time (fresh `params._meta` `claudecode/toolUseId` and `progressToken`) |
| MCP Python SDK 1.30.0, `langchain-mcp-adapters` 0.3.2 | no model in the loop: the call raises `httpx.HTTPStatusError` 403 inside an `ExceptionGroup`, and the session's task group ends; the agent code must catch it and read the body | tears the session down and re-initialises (new `mcp-session-id`) | byte-identical apart from `id`, 10/10 |

So the 403 body does reach the model for Claude Code, which is the input for O8 below; the grant hash input holds for all three clients, and MCP-003's exclusion of `params._meta` is load-bearing (vectors V2 and V2a, §13.1).

**O8 — decided: HTTP 403 for blocked `tools/call` (owner, 2026-10-23).** M0 showed that Claude Code surfaces the 403 body to the model (L-E2, table above), so v0 keeps HTTP 403 for `tools/call` denials and asks and has no `gate.deny_mode` key. The deny-stamp mechanism designed for O8 is used only for the handshake methods (item 6, ENF-024). The `tools/call` variant stays a post-v0 option; it was designed as: for `tools/call` items, the gate returns `ALLOW` with an attestation whose `vd` is `"ask"`/`"deny"` and an extra claim `rc` (reason code); the relay (design 10) never forwards such a request and answers it itself with a JSON-RPC result the model sees:

```json
{"jsonrpc":"2.0","id":<request id>,"result":{"isError":true,"content":[{"type":"text",
 "text":"Fort Warden: approval required (arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3). A human has been asked. Retry this exact call after it is approved; do not change the arguments."}]}}
```

The ENF-005 wording this needed ("the relay forwards only requests whose attestation has `vd = allow`") is now in CONTRACTS because of ENF-024.

---

## 9. Configuration (`fortd.toml`, section `[gate]`; env override `FORT_GATE_*`)

| Key | Type | Default | Validation |
|---|---|---|---|
| `gate.listen` | socket addr | `127.0.0.1:7444` | MUST be loopback (ARC-007) |
| `gate.tls_cert_path`, `gate.tls_key_path` | path | `/var/lib/fort/tls/mcp-gate.pem`, `/var/lib/fort/tls/mcp-gate.key` (design/11 §3.5, R37) | exist, mode 0600 key (SEC-001) |
| `gate.registration_name` | string | `fort-mcp` | `^[A-Za-z0-9._/-]{1,128}$`, not `openshell/…` |
| `gate.max_payload_bytes` | u64 | 1048576 | 1..=4194304; MUST equal gateway.toml `max_payload_bytes` (checked by `fort doctor`) |
| `gate.deadline` | duration | 400ms | 50ms..=450ms and < registration timeout − 50ms |
| `gate.store_timeout` | duration | 250ms | 10ms..=350ms, and `store_timeout + 10ms < gate.deadline` (checked at load) |
| `gate.signal_budget` | duration | 50ms | 1ms..=100ms |
| `gate.max_inflight_per_sandbox` | u32 | 32 | 1..=96 |
| `gate.max_inflight_total` | u32 | 1024 | ≥ per-sandbox |
| `gate.grpc.max_concurrent_streams` | u32 | 256 | 16..=4096 |
| `gate.drain_timeout` | duration | 5s | 0..=30s |
| `gate.jwt.required` | bool | true | false only with `FORT_DEV=1` |
| `gate.jwt.issuer` | string | `openshell-gateway:fort` | non-empty; MUST match gateway `gateway_id` (`fort`, design/11) |
| `gate.jwt.audience` | string | `urn:openshell:extension:middleware:fort-mcp` | non-empty |
| `gate.jwt.public_key_path` | path | `/etc/openshell/jwt/public.pem` | SPKI Ed25519; root 0644 (R37) |
| `gate.jwt.kid_path` | path | `/etc/openshell/jwt/kid` | one line |
| `gate.jwt.leeway` | duration | 30s | 0..=120s |
| `gate.jwt.rotation_overlap` | duration | 1h | ≥ 1h |
| `gate.jwt.jwks_check_interval` | duration | 10m | 1m..=24h |
| `gate.jwt.jwks_check_timeout_ms` | u32 | 10000 | 1000..=60000; one JWKS fetch, all stages together |
| `gate.limits.max_body_bytes` | usize | 1048576 | ≤ `gate.max_payload_bytes` |
| `gate.limits.max_depth` | u16 | 64 | 8..=128 |
| `gate.limits.max_members` | usize | 100000 | ≥ 1000 |
| `gate.limits.max_string_bytes` | usize | 1048576 | ≤ max_body_bytes |
| `relay.advertised_host` | string | `host.openshell.internal` | hostname (shared with design 10) |
| `relay.port` | u16 | 7450 | shared with design 10 |
| `attest.key_path` | path | `/var/lib/fort/keys/attest.key` | 32 bytes, 0600 |
| `attest.max_skew_past` / `attest.max_skew_future` | duration | 30s / 5s | past 1s..=5m, future 0s..=5m (a bounded window keeps decision ids inside the replay cache); the one freshness window for gate and relay; design 10 reads these keys (R49) |
| `attest.replay_cache_capacity` | usize | 100000 | ≥ 10000 |
| `attest.high_water_file` | path | `/var/lib/fort/relay-high-water` | absolute; the relay's clock marks (design 10 §3.7), 0600, runtime state |

Signals and limiters have no configuration in v0 (`signals`/`limits` are rejected in bundles, POL-012).

---

## 10. Storage

The gate owns no tables (design 15 is authoritative for every table and column). It reads `bundles`, `agents`, `sandboxes`, `stops` at startup, and writes `approvals`/`grants` only through `fort-warden-approvals` (doc 03) and `fort-store` repository unit-of-work methods (ARC-009). Ledger entries go through the core `DecisionSink` (doc 04 §2.7; R78).

Ledger entry for a gate decision: kind `tool_call_decided` when any item is `tools/call`, else `mcp_decided`; both use the `McpDecision` payload, and the envelope's `decision` carries the combined verdict, the union of rule ids, the **active** bundle hash and engine id (ENF-023), and `approval_ids[]` / `grant_ids[]`. **The schema of record is design/04 §2.3 (R59)**; this is an example of an ask (envelope `decision` shown inline, other envelope fields omitted):

```json
{
  "decision": {"layer": "fort_gate", "verdict": "ask", "reason_code": "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3",
               "rule_ids": ["sre/agents/sre-agent#change-needs-approval"], "bundle_hash": "<64 hex, active>",
               "engine_id": "cedar@4.14.0", "approval_ids": ["01JBB3X7K2M9Q4R8S6T0V1W2Y3"]},
  "payload": {
    "decision_id": "01JBB3X7K0DEC1S10N000000AA",
    "request_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
    "sandbox_id": "5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90",
    "deployment_bundle_hash": "<64 hex, from the entry config>",
    "http_method": "POST",
    "server": {"scheme": "http", "host": "host.openshell.internal", "port": 7450, "path": "/tools/ops/mcp"},
    "transport": "post", "mcp_revision": "2025-11-25", "batch": false,
    "items": [{"index": 0, "kind": "call", "method": "tools/call", "tool": "restart_deployment",
               "call": {"server": {"…": "…"}, "tool": "restart_deployment", "arguments": {"…": "…"}},
               "call_bytes": 212, "call_hash": "<64 hex>", "grant_hash": "16c815b1…",
               "verdict": "ask", "reason_code": "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3",
               "rule_ids": ["sre/agents/sre-agent#change-needs-approval"],
               "approval_id": "01JBB3X7K2M9Q4R8S6T0V1W2Y3"}],
    "latency_us": 812
  }
}
```

The canonical call is stored as an object when `JCS(call)` ≤ `ledger.max_call_bytes` (16 KiB, design/04 §3.3), otherwise omitted with `call_omitted: "too_large"`; `call_hash` is always present. The ledger is not a log: storing canonical arguments there is how replay (POL-009) and audit work; SEC-002 (no bodies in logs) still holds for `tracing` output.

---

## 11. Reserved: model-call gate (seam only, post-v0)

Nothing in this section is built in v0. It exists so v0 does not paint the shell into a corner.

### 11.1 Registration

```toml
[[openshell.supervisor.middleware]]
name = "fort-model"                           # second registration, same endpoint
grpc_endpoint = "https://127.0.0.1:7444"
audience = "urn:openshell:extension:middleware:fort-model"
max_payload_bytes = 4194304                   # provider bodies are large
timeout = "500ms"
```

The shell dispatches on `HttpRequestEvaluation.middleware_name` and requires the JWT `aud` to match that registration's audience (each registration gets its own audience-bound token, `crates/openshell-server/src/grpc/auth_rpc.rs:428-456`). Describe advertises `max_payload_bytes = max(mcp, model)` because both registrations call the same Describe. Policy entries: a second `network_middlewares` entry with `kind: "model"` selecting provider hosts (POL-006 already says "exactly one Fort gate entry in v0; the reserved model gate may add one later", R9).

### 11.2 Types

```rust
#[async_trait] pub trait ModelCallGate: Send + Sync { async fn evaluate(&self, r: EgressRequest) -> GateDecision; } // architecture §C

// fort-warden-inspect::model (or a sibling pure crate) — pure, fuzzed
pub fn parse_model_request(provider: ProviderKind, target: &Target, headers: &[(String, String)], body: &[u8])
    -> Result<ModelRequest, ModelParseError>;
pub enum ProviderKind { Anthropic, OpenAi, OpenAiCompatible, Bedrock, Vertex, AzureOpenAi }
pub struct ModelRequest {
    pub provider: ProviderKind,
    pub api: ModelApi,                 // AnthropicMessages | OpenAiChat | OpenAiResponses | BedrockInvoke | BedrockConverse | VertexGenerate | AzureChat
    pub model: String,                 // from body ("model") or path (Bedrock model id, Vertex model, Azure deployment)
    pub stream: bool,
    pub max_output_tokens: Option<u64>,
    pub declared_tools: u32,
    pub uses_server_side_tools: bool,  // provider-run tools / MCP connectors in the request
    pub has_remote_file_refs: bool,
}
```

`PolicyEngine::decide_model_call(&LoadedPolicy, &ModelCallContext)` (architecture §C) consumes it. Open design questions for that release: bodies over 4 MiB cannot be inspected (fail closed vs. allow-by-provider-only); token accounting needs response inspection (`HTTP_RESPONSE/PRE_RETURN` with SSE framing not exposed by OpenShell, extension-points §3).

### 11.3 Response seam (tool pinning, result scanning)

`fort-openshell::middleware` keeps a `response/` module slot; v0 does not declare the binding. `GateDecision` gains `Transform{body}` later; the shell maps it to `has_body = true` (OpenShell re-evaluates transformed bodies against L7 policy, `crates/openshell-supervisor-network/src/l7/relay.rs:2607-2611`).

---

## 12. Contracts

### 12.1 Implemented

MCP-001…005; ENF-001…013, ENF-023, ENF-024; LED-005 (gate side); LED-006 and POL-010 (entry fields); TLH-001 (verification algorithm in §7.2, implemented by design 10).

### 12.2 Amendments (applied in CONTRACTS.md)

- **ENF-002** → JWT required (R5): "Every `EvaluateHttpRequest` carries a valid extension JWT (ENF-014) whose `sandbox_id` claim equals `RequestContext.sandbox_id`, else deny. `fort up` always configures `gateway_jwt`; `gate.jwt.required = false` exists only for development (`FORT_DEV=1`)."
- **ENF-006** → default list adds `notifications/cancelled`; GET receive streams, DELETE session termination and client JSON-RPC responses are transport operations governed by MCP-009 and `McpTransportRules`, not by the method list (R16).
- **ENF-003**, **ENF-011** → note that a handshake denial is delivered per ENF-024 (an OpenShell allow carrying a deny stamp the relay never forwards) and is still a deny.
- **ENF-005** → a handshake denial (ENF-024) is sent as an allow with a `vd = "deny"` attestation; the relay forwards only `vd = "allow"` (owner decision on O8 and ENF-006, 2026-10-23).

### 12.3 New IDs (adopted in CONTRACTS.md)

- **MCP-006** — The JSON parser rejects invalid UTF-8, a BOM, trailing data, duplicate object keys, lone surrogate escapes, nesting deeper than 64, more than 100,000 values and strings over 1 MiB. *Why:* any construct two parsers read differently lets policy and tool server see different calls. *Test:* vectors + fuzz differential against `serde_json`.
- **MCP-007** — Numbers with magnitude above 2^53−1 or that are not finite are rejected; all other numbers are canonicalised as IEEE-754 doubles per RFC 8785. *Test:* vectors R1, R3.
- **MCP-008** — Revision selection matches OpenShell v0.1.5 and v0.1.9 (re-checked live in M26a): no `MCP-Protocol-Version` header selects 2025-03-26; batches are accepted only under 2025-03-26, contain 1–64 items and no `initialize`; 2026-07-28 accepts POST only. *Test:* vectors.
- **MCP-009** — A GET with an empty body accepting `text/event-stream` and a DELETE with an empty body are parsed as transport operations and never as calls; a body on either is rejected. *Test:* vectors.
- **MCP-010** — The canonical-call and grant-hash vectors in §13.1 are reproduced byte-for-byte on every CI platform. *Test:* `cargo xtask vectors`.
- **ENF-014** — `EvaluateHttpRequest` without a valid extension JWT (EdDSA, `typ = openshell-ext+jwt`, known `kid`, configured `iss` and `aud`, unexpired, lifetime ≤ 1 h, `caller_kind = supervisor`, `sub = spiffe://openshell/sandbox/<sandbox_id>`) is rejected `UNAUTHENTICATED`; `ValidateConfig` accepts only `caller_kind = gateway`. *Test:* mock supervisor with forged, expired, wrong-audience, wrong-kind and gateway-kind tokens.
- **ENF-015** — The gate answers every authenticated `EvaluateHttpRequest` within `gate.deadline`; an expired deadline yields `arc_fail_timeout`. *Test:* fault injection (slow store, slow signal).
- **ENF-016** — An allow removes every agent-supplied `x-fort-*` request header and writes exactly one `x-fort-attest` with `OVERWRITE`. *Test:* unit + mock supervisor (agent sends forged attest and `x-fort-agent`).
- **ENF-017** — A grant converts only an `ask` verdict into `allow`: policy is evaluated on every request, a `deny` verdict is never overridden, an `allow` verdict consumes no grant, and a batch consumes its grants all-or-none. *Test:* property test over random batches and bundles.
- **ENF-018** — After a human denies an approval, identical calls (same agent, generation, grant hash) are denied `arc_deny_declined_<approval_id>` for `approvals.declined_cooldown` without opening a new approval. *Test:* unit.
- **ENF-019** — `ValidateConfig` accepts only the exact four-key entry config for a staged or live `(agent, generation, bundle_hash)` of a stored bundle. *Test:* mock gateway.
- **ENF-023** — Tool-call decisions always evaluate the active bundle's policy: after an apply commits, the next decision of every running agent uses the new rules with no runtime write; the entry config's `bundle_hash` is used only for the identity checks of ENF-001 and ENF-019 (R58). *Test:* `pol_rule_change_applies_without_redeploy`.
- **ENF-020** — `Describe` advertises protocol 1.0, the `openshell.supervisor-middleware.contract` capability (supported and required), exactly one binding `HTTP_REQUEST/PRE_CREDENTIALS` with the configured `max_payload_bytes`, and the configured `expected_audience`; it refuses a gateway that does not advertise the capability. *Test:* unit + e2e gateway start.
- **ENF-021** — A `tools/call` whose `params` contain keys other than `name`, `arguments` and `_meta` is denied. *Test:* vectors.
- **ENF-022** — In-flight evaluations are capped per sandbox and globally; excess requests are denied `arc_fail_overloaded` and counted into a periodic `gate_overload` ledger entry. *Test:* load test.
- **ENF-024** — When the gate denies a POST to a relay route (empty query, path `/tools/{server}/mcp` or `/agents/{id}/mcp` matching the design/10 §2.5 patterns) whose body holds at least one JSON-RPC item and only `initialize`, `notifications/initialized` or `tools/list` items, and the denial comes from its decision pipeline (design/02 §4.2, including the step-0 ledger denials), it does not answer HTTP 403: it returns an allow whose attestation has `vd = "deny"`, the reason code in `rc` and the request ids in `ids` (ENF-005), and the relay answers it without forwarding — a JSON-RPC error (code `-32050`, `data.reason_code`) for each request item, or `202 Accepted` with no body when every item is a notification. Still answered with an error status (design/02 §8.4 item 6): the shell's own checks (deadline, draining, header abuse, entry config, JWT mismatch), admission overload, the gate unreachable, other targets and paths, GET and DELETE, entry kinds other than `mcp`, stamps over the header limit, OpenShell L7 denials and relay rejections, except that a handshake-only POST the relay refuses because its agent is stopped (its stop check, its re-check before forwarding, or a stop's cut of the call, including the cut of every call when the relay may have missed a stop, design/10 §3.8) is answered with the same JSON-RPC error, carrying `arc_stop_agent` or `arc_stop_all`, and never `403 relay_agent_stopped` (the owner's decision on #446 (`Decision: 1 yes`, https://github.com/getfort/fort/pull/446#issuecomment-7236028528)). Blocked `tools/call` keeps HTTP 403 (O8, owner decision 2026-10-23). *Test:* gate vectors + attest vectors + relay unit (including a stopped agent's handshake at the relay) + e2e (Claude Code against a stopped agent writes no `mcp-needs-auth-cache.json`).

Proposed for design 01 (POL prefix) and adopted: compiled `network_middlewares` entries set `on_error: fail_closed` (POL-006, POL-019); deny codes use the rule's `reason` slug, not its id (R33); tool-server names follow design/01's `name` type; `McpTransportRules` keys default to allowed (design/01 §2.4.3).

---

## 13. Test vectors and acceptance tests

### 13.1 Canonicalisation and grant hash (MCP-003, MCP-004, MCP-006, MCP-007, MCP-010)

Common inputs unless stated: target `POST http://host.openshell.internal:7450/tools/ops/mcp`, header `mcp-protocol-version: 2025-11-25`, `agent_id = 01JB8Z5Q3W4X6Y7Z8A9BCDEFGH`, `generation = 3`. Hash preimage = `"fort/grant/v1" 0x00 <agent_id> 0x00 <u64be generation> <canonical>`. Vectors live in `xtask/vectors/canonical/grant_v1.json` (golden; generated once, reviewed, never regenerated silently). The hashes here use the `fort/grant/v1` tag; this table first carried hashes computed with the pre-rename tag `arcology/grant/v1`, which `gen.py` still checks so the canonical bytes are known to be unchanged (M03c).

**V1 — basic call**

```text
body:      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}
canonical: {"arguments":{"deployment":"api","env":"staging","namespace":"payments"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"restart_deployment"}
grant_hash: e38b385406c956ea7633839e12bb1fc2f7aaafa14b3c2b3f7cac013aee357288
```

**V2 — different JSON-RPC id and `params._meta` (excluded) → same hash as V1**

```text
body:      {"jsonrpc":"2.0","id":"retry-2","method":"tools/call","params":{"_meta":{"progressToken":"p-99"},"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}
canonical: (identical to V1)
grant_hash: e38b385406c956ea7633839e12bb1fc2f7aaafa14b3c2b3f7cac013aee357288
```

**V2a — Claude Code retry: fresh `params._meta` per attempt (excluded) → same hash as V1**

Claude Code 2.1.308 adds a new `claudecode/toolUseId` and `progressToken` to `params._meta` on every attempt, so its raw retry bodies always differ (M0: L-E3, spike/evidence/L-E3/claude-code/).

```text
body:      {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"},"_meta":{"claudecode/toolUseId":"toolu_01ABCDEF","progressToken":7}}}
canonical: (identical to V1)
grant_hash: e38b385406c956ea7633839e12bb1fc2f7aaafa14b3c2b3f7cac013aee357288
```

**V3 — key order and whitespace → same hash as V1**

```text
body:      { "params" : { "arguments" : { "env":"staging", "deployment":"api", "namespace":"payments" }, "name":"restart_deployment" }, "method":"tools/call", "id":8, "jsonrpc":"2.0" }
grant_hash: e38b385406c956ea7633839e12bb1fc2f7aaafa14b3c2b3f7cac013aee357288
```

**V4 — generation 4 → different hash** (MCP-004)

```text
body/canonical: as V1, generation = 4
grant_hash: 6133aa9f558ed52bf2c6762b9972b9427657d9e6958d9e809f000dcb6d69ef36
```

**V5 — other agent `01JB8Z5Q3W4X6Y7Z8A9BCDEFGJ` → different hash**

```text
grant_hash: 3613691cd9c4e771130083c200897972b4c4c83a083ccb886e624bc2a636c997
```

**V6 — Unicode, escapes, UTF-16 key order.** Body (é, €, 😀 and Ａ (U+FF21) are literal UTF-8; `é`, `\n`, `\t`, `\u001f`, `😀` are escapes):

```text
body:      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post_note","arguments":{"text":"café é\n\t\u001f","emoji":"😀","€":"euro","😀k":"astral","Ａk":"fullwidth"}}}
canonical: {"arguments":{"emoji":"😀","text":"café é\n\t\u001f","€":"euro","😀k":"astral","Ａk":"fullwidth"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"post_note"}
canonical (hex): 7b22617267756d656e7473223a7b22656d6f6a69223a22f09f9880222c2274657874223a22636166c3a920c3a95c6e5c745c7530303166222c22e282ac223a226575726f222c22f09f98806b223a2261737472616c222c22efbca16b223a2266756c6c7769647468227d2c22736572766572223a7b22686f7374223a22686f73742e6f70656e7368656c6c2e696e7465726e616c222c2270617468223a222f746f6f6c732f6f70732f6d6370222c22706f7274223a373435302c22736368656d65223a2268747470227d2c22746f6f6c223a22706f73745f6e6f7465227d
grant_hash: 46a519ab8229865ca8177e1a341cc5cae0c5c6b5e6ed146821cc2af7cb1975e2
```

Note `"😀k"` (UTF-16 `D83D…`) sorts **before** `"Ａk"` (UTF-16 `FF21`) although its code point is larger — the case that distinguishes RFC 8785 from code-point sorting.

**V7 — numbers**

```text
body:      {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scale","arguments":{"replicas":1.0,"ratio":1e-7,"neg0":-0,"pi":3.14159,"exp":2.5E3,"small":0.000001,"negf":-2.50}}}
canonical: {"arguments":{"exp":2500,"neg0":0,"negf":-2.5,"pi":3.14159,"ratio":1e-7,"replicas":1,"small":0.000001},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"scale"}
grant_hash: 6cd923c8adc9cca812b6b5e52e6575a2ba9b9e0e9bff1fedcc59192aadd7c510
```

**V8 — nesting, null, booleans, empty containers, array order preserved**

```text
body:      {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"db.query","arguments":{"sql":"SELECT 1","params":[],"opts":{},"dry":false,"limit":null,"tags":["b","a"]}}}
canonical: {"arguments":{"dry":false,"limit":null,"opts":{},"params":[],"sql":"SELECT 1","tags":["b","a"]},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"db.query"}
grant_hash: 608caaf33e2abdedfe557e30c87a45db7aa3981d039926dc1296cf814a78749d
```

**V9 — `arguments` absent ≡ `{}`**

```text
body:      {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_pods"}}
canonical: {"arguments":{},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"list_pods"}
grant_hash: 65361dc626987e5aea72a3855d1c9b1c36bc2f05315a7722eefe17b145305abe
```

**V10 — `_meta` inside `arguments` is kept**

```text
body:      {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_pods","arguments":{"_meta":{"x":1},"ns":"default"}}}
canonical: {"arguments":{"_meta":{"x":1},"ns":"default"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"list_pods"}
grant_hash: 5a194ecc56e5c75431ea92076be46b49d610a8793d585e8887c2f01fedda30da
```

**V11 — largest accepted integer**

```text
body:      {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_order","arguments":{"order_id":9007199254740991}}}
canonical: {"arguments":{"order_id":9007199254740991},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"get_order"}
grant_hash: b39f31a9a1f178b6de8fdd9e0b7cdde46a4d08cf44099aab19e9dfaf0c340948
```

**Rejections (no hash):**

| Id | Body (arguments part) | Expected |
|---|---|---|
| R1 | `{"order_id":9007199254740993}` | `NumberOutOfRange` → `arc_deny_mcp_number_range` |
| R2 | `{"env":"staging","env":"production"}` | `DuplicateKey` → `arc_deny_mcp_duplicate_key` |
| R3 | `{"big":1E21}` | `NumberOutOfRange` |
| R4 | `{"s":"\ud800"}` | `LoneSurrogate` → `arc_deny_mcp_json` |
| R5 | body prefixed with `EF BB BF` | `Bom` |
| R6 | V1 body + `{}` | `TrailingData` |
| R7 | `params: {"name":"x","arguments":{},"task":{"ttl":1000}}` | `ToolCallParamsUnsupported` → `arc_deny_mcp_tool_call` (ENF-021) |
| R8 | `params: {"name":"rm -rf","arguments":{}}` | `ToolName` |
| R9 | 65-deep nested arrays | `DepthExceeded` |

The Python reference used to produce these vectors (strict parse + RFC 8785 + preimage) is committed as `xtask/vectors/canonical/gen.py` so reviewers can reproduce them; CI runs the Rust implementation against the JSON golden file only (`cargo xtask vectors` runs those tests).

### 13.2 Parsing vectors (MCP-001, MCP-008, MCP-009)

| # | Request | Expected `McpMessage` / error |
|---|---|---|
| P1 | `GET`, empty body, `accept: application/json, text/event-stream`, no version header | `ReceiveStream{V2025_03_26}` |
| P2 | `GET`, empty body, no `accept` | `HttpMethod` |
| P3 | `GET` with body `{}` | `BodyOnBodylessMethod` |
| P4 | `DELETE`, empty body, `mcp-protocol-version: 2025-11-25` | `SessionDelete{V2025_11_25}` |
| P5 | `DELETE`, `mcp-protocol-version: 2026-07-28` | `HttpMethod` |
| P6 | POST batch of 2 `tools/call`, no version header | `Batch{V2025_03_26, 2 items}` |
| P7 | same batch with `mcp-protocol-version: 2025-06-18` | `BatchNotAllowed` |
| P8 | POST batch of 65 | `BatchTooLarge` |
| P9 | POST `[]` | `EmptyBatch` |
| P10 | POST batch containing `initialize` | `InitializeInBatch` |
| P11 | POST `{"jsonrpc":"2.0","method":"notifications/initialized"}` | `Single{Notification}` |
| P12 | POST `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}` (no id) | `ToolCallNotification` |
| P13 | POST `{"jsonrpc":"2.0","id":9,"result":{}}` | `Single{Response{id:9}}` |
| P14 | POST initialize, no version header | `Single{Initialization, Request(initialize)}` |
| P15 | two `mcp-protocol-version` headers | `VersionHeader` |
| P16 | `mcp-protocol-version: 2024-11-05` | `UnsupportedVersion` |
| P17 | `content-type: text/plain` | `ContentType` |
| P18 | `id: null` / `id: 1.5` | `BadId` |
| P19 | `_meta.io.modelcontextprotocol/protocolVersion = "2025-06-18"` with header `2025-11-25` | `UnsupportedVersion` (mismatch) |

### 13.3 Gate acceptance tests (testkit mock supervisor + fake store)

| Test | Setup → action | Expected | Contracts |
|---|---|---|---|
| `enf_001_unknown_sandbox` | no binding | `arc_deny_sandbox_unknown`, ledger entry | ENF-001 |
| `enf_001_stale_generation` | binding gen 4, entry gen 3 | `arc_deny_sandbox_mismatch` | ENF-001 |
| `enf_001_staged_update_accepted` | binding gen 3 + staged (3, H2); entry (3, H2) | identity accepted; evaluated under the active bundle | ENF-001, ENF-019 |
| `enf_001_request_before_create_returns` | agent staged (gen 5, H1) by `stage_deployment(…, sandbox: None)`, no binding; request from an unknown `sandbox_id` with entry (agent, 5, H1) | sandbox bound at step 1 and evaluated; a later `bind_sandbox` with the same id is a no-op | ENF-001 |
| `enf_001_staged_create_first_wins` | as above, then a request from a second unknown `sandbox_id` with the same entry; separately, an entry naming another generation | both denied `arc_deny_sandbox_unknown` | ENF-001 |
| `pol_rule_change_applies_without_redeploy` | agent deployed under H1 (entry names H1); apply H2 = H1 + a deny rule for `restart_deployment` (rules only, intent unchanged); call | denied by H2's rule with no `UpdateConfig`; ledger `bundle_hash = H2`, `deployment_bundle_hash = H1`; an approval opened under H2 records H2 | ENF-023, POL-006, APR-003 |
| `enf_023_removed_agent` | active bundle no longer contains the agent; sandbox not yet deleted | `arc_deny_sandbox_unknown` | ENF-023, ENF-001 |
| `tru_probe_slot_isolated` | agent of `fort-probe` with a probe slot loaded; agent of another project | probe agent evaluated against the slot's bundle; the other against the active bundle; a probe agent with no slot → `arc_deny_sandbox_unknown` | R60, R74 |
| `tru_probe_runs_without_active_bundle` | no active bundle; probe slot loaded; probe-a calls `echo` | allowed (attested); a non-probe agent's call → `arc_fail_policy_unloaded` with `BundleHash::NONE` | R74, design/16 §4 |
| `enf_023_tightening_supersedes_pending_and_run_grants` | pending approval opened under `ask {allow_run_grant: true, step_up: any}` and a live `run` grant; apply a rules-only bundle with `allow_run_grant: false, step_up: oidc` | after `load_bundle` returns: approval `refused(policy_changed)`, grant `revoked(policy_changed)`, both ledgered; the next identical call opens a new approval with `widen_allowed = false`, `oidc_only = true`; a call racing the swap never consumes the run grant | ENF-023, APR-020, R72 |
| `enf_002_jwt_sandbox_mismatch` | JWT sandbox A, context B | `arc_deny_sandbox_mismatch` | ENF-002 |
| `enf_014_jwt_matrix` | none / expired / wrong aud / wrong typ / alg HS256 / gateway kind / bad sub | `UNAUTHENTICATED` each | ENF-014 |
| `enf_003_stop_first` | agent stopped, malformed body | `arc_stop_agent` | ENF-003 |
| `enf_004_adversarial_signals` | proptest signals returning arbitrary outcomes over random verdicts | never weaker than policy verdict | ENF-004 |
| `enf_005_attest_on_allow_only` | allow / deny / ask on `tools/call` | header only on allow; verifies with §7.2 | ENF-005, TLH-001 |
| `enf_024_handshake_denials` | `initialize`, `notifications/initialized`, `tools/list` × unknown sandbox / sandbox mismatch / stopped agent / `arc_fail_policy_unloaded` / `arc_fail_ledger_disk`; a `notifications/initialized` + `tools/list` batch (revision 2025-03-26); a batch mixing `tools/list` and `tools/call`; unparsable body; empty batch; GET receive stream of a stopped agent; `initialize` with a query string; target not the relay (`arc_deny_target_unknown`); entry kind not `mcp`; a string id long enough that the header exceeds 2048 bytes | handshake-only POST to a relay route: `DECISION_ALLOW` with a stamp `vd = "deny"`, `rc` = the code, `ids` = the request ids (`Null` for notifications only), no `aid`/`gen` for the unknown sandbox and the ledger denial; every other case: `DECISION_DENY` 403 | ENF-024, ENF-005 |
| `enf_016_strip_agent_headers` | agent sends `x-fort-attest: forged`, `X-Fort-Agent: me` | removes + one overwrite | ENF-016 |
| `enf_006_methods` | `resources/read` default; listed in policy | deny; allow | ENF-006 |
| `enf_007_once_grant_concurrency` | 64 concurrent identical retries, one `once` grant | exactly 1 allow, 63 `arc_ask_<new>` (one new approval) | ENF-007, APR-004 |
| `enf_008_reuse_pending` | same ask ×5 | one approval, same code ×5 | ENF-008 |
| `enf_012_batch` | [allow, ask, deny] / [allow, ask, ask] / [ask(granted), ask(no grant)] | deny first-deny code / `arc_ask_<first>` with 2 approvals / ask, granted grant NOT consumed | ENF-012, ENF-017 |
| `enf_017_grant_never_overrides_deny` | grant exists; new bundle denies | deny, grant untouched | ENF-017 |
| `enf_018_declined_cooldown` | approval denied by human; retry | `arc_deny_declined_<id>`, no new approval | ENF-018 |
| `enf_010_codes_property` | every emitted code over random inputs | matches pattern | ENF-010 |
| `enf_011_fault_injection` | store error, policy engine panic-free error, ledger closed, poisoned state | `arc_fail_*`, never allow | ENF-011 |
| `enf_015_deadline` | store sleeps 500 ms | `arc_fail_timeout` within 400 ms ± 20 | ENF-015 |
| `led_005_backpressure` | ledger channel full | `arc_fail_ledger_backpressure`; `gate_overload` summary later | LED-005, ENF-022 |
| `enf_013_log_scrub` | run vectors with `RUST_LOG=trace` | no body bytes, no argument values, no tokens in logs | ENF-013, SEC-002 |
| `enf_019_validate_config` | 4-key config matrix + unknown key + unstaged | valid only when staged/live | ENF-019 |
| `enf_020_describe` | gateway metadata missing cap / major 2 | `FAILED_PRECONDITION`; good → manifest snapshot (insta) | ENF-020 |
| `enf_009_bench` | 200 req/s/sandbox × 20 sandboxes, 30% asks with grants | p99 < 20 ms | ENF-009 |
| `mcp_005_fuzz` | cargo-fuzz `parse_mcp` + `canonical_call`, 10 min/CI run | no panic, no timeout | MCP-005 |

E2E (M2+, real OpenShell v0.1.5): SRE demo restart → 403 `arc_ask_*` → approve → retry allowed; restart in a protected namespace → `arc_deny_protected_namespace`; a delete tool (undeclared) → OpenShell prefilter 403 (or `arc_deny_unknown_tool` if it reaches the gate); gateway start with fortd down fails; fortd killed mid-run → the connection closed with no response and the refused relay dial in OCSF, and with the relay's port held → `middleware_failed` (SPA-661).

---

## 14. Module layout (ARC-008: every file < 400 counted lines)

```text
crates/fort-warden-inspect/src/
  lib.rs            re-exports
  http.rs           HttpView, method/content-type/accept rules           (§5.1)
  revision.rs       MCP-Protocol-Version selection                       (§5.3)
  json.rs           strict JsonValue deserializer                        (§5.2)
  jsonrpc.rs        item classification and shape rules                  (§5.4)
  toolcall.rs       McpToolCall extraction
  canonical.rs      RFC 8785 serialiser over JsonValue                   (§5.5)
  grant.rs          ServerRef, GrantHash, preimage
  limits.rs, error.rs
  model.rs          reserved (empty module with doc comment)             (§11)
crates/fort-warden-gate/src/
  lib.rs, state.rs, registry.rs (GateRegistry impl)
  pipeline/{mod,admit,lookup,inspect,decide,grant,finish}.rs
  route.rs, methods.rs, attest.rs, record.rs (ledger payload), codes.rs (ReasonCode constructors)
crates/fort-openshell/src/middleware/
  mod.rs (tonic service), describe.rs, validate.rs, evaluate.rs (mapping §3),
  entry_config.rs, jwt.rs, keys.rs (file + JWKS cross-check), server.rs (TLS, limits, drain)
```

---

## 15. Failure modes

| Failure | Behaviour |
|---|---|
| fortd down / restarting | OpenShell closes every governed call with no response, since it dials the relay (inside fortd) before the middleware (fail closed; SPA-661); gateway refuses to start; policy writes fail (ValidateConfig). Ledger records `daemon_start` with the window (architecture §F7). |
| gateway JWT key files missing at startup | fortd refuses to start (`gate.jwt.required = true`). |
| JWKS endpoint key differs from file | keep file key only; `error` log, health degraded; supervisors signing with an unknown key get `UNAUTHENTICATED` (fail closed). |
| JWKS endpoint cannot be checked | no change to keys or decisions; `warn` log, `fort_gate_jwks_check_failed_total`; `degraded` is neither set nor cleared. |
| SQLite busy / disk full during approval open or grant consume | `arc_fail_store` (deny); health degraded; `error` log. |
| Ledger queue full | `arc_fail_ledger_backpressure` (LED-005). |
| No active bundle (nothing applied yet; a load failure of the active bundle aborts startup) | `arc_fail_policy_unloaded`; `error` log. |
| Cedar evaluation error | `arc_fail_policy_eval` (engine errors are values, never panics). |
| Malformed / hostile body | typed `arc_deny_mcp_*`; parser bounded in time and memory by §5.2 limits; fuzzed. |
| Interceptor `post_commit` lost and reconciler crashed before `bind_sandbox` | sandbox requests get `arc_deny_sandbox_unknown` until the reconciler's adopt pass binds it (≤ one reconcile interval). |
| First request before the binding exists | Measured (M0: L-C7, spike/evidence/L-C7/, 20 runs): `CreateSandbox` returns in 48–72 ms (15/20) or 952–1,060 ms (5/20; the slow mode sits inside the gateway handler between the validate interceptor call and `post_commit`). After a fast return the first request reaches the middleware 268–415 ms later (p50 ≈ 310 ms); in the slow mode it arrives **611–731 ms before `CreateSandbox` returns**, i.e. before `post_commit` and `bind_sandbox`. Neither `post_commit` nor the reconciler's bind is early enough: design/06 §3.11 adds "bind before create returns", and §4.2 step 1 implements it: the first request of a staged create binds its sandbox (ENF-001 still denies a sandbox that stays unknown). A request that matches no staged create is denied `arc_deny_sandbox_unknown` — for Claude Code that first call is `initialize`, see §8.4 item 6. |
| Clock jump | JWT checks use wall clock with 30 s leeway; attestation freshness ±30/5 s; approvals and grants per doc 03 §clock. |
| Panic (bug) | denied by lint in production code; if one happens, tonic returns an error → OpenShell `middleware_failed` (fail closed). |

---

## 16. Open items

- OpenShell writes `x-fort-attest` and the relay receives the exact body bytes (§3.2, §7.2). → resolved (M0: L-C5, L-C6).
- Supervisors call Describe with supervisor tokens and only the gateway calls ValidateConfig (§2.1). → resolved (M0: L-C2).
- JWKS endpoint reachability under `mtls_auth` (§2.4). → resolved (M0: L-B6): reachable with the CA only.
- Which `MCP-Protocol-Version` target clients send; 403 handling and reconnect behaviour; retry byte-equivalence (§5.3, §8.4). → resolved (M0: L-D6, L-E2, L-E3); tables in §5.3 and §8.4.
- Latency from `CreateSandbox` return to the sandbox's first request vs. our `bind_sandbox` (§15). → differs (M0: L-C7): the first request can precede the return; fixed by design/06 §3.11 and §4.2 step 1 (§15).
- Gate-originated 403s on `initialize`/`tools/list` make Claude Code cache "needs OAuth" (M0: L-E2). → decided (owner, 2026-10-23): handshake denials are answered by the relay with a JSON-RPC error (ENF-024, §8.4 item 6).
- **[decision]** Reserve the ledger slot first and leave overload/backpressure denials individually unrecorded but summarised (§4.2). Recommended.
- O8 → decided (owner, 2026-10-23): HTTP 403 for blocked `tools/call`; no `gate.deny_mode` in v0 (§8.4).
- **[decision]** Store canonical arguments in the ledger up to 64 KiB (§10). Recommended.
- **[decision]** Reject numbers above 2^53−1 (MCP-007). Recommended; the alternative (arbitrary precision) breaks RFC 8785 and our parser parity with common tool servers.
- **[decision]** `tools/call` params limited to `name`/`arguments`/`_meta` (ENF-021); task-augmented calls denied in v0. Recommended.

---

## 17. Issues for the lead

- **I-1** Architecture §C `parse_mcp(headers, body)` cannot recognise GET streams or DELETE without the HTTP method. This doc uses `parse_mcp(&HttpView{method, headers, body}, &ParseLimits)`. Update §C. → resolved: architecture §C uses `parse_mcp(&HttpView, &ParseLimits)`.
- **I-2** `EgressRequest` gains `display` and `received_at`; `fort-core` gains `DecisionId` and the `GateRegistry` trait (used by reconciler, API and interceptor shell without depending on `fort-warden-gate`). Update §C. → resolved: architecture §C lists `display`, `received_at`, `DecisionId`, `GateRegistry`.
- **I-3** Architecture §A's attestation format (`v1.<ts>.<mac over sandbox_id ‖ ts ‖ sha256(body) ‖ method ‖ path>`) is replaced by the claims-based format in §7 (adds decision id for single use, agent/generation, query, key id, verdict, extension claims for A2A). Design 10 must implement §7.2. Update §A. → resolved: R3 (this doc is authoritative; architecture §A and design/10 reference it).
- **I-4** ENF-002 is weaker than what `fort up` deploys: with `gateway_jwt` always configured, the JWT should be required (ENF-014). Proposed rewording in §12.2. → resolved: R5, ENF-002 amended.
- **I-5** ENF-006's default list omits `notifications/cancelled`, and does not say how GET streams, DELETE and client responses are governed; selection by host means all of them hit the gate. Proposed amendment in §12.2; design 01 must add `McpTransportRules` to the schema. → resolved: R16, ENF-006 amended; design/01 documents transport rules.
- **I-6** Architecture §F2 and §F7 put fortd before the gateway; this means the gate cannot fetch the gateway JWKS at startup. This doc reads the gateway's JWT public key from the files `fort up` writes and cross-checks the JWKS later. Design 11 must make those files readable by `fort` (mode 0640, group fort) without exposing the signing key. → resolved: R5/R37 (`/etc/openshell/jwt/public.pem` and `kid`, root 0644).
- **I-7** LED-005 says the gate denies when a decision cannot be enqueued, which implies some denials are unrecorded. This doc makes that explicit (reserve-first, plus periodic `gate_overload` summaries). Doc 04 must define the `gate_overload` entry kind. → resolved: design/04 §2.3 defines `gate_overload`, `mcp_decided` and the `McpDecision` payload (R59).
- **I-8** POL-006's "exactly one `network_middlewares` entry" blocks the reserved model gate; amend to "exactly one per kind" when the model gate lands (not in v0). → resolved: R9.
- **I-9** Approval and stop events are written by store unit-of-work methods in `state.db`, but the ledger is `ledger.db`. SQLite does not make a transaction spanning two attached WAL databases atomic, so APR-006 ("decision, grant and ledger entry in one transaction") cannot hold literally. Doc 03 proposes a `ledger_outbox` table in `state.db` drained by the ledger appender; doc 04, doc 15 and architecture §E must adopt it (or reuse the planned general `outbox` table with a `ledger` topic). → resolved: R4, LED-017 (`ledger_outbox`).
- **I-10** The relay must strip agent-supplied `x-fort-*` headers on the way to tool servers even though the gate also removes them (defence in depth) — design 10 coordination. → resolved: design/10 strips them (TLH-008).
- **I-11** OCSF: OpenShell labels middleware decisions with `firewall_rule.type = "supervisor-middleware"` (`crates/openshell-supervisor-network/src/l7/middleware.rs:231,379`), not `"middleware"` as extension-points §7 states. Design 04's OCSF mapping should use the source value; the extension-points note should be corrected. → resolved: R32 (extension-points corrected; design/04 uses `supervisor-middleware`). **Superseded by M0 (L-C9, spike/evidence/L-C9/):** HTTP decision events carry `firewall_rule.type = "middleware"` (`middleware.rs:919`); `"supervisor-middleware"` (lines 231/379) is the WebSocket coverage event. design/04 §3.6 matches `"middleware"`.
