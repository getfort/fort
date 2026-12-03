# 10 — Tool servers and relay (`fort-toolhost`)

Status: draft for build, 2026-10-22. Owner prefix: **TLH**. Reads with [`../architecture.md`](../architecture.md) §A, §E, §F2, §G and [`../CONTRACTS.md`](../CONTRACTS.md). Policy schema: [doc 01](01-policy-language.md). Attestation format and the gate: [doc 02](02-mcp-and-model-enforcement.md). Reconciler and API: [doc 06](06-control-plane-api-and-reconciler.md). Install-time network and firewall: [doc 11](11-install-and-operations.md). Threats: [doc 12](12-threat-model.md).

Markers: **[live]** = must be confirmed in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

`fort-toolhost` runs **tool MCP servers** as Docker containers **outside every agent sandbox**, holds the real credentials those servers need, and exposes them to agents **only through the relay** — an HTTP reverse proxy that forwards a request only when it carries a fresh attestation minted by the `fort-mcp` gate (architecture §A "Relay attestation").

Why: argument-level tool policy (`restart_deployment` only in `checkout`) holds only if the agent cannot reach the backend (the Kubernetes API) itself and cannot hold the credential. Running the tool server outside the sandbox, with the credential, behind a relay that accepts only gate-approved calls, is what makes the gate's decision binding.

**In v0**

- Lifecycle of tool-server containers via `bollard`: pull by digest, create, start, health-check, restart with backoff, rolling replace on spec or secret change, stop, remove, adopt after `fortd` restart.
- An encrypted local **tool secret store** for tool credentials and registry credentials, persisted through `fort-store` repository traits.
- Credential injection into tool containers only (environment variables).
- The relay on `<docker0 IPv4>:7450`: routes `/tools/<server>/mcp` (and the reserved `/agents/<agent_id>/mcp`), attestation verification, replay protection, sandbox → agent binding, header hygiene, streaming/SSE passthrough, `Mcp-Session-Id` binding, limits, timeouts.
- Inputs to the policy compiler: the relay endpoint every agent's OpenShell policy gets (§3.9) and the backend-host set for POL-007 (§3.10).
- Ledger records for tool-server lifecycle, secret changes, relay rejections and call results.

**Not in v0** (seams only)

- Agent-to-agent (`/agents/<id>/mcp`): route reserved, returns 404 `relay_route_reserved` after attestation (doc 13).
- Per-tool-server egress allowlists. Tool containers have unrestricted outbound network in v0 except the cloud metadata range and the VM itself (doc 11 firewall) — **[decision] O5**: documented as a v0 limit (SPEC §3.4, design/12 threat 43); restricted to declared backends in v0.x. Seam: `egress` key reserved in the tool-server schema (POL-020).
- File-based credential delivery (`as: file`). Seam: reserved value; rejected in v0.
- Response inspection, tool pinning/scanning (the response shell in `fort-openshell` is reserved; `tool_servers.spec_json` keeps a `tools/list` fingerprint for later).
- stdio tool servers. Only Streamable HTTP servers are hosted. A stdio-only server must be wrapped by its image (e.g. an HTTP adapter) — the toolhost never execs into containers.
- Shared tool servers across projects. A tool server belongs to exactly one project **[decision]** (recommended: yes, project-scoped only; cross-project sharing is a later feature because it couples two projects' RBAC).
- KMS/HSM-backed KEK (v1, behind the `Kek` trait).

---

## 2. Interfaces

### 2.1 Tool-server declaration (consumed from the policy bundle)

Doc 01 owns the YAML schema (§2.4.4, decided): location `projects/<project>/tool-servers/<name>.yaml`, with a required `tools:` list of declared tool names (POL-023) in addition to the keys below. This doc consumes the compiled `ToolServerIr`; the keys below are the ones toolhost needs.

```yaml
# projects/<project>/tool-servers/<name>.yaml   (design/01 §2.4.4)
kind: ToolServer
name: ops                                  # ^[a-z0-9][a-z0-9-]{0,62}$ ; unique per project; appears in /tools/<name>/mcp
image: ghcr.io/spawningpool/fort-examples/ops-tools@sha256:<64 hex>       # digest REQUIRED (TLH-004)
registry_auth: ghcr-pull                   # optional; name of a tool secret of kind `registry`
listen:
  port: 8080                               # container port the MCP server listens on (1..65535)
  path: /mcp                               # MCP endpoint path inside the container; default /mcp
transport: streamable-http                 # only accepted value in v0
run_as: "10001:10001"                      # optional uid:gid; default = image USER; root (0 or empty) rejected unless allow_root: true
allow_root: false                          # default false
env:                                       # non-secret env; keys ^[A-Z_][A-Z0-9_]{0,127}$; values ≤ 4 KiB; total ≤ 64 KiB
  OPS_BACKEND: kubernetes
  OPS_ALLOWED_NAMESPACES: checkout,payments,staging
credentials:                               # secret env; values come from the tool secret store
  - env: KUBE_TOKEN                        # env var name in the container
    secret: ops-kube-token                 # tool secret name in the same project
  # as: file   -> reserved, rejected in v0
backends:                                  # REQUIRED (may be []): hosts this server talks to; drives POL-007
  - host: k8s-api.internal.example.com     # exact host (no wildcard) ...
    ports: [443]
  - cidr: 10.20.0.0/16                     # ... or an IP/CIDR
    ports: [443, 6443]
resources:                                 # all optional; defaults in §5
  cpus: 0.5
  memory_mb: 256
  pids: 256
health:                                    # optional
  path: /healthz                           # HTTP GET on listen.port; 2xx = healthy. Absent => TCP connect check
mcp:                                       # optional; copied into every agent's compiled endpoint (POL-005)
  versions: ["2025-03-26", "2025-06-18", "2025-11-25"]
  max_body_bytes: 1048576                  # ≤ 1048576 (R14: larger tool calls are denied in v0); also the relay body limit
tools:                                     # REQUIRED (design/01): declared tool names; undeclared tools are denied (POL-023)
  - { name: get_logs }
timeouts:                                  # optional
  response_headers_secs: 120               # 1..600
egress: ...                                # RESERVED — rejected in v0 (POL-020)
```

Agent side (doc 01): an agent lists the tool servers it may reach in `tool_access: [{server: ops, rulesets: [...], rules: [...]}]` (design/01 §2.4.3), and tool rules live in policy. Toolhost only needs, per agent, the set of tool-server names it is granted (`AgentGrantSet`).

### 2.2 Rust types (`fort-core::toolhost` data, `fort-toolhost` behaviour)

Placement (architecture §B "type placement", R78): every tool-host type that `fort-store`, `fort-core` (ledger payloads, `StreamRef::Tools`) or `fort-warden-policy`/`fort-openshell` (the forbidden set) also names is plain data in **`fort-core::toolhost`** (owned by M01d): `ToolServerId`, `ToolServerName`, `SecretName`, `SecretKind`, `SecretMeta`, `SpecHash`, `ToolServerState`, `ToolServerStatus`, `ToolHostErrorKind`, `BackendHost`, `ForbiddenDestinations` (§3.10). `fort-toolhost` re-exports them and keeps the behaviour: `ToolServerSpec` and `spec_hash`, the `ToolHost` and `ToolSecrets` traits and their implementations, `Kek`, `Sealed`, `KekId`, `SecretValue`, `ToolHostError`, `SecretError`, `EndpointLookup` and the relay. `fort-toolhost` depends on `fort-store` (it persists through `ToolServerRepo`/`ToolSecretRepo`), so the store may never name a type declared here in `fort-toolhost`.

```rust
// ── fort-core::toolhost (data only; serde; M01d) ──
pub struct ToolServerId(Ulid);
pub type   ToolServerName = fort_core::policy_ir::ServerName;       // one name type for the IR, toolhost and the store
pub struct SecretName(String);          // ^[a-z0-9][a-z0-9-]{0,62}$ (also named by policy_ir::CredentialRef)
pub struct SpecHash([u8; 32]);
pub enum   BackendHost { Host { host: HostPattern, ports: Option<BTreeSet<u16>> }, Cidr { net: IpNet, ports: Option<BTreeSet<u16>> } }   // ports None = all, as policy_ir::BackendIr
pub enum   ToolHostErrorKind { DockerUnavailable, DockerTimeout, PullFailed, DigestMismatch, RegistryAuth, RootImage,
                               SecretMissing, SecretStore, HealthTimeout, Network, ResourceLimit, Store,
                               CrashLoop, UpdateFailed }  // ToolHostError variants without payload + the two state failures; snake_case in the ledger
pub enum   ToolServerState { Pulling, Starting, Healthy, Unhealthy, CrashLoop, UpdateFailed, Stopping, Stopped, Failed }
pub struct ToolServerStatus {
    pub id: ToolServerId,
    pub state: ToolServerState,
    pub container_id: Option<String>,
    pub endpoint: Option<SocketAddr>,       // container IP on fort-tools : port
    pub spec_hash: SpecHash,
    pub restarts: u32,
    pub last_error: Option<ToolHostErrorKind>,   // no free text from Docker leaks to API
}
pub enum   SecretKind { Opaque, Registry }   // Registry value = JSON {"server","username","password"}
pub struct SecretMeta {
    pub project: ProjectId, pub name: SecretName, pub kind: SecretKind,
    pub version: u32, pub created_by: ActorRef, pub updated_by: ActorRef, pub created_at: TimestampMs, pub updated_at: TimestampMs,   // ActorRef: design/15 S8 (R54)
}
// ForbiddenDestinations: §3.10.

// ── fort-toolhost (re-exports the above) ──
pub type ImageDigestRef = fort_core::policy_ir::ImageRef;   // "repo@sha256:…", digest required (M01l)

pub struct ToolServerSpec {
    pub id: ToolServerId,
    pub project: ProjectId,
    pub name: ToolServerName,           // same charset as SecretName
    pub image: ImageDigestRef,
    pub registry_auth: Option<SecretName>,
    pub port: u16,
    pub path: String,                   // starts with '/', ≤ 256 bytes, no query
    pub command: Vec<String>,           // entrypoint; empty = the image's (omitted from the spec hash when empty)
    pub args: Vec<String>,              // cmd; with a `command` they are the only arguments (Docker drops the image's cmd), else empty = the image's (omitted from the spec hash when empty)
    pub run_as: Option<(u32, u32)>,
    pub allow_root: bool,
    pub env: BTreeMap<String, String>,
    pub credentials: Vec<CredentialRef>,        // core::policy_ir::CredentialRef { secret: SecretName, env: EnvName }
    pub backends: Vec<BackendHost>,             // core::toolhost
    pub resources: Resources,                   // = core::policy_ir::ToolResources { cpus_milli: u32, memory_mb: u32, pids: u32 } (M01l)
    pub health: HealthCheck,                    // core::policy_ir::HealthCheck
    pub mcp: McpEndpointOptions,                // = core::policy_ir::McpOptions { versions: BTreeSet<McpVersion>, max_body_bytes: u32 } (M01l)
    pub response_headers_timeout: Duration,
    pub probe: Option<ProbeRun>,                // { probe_id: ApplyId, bundle_hash: BundleHash }: set by ProbeRunner only (design/16 §3.2); labels the container with the run and names the probe bundle; omitted from the spec hash when unset (#194)
}
impl ToolServerSpec {
    /// sha256 over JCS(spec) ‖ the version numbers of every credential (§3.5).
    /// A change in either triggers a rolling replace.
    pub fn spec_hash(&self, secret_versions: &[(SecretName, u32)]) -> SpecHash;
}

#[async_trait]
pub trait ToolHost: Send + Sync {
    /// Idempotent: converge the container for `spec` (create, replace, or no-op).
    async fn ensure(&self, spec: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError>;
    /// Graceful stop (stop_grace) then remove. Idempotent.
    async fn remove(&self, id: &ToolServerId) -> Result<(), ToolHostError>;
    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus>;
    /// Find containers labelled fort.io/tool-server; re-link or remove orphans (§3.6).
    async fn adopt(&self, desired: &[ToolServerSpec]) -> Result<Vec<ToolServerStatus>, ToolHostError>;
    /// Hot path (relay): current healthy endpoint, lock-free read.
    fn endpoint(&self, project: &ProjectId, name: &ToolServerName) -> EndpointLookup;   // Healthy(addr) | NotReady | Unknown
    /// Every status change (the reconciler's "toolhost events" queue trigger, design/06 §3.8). This is the only
    /// `ToolHost` definition (design/06 §2.10 points here); there is no `ToolServerObservation`.
    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus>;
}

#[derive(thiserror::Error, Debug)]
pub enum ToolHostError {
    #[error("docker unavailable")]              DockerUnavailable,
    #[error("docker call timed out")]           DockerTimeout,
    #[error("image pull failed")]               PullFailed,
    #[error("image digest mismatch")]           DigestMismatch,       // TLH-004
    #[error("registry auth missing or invalid")] RegistryAuth,
    #[error("image runs as root")]              RootImage,            // TLH-011
    #[error("secret not found: {0}")]           SecretMissing(SecretName),
    #[error("secret store error")]              SecretStore,
    #[error("container failed health check")]   HealthTimeout,
    #[error("network fort-tools missing or misconfigured")] Network,
    #[error("resource request above maximum")]  ResourceLimit,
    #[error("store error")]                     Store,
    #[error("tool server no longer wanted with this spec")] NotWanted, // §3.4, never recorded
}
```

### 2.3 Tool secret store

```rust
// SecretKind and SecretMeta: fort-core::toolhost (§2.2). Persistence: ToolSecretRepo (design/15 §2.5.3),
// which stores `fort_store::types::SealedBlob` — toolhost converts its `Sealed` {nonce, ciphertext, kek_id} to it.

/// Plaintext wrapper: zeroized on drop, Debug = "[redacted]", no Display, no Serialize (SEC-002).
pub struct SecretValue(Zeroizing<Vec<u8>>);

#[async_trait]
pub trait ToolSecrets: Send + Sync {
    async fn put(&self, project: &ProjectId, name: &SecretName, kind: SecretKind,
                 value: SecretValue, by: &ActorRef) -> Result<SecretMeta, SecretError>;   // new version
    async fn list(&self, project: &ProjectId) -> Result<Vec<SecretMeta>, SecretError>;      // never values
    async fn delete(&self, project: &ProjectId, name: &SecretName, by: &ActorRef) -> Result<(), SecretError>;
    /// Only callers: the container builder in this crate. Not exposed through any API.
    async fn reveal(&self, project: &ProjectId, name: &SecretName, key: &RevealKey) -> Result<(SecretValue, u32), SecretError>;
}

/// Only `fort-toolhost` can create one (private field, `pub(crate)` constructor), so code elsewhere
/// cannot make a key, though it could use one fort-toolhost handed it. TLH-014 is enforced by the
/// `check-deps` rule that only `container/builder` calls `reveal`; the key is a second line of
/// defence, and its compile-fail test pins that a key can't be made outside the crate (owner,
/// 2026-10-29). `Kek::open` takes the key too, `FileKek::from_bytes` is crate-private (other crates' tests
/// use `from_test_bytes` behind the `test-support` feature), and `reseal_stored(&KekRotation, row)` takes a
/// rotation that only `KekRotation::load` builds, from `toolsecrets.kek` and the staged `.next` beside it
/// (SPA-307). What stays is the KEK files themselves: the install protects them, and whoever can read or
/// write them already controls the tool secrets.
pub struct RevealKey(());

pub trait Kek: Send + Sync {                     // v0: FileKek; v1: KMS/HSM implementations
    fn id(&self) -> KekId;                       // first 8 bytes of sha256(kek) as hex
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, SecretError>;   // AES-256-GCM, random 96-bit nonce
    fn open(&self, key: &RevealKey, aad: &[u8], sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>, SecretError>;
}

#[derive(thiserror::Error, Debug)]
pub enum SecretError {
    #[error("not found")] NotFound, #[error("in use by tool server {0}")] InUse(ToolServerName),
    #[error("value too large")] TooLarge, #[error("invalid registry secret")] InvalidRegistry,
    #[error("kek unavailable")] KekUnavailable, #[error("decryption failed")] Decrypt, #[error("store")] Store,
}
```

**[decision] Where tool credentials live.** OpenShell's credential broker serves sandboxes only; it has no API to hand arbitrary secrets to containers it does not manage (extension-points §8: placeholders are resolved by the sandbox proxy for sandbox egress). Fort therefore holds tool credentials itself. Recommended design:

- KEK: 32 random bytes at `/var/lib/fort/keys/toolsecrets.kek`, mode 0600, owner `fort` (created by `fort up`, doc 11; never overwritten). It also derives a separate key, `HMAC-SHA256(kek, "fort/toolsecret/request-fingerprint/v1")`, that fingerprints a `PutToolSecret` payload for its `request_id` record (`api_requests`, design/15); it never seals anything.
- Each value sealed with AES-256-GCM under the KEK, random 96-bit nonce, `aad = "fort/toolsecret/v1" 0x00 project_id 0x00 name 0x00 version_be32 0x00 kind`. Binding the AAD to project/name/version means a ciphertext moved to another row fails to open.
- Persistence only through a new `ToolSecretRepo` trait in `fort-store` (ARC-009). The store sees ciphertext only; all crypto stays in `fort-toolhost`. The repo has a fake in `fort-testkit` (engineering-standards §2).
- Crate: RustCrypto `aes-gcm` (Apache-2.0/MIT), pinned in `[workspace.dependencies]` (ARC-005); `zeroize` for plaintext buffers.
- Limits: value ≤ 64 KiB; ≤ 256 secrets per project.
- Why not reuse OpenShell's provider store by registering a fake "provider"? Its values are only released to sandbox egress, never to a non-sandbox container, and the gateway would then hold tool credentials attached to sandboxes, which is the exact exposure we are avoiding (TLH-003).

What it protects: a leaked `state.db` or backup of `state.db` alone. What it does not: anyone who can read both `state.db` and the KEK (root, the `fort` user) — see doc 12. Docker also stores container env in plaintext in its own state directory (`/var/lib/docker/containers/<id>/config.v2.json`, root-only); stated in doc 12 and the reason file delivery on tmpfs is the v0.x follow-up.

### 2.4 API and CLI additions

Adopted in R7 (design/06 owns the protos; `ListToolServers`/`GetToolServer` already exist):

| RPC | Permission | Notes |
|---|---|---|
| `ToolService.PutToolSecret` (client stream: header `{project, name, kind}` then value chunks ≤ 64 KiB total) | `tools:manage` | returns `SecretMeta`; value never echoed; a second header ⇒ `INVALID_ARGUMENT` (the scope is checked on the first message only, design/06 §2.6) |
| `ToolService.ListToolSecrets` | `tools:read` | metadata only |
| `ToolService.DeleteToolSecret` | `tools:manage` | fails `FAILED_PRECONDITION` if referenced by the active bundle |
| `ToolService.GetToolLogs` (server stream) | `tools:manage` | container stdout/stderr tail/follow; tool logs may contain sensitive data, hence not `tools:read` |
| `ToolService.RestartTool` | `tools:manage` | forced replace, same spec |

```text
fort tool secret set <project>/<name> [--kind opaque|registry] (--from-file F | --from-stdin | --from-env VAR)
fort tool secret list <project>
fort tool secret rm <project>/<name>
fort tool list [--project P]
fort tool get <project>/<server>
fort tool logs <project>/<server> [--follow] [--since 10m] [--failed-startup]
fort tool restart <project>/<server>
```

`--from-stdin` reads until EOF without echo; the CLI never accepts a secret as a positional argument (shell history).

### 2.5 Relay HTTP surface

Listener: `<docker0 IPv4>:7450`, plain HTTP/1.1 (h2 disabled). **[decision]** Plain HTTP rather than TLS: the only legitimate client is the OpenShell supervisor in the host network namespace; the connection from the host netns to a local address never leaves the kernel (it is routed via `lo`), the OpenShell MCP inspection path supports plain-HTTP forward-proxy MCP (`crates/openshell-supervisor-network/src/proxy.rs:5625-5628` one request per connection; MCP plain-HTTP test at `proxy.rs:9049`), and TLS would require the supervisor to trust our private CA for an upstream connection, which OpenShell exposes no knob for in v0.1.5. Plain-HTTP forward-proxy MCP to the relay is confirmed (M0 L-D10: all relay traffic in the spike, transparent proxy, no proxy env vars in the sandbox). Integrity and authenticity come from the attestation MAC, not transport.

| Method | Path | Behaviour |
|---|---|---|
| `POST` | `/tools/{server}/mcp` | JSON-RPC request/notification/batch → tool server; response JSON or SSE stream passthrough |
| `GET` | `/tools/{server}/mcp` | server→client SSE stream (Streamable HTTP) passthrough |
| `DELETE` | `/tools/{server}/mcp` | session termination passthrough. At v0.1.5 a DELETE never arrives: OpenShell L7 refuses it on `protocol: mcp` endpoints with 400 `invalid_mcp_request` before the gate (M0 L-D5); the route stays for defence in depth |
| any of the above | `/agents/{agent_id}/mcp` | reserved: after full attestation verification → `404 relay_route_reserved` |
| anything else | — | `404 relay_unknown_route` (path shape) or `405 relay_method_not_allowed` |

`{server}` matches `^[a-z0-9][a-z0-9-]{0,62}$`; `{agent_id}` matches `^[0-7][0-9A-HJKMNP-TV-Z]{25}$` (uppercase Crockford ULID, identical to the gate's reserved route in design/02 §4.3; R61). A non-empty query string → `404 relay_unknown_route`. There is **no unauthenticated route** on the relay (no `/healthz`): relay health is reported by `fortd`'s `SystemService.Health` and `fort doctor` (TLH-013).

Error body (every relay-generated error; never details):

```json
{"error":"<code>","relay":"fort"}
```

| HTTP | `error` | When |
|---|---|---|
| 400 | `relay_bad_request` | malformed headers, duplicate attestation headers |
| 200 / 202 | JSON-RPC error `-32050` with `data.reason_code` (not a relay error body) | §3.7 step 7a: the gate's denial of an `initialize`/`notifications/initialized`/`tools/list`-only request (ENF-024); and §3.7 step 9: the relay's own stop refusal of such a request |
| 401 | `relay_attest_missing` / `relay_attest_invalid` / `relay_attest_stale` / `relay_attest_replay` | §3.7 steps 4, 6, 7 |
| 403 | `relay_peer_rejected` | peer address is not a local address of the host (§3.7 step 1) |
| 403 | `relay_unknown_sandbox` / `relay_agent_stopped` / `relay_tool_not_granted` / `relay_session_mismatch` | §3.7 steps 8–12 (`relay_agent_stopped` never for a handshake-only POST, step 9) |
| 404 | `relay_unknown_route` / `relay_route_reserved` | |
| 405 | `relay_method_not_allowed` | |
| 413 | `relay_body_too_large` | |
| 502 | `relay_tool_unreachable` | connect refused/reset to the tool container |
| 503 | `relay_tool_not_ready` / `relay_busy` / `relay_ledger_backpressure` | |
| 504 | `relay_tool_timeout` | response headers not received in time |

The `relay_*` errors reach the agent only for requests the gate already allowed (the gate's own denials are the OpenShell 403 with `reason_code`, or for handshake-only requests the step 7a JSON-RPC error). An agent seeing a `relay_attest_*` error means something is wrong with the platform, not the agent.

---

## 3. Behaviour

### 3.1 The `fort-tools` network

Created by `fort up` (doc 11) and re-ensured by `fortd` at start (create if missing; if present, verify options; mismatch → `ToolHostError::Network`, tool servers not started, health degraded).

```text
docker network create fort-tools \
  --driver bridge \
  --subnet 172.30.0.0/24 \                                  # [toolhost].subnet
  --opt com.docker.network.bridge.name=arc-tools0 \
  --opt com.docker.network.bridge.enable_icc=false \         # tool containers cannot talk to each other
  --opt com.docker.network.bridge.enable_ip_masquerade=true \ # outbound to backends
  --ipv6=false \
  --label fort.io/managed-by=fortd
```

- ICC off: tool A cannot call tool B; host (fortd) → container still works.
- No other container is ever attached to `fort-tools`. `fortd` is a host process and reaches containers by IP through `arc-tools0`.
- Doc 11's nftables table adds: no new connections into the tool subnet except from uid `fort` (other local users and processes cannot call a tool server directly); tool containers cannot reach any host listener (`iifname "arc-tools0"` dropped on input, after `ct state established,related accept` so replies to fortd's own connections pass — M0 L-J2); tool containers cannot reach `169.254.0.0/16` (cloud metadata). Coexistence with Docker's iptables-nft rules confirmed in M0 (L-J1, L-J2; arm64, x86_64 and GCP metadata confirmation in phase 2).

### 3.2 Container specification (bollard `create_container`)

```text
name:   arc-tool-<project_name>-<server_name>-<rev>-<tool_server_id>   # rev = monotonically increasing u32 per tool server; id = the full lowercase ULID, so names that join alike (`a-b`+`c`, `a`+`b-c`) never collide
image:  <image id resolved from repo@sha256:digest>          # created from the verified image id, not a tag
user:   run_as or image USER; must be non-root unless allow_root (TLH-011)
env:    spec.env ∪ credentials (revealed) ∪ { FORT_TOOL_SERVER=<name>, FORT_PROJECT=<project_name>,
                                              FORT_RELAY_TOKEN=<32 random bytes, base64url> }
labels: fort.io/managed-by=fortd
        fort.io/tool-server=<ToolServerId>
        fort.io/project=<ProjectId>
        fort.io/rev=<rev>
        fort.io/spec-hash=<hex>
exposed_ports: none declared by us (image EXPOSE is irrelevant — nothing is published)
host_config:
  network_mode: fort-tools
  port_bindings: {}            publish_all_ports: false        (TLH-002)
  binds: []  mounts: []        volumes_from: []                (no host paths, no docker.sock)
  privileged: false
  cap_drop: [ALL]              cap_add: []
  security_opt: [no-new-privileges:true]                      (+ Docker's default seccomp and AppArmor profiles)
  readonly_rootfs: true
  tmpfs: { /tmp: "rw,noexec,nosuid,nodev,size=64m" }
  nano_cpus: cpus × 1e9        memory: memory_mb MiB           memory_swap: = memory (no swap)
  pids_limit: pids
  restart_policy: { name: "no" }                               (fortd supervises; §3.4)
  log_config: { type: json-file, config: { max-size: "10m", max-file: "3" } }
  ipc_mode: private            pid_mode: ""                    userns_mode: ""
  extra_hosts: none
  dns: Docker embedded DNS (default for user-defined networks)
```

`FORT_RELAY_TOKEN` is a per-container random token; the relay sends it as `x-fort-relay-token` on every forwarded request. Tool servers built for Fort (the SRE ops server, doc 14) reject requests without it; third-party images may ignore it. It defends against a local process that slips past the firewall rule (§3.1); it is not the primary control. Stored sealed under the KEK in `tool_servers.relay_token_ct` so it survives `fortd` restarts while the container keeps running.

### 3.3 Image pull and digest pinning

```text
ensure_image(spec):
  if docker.inspect_image(spec.image.repo@digest) ok and RepoDigests ∋ repo@digest: return image.id
  creds = spec.registry_auth.map(|s| secrets.reveal(project, s)) -> DockerCredentials{username, password, serveraddress}
  docker.create_image(from_image = "repo@sha256:<digest>", credentials = creds)   # timeout pull_timeout_secs
  img = docker.inspect_image(...)
  require img.RepoDigests ∋ "repo@sha256:<digest>"     else DigestMismatch (remove pulled image; TLH-004)
  return img.id
```

- Registry credentials go to the Docker API per request; they are never written to `~/.docker/config.json` or any file.
- Tags are rejected by the compiler (doc 01); toolhost re-checks and refuses `repo:tag`.
- Pulled images are never pruned by toolhost while referenced; doc 11's disk runbook prunes unreferenced ones.

### 3.4 Lifecycle state machine

```text
                ensure(spec) new/changed
     ┌──────────────────────────────────────────────┐
     ▼                                              │
  Pulling ──pull ok──▶ Starting ──health ok──▶ Healthy ◀───health ok──┐
     │                    │                     │  │                  │
  pull fail            exit / health         die  health fail ×3   Unhealthy ──5 min unhealthy──▶ restart
     ▼                 timeout (120 s)          │                      │
   Failed ◀──────────────┘                      ▼                      │
     ▲                                   restart w/ backoff ───────────┘
     │                                          │
     └──── 5 restarts in 10 min ──────▶ CrashLoop (retry every 5 min, stays visible)
  remove(id) from any state ──▶ Stopping ──▶ Stopped (container removed)
  rolling replace where new rev fails ──▶ old rev stays Healthy, server state UpdateFailed (reported, old keeps serving)
```

Transitions and their effects:

| From → To | Trigger | Effect |
|---|---|---|
| — → Pulling | `ensure` with unknown id (a changed `spec_hash` while a rev serves keeps reporting that rev's state until the switch: rolling replace, below) | none (the outcome is recorded: `tool_server_deployed` or `tool_server_failed`) |
| Pulling → Starting | image verified | create + start container rev N |
| Pulling → Failed | `PullFailed`, `DigestMismatch`, `RegistryAuth`, `RootImage`, `SecretMissing` | ledger `tool_server_failed {kind}`; reconciler retries on next pass (30 s) |
| Starting → Healthy | first health success within `start_timeout_secs` (120) | relay endpoint switched to rev N; ledger `tool_server_deployed {rev, name, image_digest, container_id, spec_hash, bundle_hash}` |
| Starting → Failed | timeout or exit | container removed; previous rev (if any) keeps serving |
| Healthy → Unhealthy | `health_failures` (3) consecutive failures | relay returns 503 `relay_tool_not_ready`; ledger `tool_server_unhealthy` |
| Unhealthy → Healthy | one success | relay resumes |
| Unhealthy → restart | unhealthy for 300 s | stop+start same container |
| Healthy/Unhealthy → restart | Docker `die` event | backoff 1 s, 2 s, 4 s … max 60 s; ledger `tool_server_restarted {rev, container_id, exit_code, restarts, cause: crash}` |
| restart → CrashLoop | 5 restarts within 600 s | relay 503; retry every 300 s; `fort doctor` fails |
| any → Stopping → Stopped | `remove` (server dropped from bundle) | `docker stop -t 10`, remove; ledger `tool_server_stopped {container_id, cause: removed_from_bundle}` |

Rolling replace (spec change, secret version change, `ToolService.RestartTool`):

1. Create and start rev N+1 alongside rev N.
2. Wait for health (≤ 120 s). On failure: remove N+1, keep N, state `UpdateFailed`, ledger, reconciler retries with backoff (30 s → 10 min).
3. Atomically switch the endpoint (one swap of the endpoint table's `Arc`).
4. Drain rev N: wait until its in-flight relay requests reach 0 or 30 s, then stop (10 s grace) and remove.
5. Open MCP sessions on rev N are lost; clients receive 404 for an unknown `Mcp-Session-Id` from rev N+1 and re-initialize (MCP Streamable HTTP rule). The relay drops session bindings for the old rev.

Concurrency: one tokio task per tool server owns its state machine (actor); `ensure`/`remove` send messages to it. Docker events (`die`, `oom`, `health_status`) are consumed from one `docker.events()` stream filtered by label `fort.io/managed-by=fortd` and routed to actors. If the events stream breaks, it is re-opened with backoff and every actor does a full `inspect` reconcile.

Still wanted (SPA-462): a spec is acted on only while its row asks for it, meaning the row is `Present` and its `spec_json` decodes to exactly that spec. The host re-reads the row at each point where a later apply could have overtaken the call: when an `ensure`, restart or retry starts; after the pull and the credential reads, immediately before `create_container`; after the create returns, before the container is started; and, at adoption, after the waiting containers are inspected and before one is relinked. A spec no longer wanted is answered `NotWanted`. A container created across the change is removed, never started or served, and so is one whose row could not be re-read (`Store`). `NotWanted` is no failure: there is no `tool_server_failed`, no `last_error` and no backoff, and the reconciler treats the step as done, because the apply that changed or removed the row has queued its own `EnsureToolServer` or `RemoveToolServer`.

### 3.5 Credential injection (TLH-003)

At container create time only:

```text
for c in spec.credentials:
    (value, version) = secrets.reveal(spec.project, c.secret)?        # SecretMissing => Failed
    require utf8(value) and !value.contains('\0')                    # env vars cannot carry NUL
    env.push(c.env = value)                                           # plaintext only in the create request body
spec_hash includes (c.secret, version) for every credential           # secret change => rolling replace
```

- Values exist in fortd memory only while building the create request (zeroized after).
- Never logged, never in ledger (ledger records `{secret name, version}` only), never returned by the API (API-002).
- Never part of any agent's runtime policy, provider registration or sandbox environment: the only code path that calls `reveal` is the container builder in this crate; `cargo xtask check-deps` forbids any other crate from depending on `ToolSecrets::reveal` (a `pub(crate)`-gated trait method exposed only through a sealed builder) **[decision]**.
- Registry secrets are revealed only for the pull call.
- The builder's `redact` module is the one other read, for `ToolService.GetToolLogs`. There the serving container's credentials are revealed, together with its relay token, to cut them out of its log lines. They are read only when they match the fingerprints (HMAC-SHA256 under a per-process key) the builder recorded at create time; otherwise no line is read (owner decision on #137).

### 3.6 Startup, adoption, shutdown

On `fortd` start (after stores are open, before READY; doc 11 ordering):

1. Load KEK (missing or wrong mode → tool servers not started, health degraded, `fort doctor` fails; the gate and ledger still start — governed calls to tools get 503 from the relay).
2. Ensure the network (§3.1).
3. `adopt(desired)` with `desired` = `ToolServerRepo::desired_all()` (which excludes project `fort-probe`): list containers with `fort.io/managed-by=fortd`. A container labelled `fort.io/probe` is skipped here (never re-linked, replaced or treated as an orphan); the probe start-up cleanup removes it at start-up (design/06 §3.5.1, R79; if that fails, a background retry does, R97).
   - Label `tool-server` ∈ desired and `spec-hash` equal → re-link (endpoint from `inspect`), start health checks. No restart.
   - In desired but hash differs → replace: the old container is removed and the new one created (owner decision on PR #111; its port and health check cannot be recovered after a restart).
   - Not in desired (orphan) → stop and remove; ledger `tool_server_stopped {cause: orphan}`.
   - Unlabelled containers are never touched (mirrors RTM-003).
4. Desired tool servers with no container → create.

The relay listener binds after the endpoint table is loaded (it may be empty). Shutdown: the relay stops accepting, in-flight requests get up to 5 s (the same drain window as the gate, architecture §F7), then tool containers are **left running** (they hold no state Fort needs and restarting them costs MCP sessions); they are unreachable while fortd is down because the relay is down.

### 3.7 Relay request algorithm (normative)

The attestation format and its verification are owned by design/02 §7 (authoritative, R3): one header `x-fort-attest: v1.<claims_b64>.<mac_b64>`, written by the gate with `OVERWRITE`, whose JCS claims carry `kid`, `ts`, `did` (decision id), `sid` (sandbox id), `aid` (agent id), `gen`, `m`, `p`, `q`, `bh` (body SHA-256) and `vd`, plus `rc` and `ids` in a deny stamp (where `aid`/`gen` may be absent; design/02 §7.1, ENF-024). The relay verifies it with the shared pure module `fort-core::attest` (the same code the gate signs with; no I/O, `hmac` + `sha2` only). There is no separate sandbox header: the sandbox, agent and generation come from the MAC-protected claims.

```text
handle(req, peer):
 1. peer.ip ∈ local addresses of the host                    else 403 relay_peer_rejected
    (any address assigned to a host interface, re-read with the docker0 check (§4). The host-netns
    supervisor's connection arrives on lo, but Docker's `POSTROUTING -s 172.17.0.0/16 ! -o docker0
    -j MASQUERADE` rewrites its source to the host's primary address, not docker0 — M0 L-D2, L-J4,
    spike/evidence/L-D2/; arm64, x86_64 confirmed in phase 2)
 2. method ∈ {GET, POST, DELETE}                             else 405
 3. query empty; path matches /tools/{server}/mcp or /agents/{id}/mcp   else 404 relay_unknown_route
 4. exactly one x-fort-attest header                         else 401 relay_attest_missing (0) / 400 relay_bad_request (>1)
 5. body: Content-Length > limit -> 413 immediately; otherwise read fully into memory,
    abort at limit+1 bytes -> 413; body read timeout 10 s -> 408 dropped (no response body)
    limit = [relay].max_body_bytes (1 MiB, R14's ceiling) while reading; after steps 6–7 and before 7a or any
    forwarding, the addressed tool server's mcp.max_body_bytes in the sandbox's project applies (probe slot for a
    probe agent, else the active bundle) -> 413; an unknown sandbox or {server}, or /agents/{id}/mcp, keeps the
    ceiling (M12c plan decision 5, owner decision on #130)
 6. verified = attest::verify(header, keys, now, req.method, req.path, req.query, sha256(body))   (design/02 §7.2 steps 1–7)
    with a window that accepts any ts: step 6 authenticates and binds; freshness is judged in step 7
      Malformed / NonCanonical / UnknownKey / BadMac / Mismatch / VerdictNotAllow    -> 401 relay_attest_invalid
      (a well-formed deny stamp is not an error: verify returns Verified::HandshakeDenial, step 7a answers it)
 7. under ONE lock (the replay cache's), in this order (TLH-006):
    a. now = the wall clock, eff_now = max(now, high_water) (the highest wall time ever read; only moves forward)
    b. fresh: eff_now − attest.max_skew_past ≤ ts, and ts ≤ now + attest.max_skew_future (the real clock)
                                                                                     else 401 relay_attest_stale
    c. start guard: ts > G, where G = max(R, floor(max(now, persisted wall mark)) + attest.max_skew_future)
       was fixed at start (R = the durable horizon, see below)                       else 401 relay_attest_stale
    d. sweep: an id is dropped only when ts + attest.max_skew_past + 5 s has passed (eff_now) AND
       attest.max_skew_past + attest.max_skew_future + 5 s of monotonic time have passed since it was inserted
    e. did already present                                                           -> 401 relay_attest_replay (TLH-006)
       cache full (attest.replay_cache_capacity)                                     -> 503 relay_busy (fail closed)
    f. if ts > R: write R = ts + 2 s (and the wall mark) to attest.high_water_file and fsync BEFORE accepting;
       also rewrite the wall mark when it advanced by at least 1 s; a failed write      -> 503 relay_busy
    g. insert did
 7a. Verified::HandshakeDenial(stamp) (ENF-005, ENF-024; verify already rejected any other vd): never forward.
    Answer from the stamp, without parsing the body: stamp.ids null -> 202 Accepted, no body; a single id ->
    200 application/json with one JSON-RPC error; an array -> 200 with an array of errors in that order.
    error = {code: -32050, message: "Fort Warden: <text for the rc class> (<rc>)", data: {reason_code: stamp.rc}}
    (design/02 §8.4 item 6). No tool_call_result; metric fort_relay_handshake_denied_total{rc}.
 8. Verified::Allow(claims): (agent, generation, project) = sandbox_index.get(claims.sid)   (active sandboxes only,
    from SandboxMapRepo, updated by the reconciler on create/end); require agent == claims.aid and generation == claims.generation
                                                                                     else 403 relay_unknown_sandbox
 9. stop_set.is_stopped(agent) or stop_set.global()                                  -> 403 relay_agent_stopped
    except a POST to /tools/{server}/mcp whose body is handshake-only (at least one JSON-RPC item, every one
    initialize, notifications/initialized or tools/list): answered as in step 7a with rc arc_stop_agent or
    arc_stop_all (the stop in effect when answering; arc_stop_agent if released since), never forwarded.
    The same holds for step 15's re-check and a stop's cut of the call (§3.8), the cut of every call when the
    relay may have missed a stop included (answered arc_stop_agent when no stop is in effect). The body is classified only
    here, after the gate attested it (ENF-024, the owner's decision on #446 (`Decision: 1 yes`, https://github.com/getfort/fort/pull/446#issuecomment-7236028528)).
10. route:
      /agents/{id}/mcp -> 404 relay_route_reserved (v0)
      /tools/{server}/mcp -> grants(agent, generation).contains(server) and server ∈ project's tool servers
                                                                                     else 403 relay_tool_not_granted
11. endpoint = toolhost.endpoint(project, server): Healthy(addr) else 503 relay_tool_not_ready
12. session binding (POST/GET/DELETE with Mcp-Session-Id): binding(server, rev, session_id) ∈ {none, agent}
                                                                                     else 403 relay_session_mismatch
13. permits: per-agent semaphore (16) and global semaphore (256), try_acquire        else 503 relay_busy
14. ledger: reserve a slot for the result record (non-blocking)                      else 503 relay_ledger_backpressure (TLH-015)
15. forward (§3.8); stream response back
16. on response headers: if a new Mcp-Session-Id is returned, bind (server, rev, session_id) -> agent
17. on completion (end of body, client disconnect or timeout): append agent:<id> tool_call_result
      { decision_id: claims.did, server, method, status, duration_ms, req_bytes, resp_bytes, rev }
```

Rejections at steps 1, 4, 6 and 7 are security-relevant (they mean something reached the relay without a valid gate decision). Each produces a `system` ledger entry `relay_rejected {reason, sandbox_id (if the claims parsed), count}` rate-limited to one entry per reason per second with an accumulated count (TLH-012), plus metric `fort_relay_rejected_total{reason}`.

Ordering rules:

- Nothing is forwarded before step 6 succeeds (TLH-009): the body is fully buffered and verified first. Requests are therefore not streamed upstream; MCP client→server messages are small (bounded by `max_body_bytes`).
- Step 7 happens after step 6 so an attacker cannot poison the replay cache with forged decision ids. Signature verification stays outside the lock; everything that reads or changes the cache and the clock marks is inside it, so nothing can evict an id between another request's freshness check and its lookup.
- Step 7a comes before step 8 because a handshake denial may name a sandbox the relay does not know (no `aid`/`gen` claims, the L-C7 race) or a stopped agent; answering it with a JSON-RPC error instead of 403 is what keeps Claude Code from caching "needs OAuth" (design/02 §8.4 item 6). A failure at steps 8–14 for a `vd = "allow"` handshake request still answers 403/503 (the gate allowed it moments earlier; accepted residual).
- Steps 8–10 are defence in depth: the gate already checked agent, generation, stop state and policy. They make the relay safe even if a gate bug allowed a call to the wrong server.

**Clock steps and restarts (TLH-006).** A used decision id must not be accepted twice, whatever the clock does and whether or not fortd restarts. The relay keeps two marks in `attest.high_water_file` (`v1 <wall_ms> <horizon_s>\n`, mode 0600, written to a `.tmp` file, `fsync`ed, renamed over the file and the directory `fsync`ed; each number only ever rises, even for a late or cancelled writer): `wall_ms`, the highest wall time read, and `R`, a bound of every `ts` accepted. Freshness is judged against `max(wall, high_water)`, so a wall clock that steps back never makes an evicted stamp fresh again; an id is also held for a monotonic hold, so a forward step cannot evict it early; and after a restart nothing at or below `G` (step 7c) is accepted, whatever skew settings the new process has. The costs, all fail closed:

- after the wall clock steps back by more than `attest.max_skew_past`, fresh stamps are stale until the clock catches up with the mark (logged at `warn` once, with the seconds behind; `info` when caught up);
- stamps dated within `R` are refused for the first seconds after a start (about `attest.max_skew_future`); the agent retries with a fresh attestation;
- if the marks file cannot be read, or does not parse, or the first mark cannot be written, the relay does not serve: it never binds, reports `Unavailable`, writes one `relay_unavailable` entry and logs the file and the fix (delete the file only if no other fortd is running, then restart). A write that fails later refuses that request with `relay_busy` and is retried on the next;
- a wall clock that once jumped far forward leaves a far-future mark: the relay refuses stamps until then, or until an operator deletes the file;
- the file is runtime state (a clock mark, no user data): `fort backup` does not include it, and a restore that brings back an older file weakens the guard to that file's mark.

### 3.8 Forwarding: headers, streaming, timeouts

Upstream request: `METHOD http://<container_ip>:<port><spec.path>` over a fresh HTTP/1.1 connection from a per-tool-server hyper client pool (keep-alive allowed upstream; idle 30 s).

Request headers forwarded (allowlist; everything else dropped):

| Header | Rule |
|---|---|
| `content-type` | forwarded if present |
| `accept` | forwarded; if absent on POST, set `application/json, text/event-stream` |
| `mcp-session-id` | forwarded (after step 12) |
| `mcp-protocol-version` | forwarded |
| `last-event-id` | forwarded (SSE resumption) |
| `content-length` | recomputed from the buffered body |
| `host` | set to `<container_ip>:<port>` |
| `x-fort-agent` | **added**: agent id |
| `x-fort-project` | **added**: project name |
| `x-fort-request` | **added**: the attestation's decision id `did` (joins the tool server's own logs to the gate's `tool_call_decided` and the relay's `tool_call_result`) |
| `x-fort-relay-token` | **added**: per-container token (§3.2) |

Explicitly dropped even though OpenShell might pass them: `authorization`, `proxy-authorization`, `cookie`, every `x-fort-*` received from upstream of the relay (including `x-fort-attest`, which the tool never needs), `x-forwarded-*`, `forwarded`, `accept-encoding` (upstream responds identity; avoids compressed SSE that some clients mishandle), hop-by-hop headers (TLH-008). The agent therefore cannot pass credentials or identity claims to the tool server; the tool server authenticates to its backend with its own credentials only.

Response headers returned to the supervisor (allowlist): `content-type`, `mcp-session-id`, `cache-control`, `content-length` (when not streaming), `x-accel-buffering: no` (added for SSE). Everything else dropped, in particular `set-cookie`, `www-authenticate`, `server`.

Streaming:

- `content-type: text/event-stream` → the response body is streamed through chunk by chunk (`hyper::body::Body` passthrough, no buffering, no re-framing). Idle timeout: `sse_idle_timeout_secs` (300) with no bytes from upstream → close both sides. Total cap `max_request_secs` (600) for POST-initiated streams; GET streams are capped at `max_sse_stream_secs` (3600), after which the client reconnects with `Last-Event-ID`.
- JSON responses: streamed through with a byte cap `max_response_bytes` (16 MiB); beyond it the connection is reset (the agent sees a truncated response, the ledger records `status = 599`, metric increments).
- Upstream connect timeout 2 s → 502 `relay_tool_unreachable`. Time to response headers: `response_headers_secs` of the tool server (default 120, max 600) → 504 `relay_tool_timeout`.
- A stop of the agent (§3.7 step 9's switch, by `StopSwitch::subscribe()`) cuts what that agent already has open, at once: a call still waiting for response headers answers `403 relay_agent_stopped` (a handshake-only POST: the `-32050` stop error, §3.7 step 9), and a stream already open is reset, never closed as if complete. Either way the result record has `status = 599`, since the tool server may have acted. The relay keeps one cancellation token per agent and cuts the covered agents that are still stopped when it applies the announcement (the switch announces a stop after putting it in effect, so one released in between cuts nothing); a stop it might have missed (a lagged or closed change queue) cuts every call, and a relay that can no longer be told of stops admits no call (`503 relay_busy`).
- OpenShell's own proxy imposes no cut-off ≤ 600 s on the supervisor→relay leg: a 150 s non-streaming `tools/call` returned 200 and a 600 s SSE response streamed all events (M0 L-D9). The timeouts above are ours to set; SSE progress is not required for tools that answer within `response_headers_secs`.

`Mcp-Session-Id` handling: the value is opaque and passed through unchanged. Bindings `(server, rev, session_id) → agent_id` are held in memory (≤ 10,000 entries, idle TTL 24 h, LRU). After a `fortd` restart the table is empty and the first agent to present a session id binds it **[decision]** (accepting a theoretical race over persisting session ids, which are tool-server secrets). A `DELETE` removes the binding after the upstream returns 2xx/404; at v0.1.5 DELETE never reaches the relay (L-D5), so bindings end by idle TTL, LRU or rolling replace. Cross-agent use of a session id → 403 (TLH-010); an agent could only learn another agent's session id via a tool server that leaks it. A response that returns more than one `Mcp-Session-Id`, or one bound to another agent, is dropped unread and answered `502 relay_tool_unreachable`, and the first binding stands (TLH-010).

### 3.9 Compiling the relay into each agent's OpenShell policy

The adapter's compile step (design/06 §3.12.3 is the normative mapping, R34) receives `HostEnv { docker0_ip, relay_port: 7450, tools_subnet }` from toolhost. For every tool server the agent is granted, it emits one endpoint under the reserved network-policy key `arc_tools`. Shape (POL-005, POL-006, POL-019 apply):

```yaml
version: 1
network_policies:
  arc_tools:                                   # reserved key; bundle-authored keys cannot start with arc_
    name: fort-tools
    endpoints:
      - host: host.openshell.internal          # aliased to <docker0 IP> in the supervisor (host_gateway_ip; doc 11)
        port: 7450
        path: /tools/ops/mcp                   # one endpoint per granted tool server; most specific path wins
        allowed_ips: ["172.17.0.1/32"]         # = docker0 IP /32; defence in depth (reachable without it, M0 L-D1)
        protocol: mcp
        enforcement: enforce                   # OpenShell default is audit — never emitted (POL-019)
        json_rpc_max_body_bytes: 1048576       # = tool server mcp.max_body_bytes; endpoint field, not under mcp (M0 L-D4)
        mcp:
          versions: ["2025-03-26", "2025-06-18", "2025-11-25"]
          strict_tool_names: true
          allow_all_known_mcp_methods: false   # POL-019
        rules:                                 # coarse prefilter: methods + declared tool names (doc 01/02)
          - allow: { method: initialize }
          - allow: { method: notifications/initialized }
          - allow: { method: notifications/cancelled }   # ENF-006 default (R16)
          - allow: { method: tools/list }
          - allow: { method: ping }
          - allow: { method: tools/call, tool: { any: [get_logs, query_metrics, list_deployments,
                                                       describe_deployment, restart_deployment, rollback_deployment] } }
        deny_rules:                            # exact declared names hit by a predicate-free deny rule (POL-019; never globs)
          - method: tools/call
            tool: { any: [delete_pod] }        # example; empty for the SRE example (no delete tools)
    binaries:                                  # = the agent's declared binaries (POL-003)
      - path: /usr/local/bin/python3.12
network_middlewares:
  fort:
    middleware: fort-mcp                       # registration name in gateway.toml (doc 11)
    order: 0
    on_error: fail_closed
    config: { agent_id: "<ulid>", generation: 3, bundle_hash: "<64 lowercase hex>", kind: "mcp" }   # design/02 §2.3 wire form (R34)
    endpoints:
      include: ["host.openshell.internal"]     # selection is by host only (extension-points §2)
```

Facts this rests on (v0.1.5):

- On Linux the Docker driver writes `host.openshell.internal` and `host.docker.internal` into the supervisor's hosts file from `host_gateway_ip` when set (`crates/openshell-driver-docker/src/lib.rs:5078-5088`); without it, host mode derives the address from the gateway endpoint, i.e. loopback (`lib.rs:960-975`, `lib.rs:5126-5136`), which the proxy always blocks (`crates/openshell-core/src/net.rs:62-77`).
- A non-loopback `host_gateway_ip` is accepted in host mode (`lib.rs:6780-6797`).
- The proxy's trusted-gateway exemption applies only to link-local addresses; for the docker0 address (RFC 1918) it is disabled (`crates/openshell-supervisor-network/src/proxy.rs:4153-4166`, `proxy/destination.rs:93-127`; the supervisor logs "host.openshell.internal maps to a non-link-local IP; trusted-gateway SSRF exemption disabled", expected). M0 L-D1 (`spike/evidence/L-D1/`): `host_gateway_ip = <docker0>` rebinds `host.openshell.internal` and the relay is reachable with `allowed_ips: [<docker0>/32]` — **and also without it**, because an exact hostname may reach the private IPs it resolves to (`schema.mdx:136`). The compiler still emits `allowed_ips` (defence in depth); reachability does not depend on it, and omitting it does not deny (arm64; x86_64 confirmed in phase 2).
- Port 7450 is not on the blocked control-plane list (`proxy.rs:4636-4642`: 2379, 2380, 6443, 10250, 10255).
- Endpoints on the same host and port must agree on `tls` and `allowed_ips`, and inspected ones on `protocol`, `enforcement` and credential settings (`docs/how-it-works/policies/schema.mdx:220-225`) — all relay endpoints are generated identically except `path`, `mcp`, rules.
- Path selection among endpoints on the same host:port is "most specific match wins" (`schema.mdx` destination fields table), and it applies to `protocol: mcp` endpoints: with `/tools/a/mcp` (tool x) and `/tools/b/mcp` (tool y) on one host:port, x on b and y on a are denied by L7 (403 `policy_denied`) before the middleware (M0 L-D3). The single-endpoint fallback is not needed.
- `json_rpc_max_body_bytes` is honoured for `protocol: mcp` before the middleware (default 65,536 B), but an over-limit body gets **no 403/413**: the proxy closes the connection without a response (OCSF `NET:OPEN DENIED … body exceeds … inspection limit`; M0 L-D4). The relay's own 413 (§3.7 step 5) stays.
- `GET` with `Accept: text/event-stream` is admitted, evaluated by the middleware (empty body) and streamed unbuffered; **`DELETE` is refused by OpenShell L7** with 400 `invalid_mcp_request` and never reaches the gate or the relay (M0 L-D5). Tool servers therefore run stateless JSON-response mode (the SRE ops server does, doc 14); clients that send DELETE on shutdown (TS SDK) just see the 400.
- OpenShell normalises the request path before L7 and the middleware (`%6D` → `m`, `..`, `./`, `//` resolved) and forwards the normalised path; the query is passed raw; chunked bodies are forwarded de-chunked with `Content-Length`. The relay receives exactly the evaluated body bytes and `target.path`(+query) the gate attested (M0 L-C6, 1,000 calls).

The agent addresses the tool as `http://host.openshell.internal:7450/tools/ops/mcp`. The compiled policy contains no other route to the relay port and no route to `tools_subnet` (§3.10).

### 3.10 Backend-host set for POL-007

Toolhost provides the compiler with the **forbidden set** per bundle. The type is plain data in `fort-core::toolhost` (R78), because `fort-warden-policy` (`ServerCompileEnv.forbidden`), `fort-openshell` (`compile_providers`, through `DeployContext.forbidden`) and `fort-api` (the probe's `api_addrs`) name it and none of them may depend on `fort-toolhost`; toolhost only fills it.

```rust
// fort-core::toolhost
pub struct ForbiddenDestinations {
    pub tool_backends: Vec<(ToolServerName, BackendHost)>,   // declared backends of every governed tool server, all projects
    pub implicit: Vec<BackendHost>,                         // always forbidden:
        // Cidr{ tools_subnet (172.30.0.0/24), all ports }     — tool containers directly
        // Cidr{ docker0_ip/32, all ports except 7450 via the generated arc_tools endpoint }
        // Cidr{ addr/32 (or /128), all ports } for EVERY local address on which fortd's API (`api.listen`, R24)
        //   (an IPv6 address inside an IPv4-embedding range, e.g. 6to4 2002::/16, which `IpNet::new` refuses as a
        //   /128, contributes its embedded IPv4 address as a /32; matching compares every IPv6 spelling of an
        //   IPv4 address, and every IPv6 net that overlaps an IPv4-embedding range, with the IPv4 entries)
        //   or any other fortd/gateway TCP listener accepts connections, when it is not loopback (loopback is
        //   always blocked by OpenShell); R61, R75. A specific bind address contributes itself; an unspecified one
        //   (0.0.0.0 / ::, possible only by operator override, ARC-007) contributes every non-loopback address of
        //   every host interface, enumerated when the forbidden set is built (each apply and each probe run).
        //   The same list is the probe's `api_addrs` (design/16 §3.2 step 1).
}
pub enum HostOrNet { Host(HostPattern), Ip(IpAddr), Net(IpNet) }   // one endpoint host, IP literal or allowed_ips entry; a host that fails
                                                                // HostPattern validation is rejected by the caller (fail closed)
impl ForbiddenDestinations {
    pub fn tool_backends_match(&self, host_or_ip: &HostOrNet) -> Option<&ToolServerName>;   // governed backends only
    /// tool_backends ∪ implicit ∪ the E0607 set (RESERVED_EGRESS below) — PRV-010's whole set, so the adapter's
    /// last-line check is exactly the contract's (R88).
    pub fn matches_any(&self, host_or_ip: &HostOrNet) -> bool;
}
/// The E0607 set (design/01 §2.4 endpoint rejections), declared once here and used by both the compiler's E0607 check
/// and `matches_any`: hosts `localhost`, `*.localhost`, `host.openshell.internal`, `*.openshell.internal`,
/// `metadata.google.internal`, `169.254.169.254`; nets 127.0.0.0/8, ::1/128, 169.254.0.0/16, fe80::/10, 0.0.0.0/8,
/// and any unspecified address, and any host name whose last label starts with a digit (`0x7f000001`, which resolvers read as an
/// IPv4 address; no top-level domain starts with a digit). `ReservedEgress::matches(&HostOrNet)` is the one check.
pub struct ReservedEgress { pub hosts: &'static [&'static str] /* exact or "*.suffix" */, pub nets: &'static [&'static str] /* CIDR */ }
pub const RESERVED_EGRESS: ReservedEgress;
```

**The one builder (R88).** Every `ForbiddenDestinations` value is produced by `fort-toolhost::forbidden` (skeleton M01l, body M12b); no other crate assembles one.

```rust
// fort-toolhost::forbidden
/// Host interface enumeration; fortd injects `SystemInterfaces`, tests use a fake.
pub trait HostInterfaces: Send + Sync { fn non_loopback_addrs(&self) -> Vec<IpAddr>; }
/// The real implementation (M12b, R99): `nix::ifaddrs::getifaddrs` (crate `nix`, feature `net`, pinned in
/// `[workspace.dependencies]`, ARC-005; no `unsafe`, engineering-standards §5 — R104), interfaces whose
/// `InterfaceFlags` contain `IFF_UP`, non-loopback addresses only, deduplicated and sorted. Lives here, not in `bins/` (ARC-004); `wiring::toolhost` only constructs it (`SystemInterfaces::new()`).
pub struct SystemInterfaces;
impl SystemInterfaces { pub fn new() -> Self; }
impl HostInterfaces for SystemInterfaces { fn non_loopback_addrs(&self) -> Vec<IpAddr>; }
pub struct ForbiddenBuild {
    pub set: Arc<ForbiddenDestinations>,
    pub listener_addrs: Vec<IpAddr>,     // the listener part of `set.implicit` (R75) — the probe's `api_addrs`
}
/// Pure. `implicit` = tools subnet + docker0 IP (from `cfg`) + every non-loopback listener address of fortd and the
/// gateway (`api.listen`, the OPS-016 internal listeners; an unspecified bind expands to `ifaces.non_loopback_addrs()`).
/// `tool_backends` = the governed tool servers' backends of `active`; `None` gives an empty list.
pub fn build_forbidden(cfg: &DaemonConfig, active: Option<&PolicyIr>, ifaces: &dyn HostInterfaces) -> ForbiddenBuild;

pub struct ForbiddenCache { /* cfg, ifaces, writer: Mutex<()>, ArcSwap<ForbiddenBuild> */ }
impl ForbiddenCache {
    pub fn new(cfg: Arc<DaemonConfig>, ifaces: Arc<dyn HostInterfaces>) -> Self;
    /// What the adapter and the API read now (`DeployInputs::forbidden` returns `current().set`).
    pub fn current(&self) -> ForbiddenBuild;
    /// The compile input of an apply: `build_forbidden(cfg, None, ifaces).set` — only `implicit` matters there, because
    /// the compiler takes the governed backends from the bundle it compiles (POL-007, E0606, PRV-010).
    pub fn for_compile(&self) -> ForbiddenDestinations;
    /// Re-enumerate interfaces, rebuild from `active`, store and return. Only start-up and `ApplyBundle` call it, so
    /// only they change `tool_backends` (start-up runs before the API serves; applies hold the apply mutex).
    pub fn rebuild(&self, active: Option<&PolicyIr>) -> ForbiddenBuild;
    /// Re-enumerate interfaces only: keep the stored `tool_backends`, recompute `implicit`/`listener_addrs`, store and
    /// return. The probe's entry point (R96); it never takes an IR, so it cannot store an older bundle's backends.
    pub fn refresh_interfaces(&self) -> ForbiddenBuild;
}
```

`rebuild` is called (1) by `wiring::toolhost` (M12b) at start-up with the active bundle's IR, before the reconciler is spawned; (2) by `ApplyBundle` (M08h) right after `commit_apply` with the new IR, before `GateRegistry::load_bundle` and the reconciler trigger, so the adapter deploys against the set of the bundle it deploys; and `refresh_interfaces` (3) by `ProbeRunner` step 1 (M16b), whose `api_addrs` are the returned `listener_addrs`. Both writers hold the cache's `writer` mutex from reading the stored build to storing the new one, so a probe that overlaps an apply either runs before it (and the apply's store wins) or after it (and keeps the apply's `tool_backends`) — `current()` never goes back to an older bundle's governed backends (R96). Registration checks (`RegisterProvider`/`UpdateProvider`, M10c) read `current()`. Tests (M12b): `forbidden_includes_every_listener` (every ARC-007 listener address that is not loopback, the tools subnet, docker0; with `api.listen = 0.0.0.0:7443` every fake interface address), `forbidden_rebuilt_on_apply` (an apply that adds a governed backend changes `current().set.tool_backends` before the reconciler runs), `forbidden_matches_e0607` (`matches_any` is true for every `RESERVED_EGRESS` entry), `forbidden_probe_does_not_regress_apply` (a `refresh_interfaces` interleaved with a `rebuild(new IR)` at every yield point leaves `current().set.tool_backends` equal to the new IR's; R96), `system_interfaces_non_loopback` (`SystemInterfaces` returns no loopback or down-interface address; R99).

The compiler (doc 01) rejects a bundle when any agent endpoint (other than the generated `arc_tools` endpoints):

- has `host` equal to, or a wildcard pattern that can match, a backend `host`;
- has `allowed_ips` overlapping a backend `cidr`, a backend host given as an IP, the tools subnet, the docker0 IP, or any listener address above;
- is an IP-literal host inside any of those;
- or the agent attaches a provider credential whose profile endpoints (host, IP literal or `allowed_ips`) match any of the above — PRV-010; the same check runs at `RegisterProvider`/`UpdateProvider` and in the adapter's `compile_providers` (`matches_any`), design/08 §3.5.

Declaring `backends` is **required** (an empty list is explicit) so the compiler always has input. Limit (doc 12): a backend reachable under an undeclared DNS name, or via a third-party service that proxies to it, is not caught; operators should declare backends by IP/CIDR as well as name.

### 3.11 Health checks

- HTTP: `GET http://<ip>:<port><health.path>` with `x-fort-relay-token`, timeout 2 s, every 10 s; 2xx = success.
- TCP (no `health.path`): TCP connect within 2 s.
- Results drive §3.4; exported as `fort_tool_server_up{project,server}` (0/1) and `fort_tool_server_health_latency_seconds`.
- `fort doctor` reports every tool server's state and the time since the last successful check.

### 3.12 Logs

- Tool container stdout/stderr: Docker `json-file`, 10 MiB × 3 files per container. Read through `ToolService.GetToolLogs` (permission `tools:manage`). Not copied into the ledger or journald.
- `GetToolLogsRequest.failed_startup` (field 5), exposed as `--failed-startup`, selects the latest retained failed attempt even while the previous revision serves. Ordinary live queries keep their existing source and `since`/`follow` semantics. Selected responses confirm `failed_startup` (field 3) on every data chunk; the CLI checks each chunk before any output, including quiet/JSON/YAML paths. An old server cannot silently relabel live output.
- Startup diagnostics are captured before failed-container cleanup, never by retaining its secret-bearing environment. The host verifies exact container ID and managed-by/project/server/revision/spec-hash labels, rejects probes, and verifies builder credential fingerprints before reading. It redacts complete stdout/stderr streams before bounded tail selection. Changed or unknown creation credentials refuse capture/retrieval; there is no unredacted fallback.
- Capture uses two non-waiting slots and a two-second whole-operation deadline. Existing pinned Hyper HTTP/1 runs over bounded Unix I/O: 256 KiB combined wire, 1 KiB request, 8 KiB read chunks, 8 KiB response head/trailers and 32 headers. Only finite 200 non-TTY multiplexed output with bounded Content-Length or a single chunked transfer coding is accepted. The small Docker decoder admits at most 1,024 complete frames and 64 KiB per stream; daemon-error/stdin/unknown tags, partial frames, ambiguous framing and encoding are refused. HTTP body completion does not require socket EOF; the owned connection is dropped on every completion/cancellation. This is not a process-RSS or library-buffer-zeroization guarantee.
- The memory-only cache retains at most 100 records / 64 KiB per entry, 64 entries and a lease-inclusive 4 MiB output budget; oldest entries are evicted and a one-second task prunes the 30-minute TTL. Four read leases bound concurrent retrieval. Successful replacement, explicit tool-server removal and shutdown invalidate entries; failed-container cleanup preserves them. No diagnostic output goes to a database, ledger, tracing or disk.
- Selected `since`/`follow` requests receive fixed `FAILED_PRECONDITION` reasons (`failed_startup_since_unsupported` / `failed_startup_follow_unsupported`). Missing/expired/restarted or rejected captures use `failed_startup_unavailable`; reader saturation uses `failed_startup_busy`. Credential refusals keep their existing safe reasons. Complete empty captures have a confirmed metadata header, distinct from unavailable output.
- `DockerToolHost::{failed_startup_logs,view}` and the API's `ToolOps` adapter return opaque verified leases and an atomic transient `ToolView`. The initial-failure API string may say `startup_exited` only for actual exit evidence matching that failed attempt. Ready/reason for a healthy previous revision remains authoritative; eviction/restart exposes the existing typed persisted state. No persisted enum or ledger version changes.
- `Docker::startup_output` returns raw bounded `StartupOutput`, constructed through `try_from_parts(&[u8], &[u8])` after size checks and before copying (fixed `DockerError::Failed` on refusal). This public raw constructor neither proves redaction nor constructs a cache snapshot. Normal live `Docker::logs` remains separate.
- Toolhost's own logs (journald via `tracing`): lifecycle at `info`, health flaps at `warn`, Docker errors at `error`. Never env values, secret values, request bodies or tool arguments (SEC-002, ENF-013 analogue). Relay request logs at `debug` contain `{decision_id, agent, server, method, status, duration}` only.

---

## 4. Failure modes

Default: fail closed — a request is never forwarded unless every check in §3.7 passed.

| Failure | Behaviour |
|---|---|
| Docker daemon down / socket unreachable | Running containers keep serving (relay forwards to known endpoints; health checks still run over the network). New ensures fail `DockerUnavailable`; reconciler retries every 30 s; health degraded. |
| Docker call hangs | every bollard call has `docker_timeout_secs` (30; pulls `pull_timeout_secs` 600) → `DockerTimeout`, retry with backoff |
| Image pull fails / registry auth wrong | state `Failed`, ledger, previous rev keeps serving if it exists |
| Digest mismatch after pull | image removed, `Failed {DigestMismatch}`, never started (TLH-004) |
| Image runs as root without `allow_root` | `Failed {RootImage}` |
| Secret missing / KEK unreadable / decrypt fails | container not created or replaced; previous rev keeps serving; `doctor` fails |
| Container OOM / exit | backoff restart; CrashLoop after 5 in 10 min |
| Tool server hangs | 504 after `response_headers_secs`; health fails → 503 |
| Relay cannot bind `<docker0>:7450` (docker0 absent, port taken) | retry every 5 s; `SystemService.Health` reports `relay: unavailable`; governed calls fail (the supervisor sees connection refused → OpenShell error to agent); ledger `system` `relay_unavailable` once per outage. Readiness (OPS-003) is not blocked by the relay. |
| docker0 IP changed (Docker `bip` changed) | detected at start and every 60 s; relay rebinds; health degraded and `doctor` fails until `fort up` re-renders `gateway.toml` and the reconciler recompiles policies (doc 11) |
| Attestation key missing | relay refuses to start (no key ⇒ nothing can be verified); gate also cannot attest; both fail closed |
| Replay cache full | 503 `relay_busy` for new requests until entries expire |
| Ledger channel full | 503 `relay_ledger_backpressure` (TLH-015) |
| Store (SQLite) error on secret write | API error; nothing changes |
| Tool returns oversized response | stream reset at 16 MiB |
| Clock jump backwards > 30 s | attestations look stale until both sides agree (same host clock); transient denials only |
| `fortd` crash | relay down ⇒ governed tool calls fail; tool containers keep running; adopted on restart without restart |

---

## 5. Configuration

`/etc/fort/fortd.toml` (schema owned by `fort-config`, doc 06; rendered by doc 11). Env override `FORT_<SECTION>_<KEY>`.

```toml
[toolhost]
docker_socket          = "/var/run/docker.sock"  # path; must exist at start
docker_timeout_secs    = 30                      # 1..300
pull_timeout_secs      = 600                     # 10..3600
network_name           = "fort-tools"            # fixed in v0; validation: must equal default
bridge_name            = "arc-tools0"            # ≤ 15 chars (Linux ifname)
subnet                 = "172.30.0.0/24"         # IPv4 CIDR /16../28; must not overlap docker0 or any existing Docker network
default_cpus           = 0.5                     # 0.05..max_cpus
default_memory_mb      = 256                     # 32..max_memory_mb
default_pids           = 256                     # 16..4096
max_cpus               = 4.0
max_memory_mb          = 8192
start_timeout_secs     = 120                     # 5..600
health_interval_secs   = 10                      # 2..300
health_timeout_ms      = 2000                    # 100..30000
health_failures        = 3                       # 1..20
unhealthy_restart_secs = 300                     # 30..3600
restart_backoff_initial_ms = 1000
restart_backoff_max_secs   = 60
crashloop_restarts     = 5
crashloop_window_secs  = 600
crashloop_retry_secs   = 300
drain_secs             = 30
stop_grace_secs        = 10
log_max_size_mb        = 10
log_max_files          = 3

[relay]
bind                       = "docker0:7450"     # "<ifname>:<port>" or "<ipv4>:<port>"; 0.0.0.0 and loopback rejected (ARC-007)
# freshness window and replay-cache size come from design/02's [attest] section:
# attest.max_skew_past = 30s, attest.max_skew_future = 5s, attest.replay_cache_capacity = 100000,
# attest.high_water_file = "${data_dir}/relay-high-water"   (the clock marks of §3.7, 0600)
max_body_bytes             = 1048576            # ceiling for every tool server (R14); must equal the gateway middleware max_payload_bytes
body_read_timeout_secs     = 10
connect_timeout_ms         = 2000
default_response_headers_secs = 120             # per-server override ≤ 600
max_request_secs           = 600
sse_idle_timeout_secs      = 300
max_sse_stream_secs        = 3600
max_response_bytes         = 16777216
max_in_flight_per_agent    = 16
max_in_flight_total        = 256
session_binding_max        = 10000
session_binding_idle_secs  = 86400
rejection_ledger_interval_ms = 1000

[secrets]
kek_path        = "/var/lib/fort/keys/toolsecrets.kek"       # must be 0600 owner fort, exactly 32 bytes
max_value_bytes = 65536
max_per_project = 256
```

Validation failure of any key → `fortd` exits with code 78 (doc 11, `RestartPreventExitStatus=78`).

---

## 6. Storage

Authoritative schema: design/15 (this section states the component's requirement). `state.db` (migrations in `crates/fort-store/migrations/state/`, forward-only, ARC-011).

`tool_servers` (architecture §E) — this doc adds columns:

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | ULID |
| `project_id` | TEXT FK projects | |
| `name` | TEXT | UNIQUE `(project_id, name)` |
| `image_digest` | TEXT | `repo@sha256:…` |
| `spec_json` | TEXT | compiled spec (no secret values); later: `tools_fingerprint` |
| `spec_hash` | TEXT | hex |
| `rev` | INTEGER | current serving rev |
| `container_id` | TEXT NULL | |
| `status` | TEXT CHECK in states of §3.4 | last observed |
| `restarts` | INTEGER | in current window |
| `relay_token_ct` | BLOB | sealed per-container token (nonce ‖ ciphertext ‖ tag) |
| `relay_token_kek_id` | TEXT | |
| `updated_at` | INTEGER | ms UTC (design/15 R-7) |

New table `tool_secrets`:

| Column | Type | Notes |
|---|---|---|
| `project_id` | TEXT FK projects | PK part |
| `name` | TEXT | PK part |
| `kind` | TEXT CHECK in (`opaque`, `registry`) | |
| `version` | INTEGER | starts at 1, +1 per put |
| `nonce` | BLOB (12) | |
| `ciphertext` | BLOB | includes GCM tag |
| `kek_id` | TEXT | |
| `created_by`, `updated_by` | TEXT ActorRef (no FK; design/15 S8, R-34) | |
| `created_at`, `updated_at` | INTEGER ms (design/15 R-7) | |

Only the latest version is stored (old versions are overwritten in the same transaction that bumps `version`; the ledger keeps the history of who set which version). Index: PK only.

`ToolSecretRepo` (in `fort-store`; design/15 §2.5.3 is the only signature): `put_sealed(project, name, kind, &SealedBlob {nonce, ciphertext, kek_id}, version, by, rec, req) -> version` (single transaction, increments version; `version` is the one the blob is sealed for, and if it is not the next version the put is `Conflict` with nothing written), `get_sealed`, `list_meta`, `delete`, `reseal_all(f)` (KEK rotation, one transaction). `ToolServerRepo` gains `set_status`, `set_rev`, `set_relay_token`.

Ledger kinds (names and payloads: design/04 §2.3 catalogue, R52): `tools:<id>`: `tool_server_deployed`, `tool_server_unhealthy`, `tool_server_restarted`, `tool_server_failed`, `tool_server_stopped`. `system`: `tool_secret_set {project_id, name, version, by}` and `tool_secret_deleted {project_id, name, by}` (payload version 2, SPA-311) (a secret belongs to a project, not a tool server; owner decision on PR #66), `relay_rejected` (TLH-012), `relay_unavailable`. `agent:<id>`: `tool_call_result` (status and sizes only, never response content; TLH-015).

In-memory (not persisted): endpoint table, sandbox index (rebuilt from `sandboxes` where `ended_at IS NULL`), grant sets (from the active bundle), replay cache, session bindings, semaphores.

---

## 7. Test vectors and acceptance tests

Unit (crate `fort-toolhost`, fakes from `fort-testkit`: `FakeDocker`, `FakeToolSecretRepo`, fixed `Clock`):

| Test | Input → expected | Contract |
|---|---|---|
| `tlh_001_valid_attestation_forwards` | design/02 §7.3 vector (key `0x00…1f`, sandbox `5f0c2a9e-…`, `did 01JBA…AT`, POST `/tools/ops/mcp`, its body), clock at the vector's `ts` → forwarded, fake tool sees body unchanged | TLH-001 |
| `tlh_001_body_tamper` | §7.3 header, body with one byte changed → 401 `relay_attest_invalid`, fake tool sees nothing | TLH-001, TLH-009 |
| `tlh_001_path_swap` | attestation for `/tools/ops/mcp`, request to `/tools/github/mcp` → 401 | TLH-001 |
| `tlh_001_method_swap` | attestation for POST, sent as DELETE → 401 | TLH-001 |
| `tlh_001_sandbox_swap` | valid attestation minted for another sandbox (`sid` not mapped to the claimed `aid`/`gen`, or a different agent's sandbox) → 403 `relay_unknown_sandbox`; claims edited to another `sid` without re-MAC → 401 | TLH-001, TLH-007 |
| `tlh_001_stale` | ts = now − 31 s → 401 `relay_attest_stale`; ts = now + 6 s → 401 | TLH-001 |
| `tlh_001_missing` / duplicate header | → 401 / 400 | TLH-001 |
| `tlh_001_vectors` | every design/02 §7.3 negative case (`Mismatch`, `Stale`, `Replay`, `Malformed`, `NonCanonical`, `UnknownKey`) → the mapped relay code | TLH-001 |
| `tlh_006_replay` | same request (same `did`) twice → 2nd 401 `relay_attest_replay` | TLH-006 |
| `tlh_006_identical_notifications` | two identical `notifications/initialized` requests in the same second get different `did`s from the gate → both forwarded | TLH-006 |
| `tlh_007_unknown_sandbox` / `stopped_agent` / `not_granted` | → 403 with the matching code | TLH-007 |
| `tlh_008_header_hygiene` | inbound `Authorization: Bearer x`, `Cookie`, `X-Forwarded-For`, `x-fort-agent: evil` → upstream sees none of them, sees `x-fort-agent=<real>` and the relay token | TLH-008 |
| `tlh_009_body_limit` | `Content-Length: 1048577` → 413, upstream untouched; chunked body exceeding limit → 413 | TLH-009 |
| `tlh_010_session_binding` | agent A gets `Mcp-Session-Id: s1`; agent B sends `s1` → 403 | TLH-010 |
| `tlh_012_rejection_ledger` | 100 invalid attestations in 1 s → 1 `relay_rejected` entry with `count=100` | TLH-012 |
| `tlh_015_ledger_backpressure` | ledger channel full → 503, upstream untouched | TLH-015 |
| `enf_024_relay_answers` | deny stamps with `ids` = `1`, `"a"`, `[1,2]`, `null`, and one without `aid`/`gen` → 200 error object / 200 array in order / 202 empty; replayed deny stamp → 401 `relay_attest_replay`; fake tool server sees nothing | ENF-024, ENF-005 |
| SSE passthrough | upstream emits 3 events 1 s apart → client receives each within 50 ms of emission; idle 300 s → closed | — |
| secret seal/open | AAD bound: moving a ciphertext to another name → `Decrypt` | TLH-005 |
| `Debug` of `SecretValue` | `"[redacted]"` | SEC-002 |
| lifecycle property test | random sequence of {ensure(spec_i), die, health fail, remove} over `FakeDocker` → invariant: at most one rev serving; serving rev always Healthy or none; never two containers with the same rev | — |
| rolling replace failure | new rev fails health → old rev still endpoint, state `UpdateFailed` | — |
| digest mismatch | FakeDocker returns RepoDigests without the digest → `DigestMismatch`, no container | TLH-004 |
| container spec snapshot (insta) | create body for a sample spec → no port bindings, no binds, cap_drop ALL, readonly rootfs, limits set, non-root user | TLH-002, TLH-011 |

Attestation interop vectors (the gate signs, the relay verifies) are shared fixtures owned by doc 02 under `xtask/vectors/attest/*.json`; the relay test suite runs all of them.

Integration (`crates/fort-toolhost/tests/`, real Docker, CI Linux only): start the SRE ops image in fake mode; health; restart on kill; adopt after process restart without container restart; secret rotation triggers replace.

E2E (`cargo xtask e2e`, Ubuntu 24.04 + Docker + OpenShell v0.1.5):

1. `docker inspect` of every `arc-tool-*` container: `HostConfig.PortBindings` empty, `NetworkSettings.Networks` = `{fort-tools}` only, `Privileged=false`, `ReadonlyRootfs=true`, `CapDrop=[ALL]`, `User` non-root (TLH-002, TLH-011).
2. Env scan: `KUBE_TOKEN` (fake value) present in the ops container env; absent from the agent sandbox's environment, filesystem (`grep -r` of the workload rootfs) and its OpenShell policy/provider set (TLH-003).
3. From the host as a non-`fort` user: `curl http://<tool-ip>:8080/mcp` → connection refused/timeout (doc 11 firewall, OPS-016).
4. From the host: POST to the relay without attestation → 401; with a captured valid attestation replayed → 401 (TLH-001, TLH-006).
5. From inside the agent sandbox (`ExecSandbox`, debugging channel only in the e2e harness): connect to `<tool-ip>:8080`, to `host.openshell.internal:7443`, `:7444`, `:7417` → all denied by OpenShell (TRU-003 probe set, doc 12).
6. Full SRE flow (doc 14 SRE-001) exercises allow, ask→grant→retry, deny through the relay.
7. `ss -ltnp`: the relay listens only on `<docker0>:7450` (ARC-007, TLH-013).
8. From the agent sandbox: an MCP `DELETE` to the relay endpoint → 400 `invalid_mcp_request` from OpenShell, no relay or gate record (M0 L-D5; MCP-009 expectation).

---

## 8. Contracts

Implements: **TLH-001**, **TLH-002**, **TLH-003**; contributes to **POL-005**, **POL-006**, **POL-007** (inputs), **ENF-005**, **ENF-024** (consumer side), **API-002**, **SEC-001**, **SEC-002**, **ARC-007**, **ARC-009**.

Proposed new IDs (next free numbers in TLH):

- **TLH-004** — Tool-server images are referenced by digest; a container is created only from an image whose `RepoDigests` contains that digest, else it is not started. *Test:* unit (FakeDocker) + e2e inspect.
- **TLH-005** — Tool credentials at rest are AES-256-GCM sealed under the tool-secrets KEK with AAD bound to project, name, version and kind; they are persisted only through `ToolSecretRepo`; Fort never writes their plaintext to disk and no API returns them. *Test:* unit (AAD swap fails) + store scan + API response scan.
- **TLH-006** — An attestation is single-use: the relay rejects any request whose attestation decision id (`did`) it has already accepted within the freshness window. *Test:* unit replay.
- **TLH-007** — The relay forwards only when the attested sandbox is active and mapped to an agent that is not stopped and whose applied bundle grants it the addressed tool server in the same project. *Test:* unit matrix.
- **TLH-008** — The relay forwards only the allowlisted request headers, never forwards `Authorization`, `Cookie`, `Proxy-*` or any inbound `x-fort-*` header, and always adds `x-fort-agent`, `x-fort-project`, `x-fort-request` (the attestation's decision id) and `x-fort-relay-token`. *Test:* unit.
- **TLH-009** — The relay buffers and verifies the whole request body before opening any upstream connection; bodies above the limit are rejected with 413 and never forwarded. *Test:* unit.
- **TLH-010** — An `Mcp-Session-Id` is bound to the agent that first received or presented it; another agent presenting it is rejected. *Test:* unit.
- **TLH-011** — Tool containers run non-root (unless `allow_root: true` is declared), with all capabilities dropped, `no-new-privileges`, read-only root filesystem, no host mounts, no Docker socket, not privileged, and CPU, memory and PID limits always set. *Test:* create-spec snapshot + e2e inspect.
- **TLH-012** — Every relay rejection for peer or attestation reasons is recorded in the `system` ledger stream (rate-limited per reason with an accumulated count). *Test:* unit.
- **TLH-013** — The relay listens only on the docker0 IPv4 address and port 7450 and serves no route that does not require attestation. *Test:* e2e `ss` + route table unit test.
- **TLH-014** — Only the toolhost container builder can reveal a tool secret; no other crate can call `ToolSecrets::reveal`. *Test:* `check-deps` + compile-fail test.
- **TLH-015** — If the call-result record cannot be enqueued for the ledger, the relay refuses to forward (503). *Test:* backpressure unit test.

---

## 9. Open items

- Resolved in M0 (L-C5): `header_mutations` with `OVERWRITE` writes `x-fort-attest` (not on the protected list, `crates/openshell-supervisor-middleware/src/headers.rs:288-303`); agent-supplied copies are replaced — the relay sees exactly one, ours (arm64; x86_64 confirmed in phase 2).
- Resolved in M0 (L-D2, L-J4) — **differs**: the source address of a supervisor→relay connection is the host's primary address (Docker MASQUERADE), not docker0; step 1 accepts any local address of the host (§3.7) (arm64; x86_64 confirmed in phase 2).
- Resolved in M0 (L-D3, L-D5): `path` selection between `protocol: mcp` endpoints works (most specific wins); `GET` streams are admitted, `DELETE` is refused by L7 (§3.9).
- Resolved in M0 (L-C6): the relay receives exactly the evaluated body and `target.path`(+query); OpenShell normalises the path first.
- Resolved in M0 (L-D9): no supervisor cut-off ≤ 600 s for long responses or SSE (§3.8).
- Resolved in M0 (L-J1, L-J2): doc 11's nftables table coexists with Docker's iptables-nft rules once its input chain accepts established/related traffic first (arm64; x86_64 confirmed in phase 2).
- Resolved in M0 (L-D1): `allowed_ips` is not required for reachability; still compiled (§3.9).
- **[decision]** Tool secret store design (§2.3) — recommended as written.
- **[decision]** Plain HTTP on the relay (§2.5) — recommended.
- **[decision]** Project-scoped tool servers only (§1) — recommended.
- **[decision] O5** Tool-server containers have unrestricted egress in v0 (§1) — recommended: document as a v0 limit (SPEC §3.4, design/12); restrict to declared backends in v0.x.
- **[decision]** fortd supervises restarts itself (`restart_policy: no`) rather than Docker's restart policy — recommended for backoff, crash-loop detection and ledger records.
- **[decision]** Env-only credential delivery in v0; tmpfs file delivery in v0.x — recommended.
- **[decision]** Session bindings in memory only, first presenter binds after restart (§3.8) — recommended.
- **[decision]** Relay result records (`tool_call_result`) per forwarded request, fail-closed on ledger backpressure — recommended (gives evidence that an allowed call actually reached the tool and what status it returned).

---

## 10. Issues for the lead

All resolved in the consolidation round (design/RESOLUTIONS.md):

1–3. Attestation transport of the sandbox id, unambiguous MAC input, single use for identical requests — resolved: R3 (design/02 §7 claims-based format is authoritative: claims carry `sid`/`aid`/`gen`, JCS + domain-separated HMAC, single-use decision id `did`; §3.7 updated, no second header).
4. `ToolService` secret, log and restart RPCs — resolved: R7 (`PutToolSecret`, `ListToolSecrets`, `DeleteToolSecret`, `GetToolLogs`, `RestartTool`; design/06 owns the protos).
5. Required `backends` field and implicit forbidden set — resolved: design/01 §2.4.4 (`backends` required) and §3.4 (`CompileEnv.forbidden`).
6. Ledger kinds proposed in §6 — resolved: R43 (design/04 catalogue of record, added via design/15).
7. Shared attestation code — resolved: R3 (`fort-core::attest`, owned by design/02).
8. "Only fortd is attached besides the tools" — resolved: architecture §A reachability reworded (no other container attached, ICC off, only uid `fort` may connect into the tools subnet).
9. Tool containers' unrestricted egress — resolved: OWNER decision O5 (documented as a v0 limit in SPEC §3.4).
