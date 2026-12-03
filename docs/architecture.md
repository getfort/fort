# Fort v0 architecture

Status: draft for build, 2026-10-22 (consolidated with the design docs; decisions in [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md)). Product context: [`SPEC.md`](SPEC.md). OpenShell facts this rests on (source-verified at v0.1.5): [`openshell-extension-points.md`](openshell-extension-points.md). Invariants the code must obey: [`CONTRACTS.md`](CONTRACTS.md). Component detail: [`design/`](design/). This file is the map; each section names the design doc that owns the detail, and the design doc wins on detail.

Markers: **`[live]`** = depends on OpenShell behaviour to be confirmed in the M0 spike; **`[decision]`** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md); OWNER items O1–O12 are in the same file).

---

## A. Runtime topology (one Ubuntu 24.04 VM)

```
 customer VPC — one Ubuntu 24.04 VM (x86_64 or arm64)
 ┌───────────────────────────────────────────────────────────────────────────────┐
 │ systemd: openshell-gateway.service   (system unit written by `fort up`)         │
 │   User=openshell, SupplementaryGroups=docker fort-icp, After/Wants=fortd        │
 │   EnvironmentFile=/etc/fort/openshell-gateway.env                               │
 │     OPENSHELL_TELEMETRY_ENABLED=false                                           │
 │     OTEL_EXPORTER_OTLP_LOGS_HEADERS=authorization=Bearer <otlp-token>           │
 │   /etc/openshell/gateway.toml   (rendered by `fort up`; design/11 §3.8.1)       │
 │     [openshell.gateway] compute_driver="docker", bind 127.0.0.1:17670,          │
 │        health 127.0.0.1:17671, metrics 127.0.0.1:17672 (design/11 §3.8)         │
 │        provider_profile_sources=[{type="interceptor", name="fort"}]             │
 │     [openshell.gateway.mtls_auth] enabled=false, operator_enabled=true          │
 │     [openshell.gateway.gateway_jwt] gateway_id="fort" (JWT required, R5)        │
 │     [openshell.drivers.docker] supervisor_network_mode="host",                  │
 │                                host_gateway_ip=<docker0 IP>                     │
 │     [[openshell.supervisor.middleware]] name="fort-mcp"                         │
 │        grpc_endpoint="https://127.0.0.1:7444" max_payload_bytes=1048576         │
 │        timeout="500ms" tls_ca_cert_path=/etc/fort/ca.pem                        │
 │     [[openshell.gateway.interceptors]] name="fort"            (validate,        │
 │        grpc_endpoint="unix:///run/fort/icp/validate.sock"      fail_closed,     │
 │        binding_policy="exact", 25 RPCs, serves provider profiles)               │
 │     [[openshell.gateway.interceptors]] name="fort-audit"      (post_commit,     │
 │        grpc_endpoint="unix:///run/fort/icp/audit.sock"         fail_open,       │
 │        binding_policy="exact", 12 RPCs)                                         │
 │     [openshell.gateway.otlp.ocsf] enabled=true endpoint="http://127.0.0.1:7417" │
 │                                                                                 │
 │ systemd: fortd.service      (Type=notify, User=fort, WatchdogSec=30)             │
 │   <api.listen>:7443  Fort API, gRPC over TLS (default 127.0.0.1;                │
 │                      `fort up --api-addr` = private IP of default route)        │
 │   127.0.0.1:7444     MCP gate (OpenShell supervisor middleware; TLS, local CA)   │
 │   127.0.0.1:7417     OTLP logs receiver (bearer-checked)                         │
 │   127.0.0.1:7449     /metrics (Prometheus, unauthenticated, loopback only)       │
 │   <docker0>:7450     relay: tools + (later) agent-to-agent (attestation-checked) │
 │   /run/fort/icp/validate.sock, audit.sock      interceptors (0660, fort-icp)     │
 │   /run/fort/admin.sock                         break-glass admin (root/fort)     │
 │   <console.listen>:7451  operator console, on by default  (design/17;            │
 │                      loopback via SSH tunnel, else operator TLS certificate)     │
 │   outbound only: OIDC issuer, Slack Socket Mode, image registries; the gateway  │
 │     also calls AWS STS and the Google OAuth token endpoint (provider refresh)   │
 │                                                                                 │
 │ Docker                                                                           │
 │   per agent:  workload container (network=none) + OpenShell supervisor (host netns)
 │   per tool server: container on bridge `fort-tools` (no published ports, ICC off)
 └───────────────────────────────────────────────────────────────────────────────┘
```

**Two interceptor registrations.** OpenShell forces `fail_open` on any binding with `post_commit` and allows one binding per RPC under `binding_policy="exact"`, so one registration cannot be fail-closed on `validate` and also observe `post_commit`. `fort` validates (fail closed) and serves the provider-profile catalogue; `fort-audit` records committed writes (fail open). Values and the RPC lists: [`design/07`](design/07-interceptor.md) §2.3–§2.4 (R1, R20, R39).

**Gateway auth.** `mtls_auth.enabled = false`, `operator_enabled = true`, with a dedicated gateway client CA whose private key `fort up` destroys after issuing exactly one `OU=operator` certificate to fortd (OPS-008). No OIDC on the gateway: gateway-side attribution is fortd's operator identity; human attribution lives in Fort's ledger (R2). Confirmed in M0 (L-B1): the operator cert acts across workspaces; any other cert, or none, is refused.

### Trust zones

| Zone | Members | Trusted? |
|---|---|---|
| Sandbox | agent workload containers | **No** — assume compromised / prompt-injected |
| Runtime | OpenShell gateway, supervisors | Yes (upstream) |
| Fort | `fortd`, tool-server containers | Yes (tool images are trusted in v0 — design/12 §3.5) |
| Operators | humans (OIDC; local browser accounts in M25) and service accounts (tokens) | Authenticated, authorised per permission |

### Reachability (who can open a connection to whom)

| From → To | Path | Control |
|---|---|---|
| Sandbox → LLM provider | supervisor proxy | host in agent's provider list, binary listed, credential injected by OpenShell (PRV-002, PRV-003) |
| Sandbox → relay `<docker0>:7450` | supervisor proxy → `fort-mcp` middleware → relay | OpenShell L7 MCP prefilter, then our gate; relay requires our attestation (TLH-001). The connection arrives on `lo` with the host's primary address as source (Docker's MASQUERADE rewrites it), so the relay accepts any local host address as peer (design/10 §3.7; M0 L-D2, arm64 — x86_64 confirmed in phase 2) |
| Sandbox → anything else | — | denied by OpenShell default-deny |
| Sandbox → `:7443`, `:7444`, `:7417`, `:7449`, sockets | — | impossible: loopback/sockets are not reachable from a `network=none` container, and loopback is on OpenShell's always-blocked list (TRU-003 probes it) |
| Supervisor (host netns) → `127.0.0.1:7444`, `:7417` | direct | TLS + extension JWT (7444, ENF-014); bearer (7417, LED-007). Confirmed in M0 (L-C1, L-H1; arm64, x86_64 confirmed in phase 2) |
| Gateway → interceptor sockets | unix sockets | group `fort-icp`, `SO_PEERCRED` uid check, extension JWT (ICP-005) |
| fortd → gateway | gRPC, mTLS | the only `OU=operator` client certificate (OPS-008), pinned plus single-use write intents (ICP-001, ICP-004) |
| fortd → tool containers | `arc-tools0` bridge | no other container is attached; ICC is disabled; only uid `fort` may open connections into the subnet (OPS-016) |
| Operators → `:7443` | TLS (local CA, pinned by CLI on first use) | OIDC JWT or local token, then permission check (RBAC-002) |

**Why `host.openshell.internal` is rebound.** On Linux the Docker driver aliases `host.openshell.internal` to the supervisor endpoint, which is `127.0.0.1` — and loopback is always blocked by the proxy (`openshell-core/src/net.rs:62`). `fort up` therefore sets `host_gateway_ip = <docker0 IP>` and the compiler emits every relay endpoint with `allowed_ips: [<docker0>/32]` (design/10 §3.9). Confirmed in M0 (L-D1; arm64, x86_64 confirmed in phase 2): the rebind works and the relay is reachable on `<docker0>:7450` over plain HTTP; it is reachable without `allowed_ips` too (exact hostnames may reach the private IPs they resolve to), so `allowed_ips` is defence in depth, not what makes the route work.

**Relay attestation.** `fort-mcp` is selected (by host) for the relay. On allow it writes `x-fort-attest` with `OVERWRITE` (a gate denial of an `initialize`/`notifications/initialized`/`tools/list`-only request is also sent as an allow, carrying a deny stamp that the relay answers itself and never forwards, ENF-024): a claims-based MAC (decision id, sandbox, agent, generation, method, path, query, body digest, key id, time) defined in [`design/02`](design/02-mcp-and-model-enforcement.md) §7, which is authoritative (R3). The relay verifies it with the same pure code (`fort-core::attest`), rejects anything missing, stale (> 30 s) or mismatched, and accepts each decision id once (TLH-006). The agent cannot forge it (it lacks the key; any header it sets is overwritten — confirmed in M0, L-C5: the relay saw exactly one `x-fort-attest`, ours; arm64, x86_64 confirmed in phase 2).

---

## B. Workspace layout and dependency rules

**Warden** is the decide-and-enforce part of Fort: the five `fort-warden-*` crates (policy, cedar, inspect, gate, approvals — the stop switch lives in gate + approvals; the interceptor's control-plane guard lives in gate). It has the strictest rules in the codebase: fail closed, highest coverage bar, every behaviour under a contract. User-facing messages attribute decisions to Warden.

```
fort/
  Cargo.toml                 workspace; [workspace.dependencies] pins every external crate
  rust-toolchain.toml        1.95.0
  deny.toml                  cargo-deny: permissive dependency licences, advisories
  crates/
    fort-core                typed ids, TimestampMs, ActorRef, Clock, domain types; IR data types
                             (`policy_ir`: PolicyIr, RuntimeIntent and every type they contain — serde
                             structs only, design/01 §2.7–§2.8, R69); `toolhost` data (ToolServerStatus,
                             SecretKind, SecretMeta, ForbiddenDestinations, …, design/10 §2.2, R78); neutral
                             traits: Runtime + AgentDeployment + DeployInputs + ReconcileTrigger (design/06),
                             ToolCallGate, GateRegistry, ProbeTap, ControlPlaneGuard, DecisionSink/DurableSink/
                             EvidenceIngest + WriterHealthSource (WriterHealth, WriterState) + ledger payload
                             types and LedgerDraft (design/04), StopSwitch,
                             GenerationListener, PermissionCheck, ProviderProfiles, Signal, Limiter;
                             `attest` (pure, design/02 §7)
    fort-config              daemon + CLI config (serde + TOML, FORT_* env overrides); release manifest
                             and install record types (design/11 §2.2, §3.3; R78)
    fort-proto               generated tonic client + server code for proto/fort/v1 and the RBAC-003
                             method-rule table (build.rs); shared by api, cli, operator-mcp, authn's CLI client, testkit (R78)
    fort-store               repository traits + SQLite impl (sqlx 0.9); state.db and ledger.db (design/15)
    fort-warden-policy       YAML schema, validation, compiler, IR builders + ir_hash (re-exports core's
                             PolicyIr/RuntimeIntent), PolicyEngine trait, reference evaluator, agent card
    fort-warden-cedar        Cedar 4.14 implementation of PolicyEngine (agents + humans)
    fort-warden-inspect      pure: MCP JSON-RPC parsing, canonicalisation, grant/call hash (fuzzed)
    fort-warden-gate         ToolCallGate: stop → parse → signals → limiter → policy → grants/approvals;
                             ControlPlaneGuard (interceptor decisions, design/07)
    fort-warden-approvals      approval state machine, grants (in-memory authoritative, write-through), stop set
    fort-authn               OIDC device flow, step-up, JWT validation, service-account tokens, CLI credential cache; M25 local-auth foundations
    fort-authz               permission catalogue, roles, bindings → PolicyEngine::authorize
    fort-ledger              writer, hash chain, checkpoints, outbox drain, verifier (also offline), export
    fort-openshell           ONLY crate with OpenShell types: vendored protos, gateway client (Runtime impl),
                             RuntimeIntent → SandboxPolicy mapping, middleware shell, interceptor shell
                             (incl. provider-profile catalogue), OTLP receiver (`otlp`, only user of
                             opentelemetry-proto), gateway.toml rendering
    fort-toolhost            tool-server containers (bollard), tool secret store, relay (axum)
    fort-reconciler          desired (bundle) vs actual (Runtime + toolhost) control loop
    fort-api                 tonic services over fort-proto, authz tower layer; `probe` (ProbeRunner, design/16)
    fort-operator-mcp        rmcp stdio server; talks to the Fort API with the user's credential
    fort-notify-slack        Slack Socket Mode: approval cards, step-up buttons, rate limiting
    fort-cli                 CLI command logic (design/06 D12), so bins/fort stays composition-only
    fort-console             operator console: browser sign-in (code + PKCE), sessions, CSRF, gRPC-web,
                             embedded web app (design/17)
    fort-testkit             fake Runtime, mock supervisor/gateway, fake IdP/MCP/model servers, repo fakes
  bins/
    fortd                    composition root (one tokio runtime)
    fort                     CLI entrypoint (calls fort-cli)
  proto/fort/v1/             Fort API contract (buf lint + breaking)
  third_party/openshell/     proto/ at v0.1.9 + NOTICE (Apache-2.0 attribution)
  third_party/unicode/       CaseFolding.txt (Unicode 17.0.0) + LICENSE, NOTICE; read only by fort-warden-inspect tests
  examples/sre/              SRE reference agent, ops tool server, policy repo (design/14)
  console/                   operator console web app, TypeScript (design/17 §2.5)
  xtask/                     check-deps, check-size, check-migrations, check-schema, vectors, e2e, release
  tests/e2e/harness/         fort-e2e: test-only tooling crate for `cargo xtask e2e` (suites, DNS stub, guard-log
                             and listener parsers); no product crate depends on it, fort-testkit is dev-only
  docs/
```

### Dependency rules (enforced by `cargo xtask check-deps` in CI — CONTRACTS `ARC-001…005`, `ARC-009`, `ARC-017`)

**One declared order (R78).** Every workspace crate has an order number; a crate may depend only on the crates listed in its row, and every listed crate has a strictly lower order, so the graph is acyclic by construction. `cargo xtask check-deps` reads `cargo metadata` and fails if any normal or build dependency between workspace crates is not in this table (`check_deps_graph_matches_table`, ARC-017, M01b); the table lives as data in `xtask/src/rules.rs`.

| Order | Crate | May depend on (workspace crates) | Only crate that may depend on |
|---|---|---|---|
| 0 | `fort-core` | — | — (no I/O deps) |
| 1 | `fort-config` | core | — |
| 1 | `fort-proto` | core (normal dependency: `Permission` in `rules::RulePermission` and `Permission::ALL` in the build-time RBAC-003 check, R92) | `tonic-prost-build` generated code |
| 1 | `fort-store` | core | `sqlx` (ARC-009), `rustix` (`fs` only: `statvfs` for the pre-migration free-space check, M08i1) |
| 1 | `fort-warden-inspect` | core | — (no async runtime, no I/O, ARC-003) |
| 1 | `fort-warden-policy` | core | — |
| 2 | `fort-warden-cedar` | core, warden-policy | `cedar-policy` (ARC-002) |
| 2 | `fort-openshell` | core, config | OpenShell protos, `opentelemetry-proto` (ARC-001) |
| 2 | `fort-warden-approvals` | core, config, store | — |
| 2 | `fort-ledger` | core, config, store (feature `store`, default on; the `verify-only` feature depends on core only) | — |
| 2 | `fort-authn` | core, config, store, proto | — |
| 2 | `fort-toolhost` | core, config, store | `bollard`, `nix` (feature `net`: `ifaddrs` for `SystemInterfaces`, R104) |
| 3 | `fort-authz` | core, config, store, warden-policy, authn | — |
| 3 | `fort-warden-gate` | core, config, store, warden-policy, warden-inspect, warden-approvals | — |
| 3 | `fort-notify-slack` | core, config, store, warden-approvals, authn | `slack-morphism` |
| 3 | `fort-reconciler` | core, config, store, toolhost | — |
| 3 | `fort-console` | core, config, authn | `tonic-web`, `rust-embed` (design/17 §2.3) |
| 4 | `fort-api` | core, config, proto, store, warden-policy, warden-inspect, warden-approvals, ledger, authn, authz, toolhost, reconciler | — |
| 4 | `fort-operator-mcp` | core, config, proto, authn, warden-policy, ledger (`verify-only`) | `rmcp` |
| 5 | `fort-cli` | core, config, proto, authn, warden-policy, warden-cedar, ledger (`verify-only`), openshell (`render`, `profiles` only), store, toolhost, operator-mcp | `rustix` (`termios` only: the hidden API-key prompt of `fort provider add`, SPA-501) |
| 6 | `bins/fortd` | every crate of order ≤ 4 except operator-mcp | — |
| 6 | `bins/fort` | cli | — |
| — | `fort-testkit` | any crate of order ≤ 4 — **dev-dependency only**, never a normal dependency | — |

`fort-testkit`, a dev-dependency only, may also use the external crates of the last column that no contract names (`rmcp`, `bollard`, `nix`, `slack-morphism`) for its fakes — the rmcp test client of design/09 §7, a fake Docker, a fake Slack (R109); OpenShell protos, `opentelemetry-proto`, `cedar-policy` and `sqlx` stay with their owners (ARC-001, ARC-002, ARC-009).

What the table rules out: `fort-store` never names a toolhost, warden or API type; `fort-openshell` never depends on `fort-warden-gate`, `fort-ledger`, `fort-store`, `fort-toolhost` or `fort-warden-policy`; the reconciler never depends on the API, the approvals crate or the adapter; `fort-warden-approvals` never depends on the gate, authz or the reconciler; `fort-api` never depends on the adapter. Tests of crate X that use a testkit fake of one of X's own traits live in `crates/X/tests/` (integration tests), never in `src/` unit tests, so no crate ever sees two copies of its own types.

**Type placement (R78, extends R69).** A crate's public API (trait signatures, `pub fn` signatures, `pub` struct/enum fields) names only types declared in that crate, in a crate its row allows, or in an external crate. A type that appears in the public API of more than one workspace crate is declared in the **lowest** crate that needs it — normally `fort-core`, as plain data plus validation (no behaviour beyond lookups and pure hashing/rendering helpers named in the owning design doc); the crate that owns the behaviour re-exports it. Record, command and row types that only crates depending on `fort-store` name live in `fort-store::types` (design/15 §2.5.2 lists them). When a crate needs behaviour from a crate its row does not allow, the behaviour is reached through a neutral trait in `fort-core` that `bins/fortd` injects (`Runtime`, `ToolCallGate`, `GateRegistry`, `ControlPlaneGuard`, `DecisionSink`/`DurableSink`/`EvidenceIngest`, `WriterHealthSource`, `StopSwitch`, `GenerationListener`, `ReconcileTrigger`, `PermissionCheck`, `ProviderProfiles`, `DeployInputs`, `ProfileCatalogSource`, `ProbeTap`, `OidcStepUp`, `LocalSessionAuthority`, `LocalPasswordStepUp`). Applying this rule to a type a design doc forgot is mechanical: the M1 card that owns the target module declares it and lists it under "Doc changes"; it is not a doc conflict to stop on.

Placements fixed by the round-3 audit (each design doc points here; detail in the named section):

| Type(s) | Declared in | Was | Why |
|---|---|---|---|
| `ToolServerId`, `ToolServerName` (= `policy_ir::ServerName`), `SecretName`, `SecretKind`, `SecretMeta`, `SpecHash`, `ToolServerState`, `ToolServerStatus`, `ToolHostErrorKind`, `BackendHost`, `HostOrNet`, `ForbiddenDestinations` | `fort-core::toolhost` (M01d; design/10 §2.2, §3.10) | `fort-toolhost` | named by store traits, core ledger payloads, warden-policy's `ServerCompileEnv`, openshell's `DeployContext`; toolhost depends on store (H1) |
| `LedgerDraft` (+ aliases `SystemRecord`, `ToolsRecord`) | `fort-core::ledger` (M01d; design/04 §2.7) | undeclared | named by `ApprovalRepo::open`, `DecisionUnit.outbox`, `IdentityRepo`, `ProviderRepo`, `ToolSecretRepo` |
| `DecisionVerdict` (ledger's allow/ask/deny), `EngineId`, `LedgerError::Storage` (no `StoreError` inside core) | `fort-core::ledger` / `::ids` (M01c/M01d; design/04 §2.2, §2.7) | name clash with warden-policy `Verdict`; `LedgerError::Store(StoreError)` | core may not name store or warden-policy types |
| `StepUpMethod`, `BindingDigest` (and the single `StepUpChallenge`, `ChallengeId`, `GrantScope`, `Decision`, `StepUpError`) | `fort-core::approval` / `::stepup` (M01c; design/03 §2.1, §2.4) | duplicated in `fort-authn::stepup` | core's `StepUpChallenge` named an authn type |
| the one step-up interface: trait `OidcStepUp`, `StepUpBinding`, `PrincipalOidc`, `DeviceStart`, `StepUpProof`, `StepUpEvidence` (R86); `SlackRef` | `fort-core::stepup` / `::approval` (M01c; design/03 §2.1, §2.4) | `StepUpService`/`StepUpProof` in `fort-authn`, `OidcProof`/`SlackProof` in core, `SlackRef` undeclared | `fort-warden-approvals::book::DecisionInput` carries the proof and may not name authn (round 4 I2) |
| `StopSwitch`, `StopTarget`, `StopOutcome`, `StopError`, `StopChange`, `GenerationListener`, `StopSet`, `StopCode`, `StopVia` | `fort-core::approval` (M01c; design/03 §2.1) | `fort-warden-approvals` / undeclared | the reconciler and notify-slack use them; approvals implements them |
| `ApprovalEvent`, `ApprovalNotifier` | `fort-core::notify` (M01c; design/03 §2.5) | `fort-warden-approvals::notify` | one home; approvals does the fan-out |
| `PermissionCheck`, `AuthzTarget`, `ProjectSet` | `fort-core::identity` (M01d; design/05 §2.13) | `fort-authz` / `trait Authorizer` in design/06 | approvals (check 8) and notify-slack (stop button) authorise without depending on authz |
| `ReconcileTrigger`, `DeployInputs`, `SandboxIndex`, `AgentRef`, `ApplyId`, `ProjectState`, `IntentHashes`, `LandlockCompatibility` | `fort-core::runtime` (M01d; design/06 §2.7) | undeclared / `fort-openshell::compile::hash` | stop switch kicks the reconciler; the adapter gets providers and the forbidden set; api, reconciler and adapter share intent hashes |
| `ProviderProfiles`, `CatalogSnapshot`, `RenderedProfile`, `ProviderStatus`, `ProviderEnv` | `fort-core::provider` (M01d; design/08 §2.1, §2.5) | `fort-openshell::profiles` free functions / undeclared | the API registers providers and builds `CompileEnv` without depending on the adapter |
| `GateError`, `AgentIds`, `DecisionContext` (core-only fields), `AttestKeys`, the A2A `Inflight` trait (impl `InflightRegistry` stays in toolhost) | `fort-core::gate` / `::signal` / `::attest` (M01c; design/02 §2.3, §4.1) | undeclared / `fort-toolhost::a2a` | named by core traits |
| `intent_hashes()` | `fort-warden-policy::ir::hash` (M02d) | `fort-openshell::compile::hash` | computed at apply by the API, copied by the adapter, compared by the reconciler |
| release manifest, install record | `fort-config::{manifest, install_record}` (M15a, M15b) | `fort-cli::ops` | fortd, the API (probe image digest) and the reconciler (config drift) read them |
| generated API client/server, `METHOD_RULES` and its element types `MethodRule`, `RulePermission`, `RuleScope` (`fort-proto::rules`, R92) | `fort-proto` (M01h) | `fort-api::proto` | cli, operator-mcp, authn's device-flow client and testkit use the client without linking the server graph |
| `ProbeRepo` and its row types | `fort-store` (M01e; design/15 §2.5.3) | — (missing) | H2 |

- `fort-store` is the data access layer: repository traits returning `fort-core` types or `fort-store::types` records, no driver type or backend concept in its API (ARC-009), compile-time checked SQL (ARC-010), forward-only additive migrations (ARC-011, ARC-013), portable SQL (ARC-016). `SqliteStore::state_only` gives the state repositories over a read-only `state.db` alone, for `fort doctor` when `ledger.db` cannot be opened; it accepts only a handle opened read-only, and its `MetaRepo::schema_versions` is `StoreError::Io` (design/15 §3.1). Coding rules: [`engineering-standards.md`](engineering-standards.md).
- `fort-openshell` depends on `fort-core` traits and neutral types and on `fort-config`; it never depends on `fort-warden-gate` or `fort-ledger`. `fortd` injects `ToolCallGate`, `ControlPlaneGuard`, `GateRegistry`, `EvidenceIngest`, `ProfileCatalogSource` and `DeployInputs` into it.
- The reconciler depends on the `Runtime` trait in `fort-core`, on `fort-store` and on `fort-toolhost`'s `ToolHost`. Swapping the runtime = a new adapter crate implementing `Runtime` and hosting the gate/guard shells. Nothing else changes. `doctor --probe`'s `ProbeRunner` needs the compiler, the approval book and the ledger, so it lives in `fort-api::probe`, not in the reconciler (R70); it reaches the executor only through `reconciler::Handle::{deploy_probe, remove_probe}` (R79), and the reconciler otherwise only skips the reserved project `fort-probe` (design/06 §3.5.1).
- **Core names only core types (R69).** `fort-core` never depends on a workspace crate. `cargo xtask check-deps` fails if it has any workspace dependency (`check_deps_core_has_no_workspace_deps`, M01b); ARC-017's table check covers every other crate.

---

**M25 local-auth foundations (R119).** `fort-core::local_auth` owns
`LocalUsername`, positive checked `CredentialEpoch(i64)`, local session IDs/secret
handles, bounded secret `LocalPassword`, and the neutral `LocalSessionAuthority`
and `LocalPasswordStepUp` traits. `PrincipalKind::LocalUser` is a distinct human
kind with direct bindings, no issuer/sub, groups or service-account token.
`AuthVia::LocalSession` carries the session ID and epoch. `fort-authn` owns the
private-field `VerifiedLocalCaller` capability and `LocalSessionVerifier` trait;
M25a has no constructor/provider or accepting API entry. Guessed IDs or status
data confer no authority. Console keeps its existing dependencies and gains no
store dependency. `auth.local.enabled` defaults false and enabled/unwired is a
configuration error. M25b/c supply the verified session and decision paths.

## C. Key interfaces (summary)

Signatures are normative in shape; field lists live in the named design doc.

```rust
// ───────────── fort-core ─────────────
pub struct AgentId(Ulid); pub struct ProjectId(Ulid); pub struct ApprovalId(Ulid); pub struct GrantId(Ulid);
pub struct PrincipalId(Ulid); pub struct DecisionId(Ulid); pub struct SandboxId(String);  // OpenShell's id
pub struct Generation(u64);          // one sandbox incarnation (R10); in-place restarts/policy updates keep it
pub struct BundleHash([u8; 32]);     // sha256 of the canonical bundle (POL-001)
pub struct ReasonCode(String);       // ^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$ (ENF-010; vocabulary design/02 §8.1)
pub struct TimestampMs(i64);         // ms UTC, every storage-facing time (design/15 S4)
pub struct ActorRef(String);         // principal:<ulid> | break-glass:<uid> | system | plugin:<name> (design/15 S8)

// Policy IR and runtime intent — data only (R69); fields in design/01 §2.7–§2.8; built by fort-warden-policy
pub mod policy_ir { pub struct PolicyIr; pub struct AgentIr; pub struct RuleIr; pub struct AskOptions; /* … */ pub struct RuntimeIntent; /* … */ }
pub mod mcp { pub struct ServerRef; pub struct CanonicalCall; pub struct GrantHash; }  // computed by fort-warden-inspect (design/02 §2.5)
pub mod toolhost { pub struct ToolServerId; pub struct SecretName; pub enum SecretKind; pub struct SecretMeta; pub struct ToolServerStatus;
                   pub struct ForbiddenDestinations; /* … */ }   // data only; behaviour in fort-toolhost (design/10 §2.2, R78)

// Gate — design/02 §2.3
pub struct EgressRequest { sandbox_id, request_id, entry: EntryConfig /* {agent_id, generation, bundle_hash, kind} */,
                           target: Target, headers, body: Bytes, display: SandboxDisplay, received_at }
pub enum GateDecision { Allow { stamp: Option<Attestation> }, Deny { code: DenyCode }, Ask { approval: ApprovalId } } // code(): arc_ask_<approval> for Ask; DenyCode is never arc_ask_*
#[async_trait] pub trait ToolCallGate:  Send + Sync { async fn evaluate(&self, r: EgressRequest) -> GateDecision; }
#[async_trait] pub trait ModelCallGate: Send + Sync { async fn evaluate(&self, r: EgressRequest) -> GateDecision; } // reserved
pub type AgentIds = BTreeMap<AgentKey, AgentRef>;   // IR names → daemon ids (R80); from commit_apply, ProbeRepo::create_rows, or AgentRepo at start-up
#[async_trait] pub trait GateRegistry: Send + Sync {   // reconciler, API and interceptor shell update gate state (design/02 §4.1)
    async fn load_bundle(&self, hash: BundleHash, apply_id: ApplyId, ir: Arc<PolicyIr>, ids: Arc<AgentIds>) -> Result<(), GateError>
        /* replaces the single active bundle, then ApprovalBook::rebase(&dyn CurrentAsk), R58, R72; apply_id = the opening_apply of approvals opened under it (APR-003 b) */;
    async fn load_probe_bundle(&self, project: ProjectId, hash: BundleHash, ir: Arc<PolicyIr>, ids: Arc<AgentIds>,
                               tap: Arc<dyn ProbeTap>) -> Result<(), GateError>;
    async fn unload_probe_bundle(&self) /* design/16, R60 */;
    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)>;   // the IR the gate evaluates; serves ExplainAgent (TRU-001)
    async fn stage_deployment(&self, agent: &AgentRef, gen: Generation, bundle: BundleHash, sandbox: Option<SandboxId>) -> Result<(), GateError>;
    async fn bind_sandbox(..); async fn commit_deployment(..); async fn end_sandbox(..); async fn remove_agent(..);
}   // the executor's call points: design/06 §3.11 "Gate registry calls"
pub trait ProbeTap: Send + Sync { fn deliver(&self, agent: AgentId, report: serde_json::Value); } // non-blocking; design/16 §3.2
#[async_trait] pub trait ControlPlaneGuard: Send + Sync {   // design/07 §2.1
    async fn check(&self, op: ControlPlaneOp, caller: RuntimePrincipal) -> GuardDecision;   // validate, in-memory only
    async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal);                   // post_commit → ledger
}

// Ledger sinks — design/04 §2.7 (payload types live in fort-core::ledger)
pub trait DecisionSink: Send + Sync { fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable>; } // Err ⇒ deny (LED-005)
#[async_trait] pub trait DurableSink: Send + Sync { async fn record_durable(&self, rec: LedgerRecord, t: Duration) -> Result<EntryRef, LedgerError>;
                                                   async fn force_checkpoint(&self, s: &StreamId, t: Duration) -> Result<CheckpointRef, LedgerError>; } // TRU-004
#[async_trait] pub trait EvidenceIngest: Send + Sync { async fn ingest(&self, b: IngestBatch) -> Result<IngestAck, IngestError>; } // LED-011
pub trait WriterHealthSource: Send + Sync { fn writer_health(&self) -> Option<WriterHealth>; } // GetStats; None ⇒ unknown, never Ok (SPA-461)

// Runtime — design/06 §2.7 (moved here from the adapter, R6); implemented by fort-openshell
#[async_trait] pub trait Runtime: Send + Sync {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError>;            // version, negotiated extensions (RTM-007)
    async fn ensure_project(..); async fn delete_project(..);
    async fn create_agent(&self, d: &AgentDeployment, w: &WorkspaceRef, op: OpId) -> Result<SandboxObservation, RuntimeError>;
    async fn get_agent(..); async fn update_policy(..); async fn policy_status(..);
    async fn global_policy_active(&self) -> Result<bool, RuntimeError>; // RTM-010; unsupported is unknown
    async fn stop(..); async fn start(..); async fn delete(..);
    async fn register_provider(..); async fn rotate_provider(..); async fn delete_provider(..); async fn provider_status(..);
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent>;
    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError>;  // labelled sandboxes only (RTM-003)
}
pub struct AgentRef { id: AgentId, project_id: ProjectId, project_name: ProjectName, name: AgentName }   // R80
pub struct AgentDeployment { agent: AgentRef, generation: Generation, bundle_hash: BundleHash,
                             intent: RuntimeIntent, hashes: IntentHashes, applied_by: ActorRef, apply_id: ApplyId }
pub trait DeployInputs: Send + Sync {   // injected into the adapter by fortd (R78); design/06 §3.12.2
    fn providers(&self, project: &ProjectId) -> Result<BTreeMap<ProviderName, ProviderRecord>, RuntimeError>;
    fn forbidden(&self) -> Arc<ForbiddenDestinations>; }
pub trait ReconcileTrigger: Send + Sync { fn enqueue(&self, agent: AgentId); }   // implemented by reconciler::Handle (stop switch, R78)

// Approvals seams used by the reconciler, API and Slack (design/03 §2.1; implemented by fort-warden-approvals)
#[async_trait] pub trait StopSwitch: Send + Sync { async fn stop(..); async fn release(..); fn is_stopped(..); fn subscribe(..); }
pub trait GenerationListener: Send + Sync { fn superseded(&self, a: AgentId, old: Generation); }
// The one step-up interface (design/03 §2.4, R86); implemented by fort-authn, driven by the API (M05e)
#[async_trait] pub trait OidcStepUp: Send + Sync { async fn begin(..) -> Result<DeviceStart, StepUpError>;
    async fn await_proof(..) -> Result<StepUpProof, StepUpError>; fn forget(&self, id: ChallengeId); }
pub trait PermissionCheck: Send + Sync { fn check(&self, c: &Caller, p: Permission, t: AuthzTarget) -> bool; } // authz implements; fail closed

// Seams for later features (no-op implementations in v0)
#[async_trait] pub trait Signal: Send + Sync { fn id(&self) -> SignalId; async fn assess(&self, c: &DecisionContext) -> SignalOutcome; } // None|Ask|Stop — never Allow
pub trait Limiter: Send + Sync { fn check_and_reserve(&self, c: &DecisionContext) -> LimitOutcome; fn release(&self, r: Reservation); }

// ───────────── fort-warden-policy — design/01 §2.9, §3.1 ─────────────
pub trait PolicyEngine: Send + Sync {
    fn id(&self) -> EngineId;                                                        // "cedar@4.14.<patch>"
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError>;
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict;
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict;   // reserved; v0 → Error{Unsupported}
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError>;           // design/05
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict;           // humans & service accounts
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts;                            // `policy compile --emit`
}
pub struct Verdict { outcome: VerdictOutcome, engine: EngineId, bundle_hash: BundleHash, ir_version: u32 }
pub enum VerdictOutcome { Allow{rules}, Ask{rules, reason, options}, Deny{rules, reason}, Error{failure} } // Error ⇒ deny
pub fn compile(source: &BundleSource, env: &CompileEnv) -> Result<Compiled, Vec<Diagnostic>>;   // YAML → core PolicyIr + RuntimeIntents;
                                                     // env.engine: Arc<dyn PolicyEngine> (the Cedar engine, injected by the caller — R78)

// ───────────── fort-warden-inspect (pure) — design/02 §2.5 ─────────────
pub fn parse_mcp(req: &HttpView<'_> /* method, headers, body */, limits: &ParseLimits) -> Result<McpMessage, ParseError>;
pub fn canonical_call(server: &ServerRef, call: &McpToolCall) -> Result<CanonicalCall, ParseError>; // RFC 8785 JCS of {server, tool, arguments}
pub fn grant_hash(agent: &AgentId, gen: Generation, c: &CanonicalCall) -> GrantHash; // MCP-004
pub fn call_hash(c: &CanonicalCall) -> Hash32;                                       // design/04 §3.1

// ───────────── fort-openshell (adapter internals) — design/06 §3.12 ─────────────
pub fn compile_runtime_policy(intent: &RuntimeIntent, ctx: &DeployContext) -> Result<CompiledSandbox, CompileError>;
pub struct DeployContext { agent_id: AgentId, generation: Generation, bundle_hash: BundleHash, host: HostEnv,
                           providers: BTreeMap<ProviderName, ProviderRecord>, forbidden: Arc<ForbiddenDestinations> }  // both from DeployInputs (R78)   // RuntimeIntent: design/01 §2.8 only (R62)

// ───────────── fort-store — design/15 §2.5 (authoritative trait and unit-of-work list) ─────────────
pub trait MetaRepo; pub trait LabelRepo; pub trait LedgerOutboxRepo;   // settings/plugins/integration_outbox: tables only in v0 (R66)
pub trait ProjectRepo; pub trait BundleRepo; pub trait AgentRepo; pub trait SandboxMapRepo;
// AgentRepo::transition: CAS on (status, generation); `AgentTransition.read_deployment: Option<DeploymentRead>` also
// requires the row's deployment (bundle, intent hashes, apply) to be unchanged (coordinator decision on #184, issuecomment-6707264943).
pub trait RuntimeOpRepo; pub trait ToolServerRepo; pub trait ToolSecretRepo; pub trait ProviderRepo; pub trait IdentityRepo;
// IdentityRepo::claim_placeholder: a placeholder's first OIDC sign-in sets display and clears placeholder, once (no outbox; coordinator decision on #255).
pub trait LocalAccountRepo; // M25a: atomic account/setup/epoch operations, design/15 §2.2.3
pub trait StepUpRepo; pub trait ApprovalRepo; pub trait GrantRepo; pub trait StopRepo;
pub trait LedgerRepo;   // ledger.db
pub trait ProbeRepo;    // rows of the reserved project `fort-probe` only (R79; design/15 §2.5.3)

// ───────────── fort-reconciler — design/06 §3.1, §3.5.1, §3.11 ─────────────
impl Reconciler { pub fn spawn(deps: ReconcilerDeps) -> Handle; }
// M08e2b shared control: mandatory ReconcilerDeps.control + ReconcilerDeps.probes.
impl RestrictionControl {
    pub fn new(cancel: CancellationToken) -> Arc<Self>;
    pub fn wrap_runtime(self: &Arc<Self>, inner: Arc<dyn Runtime>) -> Arc<dyn Runtime>;
    pub fn bootstrap(self: &Arc<Self>, deps: &ReconcilerDeps) -> Result<(), ControlError>;
    pub fn snapshot(&self) -> RestrictionSnapshot;
    pub async fn ready(&self) -> Result<(), ControlError>;
} // snapshots/readiness are knowledge, never permission to write
pub struct RestrictionSnapshot {
    pub epoch: u64, pub inventory_ready: bool, pub connected: bool, pub governed: bool,
    pub global_policy_active: Option<bool>,
}
pub enum ControlError { Cancelled, ContextMismatch }
impl Handle {   // also implements core ReconcileTrigger
    pub fn enqueue(&self, k: QueueKey); pub fn enqueue_all(&self);
    /// R79: runs the normal executor steps (op journal, intent entries, write intents, GateRegistry calls) for exactly
    /// these probe rows; returns when every sandbox is Ready or the deadline passes.
    pub async fn deploy_probe(&self, p: ProbeDeployment, deadline: Instant) -> Result<ProbeDeployed, ReconcileError>;
    pub async fn remove_probe(&self, probe: &ProbeIds) -> Result<(), ReconcileError>;
}

// Tool startup diagnostics (SPA-506): DockerToolHost::{failed_startup_logs,view} are inherent
// methods, not new ToolHost methods. Memory-only opaque StartupSnapshot leases use the existing
// tools:manage log RPC with explicit request field 5 / per-chunk confirmation field 3. The raw
// Docker::startup_output / checked StartupOutput constructor never mint a redacted snapshot.
// A matching actual initial exit may overlay API state_reason; persisted enums remain unchanged.
// ───────────── fort-toolhost — design/10 §2.2 (the only ToolHost definition) ─────────────
#[async_trait] pub trait ToolHost: Send + Sync { async fn ensure(..) -> Result<ToolServerStatus, ToolHostError>; async fn remove(..);
    async fn status(..); async fn adopt(..); fn endpoint(..); fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus>; }
```

---

## D. Fort API (`proto/fort/v1`)

gRPC (tonic) over TLS on `api.listen` (default `127.0.0.1:7443`) and, without TLS, on the admin socket. Every RPC carries a required permission via `(fort.v1.permission)` and a scope rule via `(fort.v1.scope)`; the authz tower layer refuses calls whose principal lacks the permission in the resolved scope (RBAC-003). Special permission values: `authenticated`, `none` (only `Health` and `GetAuthConfig`), `step_up` (reserved; no v0 RPC). Final protos, scope sources and the error model: [`design/06`](design/06-control-plane-api-and-reconciler.md) §2.

| Service | RPC | Permission |
|---|---|---|
| PolicyService | `ValidateBundle`, `DiffBundle`, `GetActiveBundle`, `GetRule` | `policy:read` |
| | `ExplainAgent` (agent card, design/16) | `agents:read` (agent's project) |
| | `ApplyBundle` | `policy:apply` + per diff: `projects:create/delete`, `agents:create/delete`, `tools:manage` (RBAC-005) |
| ProjectService | `ListProjects`, `GetProject` | `projects:read` |
| AgentService | `ListAgents`, `GetAgent`, `WatchAgents` | `agents:read` |
| | `RestartAgent` | `agents:restart` |
| | `StopAgent` | `agents:stop` (agent's project) |
| | `StopAll` | `agents:stop` (global scope) |
| | `ReleaseAgent`, `ReleaseAll` | `system:admin` |
| ToolService | `ListToolServers`, `GetToolServer`, `ListToolSecrets` | `tools:read` |
| | `PutToolSecret` (client stream), `DeleteToolSecret`, `GetToolLogs` (server stream), `RestartTool` | `tools:manage` |
| ApprovalService | `ListApprovals`, `GetApproval`, `WatchApprovals` | `approvals:read` |
| | `BeginDecision` | `approvals:decide` → starts a step-up; never decides |
| | `GetChallenge`, `CancelChallenge` | `approvals:decide`, challenger only (status / cancel of the server-side step-up) |
| LedgerService | `QueryLedger`, `ListStreams`, `GetCheckpoint`, `VerifyRange` | `ledger:read` |
| | `ExportLedger` (stream) | `ledger:export` |
| IdentityService | `WhoAmI`, `LinkSlackUser` (self-service, two-sided, AUTH-011), `UnlinkSlackUser` (self; others need `identities:manage`) | `authenticated` |
| | `ListPrincipals`, `ListRoles`, `ListRoleBindings`, `ListTokens` | `identities:read` |
| | `CreateServiceAccount`, `DeleteServiceAccount`, `IssueToken`, `RevokeToken`, `DisablePrincipal`, `EnablePrincipal` | `identities:manage` |
| | `PutRole`, `DeleteRole`, `BindRole`, `UnbindRole` | `roles:manage` (+ anti-escalation, RBAC-008) |
| ProviderService | `ListProviders`, `GetProvider` | `providers:read` |
| | `RegisterProvider`, `RotateProvider` (client streams), `DeleteProvider` | `providers:manage` |
| SystemService | `Health`, `GetAuthConfig` | `none` |
| | `GetRuntimeInfo`, `GetStats` | `system:read` |
| | `RunProbe` (`doctor --probe`, design/16) | `system:admin` |

No client-callable RPC completes an approval: fortd holds the OIDC device code, polls the IdP and applies the decision itself (APR-001, F3).

**Permission catalogue (v0):** `projects:{read,create,delete}`, `agents:{read,create,delete,restart,stop}`, `tools:{read,manage}`, `policy:{read,apply}`, `approvals:{read,decide}`, `ledger:{read,export}`, `providers:{read,manage}`, `identities:{read,manage}`, `roles:manage`, `system:{read,admin}`. Global-only (never granted by a project binding, RBAC-009): `projects:create`, `identities:*`, `roles:manage`, `system:*`. `providers:*` are project-scoped.

**Built-in roles:** `admin` = all. `operator` = `projects:read`, `agents:*`, `tools:*`, `policy:*`, `approvals:*`, `ledger:read`, `providers:read`. `approver` = `approvals:*`, `agents:read`, `tools:read`, `ledger:read`, `projects:read`. `viewer` = every `:read`. Custom roles = any subset. Bindings: `{subject: user|group|service_account, role, scope: global | project:<id>}`. Roles and bindings are changed only through `IdentityService` (RBAC-006). Semantics: [`design/05`](design/05-identity-and-rbac.md).

---

## E. Data model (summary)

[`design/15`](design/15-data-model-and-extensibility.md) is authoritative for every table, column, constraint, index and repository trait; this section is only the map.

- **Rules** (design/15 §2.1): `org_id TEXT NOT NULL DEFAULT 'default'` on every tenant-scoped table (ARC-012); additive-only migrations with an `arc:destructive` marker for the second step of a column removal (ARC-011, ARC-013); versioned JSON specs (`spec_json` + `spec_version`), exact hashed bytes as `*_jcs`; ULID ids as TEXT, `TimestampMs` INTEGER times, SHA-256 as 32-byte BLOBs; every `*_by` column is an `ActorRef`; soft delete for projects, agents and tool servers (a re-added name is a new id); portable SQL subset so Postgres is a driver swap (ARC-016).
- **`state.db`** (WAL, `foreign_keys=ON`): projects, bundles / applies / active bundle, agents, sandboxes, runtime ops, tool servers and tool secrets (sealed), providers (names and non-secret params only), principals / groups / Slack links / tokens / roles / role bindings, local accounts / hashed setup tickets (M25a; no sessions on disk), step-up challenges, approvals / decisions, grants, stops, plus `schema_meta`, `settings`, `plugins`, `labels` and `integration_outbox` (`settings`, `plugins` and `integration_outbox` are created by migration 0001 but have no repository, fake or maintenance job in v0; those arrive with their first feature, R66).
- **`ledger_outbox`** (in `state.db`): facts that must be atomic with a state change — approval decisions, grants, stops, identity and role changes, applies, provider changes — write an outbox row in the same `state.db` transaction; one drainer appends them to `ledger.db` idempotently (entry `source_ref = outbox:<id>`). Gate decisions go straight to the ledger writer channel (LED-005, LED-017, R4).
- **`ledger.db`** (separate file so ledger writes never contend with the hot path): `entries` (`entry_jcs`, `prev_hash`, `hash`, `ts_ms`, `payload_version`, query columns), `checkpoints` (`head_hash`, `checkpoint_jcs`, signature), `streams`, `ocsf_seen`, `ledger_meta`, `ledger_keys`. Immutability triggers allow deletes only during retention purge (LED-002).
- **Streams:** `agent:<id>`, `tools:<id>`, `system` (daemon, apply, identity and roles, global stop, providers, keys, exports, relay rejections) and `gateway` (OCSF events with no known sandbox). Entry kinds, payloads, hashing and checkpoints: [`design/04`](design/04-evidence-ledger.md) §2–§3.
- **Plugins** own namespaced `ext_<plugin>_*` tables with their own migration set, run after core migrations (ARC-015; v0.x).

---

## F. Core flows

### F1. Apply

```mermaid
sequenceDiagram
  participant CLI as fort apply
  participant API as fortd API
  participant C as policy compiler
  participant R as reconciler
  participant OS as OpenShell gateway
  participant V as interceptor "fort" (validate)
  participant A as interceptor "fort-audit"
  participant L as ledger
  CLI->>CLI: validate locally (same compiler)
  CLI->>API: ApplyBundle(bundle tar, expected_active_bundle_hash)
  API->>API: authz: policy:apply + per-diff permissions (RBAC-005)
  API->>C: compile(source, CompileEnv) → PolicyIr + RuntimeIntents (+ diagnostics)
  API->>API: stage_apply; commit_apply = one state.db tx: active bundle, desired rows, bundle_applied outbox row
  API->>L: outbox drainer appends system: bundle_applied {hash, diff, by}
  API->>R: new desired state (gate first swaps its active bundle via GateRegistry::load_bundle and rebases pending approvals and grants — rules-only changes need nothing more, R58, R72)
  R->>L: agent:<id>: deploy_requested (durable, RTM-011)
  R->>OS: CreateSandbox / UpdateConfig (operator mTLS, request_id = op id, write intent registered)
  OS->>V: Evaluate(validate) — pinned operator + matching intent (ICP-001, ICP-004)
  V-->>OS: allow
  OS->>OS: ValidateConfig on our middleware entry (ENF-019)
  OS-->>R: sandbox id, policy version+hash
  OS->>A: Evaluate(post_commit)
  A->>L: agent:<id>: runtime_sandbox_committed / runtime_policy_committed
  R->>L: agent:<id>: deployed {generation, sandbox_id}
```

Compiler guarantees (CONTRACTS `POL-*`, design/01): every agent declares `image` by digest, `binaries` and `command` (POL-003); provider attachments limited to declared providers (POL-004); MCP endpoints set `mcp.versions` and the body limit (`json_rpc_max_body_bytes`, 1 MiB ceiling, R14) explicitly (POL-005); exactly one Fort gate entry `network_middlewares["fort"]` selecting the relay host with `config = {agent_id, generation, bundle_hash, kind:"mcp"}`, where `bundle_hash` is the bundle that last changed this agent and is only a deployment identity — the gate always evaluates the active bundle's rules (POL-006, ENF-023, R9, R58); `enforcement: enforce` everywhere, never `tls: skip`, exact tool names (POL-019); OpenShell's baseline filesystem paths always compiled in (RTM-012; M0 L-F4/L-A5: OpenShell neither syncs nor enriches the policy at v0.1.5, and without the paths the workload cannot run); **reject any bundle that gives an agent egress to (or a credential for) the backend of a governed tool server** (POL-007). Generated policy shape: design/06 §3.12.3 (R34).

### F2. Governed MCP tool call

```mermaid
sequenceDiagram
  participant A as agent (sandbox)
  participant P as OpenShell supervisor proxy
  participant G as fort-mcp gate
  participant RL as relay
  participant T as tool server
  participant L as ledger
  A->>P: POST host.openshell.internal:7450/tools/ops/mcp  tools/call restart_deployment {...}
  P->>P: L4 + MCP L7 prefilter (method/tool allowed?)
  P->>G: EvaluateHttpRequest(sandbox_id, config, target, headers, body) + extension JWT
  G->>G: JWT sandbox_id == context (ENF-002); reserve ledger slot; entry identity (ENF-001); stop switch; parse; signals; limiter; Cedar on the ACTIVE bundle (ENF-023)
  alt allow
    G-->>P: ALLOW + x-fort-attest (claims, design/02 §7)
    P->>RL: request (+ attest)
    RL->>RL: verify attest, decision id single-use
    RL->>T: forward (credentials live in the tool container)
    T-->>A: result
    RL->>L: agent:<id>: tool_call_result {status}
  else ask, grant exists
    G->>G: consume grant (atomic, ENF-007)
    G-->>P: ALLOW + attest
  else ask, no grant
    G->>G: open/reuse approval (ENF-008)
    G-->>P: DENY reason_code=arc_ask_<approval-id>
    P-->>A: 403 {"error":"middleware_denied","reason_code":"arc_ask_..."}
  else deny
    G-->>P: DENY reason_code=arc_deny_<rule reason> | arc_deny_no_matching_rule | arc_stop_* | arc_fail_*
  end
  G->>L: agent:<id>: tool_call_decided {decision id, items[] (call hash, verdict, rule ids), active bundle hash, deployment bundle hash, engine}
```

Hot-path budget: p99 < 20 ms inside the gate (no network I/O; grant lookup is an in-memory index with atomic write-through). If the ledger slot cannot be reserved the gate denies `arc_fail_ledger_backpressure` / `_unavailable` / `_disk` — no unrecorded decisions (LED-005, LED-019). Batches (MCP 2025-03-26): any deny → deny the batch; every ask in a batch opens its own approval and the batch is denied (ENF-012). Reason-code vocabulary: design/02 §8.1 (R33); what an agent sees on retry after a decision: design/03 §3.17.

**M25 session boundary (adopted target; M25b).** Local browser sessions are
principal+epoch records, with the same cookie, Origin/CSRF and restart limits as
OIDC sessions. Every admitted request rechecks account state, enabled state and
epoch through authn. A separate console entry accepts only authn's opaque verified
capability into the same permission checks. TCP API/admin-socket entries never
accept cookies, local-password headers or injected caller extensions.

### F3. Approval with step-up

```mermaid
sequenceDiagram
  participant G as gate
  participant AP as fortd approvals + authn
  participant S as Slack
  participant H as human
  participant M as MCP client / CLI
  participant IdP as OIDC issuer
  G->>AP: open approval (call, rule, agent, generation, expires_at)
  AP->>S: approval card (args rendered as quoted data, APR-008)
  AP-->>M: WatchApprovals event
  alt Slack
    H->>S: press Approve (linked Slack user)
    S->>AP: interaction (Socket Mode) with Fort action MAC (APR-013)
    AP->>AP: principal = linked user; approvals:decide in scope; not self (APR-002/003)
  else MCP / CLI
    M->>AP: BeginDecision(approval, approve, scope)
    AP->>IdP: device authorization (fortd keeps the device code)
    AP-->>M: user code + verification URL; challenge bound to approval+hash+decision+scope (APR-011)
    H->>IdP: sign in, confirm (MFA per IdP)
    AP->>IdP: fortd polls the token endpoint itself
    AP->>AP: validate ID token: sub = challenger, auth_time ≤ 120 s, echoed nonce matches (APR-012)
    M->>AP: GetChallenge(challenge) — status only, never a proof
  end
  AP->>AP: one state.db tx: decision + grant + challenge consumed + ledger_outbox rows (APR-006)
  Note over G: agent retries → grant matches → allow
```

A bearer token alone never completes a decision, and no client RPC completes one (APR-001). A Slack press by a linked user counts as the step-up **[decision] O3**; denying also needs a step-up **[decision] O4**; one-person installs apply through a CI/bootstrap service account so the approver is a different principal **[decision] O2**. The adopted local alternative (M25c) is a dedicated same-origin browser confirmation with active same-principal session, current epoch, fresh password and challenge-bound decision; the ordinary SPA and CLI/MCP cannot complete it. OIDC-only requirements and every self-approval/quorum/probe rule remain intact. Detail: [`design/03`](design/03-approvals-and-step-up.md) and [`design/18`](design/18-local-accounts.md).

### F4. Model call (v0)

The agent calls its provider host with a placeholder credential. The supervisor proxy allows it only if the host belongs to a provider declared for this agent and the calling binary is listed (`arc_llm_<name>` rules; served profiles declare `binaries: []`, PRV-003); OpenShell then injects the real credential: a header for API-key providers; **Bedrock** SigV4 only via a policy endpoint with `credential_signing` plus an AWS-credential profile (OpenShell's stock bedrock profile is bridge-only), with STS credentials refreshed by the gateway; **Vertex** a gateway-refreshed access token — OpenShell special-cases profile id `google-vertex-ai`, so under Fort's profiles the key file is never injectable and SDKs relying on Application Default Credentials are unsupported in v0 (R19). Fort serves the profile catalogue to the gateway through its interceptor (`SnapshotProviderProfiles`, PRV-007, R20). No Fort code is on this path; OpenShell's OCSF `HttpActivity` lands in the agent's ledger stream. Model-name allowlists (`ModelCallGate`) are post-v0. Detail: [`design/08`](design/08-model-providers.md).

### F5. Evidence ingestion

OpenShell (gateway + supervisors) → OTLP logs → `127.0.0.1:7417` (receiver in `fort-openshell::otlp`) → bearer check (LED-007) → `EvidenceIngest` → dedupe on `ocsf.metadata.uid` → sandbox id ⇒ agent stream (unknown sandbox ⇒ `gateway`, LED-012) → append (`kind = ocsf`); `openshell.ocsf.gap` → `kind = loss` with the dropped count (LED-004). Success is returned only after commit (LED-011). Checkpoints every 1,000 entries or 60 s per stream, Ed25519-signed. `fort ledger export` → manifest + JSONL + checkpoints + keys; `fort ledger verify PATH` runs fully offline (LED-003, LED-015). Detail: design/04.

### F6. Stop switch

`StopAgent` (`agents:stop` in the project) / `StopAll` (`agents:stop` at global scope): applied to the gate's in-memory stop set **before** returning (STP-001; subsequent calls deny `arc_stop_agent|all`), persisted with refused approvals, revoked grants and failed challenges in one transaction (STP-003, STP-005), then `Runtime.stop` within 5 s (STP-006). Survives restart (loaded before the gate binds, STP-002). `ReleaseAgent` / `ReleaseAll` need `system:admin` (STP-004); a released agent restarts in place (same generation, or a new one if its sandbox was deleted) and nothing from before the stop matches, because the stop revoked its grants (STP-005, STP-008). Detail: design/03 §3.13.

### F7. Startup and shutdown order

1. `fortd` validates config and key files (SEC-005), then opens stores: for each of `state.db`, `ledger.db` with pending migrations it writes a `VACUUM INTO` backup, checks it (`integrity_check` for `state.db`; `quick_check` plus hash-chain and checkpoint re-verification for `ledger.db`), then migrates, extending its start timeout meanwhile (OPS-004, OPS-009, R26, M0 finding 14); a schema newer than the binary exits 78 (OPS-018). Plugin migrations run after core migrations (ARC-015, v0.x).
2. Ledger checks (LED-018); staged applies are recovered (committed if their bundle and diff are stored, else aborted — design/06 §3.13); active bundle, stops, grants and pending approvals are loaded.
3. Binds `:7444`, `:7417`, both interceptor sockets, the admin socket, `:7450`, `api.listen` and `127.0.0.1:7449`; writes `daemon_start`; then `sd_notify(READY=1)` (OPS-003).
4. systemd starts the gateway (`After=fortd`), which calls `Describe` on the middleware and on both interceptor registrations and refuses to start if any fails (M0 L-A6). Every gateway restart stops and restarts every sandbox, i.e. restarts every agent; a gateway crash leaves them StartFailed until the reconciler stops and starts each (M0 L-A8; accepted for v0, design/11 §3.15).
5. Reconciler waits for `Runtime.info()` (expected version, both interceptors and the middleware negotiated — RTM-007), adopts labelled sandboxes (RTM-003), converges. Crash restarts are OpenShell's `restart_policy`; after 10 consecutive crashes the reconciler stops the agent (RTM-015, R11).
6. Shutdown: stop accepting API calls → drain gate (≤ 5 s) → flush ledger, write `daemon_stop` → exit. While `fortd` is down, governed tool calls fail closed: OpenShell v0.1.5 dials the relay (inside `fortd`) before it calls the middleware, so the agent's connection is closed with no response and OCSF records the refused dial (SPA-661); nothing is forwarded; `daemon_start` records the downtime window on return.

### F8. Trust you can check (TRU-001…004)

`fort explain agent` / `PolicyService.ExplainAgent` / MCP `explain_agent` render the agent card with the pure `fort-warden-policy::card::agent_card(&PolicyIr, &AgentKey)` over the gate's loaded **active** IR (`GateRegistry::active()`, so the card is what the gate enforces, ENF-023). `fort doctor --probe` / `SystemService.RunProbe` runs `fort-api::probe::ProbeRunner` (R70): two probe agents in the reserved project `fort-probe` (skipped by the reconciler, design/06 §3.5.1), compiled by the normal compiler (with `CompileEnv.allow_reserved_projects`) from a generated bundle that the gate holds in a separate probe-only slot (R60), attempt every TRU-003 escape from inside their sandboxes while fortd makes the host-side relay attempts; the run is recorded as `system: probe_run` and covered by a forced checkpoint (TRU-004). Detail: [`design/16`](design/16-trust-features.md).

---

## G. Security and keys

All Fort keys live under `/var/lib/fort/keys` (0700) unless noted; owners and modes per file are SEC-005 (design/11 §3.3, design/12 §6, R25, R37).

| Key / secret | Where | Used for |
|---|---|---|
| Ledger checkpoint key (Ed25519) | `keys/ledger.ed25519` (public: `keys/ledger.pub`) | signing checkpoints, export manifests, purge entries |
| Attestation key (HMAC-SHA256, 32 B) | `keys/attest.key` | gate → relay attestation (design/02 §7) |
| Slack action MAC key (32 B) | `keys/slack-action.key` | MAC on approval-card button values (APR-013) |
| Tool secret KEK (32 B) | `keys/toolsecrets.kek` | AES-256-GCM sealing of tool credentials (TLH-005) |
| Gateway JWT keypair + `gateway_id` | `/etc/openshell/jwt/signing.pem` (openshell 0600), `public.pem`, `kid` (0644, read by fortd) | extension JWTs to our gate and interceptor (ENF-014, ICP-005) |
| Local CA key | `keys/ca.key` (CA certificate `/etc/fort/ca.pem`, 0644) | issuing the API and gate leaves (`/var/lib/fort/tls/api.*`, `mcp-gate.*`) |
| fortd operator client cert | `keys/openshell-operator.{pem,key}` (gateway CA `/etc/openshell/tls/ca.pem`) | fortd → gateway mTLS (only holder, OPS-008) |
| OTLP bearer | `keys/otlp.token` (also `/etc/fort/openshell-gateway.env`, root 0600) | OpenShell → `:7417` |
| Token pepper | `keys/token.pepper` | local token hashing (AUTH-002) |
| `a2a.key` | `keys/a2a.key` — reserved, created post-v0 | per-callee A2A bearers (design/13) |
| Slack app/bot tokens | `/etc/fort/secrets/slack.app_token`, `slack.bot_token` | Socket Mode |

Each key has one purpose (SEC-010). Rotation: `fort up --rotate <key>` (design/11 §3.5); KMS/HSM backends v1.

Interceptor in v0 (design/07): interceptable writes allowed **only from fortd's pinned operator certificate with a matching single-use write intent**; always denied: `SubmitPolicyAnalysis` with proposals, every draft-chunk RPC, `proposal_approval_mode=auto`, global `UpdateConfig`, other setting mutations and merge operations, sandbox-principal policy writes, `Attach/DetachSandboxProvider`, and `ExposeService` (the A2A track adds an fortd-only exception, R27). `post_commit` writes reach the ledger through `fort-audit`. Bundle signatures and a signature-checking interceptor are v1.

OIDC for the CLI and OIDC step-up is **device flow** (CLI sign-in and step-up). The one browser redirect is the operator console's sign-in (authorization code + PKCE on `console.listen`, enabled by default; design/17 §3.1, owner decision D1, PR #146); the console's OIDC step-up reuses the device flow (D2); the adopted M25c local method follows design/18 §4. The CLI pins the fortd CA fingerprint on first `fort login` (TOFU) and refuses changes without `--reset-trust` (AUTH-003). The legacy OIDC-mode bootstrap admin is a service account whose 24 h token is written only to the invoking user's credential file (AUTH-009). The adopted M25d local-mode bootstrap is exclusive with that path: protected single-use temporary credentials create a local human, not a token. A separate local-password pepper purpose is implemented in M25b; it never reuses the token pepper.

---

## H. Dev stack

| Area | Choice |
|---|---|
| Toolchain | Rust 1.95.0 (`rust-toolchain.toml`), edition 2024, MSRV 1.94 |
| Async | tokio 1.54; futures-core 0.3 (the `Stream` trait only: `fort-core::runtime::BoxStream`) |
| gRPC | tonic 0.14, prost 0.14, prost-types 0.14, tonic-prost-build 0.14 (same line as OpenShell), tonic-types (rich errors), prost-reflect (authz layer), protox 0.10 (pure-Rust proto compiler for `fort-proto`'s build script, no `protoc`) |
| HTTP | axum 0.8 (relay, health, metrics), hyper 1, rustls 0.23 |
| Storage | sqlx 0.9 (sqlite; postgres later), migrations embedded |
| Policy | cedar-policy 4.14 |
| MCP server (operator) | rmcp 3.6 |
| OTLP receiver | opentelemetry-proto 0.33 (tonic `LogsService`), in `fort-openshell` only |
| Docker | bollard |
| Host interfaces | nix (feature `net`, `nix::ifaddrs::getifaddrs`; `fort-toolhost` only — safe wrapper under `#![forbid(unsafe_code)]`, R104) |
| Crypto | ed25519-dalek 3, hmac + sha2, aes-gcm, zeroize, serde_jcs (RFC 8785), argon2 0.6 |
| Identity | openidconnect (device flow), jsonwebtoken 11 (`aws_lc_rs` backend). `openidconnect` brings `rsa`, under a reasoned `deny.toml` ignore of RUSTSEC-2023-0071 (public-key verification only; owner-approved, SPA-186), and via `p256`/`p384` brings `crypto-bigint` 0.5, under an ignore of RUSTSEC-2026-0387 on the same basis (owner-approved 2026-10-24) |
| Slack | slack-morphism 2.31 (Socket Mode) |
| CLI | clap 4.6, miette 7 |
| Schema, errors, ids | schemars 1.2, thiserror 2, ulid 3 |
| Quality | clippy `-D warnings`, rustfmt, cargo-nextest, cargo-deny, insta, proptest, cargo-fuzz, buf, cargo-public-api |
| CI | GitHub Actions: lint+test (x86_64, arm64); e2e on Ubuntu 24.04 + Docker + OpenShell v0.1.9; weekly conformance vs OpenShell stable |
| Release | static binaries (x86_64, arm64), install script, `ghcr.io/spawningpool/fort-examples/*` images, SBOM, signed release manifest |
| Fort's own telemetry | journald logs, Prometheus `/metrics` on `127.0.0.1:7449` (unauthenticated, loopback only; scrape via a local agent). No phone-home. |

Exact versions are pinned in `[workspace.dependencies]`; bumping one is its own PR.

---

## I. Seams for later features

| Capability (later) | Seam present in v0 | Target |
|---|---|---|
| Detectors, tool/description scanners, SIEM/EDR alarms, KYA | `Signal` trait; ordered registry in config; outcomes can only raise (ENF-004) | v0.x |
| Rate, count, step, spend, token limits | `Limiter` trait; `limits:` reserved in schema (POL-012 rejects it in v0) | v0.x |
| Model-name allowlists, prompt masking, token budgets | `ModelCallGate`, `PolicyEngine::decide_model_call`, reserved `fort-model` registration | v0.x |
| Two-person approvals and policy changes | approvals built in v0: `ask.quorum` → `required_approvals`, `approval_decisions`, distinct-approver check (design/03 §3.15); for policy changes the `step_up` RBAC value is reserved (O1) | v0 (approvals, owner 2026-11-04), v1 (policy changes) |
| Tool pinning and scanning | response shell reserved in `fort-openshell`; tool fingerprints in tool-server specs | v0.x |
| Leak scanning and masking | `GateDecision` extensible to `Transform{body}` (OpenShell supports replacement bodies) | v0.x |
| Taint / provenance | ledger keeps canonical inputs and results status; `provenance`/`taint` reserved in the entry schema | v1 |
| Rule simulation and replay | pure `PolicyEngine` + reference evaluator + canonical inputs in the ledger | v0.x |
| Traps (canaries, decoy tools) | toolhost can run a decoy server; a `Signal` flags canary hits | v0.x |
| Sub-agents, agent-to-agent | relay paths `/agents/<id>/mcp`, attestation claim `x`, `agents.parent_id`, `exposes`/`calls`/`parent` reserved (design/13) | after the Japan pack |
| Evidence packs, control maps | versioned export format (`profile`, `attachments` reserved) | JP (FISC/FSA map), v1 (other crosswalks) |
| Device signer, passkeys | step-up abstraction in `fort-authn` | v1 |
| Postgres, multi-org | repository traits, portable SQL, `org_id` everywhere (design/15) | v0.x / later |

Full list of the planned features: [`roadmap.md`](roadmap.md) §1.

### Plugin model

Third-party plugins (signals/detectors, limiters, notifiers, step-up providers, tool-server types) run as **separate processes or containers speaking a versioned gRPC contract** (`proto/fort/plugin/v1`), mirroring OpenShell's extension model: `Describe` (name, version, capabilities, protocol version) plus one service per plugin kind. Built-in implementations use the same Rust traits in-process. Properties: any language, crash-isolated, no Fort rebuild, registered in config and the `plugins` table, every plugin call bounded by a timeout and **fail-closed** (a signal plugin that times out raises to ask). Plugins have no direct database access; their storage is `ext_<plugin>_*` tables through the host (ARC-015, design/15 §2.6). In v0 only the traits, the `plugins` table and the storage rules exist; the gRPC plugin host ships with the first plugin kind (signals, v0.x).
