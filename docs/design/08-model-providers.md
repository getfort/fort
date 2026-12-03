# 08 — Model providers (profiles and credential registration)

Status: draft for build, 2026-10-22. Owner prefix: **PRV**. Crates: `fort-openshell` (profile templates, rendering, runtime calls), `fort-api` (`ProviderService`), `fort-warden-policy` (provider attachment compile rules), `bins/fort` (CLI). Reads: [`../SPEC.md`](../SPEC.md) §3.3, §3.6; [`../architecture.md`](../architecture.md) §A, §C, §D, §F4; [`../CONTRACTS.md`](../CONTRACTS.md) PRV-*, POL-004, POL-007, RTM-005, API-002, ICP-001…003; [`../openshell-extension-points.md`](../openshell-extension-points.md) §8.

Markers: **[live]** = confirm in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

Agents call LLM providers directly over HTTPS with a **placeholder** credential. OpenShell's supervisor proxy admits the request only if (a) the network policy lets *this binary* reach *this host* and (b) the provider profile's endpoint binding covers the host, port and path; then it substitutes the real credential (header value; SigV4 re-signing for Bedrock, which at v0.1.5 works only through a policy endpoint with `credential_signing` plus an AWS-credential profile — OpenShell's stock bedrock profile is bridge-only; or a gateway-refreshed bearer token for Vertex, which agents must send explicitly — R19). Fort's job:

- ship **pinned, telemetry-free profile templates** for six provider kinds (PRV-001);
- let an operator **register credentials** that stream straight to OpenShell and are never persisted by Fort (RTM-005);
- **compile** each agent's declared provider list into network-policy entries that name only that agent's hosts and binaries (PRV-002, POL-004);
- handle **rotation and deletion**;
- make model calls visible in the ledger (OpenShell OCSF `HttpActivity`).

**v0 provider kinds:** `anthropic`, `openai`, `openai-compatible`, `bedrock`, `vertex`, `azure-openai`.

**v0 controls:** keys + per-agent provider list. **Not in v0:** model-name allowlists, token/spend limits, prompt inspection or masking, Entra ID (Azure AD) auth for Azure OpenAI, gcloud ADC for Vertex and any Vertex SDK that relies on Application Default Credentials (OpenShell special-cases profile id `google-vertex-ai`; with Fort's profile ids the key file is never injectable and no metadata emulation applies — R19), OpenAI/Anthropic OAuth-subscription logins (OpenShell does not support subscription tokens, extension-points §8). The seam for model-level policy is `ModelCallGate` (§3.10).

---

## 2. Interfaces

### 2.1 Domain types (`fort-core::provider`)

```rust
pub struct ProviderId(Ulid);
pub struct ProviderName(String);            // ^[a-z][a-z0-9-]{0,30}$ ; unique per project

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind { Anthropic, Openai, OpenaiCompatible, Bedrock, Vertex, AzureOpenai }

pub enum CredentialMode {
    ApiKey,                     // anthropic, openai, azure-openai, openai-compatible
    None,                       // openai-compatible only (e.g. in-VPC vLLM without auth)
    AwsAssumeRole,              // bedrock: gateway's ambient AWS credentials call sts:AssumeRole
    AwsAssumeRoleSourceKeys,    // bedrock: long-lived source keys stored as gateway refresh material
    AwsStaticKeys,              // bedrock: static access key (+ optional session token); discouraged
    GcpServiceAccount,          // vertex: service-account JSON -> gateway-minted access token
}

/// Non-secret registration parameters. Stored in state.db (params_json).
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProviderParams {
    Anthropic {},
    Openai {},
    OpenaiCompatible {
        base_url: EndpointUrl,               // https://host[:port][/path]; http:// only with allow_insecure_http and a private IP, checked at registration and again at every compile (SPA-346)
        auth: CompatAuth,                    // Bearer | Header { name } | None
        key_env: EnvName,                    // default "OPENAI_API_KEY"; never a design/01 §2.4.3 reserved name
        base_url_env: EnvName,               // default "OPENAI_BASE_URL"; never a design/01 §2.4.3 reserved name
        allowed_ips: Vec<IpNet>,             // required when host resolves to RFC 1918/ULA; never loopback/link-local
    },
    AzureOpenai {
        endpoint: EndpointUrl,               // https://<resource>.<suffix>, suffix in AZURE_SUFFIXES
        api_version: Option<String>,         // exported as OPENAI_API_VERSION when set
    },
    Bedrock {
        regions: Vec<AwsRegion>,             // 1..=8, ^[a-z]{2}(-gov)?-[a-z]+-[0-9]$
        fips: bool,                          // default false
        role_arn: Option<String>,            // required for AwsAssumeRole*; ^arn:aws(-us-gov|-cn)?:iam::\d{12}:role/.+$
        external_id: Option<String>,
        session_name: Option<String>,        // default "fort-<provider_name>"
    },
    Vertex {
        project_id: String,                  // ^[a-z][a-z0-9-]{4,28}[a-z0-9]$
        regions: Vec<String>,                // 1..=8 locations, e.g. "us-east5", "europe-west1", "global", "us", "eu"
        client_email: String,                // from the JSON key; non-secret
    },
}
pub enum CompatAuth { Bearer {}, Header { name: HeaderName }, None {} }   // serde tag "type"; empty braces so unknown members are rejected
// EndpointUrl, HeaderName and AwsRegion are core validated strings: EndpointUrl (http(s)://host[:port][/path], no user info,
// query or fragment), HeaderName (lowercase token), AwsRegion (the regex above). role_arn and Vertex project_id are
// plain strings in core; registration (M10c) applies their regexes.

pub const AZURE_SUFFIXES: &[&str] = &["openai.azure.com", "cognitiveservices.azure.com", "services.ai.azure.com"];

/// Non-secret record the compiler and API use.
pub struct ProviderRecord {
    pub id: ProviderId, pub project_id: ProjectId, pub name: ProviderName,
    pub kind: ProviderKind, pub mode: CredentialMode, pub params: ProviderParams,
    pub template_version: u32, pub profile_id: String, pub profile_sha256: [u8; 32],
    pub env: ProviderEnv,                    // names only: credential env vars + non-secret env vars
    pub status: ProviderStatus,              // Registering | Ready | Degraded{recovery} | Orphaned | Deleting
}
pub struct ProviderEnv { pub credential: Vec<EnvName>, pub plain: Vec<EnvName> }   // EnvName: core::policy_ir
pub enum ProviderStatus { Registering {}, Ready {}, Degraded { recovery: String }, Orphaned {}, Deleting {} }   // serde tag "status"

/// Rendering and endpoint derivation from the shipped templates (§2.6, §3.6). Declared in core and implemented by
/// `fort-openshell::profiles::Templates` (pure), injected by fortd, so `fort-api` (registration, CompileEnv)
/// and `fort-ledger` (OCSF `summary.provider`) never depend on the adapter (architecture §B, R78).
pub trait ProviderProfiles: Send + Sync {
    fn render(&self, p: &ProviderRecord) -> Result<RenderedProfile, ProfileError>;
    fn endpoints(&self, p: &ProviderRecord) -> Vec<HostOrNet>;               // §3.6: every host, IP literal and allowed_ips entry
    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)>;            // CompileEnv.provider_hosts
    fn shipped_env_names(&self) -> BTreeSet<EnvName>;                       // CompileEnv.provider_env_names
}
pub struct RenderedProfile { pub id: String, pub yaml: String, pub sha256: [u8; 32] }
pub struct CatalogSnapshot { pub revision: String, pub profiles: Vec<RenderedProfile> }
pub enum ProfileError { TemplateMissing, InvalidParams(String) }

/// Secret material. Never Serialize, Debug = "[redacted]", zeroized on drop (core's SecretString over zeroize::Zeroizing; no Clone).
pub struct ProviderSecret {
    pub api_key: Option<SecretString>,
    pub aws_access_key_id: Option<SecretString>,
    pub aws_secret_access_key: Option<SecretString>,
    pub aws_session_token: Option<SecretString>,
    pub gcp_private_key: Option<SecretString>,     // extracted from the JSON key by the CLI
}
```

### 2.2 CLI

```
fort provider add anthropic              [--name anthropic] [--project P] <key-source>
fort provider add openai                 [--name openai]    [--project P] <key-source>
fort provider add openai-compatible      --name N --base-url URL [--auth bearer|header:<name>|none]
                                         [--key-env OPENAI_API_KEY] [--base-url-env OPENAI_BASE_URL]
                                         [--allowed-ip CIDR]... [--project P] [<key-source>]
fort provider add azure-openai           --name N --endpoint https://<resource>.openai.azure.com
                                         [--api-version V] [--project P] <key-source>
fort provider add bedrock                --name N --region R [--region R]... [--fips] [--project P]
                                         ( --role-arn ARN [--external-id X] [--session-name S] [--source-keys-env]
                                         | --static-keys )
fort provider add vertex                 --name N --project-id GCP_PROJECT --region L [--region L]...
                                         --service-account-key-file PATH [--project P]
fort provider list        [--project P] [--json]
fort provider get         NAME [--project P] [--json]
fort provider rotate      NAME [--project P] <kind-specific secret flags as for add>
fort provider delete      NAME [--project P] [--yes]

<key-source> := --api-key-file PATH | --api-key-env VAR | --api-key-stdin      (default: prompt without echo on a TTY;
                                                                               error when stdin is not a TTY)
--source-keys-env reads AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY [/ AWS_SESSION_TOKEN] from the CLI's environment.
--static-keys    reads the same variables and stores them as static credentials (warns; see §3.2).
```

`fort provider add` and `fort provider rotate` wait `--timeout` **plus 3 minutes** (30 s + 3 min = 210 s by default; coordinator decision on #411), as `fort apply` adds its own. Their server side may wait longer than other calls before it answers: at the defaults, an add can wait 180 s (the create, the refresh's register + `refresh_ready_timeout_secs`, and a compensating delete), and a rotation 180 s (register + `rotation_wait_secs` + refresh). OpenShell v0.1.5 refreshes credentials only on a 60 s sweep (§3.1, SPA-625). So the default deadline outlasts the server only while 90 s + `refresh_ready_timeout_secs` stays under 210 s: a `providers.refresh_ready_timeout_secs` of 120 s or more needs a larger `--timeout`. Otherwise the CLI may exit 7 (unavailable: its deadline passed) while the server still finishes the call or undoes it; `fort provider get` shows which.

Secret values are **never accepted as argument values** (no `--api-key VALUE`), so they never appear in the process table or shell history (proposed PRV-004). Defaults: `--project` = the CLI's current project (`main` after `fort init`); `--name` = the kind for `anthropic` and `openai`.

Every buffer Fort owns that holds a provider or tool secret is wiped on drop, and the CLI sends each chunk as a view of its wiped buffer, never a copy (SPA-393); the transport's own buffers (tonic's encode and receive buffers, h2 framing and rustls records, in the CLI and in fortd) belong to those libraries and are not wiped (SPA-446 tracks a CLI allocator that would wipe them).

### 2.3 `ProviderService` (`proto/fort/v1/provider_service.proto`)

RPC names follow design/06 §2.3 (R7/R45); design/06 owns the final proto text (request/response naming, scope options). The messages below are this doc's semantic requirements; `proto/fort/v1/provider_service.proto` (M01h) carries them with buf lint STANDARD names (`<Rpc>Request`/`<Rpc>Response`, enum values prefixed with the enum name).

```proto
service ProviderService {
  rpc ListProviders(ListProvidersRequest) returns (ListProvidersResponse)                   { option (fort.v1.permission) = "providers:read"; }
  rpc GetProvider(GetProviderRequest) returns (GetProviderResponse)                         { option (fort.v1.permission) = "providers:read"; }
  rpc RegisterProvider(stream RegisterProviderRequest) returns (RegisterProviderResponse)   { option (fort.v1.permission) = "providers:manage"; }       // client stream
  rpc RotateProvider(stream RotateProviderRequest) returns (RotateProviderResponse)         { option (fort.v1.permission) = "providers:manage"; }       // client stream
  rpc DeleteProvider(DeleteProviderRequest) returns (DeleteProviderResponse)                { option (fort.v1.permission) = "providers:manage"; }
}

// Enum values carry their enum's prefix in the proto (PROVIDER_KIND_ANTHROPIC, CREDENTIAL_MODE_API_KEY, …).
enum ProviderKind { PROVIDER_KIND_UNSPECIFIED = 0; ANTHROPIC = 1; OPENAI = 2; OPENAI_COMPATIBLE = 3; BEDROCK = 4; VERTEX = 5; AZURE_OPENAI = 6; }
enum CredentialMode { CREDENTIAL_MODE_UNSPECIFIED = 0; API_KEY = 1; NONE = 2; AWS_ASSUME_ROLE = 3;
                      AWS_ASSUME_ROLE_SOURCE_KEYS = 4; AWS_STATIC_KEYS = 5; GCP_SERVICE_ACCOUNT = 6; }
enum SecretField { SECRET_FIELD_UNSPECIFIED = 0; API_KEY = 1; AWS_ACCESS_KEY_ID = 2; AWS_SECRET_ACCESS_KEY = 3;
                   AWS_SESSION_TOKEN = 4; GCP_PRIVATE_KEY = 5; }
enum RotationKind { ROTATION_KIND_UNSPECIFIED = 0; STATIC_UPDATE = 1; REFRESH_ROTATE = 2; REFRESH_RECONFIGURE = 3; }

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
message SandboxRotationOutcome { string agent = 1; string sandbox_id = 2; string state = 3; /* ready|pending|failed|withheld|timed_out */ }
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

Secret limits (checked while streaming, before any OpenShell call): `API_KEY` ≤ 4 KiB, AWS fields ≤ 2 KiB each, `GCP_PRIVATE_KEY` ≤ 8 KiB; total ≤ `providers.max_secret_bytes` (64 KiB); stream ≤ 64 messages; first message must be the header; duplicate header ⇒ `INVALID_ARGUMENT`. Every byte buffer is held in a `Zeroizing<Vec<u8>>`.

### 2.4 Runtime adapter: provider methods and payload types

The `Runtime` trait lives in `fort-core` with neutral types (R6) and is defined in design/06 §2.7; its implementation is `OpenShellRuntime` in `fort-openshell`. The provider methods it carries (`register_provider`, `rotate_provider`, `delete_provider`, `provider_status`) take the payload types defined here, which also live in `fort-core::provider`:

```rust
// signatures as in design/06 §2.7 (op ids, RuntimeError); shown here for the payloads only
async fn register_provider(&self, w: &WorkspaceRef, p: ProviderRegistration, op: OpId) -> Result<ProviderRef, RuntimeError>;
async fn rotate_provider(&self, w: &WorkspaceRef, r: ProviderRotation, op: OpId) -> Result<RotationReport, RuntimeError>;
async fn delete_provider(&self, w: &WorkspaceRef, name: &ProviderName, op: OpId) -> Result<DeleteOutcome, RuntimeError>;
async fn provider_status(&self, w: &WorkspaceRef, name: &ProviderName) -> Result<ProviderRuntimeStatus, RuntimeError>;
pub struct ProviderRegistration {
    pub name: ProviderName, pub profile_id: String, pub labels: BTreeMap<String, String>,
    pub credentials: BTreeMap<EnvName, SecretString>,      // static credentials (may be empty)
    pub refresh: Option<RefreshConfig>,                    // gateway-managed refresh
    pub request_id: OpId,                                  // core::runtime::OpId (UUIDv4)
}
pub struct RefreshConfig {
    pub credential_key: EnvName,                           // e.g. AWS_ACCESS_KEY_ID, GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN
    pub strategy: RefreshStrategy,                         // AwsStsAssumeRole | GoogleServiceAccountJwt
    pub material: BTreeMap<String, String>,                // non-secret material
    pub secret_material: BTreeMap<String, SecretString>,   // e.g. private_key, aws_secret_access_key
}
pub enum ProviderRotation {
    Static { name: ProviderName, credentials: BTreeMap<EnvName, SecretString>, request_id: OpId },
    RefreshRotate { name: ProviderName, credential_key: EnvName, request_id: OpId },
    RefreshReconfigure { name: ProviderName, refresh: RefreshConfig, request_id: OpId },
}
// Declared with the trait (R69, M01d):
pub struct ProviderRef { pub name: ProviderName, pub profile_id: String }
pub enum SandboxCredentialState { Ready, Failed, Withheld, Pending }          // per target receipt; Pending = wait ended
pub struct RotationReport { pub sandboxes: Vec<(SandboxId, SandboxCredentialState)> }
pub enum RefreshRecovery { Retry, Reauthorize, FixConfiguration, Investigate }
pub struct ProviderRuntimeStatus { pub recovery: Option<RefreshRecovery>, pub failure_code: Option<String> }
```

Mapping to OpenShell RPCs (`proto/openshell.proto`): `CreateProvider` (282), `UpdateProvider` (366), `ConfigureProviderRefresh` (385), `RotateProviderCredential` (395), `GetProviderRefreshStatus` (375), `DeleteProvider` (415), `GetSandboxProviderStatus` (162). All use an explicit named `workspace_scope` = the project's workspace and a `request_id` for at-most-once admission (`proto/openshell.proto:2150-2157`).

### 2.5 Profile catalog delivery (adopted, R20)

**Adopted (A): Fort's gateway interceptor vends the catalog.** The `fort` interceptor (design/07) advertises `provider_profiles = true` and implements `SnapshotProviderProfiles`; `gateway.toml` (design/11) sets

```toml
[openshell.gateway]
provider_profile_sources = [ { type = "interceptor", name = "fort" } ]
```

which makes Fort's catalog **authoritative**: imported profiles are not part of the catalog, interceptor-vended profiles are read-only through the API, and duplicate IDs fail closed (`docs/extensibility/gateway-interceptors.mdx:139-155`, `docs/how-it-works/gateways/configuration.mdx:591`). No refresh interval is configured, so every catalog read calls the interceptor and sees new profiles immediately (`crates/openshell-server/src/provider_profile_sources.rs:340-345`). `revision` = hex SHA-256 of the JCS of the sorted profile list.

Confirmed in M0 (L-F10, L-I3; `spike/evidence/L-F10/`, `L-I3/`): `ListProviderProfiles` returns exactly the served set (source `interceptor/fort`, empty scope = platform, visible from every workspace); an `ImportProviderProfiles` that got past validate would be stored but not mixed into the catalog; update/delete of served ids is refused ("managed by source interceptor/fort"). Cost: ~4 catalog reads/min per running sandbox plus bursts on create, `SnapshotProviderProfiles` p50 0.7–0.9 ms, p99 1.2 ms. **The catalog must never be empty or contain an invalid id**: an empty snapshot makes every `CreateSandbox` fail (`FAILED_PRECONDITION` "returned no profiles"), and one invalid id invalidates the whole source. Fort therefore always serves at least one profile and never serves an id that fails the §2.6 rule. Before the first provider is registered the rendered set is empty, so the snapshot always also carries a fixed credential-less sentinel profile, `arc-fort-probe-sentinel` (one endpoint `sentinel.invalid:443`, category `other`), an id no provider may render (owner, 2026-10-30; §9 item 11; M10c1 lints it locally, M18b against the real gateway).

```rust
// fort-core::provider (implemented in fort-api over ProviderRepo + ProviderProfiles; injected into the interceptor)
pub trait ProfileCatalogSource: Send + Sync {
    fn snapshot(&self) -> CatalogSnapshot;               // {revision, profiles: Vec<RenderedProfile>} — neutral types
}
// fort-openshell::interceptor implements SnapshotProviderProfiles by converting CatalogSnapshot to openshell.v1.ProviderProfile.
```

*Rejected alternative (B):* `ImportProviderProfiles` per project workspace and `UpdateProviderProfiles` on change. Weaker: the catalog is no longer exclusively ours and it needs a reconciliation loop. `fort up` does not import profiles with the `openshell` CLI (R20). A passed the M0 spike (L-F10), so B is not needed.

### 2.6 Profile templates we ship (PRV-001)

Templates live in `crates/fort-openshell/src/profiles/templates.rs`, one constant per kind (ARC-008 allows `include_str!` only for listed files), and are rendered by `ProviderProfiles::render` (core trait, implemented by `fort-openshell::profiles::Templates`; pure, deterministic). Rendered profile id: `arc-<project_name>-<provider_name>` (≤ 64 chars — Fort's own limit: OpenShell v0.1.5 accepts 65 too; charset only lowercase `a-z`, `0-9` and `-`, which `RegisterProvider` validates before anything is served, because one invalid id makes OpenShell reject the whole interceptor source and every `CreateSandbox` — M0 L-I3). Annotations on every rendered profile: `fort.io/template = <kind>@<template_version>`, `fort.io/provider-id = <ProviderId>`. Common rules for every template:

- `binaries: []` — the profile authorises no binary; "an empty list matches no binary" (`docs/how-it-works/policies/schema.mdx:113`). Egress per binary comes only from the compiled agent policy (§3.5; proposed PRV-003).
- No `discovery` section (Fort never uses `--from-existing`).
- Exact hosts only — no wildcards; region/resource/project-specific hosts are rendered from registration params.
- Static API keys use `stable_placeholder: true` so a rotation reaches running processes without a restart (`docs/how-it-works/providers/profiles.mdx` "Keep an Externally Updated Placeholder Stable"; field at `proto/openshell.proto:2385`). Fort checks `LintProviderProfilesResponse.supports_stable_placeholder` (`proto/openshell.proto:2637-2639`) at startup and refuses to register API-key providers if it is false. Confirmed in M0 (L-I4): `supports_stable_placeholder = true` at v0.1.5; with `stable_placeholder: true` a running process (placeholder `openshell:resolve:env:s<64hex>_NAME`) sent the new secret 6–8 s after the rotation call returned, without a restart; **without it** placeholders are revision-bound (`…:v<n>_NAME`) and a running process keeps sending the old secret while new processes get the new one. Every rotatable static credential is therefore compiled with `stable_placeholder: true` (API keys and all three AWS static-key credentials).
- Endpoints `protocol: rest`, `enforcement: enforce`, port 443 (except `openai-compatible`).

#### anthropic — based on `providers/anthropic.yaml` (v0.1.5)

Kept (quoted from upstream, `providers/anthropic.yaml:23-42`): `category: inference`, `inference_capable: true`, credential `api_key` with `env_vars: [ANTHROPIC_API_KEY]`, `required: true`, `auth_style: header`, `header_name: x-api-key`; endpoint `host: api.anthropic.com`, `port: 443`, `protocol: rest`, `access: read-write`, `enforcement: enforce`.
Stripped: `binaries: [/usr/bin/curl, /usr/local/bin/curl]` (→ `[]`), `discovery`. Not used: `providers/claude-code.yaml` (extra telemetry hosts, `providers/claude-code.yaml:45-54`) and the `CLAUDE_API_KEY` alias. M0 L-I11: Claude Code 2.1.308 works with this api.anthropic.com-only profile, but its telemetry now goes to **api.anthropic.com paths** (`/api/event_logging/v2/batch`, `/api/claude_code/metrics`, `/api/eval/sdk-…`, `/mcp-registry/v0/servers`, `/api/claude_cli/bootstrap`, `/api/claude_code_penguin_mode`) and to `http-intake.logs.us5.datadoghq.com` (denied), so leaving hosts out no longer stops it. PRV-001 therefore adds the opt-out environment (§3.7) and L7 path rules on the compiled endpoint (§3.6) for every agent bound to an anthropic provider (owner decision 2026-10-23); the profile itself is unchanged.

```yaml
id: arc-{{project}}-{{name}}
display_name: "Anthropic ({{name}})"
description: Anthropic inference API (Fort-managed)
category: inference
inference_capable: true
annotations: { fort.io/template: "anthropic@1", fort.io/provider-id: "{{provider_id}}" }
credentials:
  - name: api_key
    description: Anthropic API key
    env_vars: [ANTHROPIC_API_KEY]
    required: true
    auth_style: header
    header_name: x-api-key
    stable_placeholder: true
endpoints:
  - { host: api.anthropic.com, port: 443, protocol: rest, access: read-write, enforcement: enforce }
binaries: []
```

#### openai — based on `providers/openai.yaml` (v0.1.5)

Kept (`providers/openai.yaml:23-42`): credential `api_key`, `env_vars: [OPENAI_API_KEY]`, `auth_style: bearer`, `header_name: authorization`; endpoint `api.openai.com:443`, `rest`, `read-write`, `enforce`.
Stripped: curl `binaries`, `discovery`. Not used: `providers/codex.yaml` (`chatgpt.com`, `auth.openai.com`, `ab.chatgpt.com` — CLI login and experiment lookups, `providers/codex.yaml:49-69`).

```yaml
id: arc-{{project}}-{{name}}
display_name: "OpenAI ({{name}})"
description: OpenAI inference API (Fort-managed)
category: inference
inference_capable: true
annotations: { fort.io/template: "openai@1", fort.io/provider-id: "{{provider_id}}" }
credentials:
  - name: api_key
    description: OpenAI API key
    env_vars: [OPENAI_API_KEY]
    required: true
    auth_style: bearer
    header_name: authorization
    stable_placeholder: true
endpoints:
  - { host: api.openai.com, port: 443, protocol: rest, access: read-write, enforcement: enforce }
binaries: []
```

#### openai-compatible — Fort template (pattern of `providers/nvidia.yaml`, `providers/openrouter.yaml`, `providers/deepinfra.yaml`)

OpenShell's guidance: "An OpenAI-compatible protocol does not make the `openai` profile safe for an arbitrary host … need their own profile declaring the actual host, port, credential, and allowed binaries" (`docs/how-it-works/providers/overview.mdx:561-566`). Hence one rendered profile per registration.

```yaml
id: arc-{{project}}-{{name}}
display_name: "OpenAI-compatible ({{name}})"
description: "OpenAI-compatible endpoint {{host}}:{{port}} (Fort-managed)"
category: inference
inference_capable: true
annotations: { fort.io/template: "openai-compatible@1", fort.io/provider-id: "{{provider_id}}" }
credentials:                                   # omitted entirely when auth = none
  - name: api_key
    description: API key for {{host}}
    env_vars: [{{key_env}}]                    # default OPENAI_API_KEY
    required: true
    auth_style: {{bearer|header}}
    header_name: {{authorization|<custom header>}}
    stable_placeholder: true
endpoints:
  - host: {{host}}                             # exact FQDN or IP literal from base_url
    port: {{port}}                             # from base_url; default 443 (https) / 80 (http)
    path: "{{path_prefix}}/**"                 # from base_url path, e.g. /v1/** ; "/**" when empty
    protocol: rest
    access: read-write
    enforcement: enforce
    allowed_ips: [{{allowed_ips}}]             # only when given; required for private addresses
binaries: []
```

Validation: scheme `https` (or `http` only when `providers.allow_insecure_http = true` **and** every `allowed_ips` entry is RFC 1918/ULA); host is not a wildcard, not loopback (`127.0.0.0/8`, `::1` — always blocked by OpenShell, `openshell-core/src/net.rs:62`), not link-local/metadata (`169.254.0.0/16`, `fd00:ec2::254`); host does not equal any other provider kind's fixed host (e.g. `api.openai.com` must use kind `openai`). OpenShell **does** resolve placeholders on plain-HTTP endpoints (M0 L-I5: an `http://172.17.0.1:7452` endpoint received the real secret), so with `http` the secret crosses the network in clear — which is why `allow_insecure_http` defaults to false and is limited to private addresses.

#### azure-openai — Fort template (no upstream profile exists at v0.1.5)

Azure OpenAI authenticates resource keys with the `api-key` request header and serves at `https://<resource>.openai.azure.com/openai/...` (deployments API `…/openai/deployments/<deployment>/chat/completions?api-version=…` and the v1 API `…/openai/v1/…`); Azure AI Foundry/multi-service resources use `<resource>.cognitiveservices.azure.com` and `<resource>.services.ai.azure.com` (the latter also serves `/models/…`). **[live]** exact path set per resource type and whether sovereign-cloud suffixes (`openai.azure.us`, `openai.azure.cn`) are needed for the first users — M0: accepted as blocked by the owner (L-I6; verify before shipping the Azure provider, cards M10a–M10c), see M0-report.

```yaml
id: arc-{{project}}-{{name}}
display_name: "Azure OpenAI ({{name}})"
description: "Azure OpenAI resource {{host}} (Fort-managed)"
category: inference
inference_capable: true
annotations: { fort.io/template: "azure-openai@1", fort.io/provider-id: "{{provider_id}}" }
credentials:
  - name: api_key
    description: Azure OpenAI resource key
    env_vars: [AZURE_OPENAI_API_KEY]
    required: true
    auth_style: header
    header_name: api-key
    stable_placeholder: true
endpoints:
  - { host: "{{host}}", port: 443, path: "/openai/**", protocol: rest, access: read-write, enforcement: enforce }
  # only when host ends with services.ai.azure.com:
  - { host: "{{host}}", port: 443, path: "/models/**", protocol: rest, access: read-write, enforcement: enforce }
binaries: []
```

`host` = the endpoint URL's host, which must be `<resource>.<suffix>` with `resource` matching `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$` and `suffix ∈ AZURE_SUFFIXES`. A wildcard such as `*.openai.azure.com` is rejected: it would let an agent send data to any Azure resource, including one the attacker owns.

#### bedrock — Fort template from `providers/aws.yaml` (credentials) + Bedrock endpoints

Upstream `providers/aws-bedrock.yaml` is unusable directly: at v0.1.5 it is a "bridge-fronted shape only" profile with `endpoints: []`, `binaries: []`, and AWS credentials that are "declarative schema only … the router does not inject them" (`providers/aws-bedrock.yaml:25-79`). OpenShell's working path is SigV4 re-signing by the proxy: an endpoint with `credential_signing`, a profile declaring `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` that covers the signed host, and the agent using placeholder AWS credentials (`docs/how-it-works/providers/aws.mdx:10-16, 54-84, 162-178`).

Kept from `providers/aws.yaml:32-85`: the three credentials `access_key_id` (`AWS_ACCESS_KEY_ID`), `secret_access_key` (`AWS_SECRET_ACCESS_KEY`), `session_token` (`AWS_SESSION_TOKEN`); for assume-role modes the `refresh` block `strategy: aws_sts_assume_role`, `refresh_before_seconds: 300`, `max_lifetime_seconds: 3600`, `additional_outputs` (secret key and session token co-minted), and the material names `role_arn`, `session_name`, `external_id`, `aws_region`, `aws_access_key_id`, `aws_secret_access_key` (secret), `aws_session_token` (secret). Stripped: `category: other` → `inference`; added endpoints; nothing telemetry-related exists.

```yaml
id: arc-{{project}}-{{name}}
display_name: "AWS Bedrock ({{name}})"
description: "Bedrock runtime in {{regions}} via proxy-side SigV4 (Fort-managed)"
category: inference
inference_capable: true
annotations: { fort.io/template: "bedrock@1", fort.io/provider-id: "{{provider_id}}" }
credentials:
  - name: access_key_id
    description: AWS access key ID
    env_vars: [AWS_ACCESS_KEY_ID]
    required: true
    # assume-role modes only:
    refresh:
      strategy: aws_sts_assume_role
      refresh_before_seconds: 300
      max_lifetime_seconds: 3600
      additional_outputs:
        - { output: secret_access_key, credential: secret_access_key }
        - { output: session_token, credential: session_token }
      material:
        - { name: role_arn, required: true, secret: false }
        - { name: session_name, required: false, secret: false }
        - { name: external_id, required: false, secret: false }
        - { name: aws_region, required: false, secret: false }
        - { name: aws_access_key_id, required: false, secret: false }
        - { name: aws_secret_access_key, required: false, secret: true }
        - { name: aws_session_token, required: false, secret: true }
    # static-keys mode instead: no refresh; stable_placeholder: true on all three credentials (M0 L-I4)
  - { name: secret_access_key, description: AWS secret access key, env_vars: [AWS_SECRET_ACCESS_KEY], required: true }
  - { name: session_token, description: AWS session token, env_vars: [AWS_SESSION_TOKEN], required: {{true for assume-role | false for static}} }
endpoints:            # one per region (and FIPS twin when fips = true)
  - { host: "bedrock-runtime.{{region}}.amazonaws.com", port: 443, path: "/model/**", protocol: rest, access: read-write, enforcement: enforce }
binaries: []
```

#### vertex — based on `providers/google-vertex-ai.yaml` (v0.1.5)

Kept (`providers/google-vertex-ai.yaml:39-60`): credential `service_account_token` with `env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN]`, `auth_style: bearer`, `header_name: authorization`, `refresh: {strategy: google_service_account_jwt, token_url: https://oauth2.googleapis.com/token, scopes: [https://www.googleapis.com/auth/cloud-platform], refresh_before_seconds: 300, max_lifetime_seconds: 3600, material: client_email (required), private_key (required, secret), subject (optional)}`.
Stripped: credential `service_account_key` (`GOOGLE_SERVICE_ACCOUNT_KEY`) — the gateway treats it as non-injectable **only** for profile id `google-vertex-ai` (`crates/openshell-server/src/grpc/provider.rs:2514-2517`); under our profile id it would be an ordinary injectable credential, so Fort never declares or sends it (proposed PRV-008); credential `gcloud_adc_token` (developer ADC) **[decision]**; alias `VERTEX_AI_SERVICE_ACCOUNT_TOKEN`; `discovery`; wildcard endpoint `*-aiplatform.googleapis.com` and the unscoped `aiplatform.googleapis.com` / `aiplatform.{us,eu}.rep.googleapis.com` entries (replaced by rendered, project- and location-scoped endpoints).

```yaml
id: arc-{{project}}-{{name}}
display_name: "Vertex AI ({{name}})"
description: "Vertex AI project {{project_id}} in {{regions}} (Fort-managed)"
category: inference
inference_capable: true
annotations: { fort.io/template: "vertex@1", fort.io/provider-id: "{{provider_id}}" }
credentials:
  - name: service_account_token
    description: Google Cloud access token minted from service-account JWT material
    env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN]
    required: false
    auth_style: bearer
    header_name: authorization
    refresh:
      strategy: google_service_account_jwt
      token_url: https://oauth2.googleapis.com/token
      scopes: [https://www.googleapis.com/auth/cloud-platform]
      refresh_before_seconds: 300
      max_lifetime_seconds: 3600
      material:
        - { name: client_email, required: true }
        - { name: private_key, required: true, secret: true }
        - { name: subject }
endpoints:            # per location L, host(L) = "L-aiplatform.googleapis.com" | "aiplatform.googleapis.com" (global)
                      #                        | "aiplatform.us.rep.googleapis.com" (us) | "aiplatform.eu.rep.googleapis.com" (eu)
  - { host: "{{host(L)}}", port: 443, path: "/v1/projects/{{project_id}}/locations/{{L}}/**",      protocol: rest, access: read-write, enforcement: enforce }
  - { host: "{{host(L)}}", port: 443, path: "/v1beta1/projects/{{project_id}}/locations/{{L}}/**", protocol: rest, access: read-write, enforcement: enforce }
binaries: []
```

**[live]** Vertex paths can name the project by number instead of id; if SDKs do so, registration must also take `--project-number` and the template adds those paths — M0: accepted as blocked by the owner 2026-10-23 (L-I7) — verify before shipping the Vertex provider (M10a–c).

### 2.7 Policy input from design/01

```yaml
# projects/<p>/agents/sre-agent.yaml (design/01 §2.4.3)
binaries: [/usr/local/bin/sre-agent, /usr/bin/python3.12]
providers: [anthropic-prod, bedrock-east]      # names only in schema_version 1
```

In `schema_version: 1` providers are attached by name only: every agent binary may reach every declared provider (R41). Per-provider binary narrowing is deferred to a later schema version (it would be a new optional key, rejected today as unknown, POL-002). Provider names refer to providers registered in the agent's project and resolve at `Apply` (POL-004). The bundle never contains secrets, hosts, regions or keys — those come from the registration (`ProviderRecord`) at compile time through `HostEnv`.

---

## 3. Behaviour

### 3.1 Registration (`fort provider add …`)

```
CLI                                   fortd                                             OpenShell gateway
 │ read secret (file/env/stdin), never argv
 │ vertex: parse JSON key locally → client_email (param), private_key (secret); reject other key types
 │ RegisterProvider stream: header, secret parts ─▶ authz providers:manage in project (RBAC-003)
 │                                        validate header + params (§2.1), collect secrets (limits §2.3)
 │                                        PRV-010: ProviderProfiles::endpoints ∩ forbidden set → INVALID_ARGUMENT provider_endpoint_forbidden
 │                                        tx(state.db): insert providers row {status: registering, request_id}
 │                                        render profile → add to catalog (revision bump)
 │                                        Runtime.register_provider (op 1) ────────────▶ CreateProvider{workspace, provider:
 │                                                                                         {metadata.name = name, type = profile_id,
 │                                                                                          credentials = {ENV: value} (static only),
 │                                                                                          config = {}, profile_workspace = "",
 │                                                                                          labels = {fort.io/provider-id,
 │                                                                                                    fort.io/managed: "true"}},
 │                                                                                         request_id}
 │                                                                                        ◀─ interceptor VALIDATE: caller = fortd (ICP-001)
 │                                        refresh kinds: ConfigureProviderRefresh ─────▶ (material, secret_material_keys)
 │                                          (op 2: rotate_provider(RefreshReconfigure))
 │                                          poll GetProviderRefreshStatus every 1 s until "refreshed" (≤ 90 s: OpenShell refreshes on a 60 s sweep, SPA-625)
 │                                        drop secret buffers (zeroize)
 │                                        tx(state.db): status = ready + outbox provider_registered (LED-017)
 │ ◀────────────────────────────────────── Provider (no secret fields; API-002)
```

The refresh is configured as its own op (M08b, owner decision E4 (b) on PR #148): `register_provider` sends only `CreateProvider` and refuses `refresh: Some`; the handler persists a second op and calls `rotate_provider(RefreshReconfigure)`, which sends `ConfigureProviderRefresh` under that op's id and waits for `refreshed`, so every write's `request_id` is a persisted op (RTM-006).

Per mode, what is sent:

| Mode | `CreateProvider.credentials` | `ConfigureProviderRefresh` |
|---|---|---|
| `ApiKey` | `{<env>: key}` | — |
| `None` | `{}` | — |
| `AwsAssumeRole` | `{}` (runtime credentials) | `credential_key: AWS_ACCESS_KEY_ID`, `strategy: aws-sts-assume-role`, material `role_arn`, `session_name`, `external_id?`, `aws_region = regions[0]` |
| `AwsAssumeRoleSourceKeys` | `{}` | as above + `aws_access_key_id`, secret `aws_secret_access_key`, secret `aws_session_token?` |
| `AwsStaticKeys` | `{AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN?}` | — |
| `GcpServiceAccount` | `{}` | `credential_key: GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN`, `strategy: google-service-account-jwt`, material `client_email`, secret `private_key` |

`AwsAssumeRole` relies on the **gateway process's** default AWS credential chain (on EC2 the VM's instance profile), per `docs/how-it-works/providers/overview.mdx:340-342`. This is the recommended Bedrock mode for a VM in AWS.

Failure after `CreateProvider` succeeded (refresh never becomes `refreshed`, timeout, gateway error): compensate with `DeleteProvider{allow_missing: true}`, and only for a provider proven this registration's: its `fort.io/provider-id` label (read back with `Runtime::provider_labels`) equals the row's id, or the create answered (a create that failed or never answered is read by that label too; a provider with another id or none is left alone, a failed read keeps the row for the next pass); on success remove the row and catalog entry and outbox `provider_registration_failed`; if compensation fails, set `status = orphaned` and retry the delete every 60 s (labels let `adopt()` find it after state loss). The client gets the original error.

Secrets are never written to `state.db`, `ledger.db`, logs or the ledger (RTM-005, API-002, SEC-002). The only Fort code that holds them is the `RegisterProvider`/`RotateProvider` handler and the `Runtime` call, and only for the duration of the request.

`openai-compatible` hosts: registration resolves the `base_url` host before `ProviderProfiles::render` (which is pure) and refuses it with `INVALID_ARGUMENT` when any resolved address is RFC 1918/ULA and no `allowed_ips` entry covers it (PRV-005; owner decision 1(a) on PR #118). DNS can change after registration; this is a documented limit.

### 3.2 Credential types per provider

| Kind | Modes | Agent env (placeholder) | Lifetime | Notes |
|---|---|---|---|---|
| anthropic | ApiKey | `ANTHROPIC_API_KEY` | static, stable placeholder | |
| openai | ApiKey | `OPENAI_API_KEY` | static, stable placeholder | |
| openai-compatible | ApiKey, None | `<key_env>` (default `OPENAI_API_KEY`) | static, stable placeholder | |
| azure-openai | ApiKey | `AZURE_OPENAI_API_KEY` | static, stable placeholder | Entra ID bearer: post-v0 |
| bedrock | AwsAssumeRole (default), AwsAssumeRoleSourceKeys, AwsStaticKeys | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | STS: ≤ 3600 s, refreshed 300 s before expiry by the gateway; one stable handle per authorisation epoch | static keys warn "long-lived keys"; disabled by `providers.allow_static_aws_keys = false` |
| vertex | GcpServiceAccount | `GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN` | ≤ 3600 s, refreshed 300 s before expiry | private key stays in the gateway credential store |

### 3.3 Rotation (`fort provider rotate`)

| Kind / mode | What Fort does | Effect on running agents |
|---|---|---|
| ApiKey, AwsStaticKeys | `UpdateProvider` with the new values; wait on every `target_receipts` entry with `GetSandboxProviderStatus` until `ready`, `failed`, `withheld` or `providers.rotation_wait_secs` (60 s) | With `stable_placeholder`, a running process's next request resolves the new value once the supervisor installs it (M0 L-I4: 6–8 s after the call returned). The response lists per-sandbox outcomes; the CLI tells the operator to revoke the old key at the vendor only when every sandbox is `ready`. |
| AwsAssumeRole* with unchanged params | `RotateProviderCredential` (force re-mint; same authorisation epoch) | none (stable handle) |
| AwsAssumeRole* with new role/external id/source keys; Vertex with a new key file | `ConfigureProviderRefresh` (new authorisation epoch, revokes previous handles — `profiles.mdx` "Configure Credential Refresh") then reconciler **recreates** every sandbox whose agent references the provider (each restart request durable and keyed by the op; evidence: `provider_rotated.restarted_agents` and the reconciler's own entries, new generation) | restart; pending approvals of the old generation follow design/03 |

Every rotation writes `provider_rotated` (via outbox) with the rotation kind and outcomes.

### 3.4 Deletion (`fort provider delete`)

1. If any agent in the **active bundle** references the provider ⇒ `FAILED_PRECONDITION` listing `<project>/<agent>` (proposed PRV-009). The operator removes the reference and applies first.
2. Set `status = deleting`; `DeleteProvider` (OpenShell itself refuses while the provider is attached to any sandbox — `profiles.mdx` "Attach and Detach Providers"); on `FAILED_PRECONDITION` from OpenShell, wait for the reconciler to finish detaching (≤ 60 s) and retry once.
3. Remove the profile from the catalog (revision bump), delete the row, outbox `provider_deleted`.

OpenShell deletes the stored secret and refresh material with the provider; Fort has nothing to delete.

### 3.5 Compiling providers into agent policy (POL-004, PRV-002)

The adapter's compile step (design/06 §3.12.3 mapping, `compile_runtime_policy(&RuntimeIntent, &DeployContext)`, R62) gets `DeployContext.providers: BTreeMap<ProviderName, ProviderRecord>` for the agent's project and emits one `arc_llm_<name>` rule per declared provider (R34). For each agent:

```rust
// adapter-internal (fort-openshell::compile::providers); errors are the adapter's CompileError (→ RuntimeError::Rejected),
// never warden-policy's Diagnostic (R78); the compiler reports the same conditions as E-codes at apply time.
fn compile_providers(intent: &RuntimeIntent, ctx: &DeployContext, out: &mut CompiledSandbox) -> Result<(), CompileError> {
    let mut seen_env: BTreeMap<EnvName, ProviderName> = BTreeMap::new();
    for name in &intent.providers {                                   // sorted by name
        let p = ctx.providers.get(name).ok_or(CompileError::provider_unknown(name))?;
        if p.status != ProviderStatus::Ready { return Err(CompileError::provider_not_ready(name)); }
        let bins = intent.binaries.clone();                            // schema v1: names only (R41)
        for name in p.env.all_names() {                               // credential + non-secret env names
            if let Some(other) = seen_env.insert(name.clone(), p.name.clone()) {
                return Err(CompileError::provider_env_collision(&name, &other, &p.name));   // PRV-006
            }
        }
        let endpoints = provider_endpoints(p);                        // §3.6, exact hosts (Templates::endpoints)
        for h in endpoints.iter().flat_map(|e| e.hosts_and_allowed_ips()) {   // host, IP literal and every allowed_ips entry
            if ctx.forbidden.matches_any(&h) { return Err(CompileError::provider_endpoint_forbidden(name, &h)); } // PRV-010, R81
        }
        out.spec.providers.push(p.name.to_string());                  // SandboxSpec.providers (proto/openshell.proto:1053)
        out.policy.network_policies.insert(
            format!("arc_llm_{}", p.name.replace('-', "_")),
            NetworkPolicyRule { endpoints, binaries: bins.into_iter().map(|b| NetworkBinary { path: b }).collect() },
        );
        out.spec.environment.extend(provider_plain_env(p, agent));    // §3.7, SandboxSpec.environment (proto/openshell.proto:1047)
    }
    Ok(())
}
```

Two layers end up in the effective sandbox policy: OpenShell's derived `_provider_<name>` layer from the profile (endpoints, **no binaries** ⇒ grants nothing) and Fort's `arc_llm_<name>` rule (same hosts, agent binaries). The profile endpoints are the credential binding; OpenShell stamps matching policy endpoints as credentialed (`crates/openshell-server/src/grpc/policy.rs:3555-3566, 2105-2110`). Both checks — network policy and binding — must pass before a placeholder resolves (`docs/how-it-works/providers/overview.mdx:439-451`). Confirmed in M0 (L-I1, L-E1): a served profile with endpoints and `binaries: []` is accepted, and with an `arc_llm_<name>` rule naming the agent's binary the placeholder is replaced on the wire (fake LLM and the real `api.anthropic.com`). OpenShell replaces placeholder tokens in **any** header value, regardless of the profile's `header_name` (L-I12).

Provider set changes on a running agent (added/removed provider) ⇒ the reconciler **recreates** the sandbox (new generation) rather than calling `AttachSandboxProvider`, because provider environment reaches only processes launched after the change (`profiles.mdx` "Runtime Limitations") **[decision]**.

**Forbidden endpoints (PRV-010, R81).** A provider endpoint — its host, an IP literal, or any `allowed_ips` entry — may not overlap a governed tool backend, `ForbiddenDestinations.implicit` (tools subnet, docker0, every fortd/gateway listener address; design/10 §3.10, R75) or the E0607 set. The check runs three times: at `RegisterProvider`/`UpdateProvider` (the handler rejects with `INVALID_ARGUMENT provider_endpoint_forbidden` before anything is sent to OpenShell), in the compiler (E0606, extended to provider endpoints — design/01), and here in the adapter on every deploy and on the provider-drift recreate path (`matches_any`), which is the last line of defence because providers can be re-registered after an apply.

`Apply` (server) compiles with the live catalog; `fort apply`'s local validation runs the same compiler with the provider records fetched by `ProviderService.ListProviders` when logged in, or skips provider checks with a warning when offline.

### 3.6 Compiled endpoints per kind

| Kind | `arc_llm_<name>.endpoints` |
|---|---|
| anthropic | `api.anthropic.com:443`, `protocol: rest`, `enforcement: enforce`, `rules: [{allow: {method: POST, path: "/v1/messages"}}, {allow: {method: GET, path: "/api/claude_code/settings"}}, {allow: {method: GET, path: "/api/claude_code/policy_limits"}}]` (no `access`; PRV-001). Confirmed in M0 (L-I11, `spike/evidence/L-I11/l7-rules/`): the placeholder still resolves on `/v1/messages` with rules instead of `access` (Claude Code 2.1.308 answers), and every telemetry path is denied by L7. Other Messages API paths (`/v1/messages/count_tokens`, `/v1/messages/batches`, `/v1/models`, `/v1/files`) are denied in v0; adding one is a template version change. |
| openai | `api.openai.com:443`, `protocol: rest`, `access: read-write`, `enforcement: enforce` |
| openai-compatible | `host:port`, `path: <prefix>/**`, `protocol: rest`, `access: read-write`, `enforcement: enforce`, plus `allowed_ips` |
| azure-openai | `host:443` with `path: /openai/**` (+ `/models/**` for `services.ai.azure.com`) |
| bedrock | per region: `bedrock-runtime.<region>.amazonaws.com:443`, `protocol: rest`, `enforcement: enforce`, `credential_signing: "sigv4:body"` (the only SigV4 path at v0.1.5; R19), `signing_service: bedrock`, `rules: [{allow: {method: POST, path: "/model/**"}}]` (no `access`, mutually exclusive with `rules`, `aws.mdx:86-88`) |
| vertex | per location: `host(L):443`, `rules: [{allow: {method: POST, path: "/v1/projects/<p>/locations/<L>/**"}}, {allow: {method: GET, path: same}}, same for /v1beta1]` |

`sigv4:body` buffers ≤ 10 MiB (`aws.mdx:129, 167`); larger Bedrock requests fail closed. **[live]** whether `credential_signing` on the base-policy endpoint is honoured when the credential source is an endpoint-bearing profile without `credential_binding` — M0: accepted as blocked by the owner (L-I2; verify before shipping the Bedrock provider, cards M10a–M10c), see M0-report.

### 3.7 What the agent sees

| Variable | Value | Source |
|---|---|---|
| credential env (table §3.2) | opaque placeholder `openshell:resolve:env:…` (e.g. `crates/openshell-sandbox/src/process.rs:1249`) | OpenShell, attached provider |
| `OPENAI_BASE_URL` (or `<base_url_env>`) | the registered base URL | compiler → `SandboxSpec.environment` (openai-compatible) |
| `AZURE_OPENAI_ENDPOINT`, `OPENAI_API_VERSION` (if set) | `https://<host>`, api version | compiler (azure-openai) |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY` | `1` | compiler (anthropic; PRV-001; reserved names for that agent, E0605) |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | `regions[0]` | compiler (bedrock) |
| `AWS_CA_BUNDLE` | `/run/openshell-supervisor-ca/material/ca-bundle.crt` (the bundle OpenShell sets for `SSL_CERT_FILE`; OpenShell does **not** set `AWS_CA_BUNDLE` itself, M0 L-I8) | compiler (bedrock; botocore does not read `SSL_CERT_FILE`) |
| `GOOGLE_CLOUD_PROJECT`, `ANTHROPIC_VERTEX_PROJECT_ID`, `CLOUD_ML_REGION`, `VERTEX_LOCATION` | project id, `regions[0]` | compiler (vertex). The gateway's Vertex env projection is keyed to profile id `google-vertex-ai` (`crates/openshell-providers/src/providers/vertex.rs:13-46`) and does not apply to our ids. |
| `NODE_EXTRA_CA_CERTS`, `DENO_CERT`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` | `NODE_EXTRA_CA_CERTS`, `DENO_CERT` = `/run/openshell-supervisor-ca/material/ca.crt` (sandbox CA); the other four = `/run/openshell-supervisor-ca/material/ca-bundle.crt` (combined bundle) (M0 L-I8) | OpenShell (`crates/openshell-sandbox/src/child_env.rs:6-22`) |

Provider `config` is always `{}`: a `*_BASE_URL` config key pointing outside the profile hosts would deactivate the profile's endpoints (`crates/openshell-server/src/grpc/provider.rs:3305-3331`), and the compiler controls agent env deterministically anyway.

No Vertex metadata-server emulation: OpenShell's GCE metadata emulator is tied to profile id `google-cloud` (`crates/openshell-providers/src/providers/google_cloud.rs:13-17`; `docs/how-it-works/providers/google.mdx:125-160`). Vertex agents must send `Authorization: Bearer $GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN` themselves (e.g. Anthropic's Vertex SDK with an explicit `access_token`, google-genai with explicit credentials, curl). **[live]** which agent CLIs (Claude Code on Vertex) can be configured this way — M0: accepted as blocked by the owner 2026-10-23 (L-I7) — verify before shipping the Vertex provider (M10a–c).

### 3.8 Agent image requirements (documented in the agent integration guide)

1. Runs as a non-root `USER` (numeric UID ≥ 1000). OpenShell enforces non-root (M0 L-G7): an image with `USER root` fails with `SANDBOX_PHASE_ERROR` "descriptor error: workload identity must not contain UID or GID zero"; the guide documents that error.
2. Every process that calls a provider is an absolute path in the agent's `binaries`. An interpreter path (`/usr/bin/python3.12`) authorises every script run by it — prefer a dedicated entrypoint binary. OpenShell matches and logs the **resolved** executable path, not the symlink (M0 L-E1, L-I8): a call through the `python3` symlink matches a rule for `python3.12`, a copy of the interpreter elsewhere gets `EACCES` at connect, and Claude Code installed with npm runs as `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` — a rule naming `/usr/local/bin/claude` (the symlink) denies every connection (`transparent_tcp_policy_denied`). `binaries` must name resolved paths; proposed for the compiler (design/01): resolve symlinks against the pinned image and reject or rewrite a symlink entry.
3. TLS clients trust the sandbox CA through the variables in §3.7. Unsupported unless configured by the image: Java (JKS truststore), clients pinned to bundled roots (`certifi`-only `httpx` with explicit `verify=certifi.where()`, Rust `webpki-roots`), certificate pinning.
4. REST/HTTP transports only (no gRPC to providers; e.g. Vertex SDKs in REST mode), and **HTTP/1.1**: on L7-inspected TLS endpoints the sandbox proxy terminates TLS with a leaf from "OpenShell Sandbox CA" and negotiates only `http/1.1`, even for `--http2-prior-knowledge` (M0 L-I8).
5. No proxy configuration is needed: the proxy is transparent (no `*_PROXY` variables in the sandbox; M0 L-I8, L-D10).
6. Credentials are read from the env names declared above and passed unmodified; clients do not validate key formats (placeholders are not `sk-…`). M0: Claude Code 2.1.308 (`x-api-key`) and the `anthropic` Python SDK 2.1.0 work with placeholders; the Python SDK sends the key as `Authorization: Bearer <key>`, not `x-api-key`, and OpenShell v0.1.5 substituted it anyway (L-E1, L-I12). **From OpenShell v0.1.8 a key is substituted only where its profile places it** (#4886), so an Anthropic provider chooses: `fort provider add NAME --kind anthropic --auth x-api-key` (the default, for Claude Code) or `--auth bearer` (for clients that send `Authorization: Bearer`, such as the Python SDK). The choice is the `auth` parameter (`"bearer"`; the default is never written, so a provider registered before it keeps its stored spec and its profile hash, §6.2); one provider serves one kind of client, so an agent set with both kinds uses two providers (owner decision `3B` on #442, R122).
7. Vendor telemetry is disabled. For Claude Code (2.1.308) host trimming is not enough (§2.6 anthropic): the agent's environment must set `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `DISABLE_TELEMETRY=1`, after which only `POST /v1/messages`, `GET /api/claude_code/settings` and `GET /api/claude_code/policy_limits` remain (M0 L-I11, `spike/evidence/L-I11/`); Fort sets both for every agent bound to an anthropic provider (§3.7), and the compiled endpoint allows only those three paths (§3.6), so a client that ignores the variables is denied by L7 instead of reaching `api.anthropic.com` (PRV-001, owner decision 2026-10-23; M0 L-I11 `l7-rules/`: with telemetry on, `/api/event_logging/v2/batch`, `/api/eval/sdk-…`, `/api/claude_cli/bootstrap`, `/api/claude_code_penguin_mode`, `/api/claude_code/organizations/metrics_enabled`, `/mcp-registry/v0/servers` and `HEAD /api/hello` are denied and the run still succeeds).

### 3.9 Model calls in the ledger

There is no Fort code on the model-call path in v0 (architecture §F4). Evidence comes from OpenShell's OCSF events, ingested as `ocsf` entries in the agent's stream (design/04 §3.6):

- allowed/denied provider calls: `HttpActivity` (class 4002) with `dst_host`, `http_method`, `url_path`, action/disposition; `summary.provider` = the registered provider whose host matched;
- placeholder sent outside its binding: denied `HttpActivity` plus `DetectionFinding` (2004) with `credential_endpoint_mismatch`; the events omit credential values, placeholders, env keys and query strings (`overview.mdx:497-506`);
- no model name or token counts: OpenShell never populates `ai_model` (extension-points §7).

`summary.provider` comes from fort-api's `ProviderHosts`, an in-memory snapshot fortd rebuilds every 2 s (SPA-465): for each live agent, the providers the active bundle declares for it, matched by name to its project's `ready` or `degraded` rows, with the hosts `ProviderProfiles::endpoints` gives. Matching: the host is compared case-insensitively with one trailing dot dropped; an IP literal (an IPv4-mapped IPv6 address read as its IPv4 address) matches an equal `Ip` endpoint or an `allowed_ips` network that contains it; a name matches a host endpoint label by label as design/01 §3.4 does (`*` within one label, a whole first label `**` for one or more labels); a host with a port, a path or an empty label matches nothing. When two declared providers match, the first by name is named. Any store read error, or an apply that lands during a rebuild, publishes an empty snapshot, so the name is omitted, never guessed; it is evidence only and feeds no decision (ENF-004).

Provider lifecycle is in the `system` stream (§6.4).

### 3.10 Reserved: `ModelCallGate` (post-v0 pointer)

Seams that exist in v0: `ModelCallGate` trait and `PolicyEngine::decide_model_call` (architecture §C), `models:` key rejected by POL-012, ledger kind `model_call_decided` reserved (design/04 §2.3), middleware name `fort-model` reserved. Design sketch for v0.x (not built): a second supervisor-middleware registration selected by provider hosts; parse the model id from the request (`model` field for Anthropic/OpenAI/compatible, `/model/<id>/` for Bedrock, `/models/<id>:` for Vertex, deployment name for Azure — needs a deployment→model map in the registration); `allow/deny` by provider + model; requires amending POL-006 (one middleware entry per agent today) and handling OpenShell's 4 MiB middleware payload ceiling (large multimodal requests would fail closed or skip by config).

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| OpenShell unreachable during `RegisterProvider`/`RotateProvider`/`DeleteProvider` | `UNAVAILABLE`; register compensates (§3.1); rotate leaves the old credential in place; the row status is unchanged. Same `request_id` on retry (stored in the row) so OpenShell's at-most-once admission dedupes. |
| Gateway refresh fails (STS denied, Google `invalid_grant`, clock skew) | `providers.status_poll_secs` (60 s) poller reads `GetProviderRefreshStatus`; on `reauthorize`/`fix_configuration`/`investigate` sets `status = degraded{recovery}`, writes `provider_status_changed` (system), `warn` log, metric `fort_provider_degraded{provider}`. The current token stays valid until its expiry; afterwards resolution fails closed (`profiles.mdx` "Configure Credential Refresh"). `fort provider status` shows the recovery action. Recovery to `ready` writes another `provider_status_changed`. |
| Agent gets 403 `credential_endpoint_mismatch` | Not retried by Fort. Cause is an agent sending its placeholder to a host/path outside the binding (misconfigured base URL, or an exfiltration attempt). Evidence: OCSF deny + DetectionFinding in the agent stream; `explain_denial` (design/09) maps the code. |
| Agent gets a network-policy deny to a provider host | Host not declared for this agent or binary not listed. Same evidence path. |
| Expired/unresolvable placeholder | OpenShell fails closed (`overview.mdx:505-506`). Unresolvable (sent to an endpoint the profile does not cover): 403 `{"error":"credential_endpoint_mismatch","message":"Credential is not authorized for this request endpoint"}` plus OCSF FINDING `openshell.provider_credential.endpoint_mismatch` (M0 L-I8). **[live]** expired placeholder — M0: partial (not yet tested), see M0-report. |
| Provider upstream errors (401/429/5xx) | Not Fort's; visible in OCSF if OpenShell records response status. |
| `supports_stable_placeholder = false` | `fortd` start logs `error`; `RegisterProvider`/`RotateProvider` of API-key kinds return `FAILED_PRECONDITION`. |
| Rendered profile rejected by OpenShell (lint diagnostics) | `INTERNAL` with the diagnostic field names; nothing created. Covered by CI lint (PRV-001). |
| Malformed Vertex key file (not `type: service_account`, missing fields) | CLI error before contacting the daemon. |
| Env-var collision / provider unknown / not ready / overlaps a tool backend | Compile diagnostic; `Apply` refused. |
| Interceptor down | The gateway cannot read the catalog; provider and sandbox operations fail (fail closed). `fortd` down already blocks governed calls. |
| Secret exceeds limits / stream malformed | `INVALID_ARGUMENT`; buffers zeroized. |

---

## 5. Configuration

`/etc/fort/fortd.toml`:

| Key | Type | Default | Validation |
|---|---|---|---|
| `providers.catalog_source` | enum `interceptor`\|`import` | `interceptor` | must match gateway.toml; checked at start with `ListProviderProfiles` (every profile's source is `interceptor/fort`, M0 L-F10) — `GetGatewayInfo` does not report profile sources (baseline B-3) |
| `providers.register_timeout_secs` | u32 | 30 | 5–300 |
| `providers.refresh_ready_timeout_secs` | u32 | 90 | 5–300. OpenShell v0.1.5 refreshes a credential only on its refresh worker's fixed 60 s sweep, so under 65 s a registration or refresh rotation can time out and be undone; fortd warns at start-up below 65 (SPA-625; the range is kept so no config is refused) |
| `providers.rotation_wait_secs` | u32 | 60 | 0–3600 (OpenShell max wait 3600, `profiles.mdx` "Inspect Provider Readiness") |
| `providers.status_poll_secs` | u32 | 60 | 10–3600 |
| `providers.max_secret_bytes` | u32 | 65,536 | 1 KiB–1 MiB |
| `providers.allow_static_aws_keys` | bool | true | |
| `providers.allow_insecure_http` | bool | false | |
| `providers.extra_azure_suffixes` | list<string> | `[]` | each a DNS suffix with ≥ 2 labels, no wildcard |

CLI config (`~/.config/fort/config.toml`): `project` of the context (`[contexts.<name>]`, design/06 §2.11), the default `--project`.

---

## 6. Storage

Authoritative schema: design/15; this section states the component's requirement.

### 6.1 `state.db` — `migrations/state/NNNN_providers.sql` (proposed; design/15 owns the final table)

```sql
CREATE TABLE providers (
  id                   TEXT    PRIMARY KEY,
  project_id           TEXT    NOT NULL REFERENCES projects(id),
  name                 TEXT    NOT NULL,
  kind                 TEXT    NOT NULL CHECK (kind IN ('anthropic','openai','openai-compatible','bedrock','vertex','azure-openai')),
  credential_mode      TEXT    NOT NULL,
  params_json          TEXT    NOT NULL,   -- ProviderParams, non-secret
  env_json             TEXT    NOT NULL,   -- env var NAMES only
  template_version     INTEGER NOT NULL,
  profile_id           TEXT    NOT NULL UNIQUE,
  profile_sha256       BLOB    NOT NULL CHECK (length(profile_sha256) = 32),
  status               TEXT    NOT NULL CHECK (status IN ('registering','ready','degraded','orphaned','deleting')),
  recovery             TEXT,
  openshell_request_id TEXT    NOT NULL,
  created_by           TEXT    NOT NULL,
  created_at           INTEGER NOT NULL,
  rotated_by           TEXT,
  rotated_at           INTEGER,
  UNIQUE (project_id, name)
) STRICT;
```

No column may hold a secret; `rtm_005_store_scan` enforces it. Repository: `ProviderRepo` in `fort-store` (insert/update status with outbox row in the same transaction).

### 6.2 Catalog

In memory, rebuilt at start from every `providers` row by re-rendering templates, `deleting` rows too (their OpenShell provider may still exist, and its type must stay in the catalog until the delete completes); `profile_sha256` must match the stored value, else `fortd` refuses to start (template drift would silently change credential bindings; a template change ships as a new `template_version` with an explicit migration step).

### 6.3 OpenShell side

OpenShell stores credentials and refresh material in its credential store (AES-256-GCM by default, extension-points §8). Fort keeps only names.

### 6.4 Ledger entries (system stream; payload schemas for design/04)

Kinds: `provider_registered`, `provider_registration_failed`, `provider_rotated`, `provider_status_changed`, `provider_deleted`. Their payloads are defined in the design/04 §2.3 catalogue (R59), which is the only schema of record.

All with actor `Principal` (or `System` for `provider_status_changed`). OpenShell's post-commit notifications of the same writes are recorded separately as `runtime_provider_committed` (ICP-003).

---

## 7. Test vectors and acceptance tests

### 7.1 Unit / snapshot

| Test | Input → expected | Covers |
|---|---|---|
| `prv_001_templates_snapshot` | each kind × each mode with fixture params → insta snapshot of rendered YAML | PRV-001 |
| `prv_001_profile_lint` | every rendered profile: `binaries == []`; no `discovery`; no wildcard host; no host in the deny list (`statsig.anthropic.com`, `sentry.io`, `*.sentry.io`, `http-intake.logs.us5.datadoghq.com`, `chatgpt.com`, `ab.chatgpt.com`, `auth.openai.com`, `events.telemetry.data.nvidia.com`); profile ids match the §2.6 rule (≤ 64, `a-z0-9-` only); hosts ⊆ kind's allowed host grammar; API-key credentials have `stable_placeholder: true`; no credential named `service_account_key`/env `GOOGLE_SERVICE_ACCOUNT_KEY` | PRV-001, PRV-003, PRV-008 |
| `prv_compat_validation` | `https://vllm.internal:8000/v1` + `--allowed-ip 10.0.4.0/24` → ok; `http://10.0.4.5` without `allow_insecure_http` → error; `https://127.0.0.1` → error; `https://*.example.com` → error; `https://api.openai.com/v1` → error "use kind openai" | PRV-005 |
| `prv_azure_validation` | `https://contoso-ai.openai.azure.com` → host `contoso-ai.openai.azure.com`; `https://evil.example.com` → error; `https://xyz.services.ai.azure.com` → two endpoints (a 1-character resource such as `x` is refused by the §2.6 rule) | PRV-005 |
| `prv_vertex_hosts` | regions `[us-east5, global, eu]` → hosts `us-east5-aiplatform.googleapis.com`, `aiplatform.googleapis.com`, `aiplatform.eu.rep.googleapis.com`, paths scoped to project and location | PRV-002 |
| `prv_006_env_collision` | agent with `openai` and `openai-compatible` (default `key_env`) → diagnostic `provider_env_collision OPENAI_API_KEY` | PRV-006 |
| `pol_004_provider_attach` | agent declaring only `anthropic-prod` → compiled policy contains exactly one `arc_llm_*` rule and `spec.providers == ["anthropic-prod"]` | POL-004 |
| `prv_binaries_all_agent` | agent with two binaries and one provider → the `arc_llm_*` rule lists exactly both binaries; a `providers` entry written as a mapping (`{name, binaries}`) → POL-002 unknown-field/type error (R41) | PRV-002, PRV-003 |
| `prv_010_backend_overlap` | compat host equal to a governed tool backend → diagnostic | PRV-010, POL-007 |
| `prv_010_forbidden_implicit` | openai-compatible `base_url` host, IP literal or `allowed_ips` in `172.30.0.0/24`, on the docker0 IP, or on the API listen address → `RegisterProvider` `INVALID_ARGUMENT provider_endpoint_forbidden`; the same record injected into `DeployContext` → `CompileError::ProviderEndpointForbidden` | PRV-010 |
| `prv_secret_never_argv` | clap definition has no flag taking a secret value (introspection test) | PRV-004 |
| `api_002_provider_responses` | `RegisterProvider`/`GetProvider`/`ListProviders` responses scanned for the test secret marker → absent | API-002 |

### 7.2 API / integration (fake Runtime from testkit)

- `rtm_005_store_scan`: register and rotate each kind with a random 40-char marker secret; scan `state.db`, `ledger.db`, captured `tracing` output and the outbox for the marker → none. Covers RTM-005, SEC-002.
- `prv_register_compensation`: fake Runtime fails refresh → `DeleteProvider` called, row removed, `provider_registration_failed` ledgered.
- `prv_009_delete_referenced`: delete while referenced by the active bundle → `FAILED_PRECONDITION` listing the agent.
- `prv_rotation_reconfigure_restarts`: Vertex rotate with a new key → affected agents get a restart request (recreate) and `provider_rotated.restarted_agents` lists them.

### 7.3 End-to-end (Ubuntu 24.04, Docker, OpenShell v0.1.5)

`fort-testkit` provides `FakeModelServer` (axum + TLS from a test CA installed into the VM trust store for the gateway/supervisors): `/v1/messages` (checks the marker in `x-api-key` or `Authorization: Bearer`; the Python SDK sends the latter, M0 L-I12), `/v1/chat/completions` (checks bearer), Azure `/openai/deployments/<d>/chat/completions` (checks `api-key`), Bedrock `/model/<id>/invoke` (verifies SigV4 against credentials minted by a fake STS), Vertex `…:rawPredict` (checks bearer from a fake Google token endpoint). Named hosts resolve to the fake through `/etc/hosts` on the VM; the CI fake LLM can instead use an IP-literal profile (`host: <fake IP>`, `allowed_ips: [<ip>/32]`), confirmed in M0 (L-I10). Token/STS endpoint overrides exist only behind the `testkit-endpoints` cargo feature; `cargo xtask release` fails if a release binary has it. **[live]** how to point the gateway's STS client at a fake (`AWS_ENDPOINT_URL_STS` in `openshell-gateway.env`) — M0: blocked (L-I9, needs an AWS profile and a fake STS), see M0-report. `FakeModelServer` serves HTTP/1.1 (the sandbox proxy negotiates nothing else, L-I8).

| Test | Expected | Covers |
|---|---|---|
| `prv_002_declared_provider_reaches` | agent with `p1` calls p1 → fake sees the real marker key, agent never sees it (`env` dump in sandbox shows placeholder) | PRV-002, SPEC 3.3 |
| `prv_002_undeclared_host_denied` | same agent calls p2's host → network deny; OCSF deny in ledger | PRV-002 |
| `prv_002_unlisted_binary_denied` | `/usr/bin/curl` (not in binaries) calls p1 → deny | PRV-002 |
| `prv_credential_endpoint_mismatch` | agent sends the p1 placeholder to another allowed host → 403 `credential_endpoint_mismatch`; ledger has HttpActivity deny + DetectionFinding | PRV-002 |
| `prv_stable_rotation` | rotate p1 while the agent loops requests → fake sees the new key without agent restart; old key never after `ready` (M0 L-I4: within ~8 s) | PRV-004 |
| `prv_bedrock_sigv4` | boto3 in sandbox with placeholders → fake verifies a valid SigV4 by minted creds | — |
| `prv_001_anthropic_env_and_rules` | agent with an anthropic provider → compiled env has both opt-out variables = `1`; `arc_llm_<name>` endpoint has exactly the three rules and no `access`; a policy `env` setting either name → E0605 | PRV-001 |
| `prv_001_openshell_lint` | `LintProviderProfiles` on all rendered fixtures → no error diagnostics | PRV-001 |
| `arc_006_no_telemetry_hosts` | e2e egress firewall: no connection to any deny-list host during the SRE demo | ARC-006 |

---

## 8. Contracts

Implements: **PRV-001, PRV-002**, POL-004, POL-007 (provider half), RTM-005, API-002, ICP-001/003 (provider writes), SEC-002.

**New IDs (proposed):**

- **PRV-003** — Every profile Fort serves declares `binaries: []`; provider egress is granted only by compiled agent rules that list that agent's declared binaries for that provider. *Test:* `prv_001_profile_lint` + compile snapshot.
- **PRV-004** — Provider secrets are read by the CLI only from a file, an environment variable or stdin — never from an argument value — and travel only in `ProviderService.RegisterProvider`/`RotateProvider` client streams, held in zeroizing buffers. *Test:* `prv_secret_never_argv`, `rtm_005_store_scan`.
- **PRV-005** — Operator-supplied provider hosts (openai-compatible, azure-openai) are exact hostnames or IP literals: no wildcards, no loopback, link-local or metadata addresses; private addresses only with explicit `allowed_ips`; Azure hosts only under the allowed suffixes. *Test:* validation vectors.
- **PRV-006** — The providers attached to one agent expose pairwise distinct environment-variable names; the compiler rejects a collision. *Test:* `prv_006_env_collision`.
- **PRV-007** — With `providers.catalog_source = interceptor`, the gateway's provider-profile catalog is exactly the set Fort renders from its pinned templates and serves through `SnapshotProviderProfiles`; Fort never calls `ImportProviderProfiles`. *Test:* e2e `ListProviderProfiles` equals the rendered set.
- **PRV-008** — Vertex service-account private keys are sent to OpenShell only as secret refresh material; no profile Fort serves declares `GOOGLE_SERVICE_ACCOUNT_KEY` or any credential that would inject key material into a sandbox. *Test:* lint + e2e sandbox env scan.
- **PRV-009** — A provider referenced by an agent in the active bundle cannot be deleted. *Test:* `prv_009_delete_referenced`.
- **PRV-010** — No provider endpoint (host, IP literal or `allowed_ips` entry) may overlap a governed tool server's backend, `ForbiddenDestinations.implicit` or the E0607 set; registration, the compiler and the adapter each reject it (R81). *Test:* `prv_010_backend_overlap`, `prv_010_forbidden_implicit`.

---

## 9. Open items

**[decision]**

1. ~~Catalog delivery~~ — adopted (R20): interceptor-served catalog (§2.5).
2. One rendered profile per registered provider (`arc-<project>-<name>`) with exact, parameterised hosts rather than shared global profiles. *Recommend:* yes — needed for region/resource/project scoping and for compatible endpoints.
3. `stable_placeholder: true` for static API keys so rotation needs no restart. *Recommend:* yes, gated on `supports_stable_placeholder`.
4. Drop gcloud ADC (`gcloud_adc_token`) for Vertex in v0. *Recommend:* yes (user credentials on a server are an anti-pattern); revisit for laptops.
5. Bedrock static keys allowed but discouraged (`allow_static_aws_keys = true`). *Recommend:* allow (non-AWS hosts need it), warn loudly; default mode is assume-role with the VM's instance profile.
6. Recreate the sandbox when an agent's provider set changes instead of runtime attach/detach. *Recommend:* yes.
7. Reconfigure-type rotations (Vertex key, Bedrock role) restart affected agents automatically. *Recommend:* yes — the old handles fail closed anyway.

**[live]** (M0 results: `docs/spike/M0-report.md`; evidence under `spike/evidence/<L-id>/`)

1. A profile with endpoints and `binaries: []` passes lint and its credential resolves through a base-policy rule naming the agent's binaries — confirmed (L-I1, L-E1).
2. **[live]** `credential_signing` on our base-policy Bedrock endpoint is used with an endpoint-bearing profile (no `credential_binding`) — M0: accepted as blocked by the owner (L-I2; verify before shipping Bedrock; M10a–M10c), see M0-report.
3. Interceptor-vended profiles: no 64-char limit at v0.1.5 (≤ 64 is ours), strict charset and one bad id invalidates the source; platform scope across workspaces; one interceptor call per catalog read (p50 < 1 ms) — differs (minor), §2.5/§2.6 updated (L-I3, L-F10).
4. `stable_placeholder` rotation reaches running processes; `supports_stable_placeholder` is true at v0.1.5 — confirmed, needs `stable_placeholder: true` (L-I4).
5. Placeholder resolution over plain-HTTP compatible endpoints — confirmed, it resolves (L-I5); `allow_insecure_http` stays off by default.
6. **[live]** Azure path set per resource type; sovereign-cloud suffixes — M0: accepted as blocked by the owner (L-I6; verify before shipping Azure; M10a–M10c), see M0-report.
7. **[live]** Vertex project-number paths; Claude Code (and other CLIs) on Vertex with placeholders — M0: accepted as blocked by the owner 2026-10-23 (L-I7) — verify before shipping the Vertex provider (M10a–c); Bedrock part dropped with L-I2.
8. Agent-visible facts (L-I8, partial): unresolvable placeholder → 403 `credential_endpoint_mismatch` body; binary matching uses the resolved path; HTTP/1.1 only on L7-inspected TLS; transparent proxy; CA bundle `/run/openshell-supervisor-ca/material/ca-bundle.crt`, `AWS_CA_BUNDLE` not set by OpenShell (§3.7–§3.8). **[live]** expired placeholder — M0: partial (not yet tested), see M0-report.
9. **[live]** Gateway STS/Google token egress and test overrides (`AWS_ENDPOINT_URL_STS`) — M0: accepted as blocked by the owner 2026-10-28 (L-I9) — verify before shipping the Bedrock or Vertex provider (M10a–c).
10. New from M0 (L-I11): Claude Code telemetry uses api.anthropic.com paths. → decided (owner, 2026-10-23, PRV-001): opt-out variables and L7 path rules, both (§3.6, §3.7, §3.8 item 7); rules confirmed in M0 (`spike/evidence/L-I11/l7-rules/`).
11. Decided (owner, 2026-10-30; from M0 L-F10): Fort always serves a fixed credential-less sentinel profile, so the served catalog is never empty (an empty snapshot fails every `CreateSandbox`, including agents without providers). M10c verifies that `LintProviderProfiles` accepts it (a profile without endpoints was not tested in M0). `[live]` answered (SPA-493, 2026-11-12): a real v0.1.5 gateway does not take a profile it already serves as an import candidate: its lint answers `valid: false` and an error on field `id`, "provider profile '<id>' is managed by source 'interceptor/fort' and cannot be overwritten". fortd skips exactly that answer for the profiles it sent and still rejects every other diagnostic; a rejected lint logs each diagnostic's reason.

---

## 10. Issues for the lead

All resolved in the consolidation round (design/RESOLUTIONS.md):

1. Bedrock SigV4 path — resolved: R19 (architecture §F4 and SPEC §3.6 corrected: `credential_signing` on a policy endpoint plus an AWS-credential profile).
2. Vertex special cases keyed to profile ids — resolved: R19 (key credential dropped, PRV-008; ADC-based SDKs unsupported in v0; metadata emulator reuse stays a v0.x idea).
3. `providers` table, `GetProvider`, client-streaming `RotateProvider` — resolved: R7 (design/06 §2.3) and design/15 (table).
4. `Runtime` provider methods — resolved: R6 (`Runtime` in `fort-core`, design/06 §2.7).
5. Gateway egress to STS / Google OAuth — resolved: R21 (architecture §A outbound list, ARC-006).
6. Shared SaaS hosts as an exfiltration channel — resolved: stated in design/12 (threats 49–50, §3.5).
7. Interceptor and gateway.toml catalogue settings; attach/detach — resolved: R20/R39 (design/07, design/11) and ICP-002 (attach/detach always denied).
8. Per-provider `binaries` in the schema — resolved: R41 (names only in schema_version 1; deferred).
9. Ledger kinds `provider_status_changed`, `provider_registration_failed` — resolved: R43 (design/04 catalogue of record; payloads owned here).
