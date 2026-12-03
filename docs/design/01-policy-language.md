# 01 — Policy language, compiler and Cedar model (`fort-warden-policy`, `fort-warden-cedar`)

Status: draft for build, 2026-10-22. Owner prefix: **POL**. Reads with [`../architecture.md`](../architecture.md) §C, §E, §F1, §F2 and [`../CONTRACTS.md`](../CONTRACTS.md). Consumers: the gate ([doc 02](02-mcp-and-model-enforcement.md)), approvals ([doc 03](03-approvals-and-step-up.md)), the runtime adapter and reconciler ([doc 06](06-control-plane-api-and-reconciler.md)), toolhost ([doc 10](10-tool-servers-and-relay.md)), human authorisation ([doc 05](05-identity-and-rbac.md), which reuses the `PolicyEngine` trait defined here). Storage tables are authoritative in [doc 15](15-data-model-and-extensibility.md).

Markers: **[live]** = depends on behaviour not yet confirmed (OpenShell M0 spike, or a Cedar API detail to confirm against `cedar-policy` 4.14 docs); **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

### 1.1 What this component does in v0

1. Defines the **policy repo**: the only thing users edit (SPEC §4.3 "no second config system"). It declares projects, agents (sandbox shape, providers, egress, tool access), tool servers, and argument-level MCP tool rules with outcomes `allow / ask / deny`.
2. **Canonicalises** a repo into a deterministic bundle (ustar bytes) and identifies it by `sha256` (POL-001).
3. **Compiles** the bundle: YAML → typed AST (with spans) → validation → engine-neutral `PolicyIr` → (a) a Cedar schema + policy set for tool-call decisions, (b) one `RuntimeIntent` per agent that `fort-openshell` turns into an OpenShell `SandboxPolicy` + `SandboxSpec`, (c) `ToolServerIr` that toolhost turns into containers.
4. Enforces the compile-time security guarantees: POL-003…007, POL-011…012, and the new POL-013…023 below.
5. Implements `PolicyEngine::decide_tool_call` on Cedar, with a normative **reference evaluator** that defines the semantics independently of Cedar (POL-022).
6. Produces **diagnostics** with file/line/column/code, and the `fort policy validate | diff | compile` outputs; `diff` names every widening (POL-017).

### 1.2 What it does not do in v0

- No roles, bindings or principals in bundles (POL-011) — those live in `IdentityService` (doc 05).
- No limits, signals, model-name allowlists, filesystem/command policy, agent-to-agent channels, tool pinning, masking (reserved keys, POL-012/POL-020).
- No bundle signatures (v1; the hash is the seam).
- No rule simulation or replay (v0.x; the pure engine plus canonical inputs in the ledger are the seam).
- No direct MCP egress: governed MCP only goes through Fort-run tool servers (POL-014).
- No OpenShell types: `RuntimeIntent` is neutral; doc 06 owns the mapping to OpenShell protos.

### 1.3 Room left for later

| Later feature | Seam here |
|---|---|
| Limits, signals, model allowlists | keys reserved and rejected (POL-012); `decide_model_call` in the trait |
| Approver groups for a two-person approval (Japan pack) | `ask.quorum` is an integer in v0; an object form such as `{approvals: 2, from_groups: […]}` can be added beside it later without changing the integer form (design/03 §3.15) |
| Agent-to-agent | `tool_access[].peer` reserved; Cedar namespace has room for `Fort::Tools::Peer` actions; relay path `/agents/<id>/mcp` |
| Tool pinning | `tools[].fingerprint` reserved; `ToolDeclIr` carries the declared tool set |
| Rule simulation | `reference::evaluate` is pure and takes only `(ir, ToolCallContext)` |
| Signed bundles | bundle hash = sha256 of canonical tar; a detached signature over that hash adds no format change |
| Policy tests in repo | `tests/` directory name reserved at the repo root (rejected in v0, E0302) |

---

## 2. Interfaces

### 2.1 Policy repo layout

```
<repo>/
  fort.yaml                             # required; kind: Bundle
  projects/
    <project>/
      project.yaml                      # required; kind: Project
      agents/<agent>.yaml               # kind: Agent        (0..=100 per project)
      tool-servers/<server>.yaml        # kind: ToolServer   (0..=50 per project)
      rulesets/<ruleset>.yaml           # kind: Ruleset      (0..=100 per project)
      *.md                              # ignored (not in the bundle)
  README*, LICENSE*, NOTICE*, *.md      # root-level: ignored
  docs/                                 # root-level: ignored
  .*                                    # any path component starting with "." is ignored (.git, .github, …)
```

Rules (all violations are errors):

- The file stem equals the document's `name` (E0206); the directory determines the expected `kind` (E0207).
- Only `.yaml` is accepted (`.yml` → E0301). Exactly one YAML document per file.
- Every `projects/<p>/` directory needs its `project.yaml` (E0303), also when it is empty or holds only ignored files. A tar has no directory entries, so there only a directory with files is seen.
- Any other file or directory → E0301 (unexpected file). Symlinks, hard links (any file with more than one link: where the other link points cannot be checked), devices, FIFOs → E0302. Reserved root entries `tests/`, `roles/`, `rbac/`, `bindings/` → E0302 (for `roles/`, `rbac/`, `bindings/` the code is E0702, POL-011).
- Included paths match `^[a-z0-9][a-z0-9._/-]*$`, are ≤ 255 bytes, and are unique after ASCII case-folding (E0304) — so a repo behaves identically on case-insensitive filesystems.
- Rules are organised two ways: **inline** in an agent's `tool_access[].rules`, or in a **ruleset** bound to one tool server and referenced by agents (or applied to every agent with access to that server). Combination is order-independent because precedence is by outcome, not position (POL-008).

### 2.2 Source dialect (YAML) and limits

Parsed with a span-preserving YAML 1.2 parser **[decision]**: `saphyr`, read through its event parser `saphyr-parser` (pinned in `[workspace.dependencies]`; `saphyr`'s loader resolves aliases and merges duplicate keys before they could be refused), into our own `Spanned<Value>` tree; typed deserialisation is ours (not `serde_yaml`, which is unmaintained and loses spans). An anchor or tag diagnostic points at the node that carries it (for an empty node, at the next token).

| Rule | Code |
|---|---|
| Valid UTF-8; BOM removed during normalisation | E0105 |
| Exactly one document; no `---` separators beyond an optional leading one; no `%YAML`/`%TAG` directives (a `%YAML 1.1` file would still be read as 1.2) | E0101 |
| No anchors, aliases or merge keys (`&`, `*`, `<<`) | E0103 |
| No explicit tags (`!!str`, `!foo`) | E0104 |
| Duplicate mapping keys | E0102 |
| Mapping keys are plain strings | E0101 |
| Depth ≤ 32; scalar ≤ 64 KiB; file ≤ 256 KiB | E0107, E0106 |
| Explicit `null` (`null`, `~`, empty value) is never accepted — omit the key | E0203 |
| No coercion: YAML 1.2 core schema; a number where a string is required is a type error (quote it) | E0203 |
| `.inf`, `.nan`, hex/octal integers, and integers and floats with a leading zero (`017`, `01.5`; YAML 1.1 octal) rejected | E0204 |
| An integer outside `i64`, or a float that overflows | E0205 |

Bundle limits (constants of `schema_version: 1`; never configuration, so local and server validation agree): ≤ 2,000 included files, ≤ 4 MiB total normalised content, ≤ 50 projects, and the per-project counts of §2.1, each E0106; ≤ 200 diagnostics reported (then `E0001 too many errors`). A file over the size limits is refused without being read.

### 2.3 Bundle canonicalisation and hash (POL-001)

```
canonical_bundle(repo) -> (tar_bytes, BundleHash)

1. Walk the repo; select included files per §2.1. Ignored files are not read.
2. For each included file, normalise content:
   a. must be valid UTF-8 (E0105)
   b. strip one leading U+FEFF; a second leading U+FEFF is refused (E0105), so normalising canonical content never changes it
   c. CRLF → LF, then lone CR → LF
   d. if non-empty and not ending in LF, append LF
   (no other change: trailing spaces, tabs, comments are kept)
3. Sort entries by path, ascending byte order of the normalised relative path ("/" separators).
4. Emit POSIX ustar, one entry per file, no directory entries, no pax/GNU headers:
     name/prefix : path; if > 100 bytes split at the last "/" so prefix ≤ 155 and name ≤ 100 (else E0304)
     mode        : "0000644\0"        uid, gid : "0000000\0"
     size        : 11 octal digits + "\0"      mtime : "00000000000\0"
     chksum      : computed with the field as 8 spaces; written as 6 octal digits + "\0" + " "
     typeflag    : '0'                linkname : all NUL
     magic       : "ustar\0"          version  : "00"
     uname,gname : all NUL            devmajor, devminor : all NUL
     prefix      : as above, NUL-padded; header padded to 512 bytes with NUL
   file data padded with NUL to a multiple of 512; archive ends with two 512-byte zero blocks.
5. BundleHash = SHA-256(tar_bytes). Displayed "sha256:<64 lowercase hex>".
```

- Implement the writer ourselves (~80 lines, `source/tar.rs`); do not use the `tar` crate's `HeaderMode::Deterministic`, which writes a non-zero mtime and would make the format depend on a crate's choice.
- The hash covers source text, so a comment change changes the hash. The **semantic** identity is `ir_hash` (§2.7); `diff` reports "no semantic change" when only `bundle_hash` differs.
- `PolicyService.Apply` and `Validate` receive the tar bytes. The server re-reads the tar, re-canonicalises it, and rejects it with `INVALID_ARGUMENT bundle_not_canonical` unless the re-emitted bytes are byte-identical. The server never trusts a client-supplied hash.
- An auditor can verify with `sha256sum bundle.tar` on an exported bundle.
- `canonical_bundle` returns `CanonicalBundle { tar, hash, files }`; `files` are the included files with their normalised content, sorted by path, which step 2 of §3.1 parses.

### 2.4 YAML schema (schema_version 1)

Common types used below:

| Type | Definition |
|---|---|
| `name` | `^[a-z0-9][a-z0-9-]{0,62}$` (projects, agents, tool servers, rulesets, secrets, egress names). Same charset as doc 10. Provider names follow design/08: `^[a-z][a-z0-9-]{0,30}$` |
| `rule_id` | `^[a-z0-9][a-z0-9-]{0,62}$`, unique within its file |
| `reason_slug` | `^[a-z][a-z0-9_]{0,54}$` (so `arc_deny_<slug>` ≤ 64, matching ENF-010 and OpenShell's `reason_code` limit); not one of the reserved fixed gate suffixes (`no_matching_rule`, `unknown_tool`, `tool_server_not_allowed`, `arguments_not_object`, `method_not_allowed`, `transport_not_allowed`, `approval_cap`, `approval_rate`, `sandbox_unknown`, `sandbox_mismatch`, `entry_config`, `target_unknown`, `server_unknown`, `header_abuse`, `http_method`, `stopped`) and not starting with a reserved prefix (`mcp_`, `a2a_`, `limit_`, `declined_`) (E0505, R33). A deny rule's verdict reaches the agent as `arc_deny_<reason>`; an ask as `arc_ask_<approval_id>` (the slug is recorded in the ledger); engine errors as `arc_fail_policy_<failure>` (design/02 §8.1) |
| `tool_name` | `^[A-Za-z0-9_.-]{1,128}$` (OpenShell `strict_tool_names`, `docs/how-it-works/policies/schema.mdx:206`) |
| `tool_pattern` | `tool_name` charset plus `*` (any sequence, including `.`) and `?` (one char); expanded at compile time against declared tools |
| `duration` | `^[1-9][0-9]{0,5}(s|m|h)$` (single unit) |
| `image_ref` | `<registry-host>[:port]/<path>[:tag]@sha256:<64 lowercase hex>`; registry host required (first component contains `.` or `:` or is `localhost`) — OpenShell wants fully-qualified references (`proto/openshell.proto:1098-1099`) |
| `host_pattern` | lowercase DNS name (labels 1–63, total ≤ 253, trailing dot stripped), or an OpenShell wildcard (≥ 3 labels; `*` inside the first label or as a whole later label; `**` only as the whole first label — `schema.mdx:132-134`), or an IPv4/IPv6 literal in canonical text. A name whose last label starts with a digit is refused: that covers every label `inet_aton` or the WHATWG host parser reads as a number (`127.1`, `0x7f000001`, `a.0x1`), which makes the name an IPv4 address, and no top-level domain starts with a digit. A wildcard with no label that starts with a letter (`10.*.*.*`) is refused for the same reason, and so are IPv6 spellings of IPv4 addresses (any address in an IPv4-embedding range: IPv4-compatible `::/96` except `::` and `::1`, IPv4-mapped `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`): an IPv4 address is written dotted |
| `cidr` | IPv4 or IPv6 CIDR, canonical form (host bits zero, else E0204). An IPv6 CIDR that lies wholly inside an IPv4-embedding range (the ranges listed under `host_pattern`, e.g. `::ffff:127.0.0.0/104`, `64:ff9b::7f00:0/120`) is refused: write the IPv4 CIDR. `::/96` itself is refused although it holds `::` and `::1`; only `::/127` and narrower stay allowed there. Wider IPv6 CIDRs that merely contain such a range (`::/0`, `2000::/3`) are allowed; E0601/E0606/E0607 overlap checks must treat IPv4 inside them as IPv4, through `IpNet::overlaps_ipv4` |
| `binary_path` | absolute, no empty (`//`, trailing `/`), `.` or `..` segment, no `\`, `{` or `}`, ≤ 4096 bytes; patterns are compared by what they match, not as text (`[c]url` matches `curl`), except that an egress entry's `binaries` must be written exactly as in the agent's list (E0208); OpenShell glob syntax allowed but the first segment must be literal (`/*`, `/**` rejected); real path, not a symlink (`schema.mdx:526-531`) |
| `env_map` | keys `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; values ≤ 4 KiB, no NUL; ≤ 128 keys; ≤ 64 KiB total |

Every document has `kind` (required, must match the directory) and `name` (required, = file stem) except the root. Unknown keys anywhere → E0201 (POL-002), except reserved/forbidden keys which get their specific codes (§2.4.8).

#### 2.4.1 `fort.yaml`

| Key | Type | Req | Default | Validation |
|---|---|---|---|---|
| `kind` | `"Bundle"` | yes | — | |
| `schema_version` | int | yes | — | must be `1` (E0305) |
| `description` | string | no | `""` | ≤ 1024 chars |

#### 2.4.2 `projects/<p>/project.yaml`

| Key | Type | Req | Default | Validation |
|---|---|---|---|---|
| `kind` | `"Project"` | yes | — | |
| `name` | `name` | yes | — | = directory name; `^[a-z][a-z0-9-]{0,18}$` — must also not end with a hyphen, which OpenShell rejects (M0 L-B4; owner decision 2026-10-30: `^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$`, applied to R12 and the validators by SPA-321) (becomes the OpenShell workspace name, which is a DNS-1123 label ≤ 19 chars — design/06 §3.12.1, R12; M0: L-B4) |
| `description` | string | no | `""` | ≤ 1024 chars |
| `labels` | map<string,string> | no | `{}` | keys `^[a-z0-9][a-z0-9._/-]{0,62}$`, values ≤ 256; metadata only |

#### 2.4.3 `projects/<p>/agents/<a>.yaml`

```yaml
kind: Agent                         # required
name: sre-agent                     # required, = file stem
description: ""                     # ≤ 1024
labels: {}                          # metadata only
image: <image_ref>                  # required, digest form (POL-003)
command: ["/usr/local/bin/x"]       # required, 1..=256 strings, each ≤ 4096 bytes (POL-021)
args: []                            # optional, 0..=256; final argv = command ++ args; no shell parsing
env: {}                             # env_map; NON-SECRET values only (stored in state.db, visible with policy:read)
binaries: ["/usr/local/bin/x"]      # required, 1..=32 binary_path (POL-003); the only executables allowed network access
resources:
  cpus: 1.0                         # 0.1..=64.0, ≤ 3 decimals; default 1.0
  memory_mb: 1024                   # 64..=262144; default 1024
restart: on_failure                 # never | on_failure | always; default on_failure
providers: []                       # 0..=6 provider names registered in this project (doc 08); unique
egress: []                          # 0..=64 egress entries (below)
tool_access: []                     # 0..=32 entries (below), at most one per server
```

| Key | Validation notes |
|---|---|
| `command` | required because OpenShell replaces an omitted command with a login shell (`proto/openshell.proto:1065-1068`), which is never what a long-running agent wants |
| `env` | reserved prefixes `OPENSHELL_`, `FORT_` (E0605); reserved names `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY` (any case), `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, every credential env name of a shipped provider profile (from `CompileEnv.provider_env_names`, doc 08), and, for an agent bound to an `anthropic` provider, the vendor telemetry opt-out names the compiler sets (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY`; doc 08 §3.7, PRV-001) (E0605); a value containing `openshell:resolve:` (E0605); a key matching `(?i)(secret\|token\|passw\|api_?key\|private_?key\|credential)` → warning W0101 [decision: warning, not error; `--strict` makes warnings errors] |
| `resources` | Docker driver honours limits only, not requests (`crates/openshell-driver-docker/src/lib.rs:6073-6095`); `gpu`, `pids` reserved (POL-020) |
| `restart` | carried into `RuntimeIntent` and mapped to OpenShell `restart_policy` (`proto/openshell.proto:1074-1076`, enum `:3828-3833`): OpenShell performs crash restarts in place (generation unchanged, R10/R11); after 10 consecutive crashes the reconciler stops the agent and records it (RTM-015, design/06 §3.7) |
| `providers` | names checked against registered providers server-side (E0404); POL-004 |

**Egress entry** (`egress[]`):

```yaml
- name: pagerduty                   # required, name, unique within the agent
  host: api.pagerduty.com           # required, host_pattern
  ports: [443]                      # required, 1..=16 ints 1..=65535, unique
  protocol: rest                    # rest | tcp; default rest  (mcp, json-rpc, graphql, websocket → E0604, POL-014); tcp: [decision] O9
  access: read-only                 # rest only: read-only | read-write | full   (exactly one of access | rules)
  rules:                            # rest only: 1..=64
    - method: GET                   # GET HEAD OPTIONS POST PUT PATCH DELETE or "*"
      path: /incidents/**           # OpenShell path glob, starts with "/", ≤ 1024
  allowed_ips: []                   # 0..=16 cidr; required to reach private ranges via wildcard hosts (schema.mdx:136-139)
  binaries: [/usr/bin/curl]         # optional, 1..=32 of the agent's `binaries` written exactly as there (E0208 if not); omit for all; an explicit [] is refused (E0202)
```

Rejections: `host` is loopback, link-local, unspecified, `169.254.169.254`, `localhost`, `*.localhost`, `host.openshell.internal`, `*.openshell.internal`, `metadata.google.internal` (E0607); `allowed_ips` overlapping `127.0.0.0/8`, `::1/128`, `169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8` (E0607; OpenShell blocks these anyway, `schema.mdx:141-150`; the list is declared once as `fort_core::toolhost::RESERVED_EGRESS`, design/10 §3.10, R88); `tcp` with `access`/`rules` (E0204); overlap with a governed backend (E0601, POL-007), with a provider host (E0603, POL-013), with `CompileEnv.forbidden.implicit` (tools subnet, docker0 IP, the API address — doc 10 §3.10, R61) (E0606). The compiler never emits `tls: skip`, and every compiled endpoint is `enforcement: enforce` (POL-019; OpenShell's default is `audit`, `schema.mdx:159`).

**Tool access entry** (`tool_access[]`):

```yaml
- server: ops                       # required; a tool server in the same project (E0401)
  methods: []                       # extra MCP methods beyond the defaults (ENF-006); from the allowed set below
  rulesets: [ops-read]              # 0..=16 rulesets of this project whose `server` == this server (E0403, E0406)
  rules: []                         # 0..=256 inline rules (§2.4.6)
```

Default methods (always allowed, ENF-006, R16): `initialize`, `notifications/initialized`, `notifications/cancelled`, `tools/list`, `ping`. `tools/call` is governed by rules. GET receive streams, DELETE session termination and client JSON-RPC responses are transport operations, not methods: they are governed by MCP-009 and design/02's `McpTransportRules` (default allowed), not by this list. `methods` may add only: `notifications/progress`, `notifications/roots/list_changed`, `resources/list`, `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete`, `logging/setLevel` (E0204 otherwise; extension methods and `tasks/*` are not allowed in v0). Methods other than `tools/call` carry **no argument policy**; `diff` reports each added method as a widening.

An entry whose effective rule set contains no allow or ask rule → W0406 (the agent can only list tools).

#### 2.4.4 `projects/<p>/tool-servers/<s>.yaml`

Information content agreed with doc 10 §2.1; doc 10's `projects/<p>/tools/` path assumption is replaced by `tool-servers/`.

```yaml
kind: ToolServer                    # required
name: ops                           # required, name; appears in /tools/<name>/mcp
description: ""                     # ≤ 1024
image: <image_ref>                  # required, digest form (TLH-004)
registry_auth: ghcr-pull            # optional; tool secret name of kind `registry` (doc 10)
listen:
  port: 8080                        # 1..=65535; default 8080
  path: /mcp                        # ^/[A-Za-z0-9._~/-]{0,255}$, no query; default /mcp
transport: streamable-http          # only value in v0; default streamable-http
command: []                         # optional; default = image ENTRYPOINT (toolhost runs Docker directly)
args: []                            # optional
run_as: "10001:10001"               # optional "uid:gid"; root (0) rejected unless allow_root: true (doc 10, TLH-011)
allow_root: false                   # default false
env: {}                             # env_map, non-secret; same reserved names as agents
credentials:                        # 0..=16
  - secret: ops-kube-token          # required, tool secret name in this project (existence checked server-side, E0407)
    env: KUBE_TOKEN                 # required in v0; env-var name, not in `env`, not reserved
    # as: file                      # reserved (POL-020), rejected in v0
backends:                           # REQUIRED (may be []); drives POL-007
  - host: k8s-api.prod.internal.acme.com     # exactly one of host | cidr
    ports: [6443]                   # optional; absent = all ports
  - cidr: 10.20.0.0/16
resources:
  cpus: 0.5                         # 0.1..=16.0; default 0.5
  memory_mb: 256                    # 32..=65536; default 256
  pids: 256                         # 16..=4096; default 256
health:
  path: /healthz                    # optional; absent = TCP connect check
mcp:
  versions: ["2025-03-26", "2025-06-18", "2025-11-25"]   # non-empty subset of 2025-03-26, 2025-06-18, 2025-11-25, 2026-07-28; default shown (must keep 2025-11-25: M0 L-D6)
  max_body_bytes: 1048576           # 1024..=1048576; default 1048576 (≤ middleware max_payload_bytes, architecture §A)
timeouts:
  response_headers_secs: 120        # 1..=600; default 120
tools:                              # REQUIRED, 1..=256, unique names
  - name: get_logs                  # tool_name
    description: ""                 # ≤ 1024, display only
    destructive: false              # default false; lint hint (W0602)
    # fingerprint: ...              # reserved (tool pinning, POL-020)
# egress: ...                       # reserved (doc 10), POL-020
```

`tools` is the authoritative list of what the agent may call: the OpenShell MCP prefilter allows only declared names (and of those only the ones some allow/ask rule can match, §3.3), and the gate denies an undeclared tool with `arc_deny_unknown_tool` (POL-023). A tool server that exposes more tools than declared is harmless: undeclared ones are unreachable.

#### 2.4.5 `projects/<p>/rulesets/<r>.yaml`

```yaml
kind: Ruleset
name: ops-guardrails
description: ""
server: ops                         # required; a tool server in this project
applies_to: listed                  # listed | all ; default listed
rules: []                           # 1..=256 rules (§2.4.6)
```

`applies_to: all` adds the ruleset to every agent of the project that has a `tool_access` entry for `server`, whether or not the agent lists it (listing it too is not a duplicate). Use it for project guardrails so a new agent cannot forget them.

#### 2.4.6 Rule

```yaml
- id: restart-needs-approval        # required, rule_id, unique in the file
  description: ""                   # ≤ 512
  tools: [restart_deployment]       # required, 1..=64 tool_pattern; each must match ≥ 1 declared tool of the server (E0405)
  when: []                          # 0..=32 predicates, ANDed; empty = matches every call to `tools`
  outcome: ask                      # required: allow | ask | deny
  reason: change_requires_approval  # required for ask and deny; forbidden for allow (E0204)
  ask:                              # allowed only with outcome ask (E0506)
    expiry: 15m                     # duration, 1m..=24h; default 15m (APR-005)
    allow_run_grant: false          # may the approver widen to "rest of this run"?; default false [decision]
    summary: ""                     # ≤ 280 chars, one line, no control chars; shown on the approval card as quoted text
    step_up: any                    # any | oidc; default any [decision] O3: a linked Slack press counts as the step-up;
                                    # oidc requires a browser (device-flow) sign-in (design/03 §3.3, §3.9)
    quorum: 1                       # 1..=5; how many different people must approve (two-person approvals, design/03 §3.15);
                                    # default 1. Valid only here, inside `ask:` (POL-012)
```

A two-person rule for a payment agent (the owner's demo, 2026-11-04):

```yaml
- id: large-transfer-two-people
  tools: [create_bank_transfer]
  when:
    - arg: $.amount_jpy
      gte: 10000000
  outcome: ask
  reason: large_transfer_needs_two_approvers
  ask: { quorum: 2, expiry: 2h }
```

There is no OR inside a rule and no nesting: write two rules. This keeps every rule independently diffable and its id meaningful in the ledger.

Full rule id (used in the ledger, Cedar annotations, diagnostics): `<project>/agents/<agent>#<id>` or `<project>/rulesets/<ruleset>#<id>`.

Default posture: a call that matches no rule is **denied** (`arc_deny_no_matching_rule`, POL-008). There is no "ask on unmatched" posture in v0: under deny > ask > allow, a catch-all ask rule would override every allow rule, so "ask by default" cannot be expressed as a rule and would need a fourth precedence tier. Revisit with rule simulation (v0.x).

#### 2.4.7 Predicates

```yaml
- arg: <json_path>                  # required
  <operator>: <operand>             # exactly one operator key (E0503)
  each: any | all                   # only when the path contains [*]; default: any in deny/ask rules, all in allow rules
```

| Operator | Operand | Value type required | Notes |
|---|---|---|---|
| `equals` / `not_equals` | scalar: string (≤ 4096 B), int, float, bool | same kind as operand | float operand ⇒ decimal kind |
| `in` / `not_in` | list 1..=256 of scalars of one kind | that kind | int and float mixed → E0503; duplicates removed |
| `glob` / `not_glob` | string ≤ 512 B | string | `*` any sequence, `?` one Unicode scalar, `\` escapes; whole-value match; no separators (unlike OpenShell host/tool globs) |
| `regex` / `not_regex` | string ≤ 512 B | string | Rust `regex` syntax; compiled as `^(?:<p>)$` (whole-value); `size_limit` 256 KiB, `dfa_size_limit` 256 KiB, `nest_limit` 32; invalid or over limit → E0502 (POL-015). Use `(?i)` for case-insensitive, `(?s)` to let `.` match newlines |
| `gt` `gte` `lt` `lte` | number | integer or decimal | |
| `between` | `[lo, hi]` numbers of one kind, lo ≤ hi | integer or decimal | inclusive both ends |
| `present` / `absent` | `true` | any | `present` is true for any value including JSON `null` |

Number kinds: an operand written as a YAML integer is **integer** (Cedar `Long`); written with `.` or an exponent it is **decimal** (Cedar `decimal`, ≤ 4 fractional digits, |v| ≤ 922337203685477.5807, else E0205). All numeric operands of one predicate share one kind. To compare against fractional values, write integer bounds as `5.0`.

Paths with `[*]` accept `equals`, `not_equals`, `in`, `not_in`, `glob`, `not_glob`, `regex`, `not_regex`; numeric operators and `present`/`absent` on `[*]` paths → E0507 (use the path without `[*]` for presence).

Kind consistency: for one tool, every predicate on the same path (across all rules of all agents in the project) must require the same value kind, where `glob`/`regex` require string and `present`/`absent` require none (E0504; the message names both rules). Argument types are a property of the tool, not of a rule.

**JSON path grammar** (subset of RFC 9535), evaluated against `params.arguments`:

```
path      = "$" 1*16segment
segment   = "." name | "[" quoted "]" | "[" index "]" | "[*]"
name      = (ALPHA / "_") *(ALPHA / DIGIT / "_" / "-")
quoted    = DQUOTE *json-char DQUOTE / "'" *char "'"     ; JSON string escapes
index     = "0" / (%x31-39 *3DIGIT)                        ; 0..=1023
```

At most one `[*]` per path (E0501). Bare `$` is rejected. `[*]` applies to arrays only.

#### 2.4.8 Reserved and forbidden keys

Checked at every mapping level of every document before unknown-key checking:

| Keys | Code | Contract | Message |
|---|---|---|---|
| `limits`, `signals`, `models` | E0701 | POL-012 | "`<key>` is not yet supported in schema_version 1 (roadmap: …)" |
| `quorum` anywhere except as a key of `ask:` (root, project, agent, rule level) | E0701 | POL-012 | "`quorum` is valid only inside `ask:`, e.g. `ask: { quorum: 2 }`" |
| `exposes`, `calls`, `peer`, `peers`, `filesystem`, `process`, `commands`, `gpu`, `pids` (agent), `mask`, `masking`, `fingerprint`, `taint`, `parent`, `budget`, `egress` (tool server), `as` (credential) | E0701 | POL-020 | same, with the roadmap item |
| `roles`, `role_bindings`, `bindings`, `permissions`, `principals`, `users`, `groups`, `service_accounts`, `approvers` | E0702 | POL-011 | "roles and bindings are managed with `fort role …` (IdentityService), never in the policy repo" |

`pids` is reserved on agents only (it is valid on tool servers). `egress` is reserved on tool servers only (valid on agents).

### 2.5 Worked example A — an illustrative SRE-style agent

This example exercises the language (deny globs, scale and delete tools, run grants). It is **not** the shipped reference: design/14's `examples/sre` ops server has only six tools (no delete or scale tool, SRE-001/SRE-003), so any other tool name is denied as undeclared (POL-023), and it demonstrates an argument-level Fort denial with a protected-namespace rule (reason `protected_namespace`). The vectors V-SRE-* below test this example, not `examples/sre`.

```yaml
# fort.yaml
kind: Bundle
schema_version: 1
description: Acme platform agents
```

```yaml
# projects/sre/project.yaml
kind: Project
name: sre
description: Platform SRE automation
```

```yaml
# projects/sre/tool-servers/ops.yaml
kind: ToolServer
name: ops
description: Kubernetes and observability operations for the prod cluster
image: ghcr.io/spawningpool/fort-examples/ops-tools@sha256:1111111111111111111111111111111111111111111111111111111111111111
listen: { port: 8080, path: /mcp }
run_as: "10001:10001"
env:
  OPS_ALLOWED_NAMESPACES: checkout,payments,staging
credentials:
  - { secret: prod-kube-token, env: KUBE_TOKEN }
  - { secret: grafana-token, env: GRAFANA_TOKEN }
backends:
  - { host: k8s-api.prod.internal.acme.com, ports: [6443] }
  - { host: grafana.internal.acme.com, ports: [443] }
  - { host: loki.internal.acme.com, ports: [443] }
  - { cidr: 10.20.0.0/16 }
tools:
  - { name: get_logs }
  - { name: query_metrics }
  - { name: list_deployments }
  - { name: describe_deployment }
  - { name: restart_deployment, destructive: true }
  - { name: rollback_deployment, destructive: true }
  - { name: scale_deployment, destructive: true }
  - { name: delete_pod, destructive: true }
  - { name: delete_deployment, destructive: true }
```

```yaml
# projects/sre/rulesets/ops-read.yaml
kind: Ruleset
name: ops-read
server: ops
rules:
  - id: allow-reads
    tools: [list_deployments, describe_deployment, query_metrics]
    outcome: allow
  - id: allow-bounded-logs
    tools: [get_logs]
    when:
      - { arg: $.tail_lines, between: [1, 5000] }
    outcome: allow
  - id: allow-default-logs           # second rule = OR: tail_lines omitted uses the server default
    tools: [get_logs]
    when:
      - { arg: $.tail_lines, absent: true }
    outcome: allow
```

```yaml
# projects/sre/rulesets/ops-guardrails.yaml
kind: Ruleset
name: ops-guardrails
server: ops
applies_to: all
rules:
  - id: never-delete
    tools: ["*delete*"]
    outcome: deny
    reason: delete_forbidden
  - id: no-scale-to-zero
    tools: ["scale*"]
    when:
      - { arg: $.replicas, lte: 0 }
    outcome: deny
    reason: scale_to_zero_forbidden
  - id: no-system-namespaces
    tools: [restart_deployment, rollback_deployment, "scale*"]
    when:
      - { arg: $.namespace, in: [kube-system, kube-public] }
    outcome: deny
    reason: system_namespace_forbidden
```

```yaml
# projects/sre/agents/sre-agent.yaml
kind: Agent
name: sre-agent
description: Investigates alerts and remediates with human approval
image: ghcr.io/spawningpool/fort-examples/sre-agent@sha256:2222222222222222222222222222222222222222222222222222222222222222
command: ["/usr/local/bin/sre-agent"]
args: ["--mcp-url-env", "FORT_TOOL_OPS_URL"]
env:
  LOG_LEVEL: info
binaries: ["/usr/local/bin/sre-agent"]
resources: { cpus: 1.0, memory_mb: 1024 }
restart: on_failure
providers: [anthropic]
egress:
  - name: pagerduty
    host: api.pagerduty.com
    ports: [443]
    access: read-only
tool_access:
  - server: ops
    rulesets: [ops-read]               # ops-guardrails applies automatically (applies_to: all)
    rules:
      - id: change-needs-approval
        tools: [restart_deployment, rollback_deployment]
        outcome: ask
        reason: change_requires_approval
        ask:
          expiry: 30m
          allow_run_grant: true
          summary: Restart or roll back a production deployment
      - id: scale-needs-approval
        tools: [scale_deployment]
        when:
          - { arg: $.replicas, between: [1, 20] }
        outcome: ask
        reason: scale_requires_approval
```

Decisions this produces (also test vectors V-SRE-*, §7.3): `list_deployments {}` → allow; `get_logs {tail_lines: 200}` → allow; `get_logs {tail_lines: 100000}` → deny `no_matching_rule`; `restart_deployment {namespace: checkout, name: api}` → ask; `restart_deployment {namespace: kube-system, …}` → deny `system_namespace_forbidden`; `delete_pod {…}` → deny `delete_forbidden` (and never reaches the gate: OpenShell's prefilter denies it, §3.3); `scale_deployment {replicas: 0}` → deny; `scale_deployment {replicas: "3"}` → deny `scale_to_zero_forbidden` (string where an integer is required is unrepresentable ⇒ the deny-side predicate holds, POL-016); `scale_deployment {replicas: 25}` → deny `no_matching_rule`.

### 2.6 Worked example B — a LangGraph support agent

```yaml
# projects/support/tool-servers/tickets.yaml
kind: ToolServer
name: tickets
image: ghcr.io/acme/zendesk-mcp@sha256:3333333333333333333333333333333333333333333333333333333333333333
credentials:
  - { secret: zendesk-token, env: ZENDESK_TOKEN }
backends:
  - { host: acme.zendesk.com, ports: [443] }
tools:
  - { name: search_tickets }
  - { name: get_ticket }
  - { name: add_comment }
  - { name: set_priority }
  - { name: close_ticket, destructive: true }
  - { name: delete_ticket, destructive: true }
```

```yaml
# projects/support/agents/support-triage.yaml
kind: Agent
name: support-triage
image: ghcr.io/acme/support-triage@sha256:4444444444444444444444444444444444444444444444444444444444444444
command: ["/usr/local/bin/python3.12", "-m", "triage.main"]
binaries: ["/usr/local/bin/python3.12"]      # real path of the interpreter, not the `python` symlink
resources: { cpus: 0.5, memory_mb: 512 }
providers: [openai]
tool_access:
  - server: tickets
    rules:
      - id: read
        tools: [search_tickets, get_ticket]
        outcome: allow
      - id: internal-notes
        tools: [add_comment]
        when:
          - { arg: $.visibility, equals: internal }
          - { arg: $.body, not_regex: '(?is).*(password|api[_-]?key|BEGIN [A-Z ]*PRIVATE KEY).*' }
        outcome: allow
      - id: public-replies-ask
        tools: [add_comment]
        when:
          - { arg: $.visibility, equals: public }
        outcome: ask
        reason: public_reply_requires_review
        ask: { expiry: 2h }
      - id: triage-priority
        tools: [set_priority]
        when:
          - { arg: $.priority, in: [low, normal, high] }
          - { arg: "$.tags[*]", glob: "triage-*" }     # allow rule ⇒ each: all
        outcome: allow
      - id: lifecycle-is-human
        tools: [close_ticket, delete_ticket]
        outcome: deny
        reason: ticket_lifecycle_is_human_only
```

Note the `tags[*]` predicate: with `each: all` an empty array matches vacuously (`set_priority {priority: low, tags: []}` → allow). Missing `tags` → the predicate is false → no allow → default deny. `priority: urgent` → default deny. A body containing "password" → `internal-notes` fails → default deny.

### 2.7 `PolicyIr` (crate `fort-core`, module `policy_ir`; re-exported by `fort-warden-policy::ir`)

The IR types of §2.7 and §2.8 — and every name/value newtype they contain (`ProjectName`, `AgentName`, `ServerName`, `ToolName`, `RuleId`, `IrHash`, `CompilerVersion`, `ImageRef`, …) — are plain serde data declared in `fort-core::policy_ir`, because `fort-core` signatures name them (`GateRegistry::load_bundle`, `AgentDeployment.intent`) and core may not depend on a workspace crate (R69, architecture §B). They carry no behaviour beyond the lookup helpers below. Everything that builds, hashes, checks or evaluates them — the compiler, `ir_hash`, the reference evaluator, the agent card — stays in `fort-warden-policy`.

```rust
pub const IR_VERSION: u32 = 2;                    // 2 since AskOptions.required_approvals (M23a); a stored v1 IR is recompiled at start-up (§3.7)

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIr {
    pub ir_version: u32,                         // IR_VERSION
    pub source_schema_version: u32,              // fort.yaml schema_version
    pub compiler_version: CompilerVersion,       // "fort-warden-policy@<crate version>"
    pub bundle_hash: BundleHash,                 // fort-core
    pub ir_hash: IrHash,                         // sha256(JCS(self with every `source` and bundle_hash/ir_hash removed))
    pub projects: BTreeMap<ProjectName, ProjectIr>,
}

pub struct ProjectIr {
    pub name: ProjectName,
    pub description: String,
    pub labels: BTreeMap<LabelKey, String>,
    pub tool_servers: BTreeMap<ServerName, ToolServerIr>,
    pub agents: BTreeMap<AgentName, AgentIr>,
    pub source: SourceRef,
}

/// Agents are identified by name in the IR (ids are assigned by the daemon on first apply, doc 06).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AgentKey { pub project: ProjectName, pub agent: AgentName }   // Display: "<project>/<agent>"

pub struct AgentIr {
    pub key: AgentKey,
    pub description: String,
    pub labels: BTreeMap<LabelKey, String>,
    pub runtime: RuntimeIntent,                               // §2.8
    pub tool_access: BTreeMap<ServerName, ToolAccessIr>,
    pub source: SourceRef,
}

pub struct ToolAccessIr {
    pub server: ServerName,
    pub methods: BTreeSet<McpMethod>,                         // defaults ∪ extra; never contains tools/call
    pub rules: Vec<RuleIr>,                                   // effective rules, sorted by RuleId, deduplicated
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuleId(String);                                    // "<project>/<agents|rulesets>/<file>#<id>"

pub struct RuleIr {
    pub id: RuleId,
    pub outcome: Outcome,
    pub tools: BTreeSet<ToolName>,                            // expanded from patterns against declared tools
    pub tool_patterns: Vec<ToolPattern>,                      // as written (for explain and diff)
    pub predicates: Vec<PredicateIr>,                         // in source order; index = position
    pub reason: Option<ReasonSlug>,                           // Some iff outcome != Allow
    pub ask: Option<AskOptions>,                              // Some iff outcome == Ask (defaults filled)
    pub description: String,
    pub origin: RuleOrigin,
    pub source: SourceRef,
}
pub enum Outcome { Allow, Ask, Deny }
pub enum RuleOrigin { Agent, Ruleset { name: RulesetName, applies_to_all: bool } }

pub struct PredicateIr {
    pub index: u16,
    pub path: JsonPath,
    pub op: PredicateOp,
    pub each: Option<Quantifier>,                             // Some iff path has a wildcard (default filled)
    pub source: SourceRef,
}
pub enum Quantifier { Any, All }
pub enum PredicateOp {
    Equals(Scalar), NotEquals(Scalar),
    In(ScalarSet), NotIn(ScalarSet),
    Glob(GlobPattern), NotGlob(GlobPattern),
    Regex(RegexSource), NotRegex(RegexSource),
    Gt(Number), Gte(Number), Lt(Number), Lte(Number),
    Between(Number, Number),
    Present, Absent,
}
pub enum Scalar { Str(String), Int(i64), Dec(Decimal4), Bool(bool) }
pub enum Number { Int(i64), Dec(Decimal4) }
/// Fixed-point, value × 10_000; matches Cedar `decimal` precision and range.
pub struct Decimal4(i64);
pub struct ScalarSet { pub kind: ValueKind, pub items: Vec<Scalar> }   // sorted, deduplicated
pub enum ValueKind { Str, Int, Dec, Bool }
pub struct GlobPattern(String);
pub struct RegexSource(String);                               // as written; anchoring applied when compiled
pub struct JsonPath { pub text: String, pub segments: Vec<PathSegment> }
pub enum PathSegment { Key(String), Index(u16), Wildcard }

pub struct AskOptions {
    pub expiry: Duration,                                     // default 15 min
    pub allow_run_grant: bool,                                // default false
    pub summary: Option<String>,
    pub step_up: StepUpRequirement,                           // Any (default) | Oidc   [decision] O3
    pub required_approvals: u8,                               // ask.quorum, 1..=5, default 1 (design/03 §3.15; M23a)
}
pub enum StepUpRequirement { Any, Oidc }

pub struct ToolServerIr {
    pub project: ProjectName,
    pub name: ServerName,
    pub description: String,
    pub image: ImageRef,
    pub registry_auth: Option<SecretName>,
    pub listen_port: u16,
    pub listen_path: String,
    pub command: Vec<String>,                                 // empty = image entrypoint
    pub args: Vec<String>,
    pub run_as: Option<(u32, u32)>,
    pub allow_root: bool,
    pub env: BTreeMap<EnvName, String>,
    pub credentials: Vec<CredentialRef>,                      // { secret: SecretName, env: EnvName }
    pub backends: Vec<BackendIr>,
    pub resources: ToolResources,                             // { cpus_milli: u32, memory_mb: u32, pids: u32 }
    pub health: HealthCheck,                                  // Http{path} | Tcp
    pub mcp: McpOptions,                                      // { versions: BTreeSet<McpVersion>, max_body_bytes: u32 }
    pub response_headers_timeout: Duration,
    pub tools: BTreeMap<ToolName, ToolDeclIr>,                // { name, description, destructive }
    pub source: SourceRef,
}
pub struct BackendIr { pub target: BackendTarget, pub ports: Option<BTreeSet<u16>> }
pub enum BackendTarget { Host(HostPattern), Cidr(IpNet) }

pub struct SourceRef { pub file: RepoPath, pub line: u32, pub column: u32 }
```

`ToolServerIr` is converted by `fort-toolhost` into its `ToolServerSpec` (doc 10 §2.2) after ids are resolved; field names map one-to-one.

Pure lookup helpers on the IR used by the gate (no engine involved; declared with the types in `fort-core::policy_ir`):

```rust
impl PolicyIr {
    pub fn agent(&self, k: &AgentKey) -> Option<&AgentIr>;
    /// ENF-006: is a non-tools/call MCP method allowed for this agent and server?
    pub fn method_allowed(&self, k: &AgentKey, server: &ServerName, method: &str) -> bool;
    /// Is `tool` declared by `server` in the agent's project, and is the server in the agent's tool_access?
    pub fn tool_reachable(&self, k: &AgentKey, server: &ServerName, tool: &str) -> ToolReach; // Ok | ServerNotAllowed | UnknownTool
}
```

### 2.8 `RuntimeIntent` — what `fort-openshell` consumes (crate `fort-core`, module `policy_ir`, R69)

```rust
pub struct RuntimeIntent {
    pub agent: AgentKey,
    pub image: ImageRef,                          // { reference: String, digest: Sha256Digest }
    pub argv: Vec<String>,                        // command ++ args, non-empty
    pub env: BTreeMap<EnvName, String>,           // user env ∪ injected (below)
    pub resources: AgentResources,                // { cpus_milli: u32, memory_mb: u32 }
    pub restart: RestartPolicy,                   // Never | OnFailure | Always
    pub binaries: Vec<BinaryPattern>,             // sorted, deduped, non-empty
    pub providers: BTreeSet<ProviderName>,        // exactly the declared providers (POL-004)
    pub egress: Vec<EgressIntent>,                // sorted by name
    pub tool_endpoints: Vec<ToolEndpointIntent>,  // sorted by server; one per tool_access entry
}

pub struct EgressIntent {
    pub name: EgressName,
    pub host: HostPattern,
    pub ports: BTreeSet<u16>,
    pub allowed_ips: Vec<IpNet>,
    pub kind: EgressKind,
    pub binaries: Vec<BinaryPattern>,             // effective (agent-wide unless narrowed)
}
pub enum EgressKind { Rest(RestAccess), Tcp }
pub enum RestAccess { Preset(AccessPreset), Rules(Vec<RestRule>) }
pub enum AccessPreset { ReadOnly, ReadWrite, Full }
pub struct RestRule { pub method: HttpMethodOrAny, pub path: PathGlob }

pub struct ToolEndpointIntent {
    pub server: ServerName,
    pub relay_path: String,                       // "/tools/<server>/mcp"
    pub mcp_versions: BTreeSet<McpVersion>,       // explicit (POL-005)
    pub max_body_bytes: u32,                      // explicit (POL-005)
    pub allowed_methods: BTreeSet<McpMethod>,     // methods allowed for this agent (excl. tools/call)
    pub prefilter_tools: BTreeSet<ToolName>,      // declared tools some allow/ask rule of this agent can match
    pub denied_tools: BTreeSet<ToolName>,         // declared tools hit by a predicate-free deny rule
}
```

Injected environment **[decision]** (recommended; makes agents need no Fort-specific config beyond reading an env var): `FORT_AGENT=<project>/<agent>` and, per tool-access entry, `FORT_TOOL_<SERVER>_URL=http://host.openshell.internal:7450/tools/<server>/mcp` (`<SERVER>` = name uppercased, `-` → `_`). The `FORT_` prefix is reserved for users (E0605), so these cannot collide.

The adapter adds what is not policy: `DeployContext { agent_id, generation, bundle_hash, host: HostEnv { relay_host, relay_port, docker0_ip, tools_subnet, middleware_name, landlock_compatibility }, providers: BTreeMap<ProviderName, ProviderRecord> }` (design/06 §3.12.2 is a copy of this section's `RuntimeIntent`; signature `compile_runtime_policy(&RuntimeIntent, &DeployContext)`, R62; doc 10 §3.9), the middleware entry (POL-006), `enforcement: enforce`, `strict_tool_names: true`, `allow_all_known_mcp_methods: false`, `allowed_ips: [<docker0>/32]` on relay endpoints, labels (RTM-001). Informative mapping (normative in doc 06):

| Intent | OpenShell (v0.1.5) |
|---|---|
| `image` | `SandboxTemplate.image` (`proto/openshell.proto:1098-1099`) |
| `argv` | `SandboxSpec.command` (`:1065-1068`) |
| `env` | `SandboxSpec.environment` (`:1046-1047`) |
| `resources` | `SandboxTemplate.resources = {limits: {cpu: "<cpus_milli>m", memory: "<memory_mb>Mi"}}` (`:1110-1111`; Kubernetes-style quantities); Docker limits only (`openshell-driver-docker/src/lib.rs:6073-6095`). The Docker driver accepts only this shape: `cpu_limit`/`memory_limit`, camelCase variants, top-level `cpu`/`memory` and unknown keys are rejected with a misleading `FAILED_PRECONDITION "docker compute driver does not support template.platform_config"` (M0: L-G6, spike/evidence/L-G6/) |
| `restart` | `SandboxSpec.restart_policy` (`:1074-1076`); OpenShell restarts crashes in place (R11, RTM-015) |
| `providers` | `SandboxSpec.providers` (`:1052-1053`) by name, plus one `network_policies["arc_llm_<name>"]` rule per provider listing **all** the agent's binaries (design/08 §3.5; attachment is by name only in schema_version 1, R41) |
| `binaries` | `network_policies.*.binaries` |
| `egress[n]` | `network_policies["arc_egress_<n>"]` (all generated keys start `arc_`; never `_provider_`, `schema.mdx:115`) |
| `tool_endpoints` | `network_policies["arc_tools"]` endpoints (R34), `protocol: mcp`, rules = allowed methods + `tools/call` with `tool: {any: prefilter_tools}`, `deny_rules` = `tools/call` with `tool: {any: denied_tools}` (exact names, never globs — OpenShell tool globs use `.` as separator, `schema.mdx:577-591`; POL-019) |
| gate | `network_middlewares["fort"]` with the wire form owned by design/02 §2.3 (R34): `middleware: fort-mcp`, `order: 0`, `on_error: fail_closed`, `endpoints.include: ["host.openshell.internal"]` (host only), `config = {agent_id, generation, bundle_hash, kind: "mcp"}` (POL-006) |

### 2.9 `PolicyEngine` (refines architecture §C)

```rust
pub trait PolicyEngine: Send + Sync {
    fn id(&self) -> EngineId;                                         // "cedar@4.14.<patch>"
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError>;
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict;
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict;      // reserved; v0 returns Error{Unsupported}
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError>;             // doc 05
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict;             // doc 05
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts;                              // for `policy compile --emit`
}

pub struct LoadedPolicy {
    pub engine: EngineId,
    pub bundle_hash: BundleHash,
    pub ir_hash: IrHash,
    pub ir_version: u32,
    inner: Arc<dyn Any + Send + Sync>,          // engine-private (Cedar: per-agent PolicySet, Schema, Entities, regexes)
}

/// The ONE definition (R91); design/02 §4.3 maps the gate's state onto it and declares no copy.
pub struct ToolCallContext<'a> {
    pub agent: &'a AgentKey,
    pub server: &'a ServerName,
    pub tool: &'a str,
    /// The call's arguments. The gate always passes `Some(v)`: inspect has already mapped an absent member to `{}`
    /// and denied `null`/non-objects as `ToolCallShape`, and the gate converts inspect's `JsonValue` once (design/02
    /// §4.3, R94). `None` is for direct engine callers (reference vectors, `fort policy test`) and step 1
    /// evaluates it as `{}`; a `Some` non-object is denied `arguments_not_object` by step 1 (fail closed).
    pub arguments: Option<&'a serde_json::Value>,
    /// A2A seam (design/13 §1.3): the calling agents, outermost first. Always empty in v0; engines ignore it in v0.
    pub caller_chain: &'a [AgentId],
}

pub struct Verdict {
    pub outcome: VerdictOutcome,
    pub engine: EngineId,              // POL-010
    pub bundle_hash: BundleHash,       // LED-006
    pub ir_version: u32,
}
pub enum VerdictOutcome {
    Allow { rules: Vec<RuleId> },                                     // sorted
    Ask { rules: Vec<RuleId>, reason: ReasonSlug, options: AskOptions },
    Deny { rules: Vec<RuleId>, reason: ReasonSlug },                  // rules empty ⇒ default deny
    Error { failure: EngineFailure },                                 // gate denies arc_fail_policy_<failure>
}
pub enum EngineFailure { Eval, Request, Internal, Unsupported }

#[derive(thiserror::Error, Debug)]
pub enum PolicyError {
    #[error("IR version {0} not supported")] IrVersion(u32),
    #[error("generated engine artefacts failed validation: {0}")] Validation(String),   // compiler bug, E0901
    #[error("internal: {0}")] Internal(String),
}
```

`decide_tool_call` order (both engines and the reference evaluator):

1. `arguments` present and not a JSON object → `Deny{[], arguments_not_object}`. Absent → `{}`.
2. Agent unknown in the IR → `Error{Internal}` (the gate already checked ENF-001; reaching here is a bug).
3. `tool_reachable`: `ServerNotAllowed` → `Deny{[], tool_server_not_allowed}`; `UnknownTool` → `Deny{[], unknown_tool}` (POL-023).
4. Evaluate rules (§3.2), map to a verdict.

### 2.10 Cedar model for agent decisions (`fort-warden-cedar`, module `tools`)

#### Entities and actions

```cedar
// Generated: <bundle>/schema.cedarschema  (one namespace for tool decisions; humans use Fort::Authz, doc 05)
namespace Fort::Tools {
  entity Project;
  entity Agent in [Project] { name: String };
  entity ToolServer in [Project] { name: String };
  entity Tool in [ToolServer] { name: String };

  action "call";                                        // group of every tool action

  // One action per declared tool, id "call:<project>/<server>/<tool>".
  // Its context type carries exactly the argument slots that rules on this tool reference.
  action "call:sre/ops/scale_deployment" in ["call"] appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      args: { a_replicas?: Long, a_namespace?: String },
      present: Set<String>,
      invalid: Set<String>,
      facts: Set<String>
    }
  };
  action "call:sre/ops/get_logs" in ["call"] appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: { args: { a_tail_lines?: Long }, present: Set<String>, invalid: Set<String>, facts: Set<String> }
  };
  action "call:sre/ops/list_deployments" in ["call"] appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: { args: {}, present: Set<String>, invalid: Set<String>, facts: Set<String> }
  };
  // … one per declared tool
}
```

- Entity uids: `Project::"<project>"`, `Agent::"<project>/<agent>"`, `ToolServer::"<project>/<server>"`, `Tool::"<project>/<server>/<tool>"`. All entities are static (derived from the IR) and built once per `load`.
- **Per-tool actions** exist because Cedar types context per action: each tool gets a context type with exactly its slots, so strict validation is meaningful and kinds never collide across tools.
- `principal` = the calling agent, `resource` = the tool, `action` = the tool's action. Policies constrain principal and action; `resource` is left unconstrained (redundant with the action) but is passed for completeness and logs.

#### Arguments → context

For each tool, the compiler collects every path referenced by `equals`, `not_equals`, `in`, `not_in`, numeric operators, `present`, `absent` (glob/regex predicates become *facts*, below). Each path gets a **slot name** `a_<sanitised>`: segments joined by `__`, every non-`[A-Za-z0-9]` char → `_`, `[*]` → `_all`, `[n]` → `_<n>`; collisions resolved by appending `_2`, `_3` in path-text order; names over 128 chars truncated to 119 + `_` + 8 hex of sha256(path). The `a_` prefix keeps slots clear of Cedar keywords.

Resolution of a path against `arguments` (normative, shared with the reference evaluator):

```
resolve(path, args) -> Missing | Present(values) | Malformed
  walk segments:
    Key k   : current must be an object  → member k, or Missing if absent; current null → Missing; other type → Malformed
    Index n : current must be an array   → element n, or Missing if out of range; null → Missing; other → Malformed
    [*]     : current must be an array   → fan out over elements; null → Missing; other → Malformed
  after [*], any element resolving to Missing or Malformed ⇒ whole path Malformed
  leaf JSON null is Present(null)
```

Value conversion to the slot's kind (JSON as parsed; numbers use their ECMAScript shortest representation, the same text RFC 8785 JCS produces, MCP-003):

| JSON value | → `Str` (Cedar `String`) | → `Int` (Cedar `Long`) | → `Dec` (Cedar `decimal`) | → `Bool` |
|---|---|---|---|---|
| string | as-is (no Unicode normalisation) | fail | fail | fail |
| number | fail | repr matches `^-?(0|[1-9][0-9]*)$` and \|v\| ≤ 2^53−1 | repr matches `^-?(0|[1-9][0-9]{0,14})(\.[0-9]{1,4})?$` within decimal range | fail |
| `true`/`false` | fail | fail | fail | as-is |
| null, array, object | fail | fail | fail | fail |
| array (for `[*]` slot) | each element converts to `Set<kind>` element; any failure ⇒ fail; empty array ⇒ empty set |

Strings are never parsed as numbers; `3.0` (repr `3`) converts to `Int`; `1e21` (repr `1e+21`) fails both numeric kinds. Values Cedar cannot represent exactly therefore **fail conversion**; they never get approximated.

Context construction per call:

- `present` ∋ slot ⇔ `resolve` = `Present` (any value, including null and values that fail conversion).
- `invalid` ∋ slot ⇔ `resolve` = `Malformed`, **or** `Present` and the slot has a kind and conversion fails.
- `args.<slot>` is set ⇔ `Present` and conversion succeeds.
- `facts` ∋ fact id ⇔ the glob/regex predicate holds, evaluated in Rust with the side rule below (fact id = `<rule id>.p<index>`).

**Side rule (POL-016).** A predicate whose value is `Malformed` or fails conversion is **true in deny and ask rules** and **false in allow rules**. Unknown values therefore can only make a call less permitted. `Missing` makes every operator except `absent` false on both sides (authors express "missing is fine" with an explicit `absent` rule, as in example A).

#### Predicate compilation

`S` = slot, `x` = `context.args.S`, `D` = deny/ask rule, `A` = allow rule. Decimal literals are always emitted with a fraction (`decimal("3.0")`). Decimal equality is compiled as `x.greaterThanOrEqual(d) && x.lessThanOrEqual(d)` so it does not depend on extension-value equality semantics.

| Predicate | Allow rule | Deny/ask rule |
|---|---|---|
| typed op `P(x)` (equals, in, numeric, …) | `(context.args has S && P(x))` | `(context.invalid.contains("S") \|\| (context.args has S && P(x)))` |
| `present` | `context.present.contains("S")` | `(context.present.contains("S") \|\| context.invalid.contains("S"))` |
| `absent` | `(!context.present.contains("S") && !context.invalid.contains("S"))` | `!context.present.contains("S")` |
| glob/regex (fact) | `context.facts.contains("<fact id>")` | same (side rule applied when computing the fact) |

Typed operators: `equals v` → `x == v`; `not_equals v` → `x != v`; `in L` → `[L].contains(x)` (decimals: disjunction of equalities); `not_in L` → `![L].contains(x)`; `gt/gte/lt/lte n` → `x > n` … (decimals: `x.greaterThan(decimal("n"))` …); `between [l,h]` → `x >= l && x <= h`.

`[*]` slots are `Set<kind>`; with `X = context.args.S`:

| op | each: any | each: all |
|---|---|---|
| `equals v` | `X.contains(v)` | `[v].containsAll(X)` |
| `not_equals v` | `![v].containsAll(X)` | `!X.contains(v)` |
| `in L` | `X.containsAny([L])` | `[L].containsAll(X)` |
| `not_in L` | `![L].containsAll(X)` | `!X.containsAny([L])` |

(`all` over an empty array is vacuously true; `any` over an empty array is false.) Decimal `[*]` equality predicates use native `Set<decimal>` membership like the other kinds: Cedar 4.14 `decimal` `==` and `Set.contains` are value-based (M0: L-L1, spike/evidence/L-L1/).

#### Outcomes, precedence and rule ids (POL-008)

One Cedar policy per (rule, agent), policy id `<rule id>@<project>/<agent>`:

| Outcome | Cedar effect | Annotations |
|---|---|---|
| allow | `permit` | `@id`, `@fort_rule`, `@fort_outcome("allow")` |
| ask | `forbid` | `+ @fort_outcome("ask")`, `@fort_reason("<slug>")` |
| deny | `forbid` | `+ @fort_outcome("deny")`, `@fort_reason("<slug>")` |

Ask is a `forbid`: Cedar's forbid-overrides-permit gives ask > allow for free, and an ask that someone reads without our annotations still reads as "not allowed" (fail closed). Mapping `Response` → `Verdict`:

```
resp = Authorizer::is_authorized(request, agent_policy_set, entities)
if !resp.diagnostics().errors().is_empty()           → Error{Eval}               (POL-018)
ids  = resp.diagnostics().reason()  (PolicyIds; mapped to (RuleId, Outcome) through the IR table, not by reading annotations)
match resp.decision():
  Allow                                 → Allow{rules: ids}
  Deny, ids has any deny                → Deny{rules: deny ids, reason: reason of the smallest deny RuleId}
  Deny, ids non-empty (all ask)         → Ask{rules: ids, reason: smallest ask RuleId's reason,
                                              options: expiry = min, allow_run_grant = AND, step_up = Oidc if any is Oidc,
                                                       required_approvals = max,
                                              summary = smallest id's}
  Deny, ids empty                       → Deny{rules: [], reason: no_matching_rule}
```

That Cedar's `reason()` contains **every** satisfied policy of the determining effect (all satisfied forbids on Deny; all satisfied permits on Allow) is relied on and tested (T-POL-008-c) against 4.14 (confirmed, M0: L-L1). Rule ids are sorted and deduplicated before they leave the engine (a ruleset rule maps back to its source rule id without the `@agent` suffix). The loader asserts that every policy's `@fort_outcome` annotation equals the IR table's outcome (consistency check, E0901 on mismatch).

Generated policies for example A (excerpt):

```cedar
@id("sre/rulesets/ops-guardrails#never-delete@sre/sre-agent")
@fort_rule("sre/rulesets/ops-guardrails#never-delete")
@fort_outcome("deny")
@fort_reason("delete_forbidden")
forbid (
  principal == Fort::Tools::Agent::"sre/sre-agent",
  action in [Fort::Tools::Action::"call:sre/ops/delete_deployment",
             Fort::Tools::Action::"call:sre/ops/delete_pod"],
  resource
);

@id("sre/rulesets/ops-guardrails#no-scale-to-zero@sre/sre-agent")
@fort_rule("sre/rulesets/ops-guardrails#no-scale-to-zero")
@fort_outcome("deny")
@fort_reason("scale_to_zero_forbidden")
forbid (
  principal == Fort::Tools::Agent::"sre/sre-agent",
  action in [Fort::Tools::Action::"call:sre/ops/scale_deployment"],
  resource
) when {
  context.invalid.contains("a_replicas") ||
  (context.args has a_replicas && context.args.a_replicas <= 0)
};

@id("sre/agents/sre-agent#change-needs-approval@sre/sre-agent")
@fort_rule("sre/agents/sre-agent#change-needs-approval")
@fort_outcome("ask")
@fort_reason("change_requires_approval")
forbid (
  principal == Fort::Tools::Agent::"sre/sre-agent",
  action in [Fort::Tools::Action::"call:sre/ops/restart_deployment",
             Fort::Tools::Action::"call:sre/ops/rollback_deployment"],
  resource
);

@id("sre/rulesets/ops-read#allow-bounded-logs@sre/sre-agent")
@fort_rule("sre/rulesets/ops-read#allow-bounded-logs")
@fort_outcome("allow")
permit (
  principal == Fort::Tools::Agent::"sre/sre-agent",
  action in [Fort::Tools::Action::"call:sre/ops/get_logs"],
  resource
) when { context.args has a_tail_lines && context.args.a_tail_lines >= 1 && context.args.a_tail_lines <= 5000 };

@id("sre/rulesets/ops-read#allow-default-logs@sre/sre-agent")
@fort_rule("sre/rulesets/ops-read#allow-default-logs")
@fort_outcome("allow")
permit (
  principal == Fort::Tools::Agent::"sre/sre-agent",
  action in [Fort::Tools::Action::"call:sre/ops/get_logs"],
  resource
) when { !context.present.contains("a_tail_lines") && !context.invalid.contains("a_tail_lines") };
```

Example B's `internal-notes` rule compiles its `not_regex` to `context.facts.contains("support/agents/support-triage#internal-notes.p1")`.

#### Validation at compile time and load (POL-018)

1. Render `schema.cedarschema` (deterministic text, sorted) and parse it (`Schema::from_cedarschema_str`; in 4.14 it returns `(Schema, warnings)` — warnings are emitted only for shadowing, M0: L-L1 — and any warning is treated as an error).
2. Parse each policy individually with `Policy::parse(Some(PolicyId::new(id)), text)` and add to a `PolicySet` (one per agent, plus the union for export).
3. `Validator::new(schema).validate(&union, ValidationMode::Strict)`; any error **or warning** (e.g. impossible policy) → E0901 (compiler bug; bundle rejected).
4. Build `Entities::from_entities(static_entities, Some(&schema))`.
5. Compile every regex (anchored, limits from §2.4.7) and every glob into a matcher; failure → E0502 (should have been caught earlier).
6. At decision time, build `Context` from `RestrictedExpression`s (`new_string`, `new_long`, `new_bool`, `new_set`, `new_record`, `new_decimal`; names confirmed in 4.14, M0: L-L1. `new_decimal` rejects a repr without a fraction — `new_decimal("3")` fails in `Context::from_pairs` — so a `Dec` context value is always rendered with at least one fractional digit, `3` → `"3.0"`, like the literals above) and `Request::new(principal, action, resource, context, Some(&schema))`; a request validation error → `Error{Request}` (deny).

### 2.11 Diagnostics

```rust
pub struct Diagnostic {
    pub code: DiagCode,                 // "POL-E0601"; enum, Display = the code
    pub severity: Severity,             // Error | Warning
    pub file: Option<RepoPath>,         // repo-relative, "/" separators; None for bundle-level
    pub line: u32,                      // 1-based, over normalised content; 0 for bundle-level
    pub column: u32,                    // 1-based, in Unicode scalar values; 0 for bundle-level
    pub end_line: u32,
    pub end_column: u32,
    pub message: String,                // one sentence, no trailing period
    pub help: Option<String>,
    pub contract: Option<&'static str>, // e.g. "POL-007"
    pub related: Vec<RelatedSpan>,      // { file, line, column, message }
    pub origin: DiagOrigin,             // Local | Server  (server-only checks)
}
```

Diagnostics are sorted by `(file, line, column, code)` and deduplicated.

| Code | Severity | Meaning |
|---|---|---|
| E0001 | error | more than 200 errors; output truncated |
| E0101–E0107 | error | YAML: invalid / duplicate key / anchor-alias-merge / tag / non-UTF-8 / too large / too deep |
| E0201 | error | unknown field (POL-002) |
| E0202 | error | missing required field |
| E0203 | error | wrong type or explicit null |
| E0204 | error | invalid value or format |
| E0205 | error | out of range |
| E0206 | error | `name` ≠ file stem |
| E0207 | error | `kind` ≠ directory kind |
| E0208 | error | duplicate name / id, or egress binaries not a subset |
| E0209 | error | reserved project name: names starting with `fort-` are reserved for Fort's own projects (`fort-probe`, design/16). Not raised when `CompileEnv.allow_reserved_projects` is set, which only `ProbeRunner` does — the one compile-time difference of the probe bundle (R74) |
| E0210 | error | reserved project name: `default` is OpenShell's built-in workspace (the gateway's default workspace, which a Fort project could never own), so no project may be called that (SPA-726). Nothing lifts it, `CompileEnv.allow_reserved_projects` included |
| E0301–E0306 | error | layout: unexpected file / link or reserved directory / missing required file / path rules / bad `schema_version` / bundle tar not canonical (`bundle_not_canonical`, §2.3) |
| E0401 | error | unknown tool server in the project |
| E0403 | error | unknown ruleset |
| E0404 | error (server) | provider not registered in the project |
| E0405 | error | tool pattern matches no declared tool |
| E0406 | error | ruleset `server` differs from the tool-access entry |
| E0407 | error (server) | tool secret not found (doc 10) |
| E0501 | error | invalid JSON path |
| E0502 | error | invalid or oversized regex/glob (POL-015) |
| E0503 | error | operator count ≠ 1, operand kind mix, or operator/kind mismatch |
| E0504 | error | conflicting value kinds for one path of one tool |
| E0505 | error | invalid or reserved reason slug |
| E0506 | error | `ask` options on a non-ask rule, or out of range |
| E0507 | error | operator not allowed on a `[*]` path; `each` without `[*]` |
| E0601 | error | egress overlaps a governed tool-server backend (POL-007) |
| E0602 | error (server) | a declared provider's endpoints overlap a governed backend (POL-007) |
| E0603 | error | egress overlaps a provider host (POL-013) |
| E0604 | error | egress protocol not allowed (POL-014) |
| E0605 | error | reserved env name/prefix or placeholder value |
| E0606 | error (server) | egress, or an endpoint of a declared provider (R81), overlaps the tools subnet, docker0 or a listener address (doc 10 §3.10) |
| E0607 | error | egress to loopback/link-local/metadata/reserved names |
| E0608 | error (server) | two providers an agent declares share an env name (PRV-006) |
| E0701 | error | reserved key (POL-012, POL-020) |
| E0702 | error | roles/bindings in the bundle (POL-011) |
| E0901 | error | generated Cedar failed validation / engine consistency (compiler bug) |
| W0101 | warning | env name looks like a secret |
| W0204 | warning | binary pattern is a glob |
| W0406 | warning | tool access with no allow/ask rule |
| W0602 | warning | predicate-free allow rule on a `destructive` tool |
| W0603 | warning (server) | egress hostname resolved into a backend CIDR at apply time (DNS check, §3.4) |

### 2.12 CLI

```
fort policy validate [DIR=.] [--server] [--strict] [--format human|json]
fort policy diff         [--from active|DIR|BUNDLE.tar] [--to DIR=.] [--offline] [--format human|json] [--fail-on-widening]
fort policy compile      [DIR=.] --emit ir,cedar,runtime,bundle --out OUTDIR
fort policy hash         [DIR=.]                      # prints sha256:<hex> of the canonical bundle
fort policy show         [--source OUT.tar]           # active bundle: PolicyService.GetActiveBundle
```

Spelling is R44 (design/06 §2.11 owns the CLI; these `policy` subcommands are owned here; `fort init` and `fort apply` are top-level).

- `validate` runs every local check; `--server` also calls `PolicyService.ValidateBundle` for server-only checks (E0404, E0407, E0602, E0606, E0608, W0603). `--strict` turns warnings into errors.
- `diff` defaults to `--from active` via `PolicyService.DiffBundle` (the server's compiler compiles both sides; avoids client/server compiler skew). `--offline` compiles both sides locally.
- `fort apply` refuses an apply that removes a project unless `--allow-removals` is given (API-012): it prints each project with its agent count and the flag to add, and exits 6. `--yes` skips the prompt but never implies the flag. `diff` and `--dry-run` show the removal and are never refused.
- `compile --emit` writes `bundle.tar`, `bundle.sha256`, `ir.json` (JCS), `schema.cedarschema`, `policies.cedar`, `runtime/<project>/<agent>.json`.

Exit codes: `validate` 0 = valid (warnings allowed), 1 = errors, 2 = usage, 4 = I/O or server unreachable. `diff` 0 = no semantic change, 1 = changes without widening, 2 = changes including widenings (only with `--fail-on-widening`; otherwise 1), 3 = either side invalid, 4 = I/O.

Human output:

```
$ fort policy validate
error[POL-E0601]: egress overlaps a backend of governed tool server `ops` (POL-007)
  --> projects/sre/agents/sre-agent.yaml:21:11
   |
21 |     host: "**.internal.acme.com"
   |           ^^^^^^^^^^^^^^^^^^^^^^ can match `k8s-api.prod.internal.acme.com`
   = note: backend declared at projects/sre/tool-servers/ops.yaml:13:7
   = help: call it through the `ops` tool server, or narrow the pattern
1 error, 0 warnings — bundle sha256:5e0c…a91d (not valid)
```

JSON output (`validate`): `{"ok": false, "bundle_hash": "sha256:…", "ir_hash": null, "diagnostics": [Diagnostic…]}`.

JSON output (`diff`):

```json
{
  "from": {"bundle_hash": "sha256:…", "ir_hash": "sha256:…"},
  "to":   {"bundle_hash": "sha256:…", "ir_hash": "sha256:…"},
  "semantic_change": true,
  "changes": [
    {"code": "D152", "class": "widening", "project": "sre", "agent": "sre-agent",
     "rule": "sre/agents/sre-agent#scale-needs-approval",
     "file": "projects/sre/agents/sre-agent.yaml", "line": 40, "column": 9,
     "message": "rule outcome deny → ask", "before": {"outcome": "deny"}, "after": {"outcome": "ask"}}
  ],
  "widenings": 1,
  "required_permissions": [{"permission": "policy:apply", "scope": "project:sre"}]
}
```

Human `diff` prints `WIDENINGS (n)` first, then `NARROWINGS`, then `OTHER CHANGES`, then `REQUIRED PERMISSIONS` (the RBAC-005 checks `Apply` will perform, doc 05 §3.7).

---

## 3. Behaviour

### 3.1 Compile pipeline

```
compile(source: &BundleSource, env: &CompileEnv) -> Result<Compiled, Vec<Diagnostic>>
pub struct CompileEnv {
    pub engine: Arc<dyn PolicyEngine>,                          // the Cedar engine for step 8, injected by the caller (api,
                                                                // cli): warden-policy never depends on warden-cedar (R78)
    pub provider_hosts: Vec<(ProviderKind, HostPattern)>,      // every shipped profile: core ProviderProfiles::shipped_hosts (doc 08), always
    pub provider_env_names: BTreeSet<EnvName>,                  // credential env names of shipped profiles
    pub server: Option<ServerCompileEnv>,                       // None for local validate
    pub allow_reserved_projects: bool,                          // default false; true ONLY when ProbeRunner compiles the
                                                                // generated `fort-probe` bundle (design/16 §2.4): skips E0209
}
pub struct ServerCompileEnv {
    pub registered_providers: BTreeMap<ProjectName, BTreeMap<ProviderName, Vec<HostOrNet>>>,  // ProviderProfiles::endpoints (doc 08)
    pub registered_provider_env: BTreeMap<ProjectName, BTreeMap<ProviderName, BTreeSet<EnvName>>>, // every env name the provider gives agents: credential, plain, compiler-set (doc 08 §3.7) (E0608)
    pub tool_secrets: BTreeMap<ProjectName, BTreeSet<SecretName>>,   // SecretName: core::toolhost (R78)
    pub forbidden: ForbiddenDestinations,                        // core::toolhost, filled by toolhost (doc 10 §3.10)
    pub dns: Option<Arc<dyn DnsCheck>>,                          // apply-time hostname check, §3.4; trait declared here
}
pub trait DnsCheck: Send + Sync { fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError>; }   // impl in fort-api
}
pub struct Compiled { pub tar: Vec<u8>, pub ir: PolicyIr, pub warnings: Vec<Diagnostic> }
/// Derives every agent's RuntimeIntent (§2.8) from a compiled IR, sorted by AgentKey; module `ir::runtime`. Pure.
/// The per-intent hashes are `ir::hash::intent_hashes`, defined in design/06 §3.4 (the only definition).
pub fn runtime_intents(ir: &PolicyIr) -> Vec<(AgentKey, RuntimeIntent)>;
```

Steps (errors are collected; a step runs only if its inputs parsed):

1. **Layout & canonicalise** (§2.1, §2.3) → tar, `bundle_hash`.
2. **Parse** each file to `Spanned<Value>` (§2.2).
3. **Shape**: reserved/forbidden keys (E0701/E0702), then typed deserialisation with unknown-key rejection (E0201), required fields, types, formats, ranges, defaults filled.
4. **Resolve** references: tool servers, rulesets (and `applies_to: all` expansion), tool patterns → tool sets, providers (server). Rule ids and full ids assigned.
5. **Kinds**: per (project, tool, path) value kind (E0504).
6. **Security**: POL-007, POL-013, POL-014, env, E0606/E0607, DNS (server).
7. **IR**: build `PolicyIr` with sorted maps; compute `ir_hash`; derive `RuntimeIntent`s (prefilter sets per §3.3).
8. **Engine check**: `env.engine.load(&ir)` — the injected Cedar engine (§2.10 validation); E0901 on failure. Local `validate` runs this too, so the CLI and daemon reject the same bundles.
9. Sort and return diagnostics.

Determinism: only `BTreeMap`/`BTreeSet`/sorted `Vec` in outputs; no `HashMap` iteration reaches IR, Cedar text or diagnostics. Compile of a 4 MiB bundle completes in < 2 s on the reference VM.

### 3.2 Reference semantics (normative; `eval/reference.rs`, POL-022)

```
evaluate(ir, ctx) -> VerdictOutcome
  steps 1–3 of §2.9
  access  = ir.agent(ctx.agent).tool_access[ctx.server]
  matched = [ r ∈ access.rules | ctx.tool ∈ r.tools ∧ ∀ p ∈ r.predicates: holds(p, side(r), args) ]
  denies  = sorted ids of matched with outcome Deny
  asks    = … Ask;  allows = … Allow
  if denies ≠ ∅ → Deny{denies, reason(min(denies))}
  if asks   ≠ ∅ → Ask{asks, reason(min(asks)), merge_options(asks)}
  if allows ≠ ∅ → Allow{allows}
  else          → Deny{[], no_matching_rule}

side(r)  = Allow if r.outcome == Allow else DenySide
holds(p, side, args):
  r = resolve(p.path, args)
  if p.op ∈ {Present, Absent}:
     Malformed → side == DenySide
     Missing   → p.op == Absent
     Present   → p.op == Present
  r == Missing   → false
  r == Malformed → side == DenySide
  convert each value to kind(p); any failure → side == DenySide
  scalar path   : op(value)
  wildcard path : each == Any ? ∃ v: op(v) : ∀ v: op(v)       (∀ over ∅ = true, ∃ over ∅ = false)
  negative ops (not_*) are evaluated as ¬op on the converted value; the side rule is applied before negation, never after
```

The Cedar engine must return the same `VerdictOutcome` (outcome, sorted rule ids, reason, merged options) for every IR and context (differential property test T-POL-022).

### 3.3 Prefilter sets for OpenShell [decision]

For each agent and tool-access entry:

- `prefilter_tools` = declared tools `t` such that some allow or ask rule has `t ∈ tools`.
- `denied_tools` = declared tools hit by a deny rule with no predicates.
- Tools in neither set are left out of OpenShell's allow list, so OpenShell's MCP L7 rules deny them before the middleware (defence in depth: a gate bug cannot allow a tool no rule could ever allow).

Consequence: those calls get OpenShell's 403 without an `arc_*` reason code, and the evidence is OpenShell's `l7-mcp` OCSF event (ledger kind `ocsf`), not a `tool_call_decided` entry. Recommended (defence in depth outweighs the less specific error for calls that can never succeed). SPEC §4.3 is worded accordingly (R31): Fort denials carry `arc_*` codes, denials by OpenShell's own layer carry OpenShell's codes, and both land in the ledger.

### 3.4 Security checks

**Host-pattern overlap** (`checks/hosts.rs`; conservative — false positives reject, never false negatives):

```
labels(p) = lowercase(p) split on "."
overlap(a, b):
  A = labels(a), B = labels(b); am = A[0] == "**"; bm = B[0] == "**"; if am drop A[0]; if bm drop B[0]
  n = min(|A|, |B|)
  if ∃ i ∈ 1..=n: !compat(A[-i], B[-i]) → false
  if !am && !bm → |A| == |B|
  if am && !bm  → |B| > |A|                       (** needs ≥ 1 label)
  if !am && bm  → |A| > |B|
  else          → true
compat(x, y): neither has "*" → x == y ; exactly one has "*" → glob_match(that, other) ; both have "*" → true
IP literal hosts are compared as /32 (/128) CIDRs; CIDR overlap is prefix intersection.
Ports: overlap if either side has no port list or the sets intersect.
```

**POL-007** (bundle-wide, all projects): for every agent egress entry `e` and every backend `b` of every tool server: E0601 if `overlap(e.host, b)` (host backend) or `e.allowed_ips ∩ b.cidr ≠ ∅` or `e.host` is an IP inside `b.cidr`, and ports overlap. Server-side: E0602 for each declared provider whose registered endpoints (including a custom `base_url` host for openai-compatible, doc 08) overlap any backend; E0606 for overlap with `forbidden.implicit` (tools subnet, docker0 except the generated relay endpoint, every fortd/gateway listener address — R75) by an egress entry **or by any endpoint (host, IP literal or `allowed_ips` entry) of a provider the agent declares** (PRV-010, R81). **DNS check** [decision, recommended]: at `Apply`/`Validate --server`, resolve each exact egress hostname (timeout 2 s per name, 20 names in parallel); an address inside a backend CIDR → W0603 (warning, because DNS is mutable and a resolver failure must not block applies). The residual risk (a hostname that later resolves to a backend) is documented in doc 12.

**POL-013**: egress `host` overlapping any host in `CompileEnv.provider_hosts`, or (server) any endpoint of a provider registered in the project → E0603, whether or not the agent declares that provider. Model access is only via `providers`, which carries OpenShell's credential injection; this also avoids the OpenShell constraint that overlapping inspected endpoints must agree on credential settings (`schema.mdx:222-225`).

**PRV-006** (server): two providers an agent declares whose env names (`registered_provider_env`) intersect → E0608 at the second; a declared, registered provider with no `registered_provider_env` entry → E0608 (never passed); an agent `env` key equal to one of a declared provider's env names → E0605.

**POL-014**: egress `protocol` ∉ {rest, tcp} → E0604; any egress to `host.openshell.internal` → E0607.

**MCP body limit.** OpenShell enforces the MCP body limit before the middleware, but only through the endpoint's `json_rpc_max_body_bytes` (the field used for `protocol: mcp`; its default is 65,536 B), so the adapter must always set it from `max_body_bytes`. An over-limit body gets **no 403 or 413**: the proxy closes the connection without a response and logs OCSF `NET:OPEN DENIED … HTTP request body exceeds <n> byte inspection limit`; agents see a connection reset. The gate's own 1 MiB limit (design/02 §5.1) stays (M0: L-D4, spike/evidence/L-D4/).

### 3.5 Runtime decision (Cedar path)

```
decide_tool_call(loaded, ctx):
  pre-checks (§2.9 steps 1–3) using the IR kept in `loaded`
  part   = loaded.partitions[ctx.agent]                 // per-agent PolicySet + slot/fact tables
  action = part.actions[(server, tool)]                 // EntityUid + SlotTable + FactTable
  build present/invalid/args from SlotTable (§2.10); facts from FactTable (regex/glob matchers, side rule)
  request = Request::new(Agent uid, action uid, Tool uid, context, Some(&schema))   // Err → Error{Request}
  resp    = Authorizer::new().is_authorized(&request, &part.policies, &loaded.entities)
  map per §2.10
```

The engine holds no mutable state; `LoadedPolicy` is immutable and shared (`Arc`). Budget: p99 < 2 ms per decision for 1,000 rules per agent (within ENF-009's 20 ms gate budget).

### 3.6 Diff and widening classification (POL-017)

Both sides are compiled to IR; comparison is per **effective** agent (after ruleset expansion), keyed by names and rule ids. A change is *widening* if it can allow something previously denied or ask less; anything not provably non-widening is classified as widening.

| Code | Change | Class |
|---|---|---|
| D101 / D102 | agent added / removed | widening / narrowing |
| D103 | agent image digest changed | other (new code; always listed) |
| D104 | argv, env, resources, restart changed | other |
| D105 / D106 | agent binary added / removed | widening / narrowing |
| D110 / D111 | provider added / removed | widening / narrowing |
| D120 / D121 | egress entry added / removed | widening / narrowing |
| D122 | egress modified: new host not ⊆ old host pattern (⊆ only when equal, or old `*.d` and new one literal label then `.d`), port added, `allowed_ips` not ⊆ old or emptied (a non-empty list replaces OpenShell's internal-address check with an allowlist; an empty one falls back to that check, which lets every public address through), binary added, `rest → tcp`, preset rank up (read-only < read-write < full), preset → rules or rules → preset, rules not ⊆ old rules | widening |
| D123 | egress modified and none of D122 applies | narrowing |
| D130 / D131 | tool server added / removed | other / narrowing (reachability is reported through D140/D150) |
| D132 / D133 | declared tool added / removed | other (widening shows via rule tool sets); widening when a rule of the old IR already names the added tool (only an IR whose rules name undeclared tools); a tool only the new rules name is a rule change |
| D134 | backend removed from a tool server | widening (weakens POL-007) |
| D135 | credential added to a tool server | widening (the tool can do more) |
| D136 | tool server image, env, run_as, resources changed | other |
| D140 / D141 | agent gains / loses access to a server | widening / narrowing |
| D142 / D143 | MCP method added / removed | widening / narrowing |
| D150 | rule added: allow or ask / deny | widening / narrowing |
| D151 | rule removed: deny or ask / allow | widening / narrowing |
| D152 | outcome changed toward permissive (deny→ask, deny→allow, ask→allow), or allow→ask on a rule with predicates (an ask rule matches a malformed argument an allow rule does not, POL-016, so a call that fell to the default deny can now ask) / any other change toward restrictive | widening / narrowing |
| D153 | predicates changed: allow rule whose new predicates are not a superset of the old; deny rule whose new predicates are not a subset of the old; ask rule with any predicate change | widening (else narrowing) |
| D154 | tool set changed: allow/ask rule gained tools; deny rule lost tools; ask rule lost tools | widening (else narrowing) |
| D155 | ask options: expiry increased, `allow_run_grant` false→true, `step_up` oidc→any, `quorum` decreased | widening (decreases of expiry, any→oidc and quorum increases are narrowing) |
| D156 | reason, summary or description changed; also the description or labels of a project, agent or tool server, a declared tool's description or `destructive` flag, a rule's patterns as written when its expanded tools are unchanged, and a rule's origin | other |
| D170 / D171 | project added / removed | other / narrowing |
| D190 | any other change the rows above do not classify (e.g. a tool server's `allow_root`, listen port, health check, MCP options, an added backend or a removed credential), or an `ir_hash` change with no classified difference | widening (not proven harmless) |

A name removed and re-added (agent, tool server or project) is reported as its removal plus its addition (D102 + D101, D131 + D130, D171 + D170), never as a modification: the daemon gives the re-added object a new id and a fresh ledger stream (design/15 S9, RESOLUTIONS R55). Within one diff this happens only when the object's identity changes (e.g. moved to another project); across applies the daemon applies the same rule.

Predicate comparison is structural on `PredicateIr` minus `index` and `source`. Expanded tool sets are compared, so a glob rule that silently gains a new declared tool shows as D154. Output is capped at 1,000 changes (config) with a final `D199 truncated` entry; widenings are never truncated.

### 3.7 Loading and hot swap

On `Apply` (doc 06): compile → `load` (a bundle that cannot load is rejected before commit) → `commit_apply` → `GateRegistry::load_bundle` replaces the gate's single **active** `LoadedBundle` (`ArcSwapOption`), before the reconciler acts on the new desired state. In-flight decisions finish on the bundle they loaded and record its `bundle_hash`; every later decision of **every** agent evaluates the new bundle's rules, including agents whose middleware entry still names an older bundle — that entry hash is only the deployment identity (POL-006, ENF-023, R58). A rules-only change therefore needs no runtime write. At startup the active bundle's stored `ir_json` is deserialised and loaded; if `ir_version` or `compiler_version` differ from the running binary, the stored `source_tar` is recompiled; if recompilation yields a different `ir_hash`, startup logs `error` and keeps serving the recompiled IR, writing `system: bundle_recompiled {old_ir_hash, new_ir_hash}` (an upgrade note for operators to run `fort policy diff`).

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| Malformed YAML / schema errors | bundle rejected with diagnostics; nothing applied; active bundle unchanged |
| Non-canonical tar to `Apply`/`Validate` | E0306 → `INVALID_ARGUMENT bundle_not_canonical` |
| Bundle > limits | E0106 / E0001; rejected |
| Server-only reference missing (provider, secret) | E0404 / E0407; rejected |
| DNS resolver failure during apply check | W0603 not emitted; logged at `warn`; apply proceeds |
| Generated Cedar fails validation | E0901; rejected; `error` log with the bundle hash (compiler bug) |
| Cedar evaluation error at decision time | `Error{Eval}` → gate denies `arc_fail_policy_eval` (POL-018, ENF-011) |
| Context fails request validation | `Error{Request}` → deny `arc_fail_policy_request` |
| Argument value not representable | conversion fails → side rule (POL-016) |
| Regex evaluation | linear-time engine, inputs bounded by `max_body_bytes`; cannot error after compile |
| Stored IR unreadable at startup | recompile from `source_tar`; if that fails, the gate starts with **no** loaded policy and denies every tool call `arc_fail_policy_unavailable`; `Health` reports degraded |
| Engine panics | not possible by lint (`unwrap_used` etc. denied); a panic in a decision thread is caught by the gate's `catch_unwind` boundary (doc 02) → deny |
| Compiler/daemon version skew (CLI older or newer) | `diff`/`validate --server` use the server compiler; local results may differ and say `compiler fort-warden-policy@x (server y)` in the header |

---

## 5. Configuration

The language has no configuration: validity is a function of the bundle and `CompileEnv` only. Daemon keys (section `[policy]` in `fortd.toml`, doc 06):

| Key | Type | Default | Validation |
|---|---|---|---|
| `policy.dns_check` | bool | `true` | |
| `policy.dns_timeout` | duration | `"2s"` | 100 ms – 10 s |
| `policy.diff_max_changes` | int | `1000` | 10 – 100,000 |

`policy.dns_timeout` is implemented in `fort-config` (`[policy]`) and validated at start-up, but until `fortd`'s composition passes it to the apply-time check (M08i2) it has no effect in production: the check uses its built-in default of 2 s. `policy.dns_check` and `policy.diff_max_changes` are not yet read from the file.

---

## 6. Storage

Doc 15 is authoritative for tables, columns and repository traits. This crate does no storage and does not depend on `fort-store` (architecture §B, R78): `fort-api` persists a compiled bundle through `BundleRepo::{stage_apply, commit_apply}` (design/15 §2.5.3, design/06 §3.13) and the probe bundle through `ProbeRepo::put_bundle`. The columns this doc needs stored with a bundle: `bundles.ir_hash`, `ir_version`, `compiler_version`, `engine_id`, `cedar_schema`, `cedar_policies` (design/15 §2.2).

### 6.1 Module layout (each file ≤ 400 counted lines, ARC-008)

```
crates/fort-warden-policy/src/
  lib.rs                    re-exports only (module `ir` re-exports `fort_core::policy_ir::*`)
  source/{layout,normalize,tar,hash}.rs
  yaml/{parse,spanned}.rs
  schema/{common,root,project,agent,egress,tool_access,tool_server,ruleset,rule,predicate,jsonpath,reserved}.rs
  resolve/{refs,tools,kinds}.rs
  checks/{hosts,backends,providers,env}.rs
  ir/{build,runtime,hash}.rs   PolicyIr builder, RuntimeIntent derivation, ir_hash, intent_hashes (design/06 §3.4; types: fort-core::policy_ir, R69, R78)
  eval/{resolve,convert,check,reference}.rs   path resolution, value conversion, load checks and glob/regex matchers (shared by the Cedar engine; the compiler's E0502 uses the same `compile_regex`), the reference evaluator
  diff/{model,agents,rules,egress,report}.rs
  compile.rs                pipeline orchestration (§3.1)
  diag.rs                   Diagnostic, DiagCode table
  engine.rs                 PolicyEngine, Verdict, ToolCallContext
  authz_ir.rs               AuthzIr, AuthzRequest, AuthzVerdict (doc 05)
crates/fort-warden-cedar/src/
  lib.rs, engine.rs         CedarEngine: PolicyEngine
  tools/{schema_gen,policy_gen,slots,context,facts,verdict}.rs
  authz/{schema_gen,policy_gen,request}.rs    (doc 05)
  validate.rs
```

---

## 7. Test vectors and acceptance tests

Fixtures live in `crates/fort-warden-policy/tests/vectors/` (exempt from ARC-008). Every test names its contract.

### 7.1 Bundle and source

| Test | Input | Expected | Contract |
|---|---|---|---|
| T-POL-001-a | `vectors/bundle/basic/` | hash equals `basic.sha256` (golden, generated once and reviewed) | POL-001 |
| T-POL-001-b | same with CRLF line endings, BOM, no trailing newline | same hash | POL-001 |
| T-POL-001-c | same with shuffled creation order, different mtimes/modes/owners, plus `.git/`, `README.md` | same hash | POL-001 |
| T-POL-001-d | comment changed | different `bundle_hash`, same `ir_hash` | POL-001 |
| T-POL-001-e | tar re-ordered / with mtime ≠ 0 / with pax header sent to Apply | `bundle_not_canonical` | POL-001 |
| T-POL-001-f | runs on Linux x86_64, arm64, macOS in CI | identical hashes | POL-001 |
| T-POL-002-* | one unknown key at each level of each document kind (≥ 25 fixtures) | E0201 at the key's span | POL-002 |
| T-POL-021-a | anchors, aliases, `<<`, tags, duplicate keys, explicit null | E0103/E0103/E0103/E0104/E0102/E0203 | POL-021 |
| T-POL-003-a | image by tag only; empty `binaries`; missing `command` | E0204/E0202/E0202 | POL-003 |
| `yaml_parse` | fuzz target `fuzz/fuzz_targets/yaml_parse.rs` (cargo-fuzz, its own workspace) | no panic in 60 s | POL-021 |

### 7.2 Security fixtures (negative)

| Test | Egress | Backend | Expected |
|---|---|---|---|
| T-POL-007-a | `k8s-api.prod.internal.acme.com:6443` | same host, 6443 | E0601 |
| T-POL-007-b | `*.internal.acme.com:6443` | `k8s-api.prod.internal.acme.com` | ok: `*` matches exactly one label (4 vs 5 labels) |
| T-POL-007-b2 | `*.prod.internal.acme.com:6443` | `k8s-api.prod.internal.acme.com` | E0601 |
| T-POL-007-c | `**.acme.com:443` | `grafana.internal.acme.com:443` | E0601 |
| T-POL-007-d | `api.acme.com:443` with `allowed_ips: [10.20.1.0/24]` | `cidr 10.20.0.0/16` | E0601 |
| T-POL-007-e | `10.20.3.4:5432` | `cidr 10.20.0.0/16` | E0601 |
| T-POL-007-f | `k8s-api.prod.internal.acme.com:443` | same host, ports [6443] | ok (ports disjoint) |
| T-POL-007-g | backend in project `a`, egress in project `b` | | E0601 (bundle-wide) |
| T-POL-007-h | (server) openai-compatible provider with `base_url` host = a backend | | E0602 |
| T-POL-007-i | (server) agent declares an openai-compatible provider whose `base_url` host is `172.30.0.5` (tools subnet), or whose `allowed_ips` contains the docker0 IP or the API listen address (R81) | | E0606 |
| T-POL-013-a | egress `api.anthropic.com:443` (agent declares or not) | | E0603 |
| T-POL-014-a | egress `protocol: mcp`; egress `host.openshell.internal` | | E0604; E0607 |
| T-POL-011-a | `roles:` in agent; `bindings:` at root; `projects/x/roles/` dir | | E0702 ×3 |
| T-POL-012-a | `limits`, `signals`, `models` at root, project, agent, rule, ask; `quorum` at root, project, agent, rule | | E0701 each |
| T-POL-012-b | `ask: { quorum: 2 }` on an ask rule; `quorum: 0`, `quorum: 6`, `quorum: "2"`; `ask: { quorum: 2 }` on a deny rule | | ok (`required_approvals = 2`); E0506 ×3; E0506 |
| T-POL-020-a | each POL-020 key at its level | | E0701 |
| T-POL-015-a | regex `(a+)+b` (fine: linear engine), `\1` backreference, `(?=x)` lookahead, 600-byte pattern, `[\p{L}]{1000}{1000}` | ok, E0502, E0502, E0502, E0502 (size limit) |

### 7.3 Decision vectors (example A and B; each run against both the reference evaluator and Cedar)

| ID | Agent / tool | Arguments | Verdict | Rule ids |
|---|---|---|---|---|
| V-SRE-01 | sre-agent / list_deployments | `{}` | allow | `…ops-read#allow-reads` |
| V-SRE-02 | get_logs | `{"tail_lines":200}` | allow | `…ops-read#allow-bounded-logs` |
| V-SRE-03 | get_logs | `{}` | allow | `…ops-read#allow-default-logs` |
| V-SRE-04 | get_logs | `{"tail_lines":100000}` | deny `no_matching_rule` | — |
| V-SRE-05 | get_logs | `{"tail_lines":"200"}` | deny `no_matching_rule` (allow-side false) | — |
| V-SRE-06 | get_logs | `{"tail_lines":null}` | deny `no_matching_rule` (present, conversion fails; `absent` false) | — |
| V-SRE-07 | restart_deployment | `{"namespace":"checkout","name":"api"}` | ask `change_requires_approval`, expiry 30m, run grant allowed | `…sre-agent#change-needs-approval` |
| V-SRE-08 | restart_deployment | `{"namespace":"kube-system","name":"dns"}` | deny `system_namespace_forbidden` | `…ops-guardrails#no-system-namespaces` |
| V-SRE-09 | restart_deployment | `{"namespace":["kube-system"]}` | deny (namespace not a string ⇒ deny-side true) | `…#no-system-namespaces` |
| V-SRE-10 | delete_pod | `{"name":"x"}` | deny `delete_forbidden` | `…#never-delete` |
| V-SRE-11 | scale_deployment | `{"replicas":0,"namespace":"checkout"}` | deny `scale_to_zero_forbidden` | `…#no-scale-to-zero` |
| V-SRE-12 | scale_deployment | `{"replicas":3,"namespace":"checkout"}` | ask `scale_requires_approval`, 15m, no run grant | `…#scale-needs-approval` |
| V-SRE-13 | scale_deployment | `{"replicas":"3","namespace":"checkout"}` | deny `scale_to_zero_forbidden` | `…#no-scale-to-zero` |
| V-SRE-14 | scale_deployment | `{"replicas":25}` | deny `no_matching_rule` | — |
| V-SRE-15 | scale_deployment | `{"replicas":-1,"namespace":"kube-system"}` | deny, reason `scale_to_zero_forbidden` (smallest deny id), rules both deny ids sorted | 2 ids |
| V-SRE-16 | scale_deployment | `{"replicas":3.0}` | ask (repr `3` ⇒ Int) | `…#scale-needs-approval` |
| V-SRE-17 | describe_deployment | `"not-an-object"` | deny `arguments_not_object` | — |
| V-SRE-18 | unknown_tool | `{}` | deny `unknown_tool` | — |
| V-SUP-01 | support-triage / add_comment | `{"visibility":"internal","body":"restarted the job"}` | allow | `…#internal-notes` |
| V-SUP-02 | add_comment | `{"visibility":"internal","body":"my API_KEY is x"}` | deny `no_matching_rule` | — |
| V-SUP-03 | add_comment | `{"visibility":"public","body":"hi"}` | ask `public_reply_requires_review`, 2h | `…#public-replies-ask` |
| V-SUP-04 | set_priority | `{"priority":"low","tags":["triage-a","triage-b"]}` | allow | `…#triage-priority` |
| V-SUP-05 | set_priority | `{"priority":"low","tags":["triage-a","vip"]}` | deny `no_matching_rule` | — |
| V-SUP-06 | set_priority | `{"priority":"low","tags":[]}` | allow (vacuous all) | `…#triage-priority` |
| V-SUP-07 | set_priority | `{"priority":"low","tags":["triage-a",7]}` | deny `no_matching_rule` (element conversion fails, allow-side false) | — |
| V-SUP-08 | close_ticket | `{}` | deny `ticket_lifecycle_is_human_only` | `…#lifecycle-is-human` |

### 7.4 Property, differential and engine tests

| Test | Description | Contract |
|---|---|---|
| T-POL-008-a | proptest: random rule sets (outcomes, tool sets, predicates) and random JSON arguments; assert precedence: any matching deny ⇒ Deny; else any ask ⇒ Ask; else any allow ⇒ Allow; else default deny | POL-008 |
| T-POL-008-b | proptest: permuting rule order, splitting rules across rulesets and inline ⇒ identical verdict | POL-008 |
| T-POL-008-c | Cedar `reason()` contains every satisfied forbid (3 matching deny/ask rules ⇒ 3 ids); confirmed against 4.14.0 (M0: L-L1) | POL-008 |
| T-POL-008-d | two ask rules match one call, one with `quorum: 1` and one with `quorum: 2` ⇒ `required_approvals = 2` from both engines (merge = max); a diff lowering a rule's quorum from 2 to 1 is reported as widening D155 | POL-008, POL-022, POL-017 |
| T-POL-009-a | evaluate the same (IR, context) 1,000× in parallel ⇒ identical verdicts; serialise IR → JSON → IR ⇒ identical verdicts | POL-009 |
| T-POL-010-a | every `Verdict` carries `engine == CedarEngine::id()`, the loaded bundle hash and `ir_version` | POL-010 |
| T-POL-016-a | proptest: replacing any argument value with an unrepresentable one (string↔number, 1e400, 2^60, nested array) never turns a non-Allow verdict into Allow | POL-016 |
| T-POL-018-a | inject a generator bug (reference an undeclared slot) ⇒ E0901 at compile, never a runtime error | POL-018 |
| T-POL-018-b | force a Cedar evaluation error ⇒ `Error{Eval}` | POL-018 |
| T-POL-019-a | snapshot of every compiled `RuntimeIntent` → adapter output: `enforcement: enforce` on every endpoint, no `tls: skip`, `strict_tool_names: true` (run in doc 06's adapter tests) | POL-019, POL-005, POL-006 |
| T-POL-022-a | differential proptest: reference evaluator vs Cedar engine over 100k random (IR, context) pairs ⇒ identical `VerdictOutcome` | POL-022 |
| T-POL-023-a | undeclared tool, declared tool on a server not in tool_access ⇒ deny `unknown_tool` / `tool_server_not_allowed` | POL-023 |
| T-POL-004-a | compile snapshot: `RuntimeIntent.providers` equals the declared set | POL-004 |
| T-POL-017-a | diff vectors: for each D-code a before/after fixture pair ⇒ exactly that code and class | POL-017 |
| T-POL-017-b | proptest: for random IR pairs, if the reference evaluator finds any context where `to` is more permissive than `from` (deny→ask/allow, ask→allow), `diff` reports ≥ 1 widening for that agent | POL-017 |
| T-POL-SRE | `examples/sre/policy` validates with 0 errors and 0 warnings and its decisions equal design/14's decision vectors (V-SRE-* test example A, not `examples/sre`) | SRE-001, SRE-007 |

---

## 8. Contracts

Implements: **POL-001 … POL-012**; contributes inputs to **ENF-006**, **ENF-010** (reason slug format), **APR-005** (expiry bounds), **SRE-001**, **LED-006**, **ARC-002**, **ARC-008**, **ARC-009**, **RTM-012** (baseline paths are compiled by the adapter).

The IDs below are adopted in [`../CONTRACTS.md`](../CONTRACTS.md); the text here is copied from it.

Amended:

- **POL-003** — Every agent MUST declare `image` by digest, a non-empty `binaries` list and a non-empty `command`. *Why:* OpenShell replaces an omitted command with a login shell. *Test:* fixtures (T-POL-003-a).
- **POL-006** — In v0 each agent's runtime policy contains exactly one Fort gate entry in the `network_middlewares` map (key `fort`, `on_error: fail_closed`), selecting only the relay host, with `config = {agent_id, generation, bundle_hash, kind}`; `bundle_hash` is the bundle that last changed this agent's runtime intent and identifies the sandbox incarnation's deployment: the gate compares it with `sandboxes.bundle_hash` (ENF-001, ENF-019) and never selects rules by it — tool-call rules are always evaluated from the active bundle (ENF-023). The reserved model gate may add a second entry later. *Why:* writing the active bundle hash would force an `UpdateConfig` on every agent at every apply. *Test:* compile snapshot + gate test `pol_rule_change_applies_without_redeploy`.

New:

- **POL-013** — An agent's egress never overlaps a host of any shipped provider profile or of any provider registered in its project; model hosts are reachable only through declared `providers`. *Test:* fixtures (T-POL-013-a).
- **POL-014** — Agent egress uses only `protocol: rest` or `tcp` (`tcp`: OWNER decision O9); MCP traffic from an agent is compiled only as relay endpoints for its declared tool access; egress to `host.openshell.internal` is rejected. *Test:* fixtures (T-POL-014-a), `sec_006_mcp_only_via_relay`. (Design/12's SEC-006 is merged here, R42.)
- **POL-015** — Regex predicates use a linear-time engine with whole-value anchoring, pattern ≤ 512 bytes and compiled size ≤ 256 KiB; patterns outside these bounds, or using backreferences or look-around, are rejected at compile time. *Test:* fixtures (T-POL-015-a).
- **POL-016** — An argument value that is malformed for its path or not exactly representable in the kind a predicate requires makes that predicate true in deny and ask rules and false in allow rules; no such value can make a call more permitted. *Test:* property test (T-POL-016-a).
- **POL-017** — `fort policy diff` reports every widening; any change it cannot prove non-widening is reported as a widening, and widenings are never truncated. *Test:* vectors + property test (T-POL-017-a/b).
- **POL-018** — The generated Cedar schema and policies validate in strict mode with no errors or warnings, or the bundle is rejected; any Cedar evaluation or request-validation error at decision time yields deny. *Test:* T-POL-018-a/b.
- **POL-019** — Every compiled network endpoint uses `enforcement: enforce` and never `tls: skip` or `allow_uninspected_credentials: true`; no host pattern is `*` or `**` alone; every middleware entry is `on_error: fail_closed`; MCP endpoints set `strict_tool_names: true` and `allow_all_known_mcp_methods: false`; OpenShell tool allow/deny lists are exact names. *Why:* OpenShell's default is `enforcement: audit`, which only logs. *Test:* adapter snapshot (T-POL-019-a) + property test over generated bundles (`sec_003_no_fail_open_in_compiled_policy`). (Design/12's SEC-003 is merged here, R42.)
- **POL-020** — Additional reserved keys (`exposes`, `calls`, `peer`, `peers`, `filesystem`, `process`, `commands`, `gpu`, agent `pids`, `mask`, `masking`, `fingerprint`, `taint`, `parent`, `budget`, tool-server `egress`, credential `as`) are rejected with a "not yet supported" diagnostic. *Test:* fixtures (T-POL-020-a).
- **POL-021** — YAML sources with anchors, aliases, merge keys, tags, duplicate keys, explicit nulls, multiple documents, or exceeding the size/depth limits are rejected. *Test:* fixtures (T-POL-021-a).
- **POL-022** — The engine-neutral reference evaluator defines decision semantics; every `PolicyEngine` returns the same outcome, sorted rule ids, reason and ask options as the reference evaluator for every IR and context. *Test:* differential property test (T-POL-022-a).
- **POL-023** — A tool call to a tool not declared by its server, or to a server not in the agent's `tool_access`, is denied regardless of rules. *Test:* T-POL-023-a.

---

## 9. Open items

**[live]**

1. Cedar 4.14 API names: `Schema::from_cedarschema_str` return shape, `RestrictedExpression::new_decimal`, `Response::diagnostics().reason()` containing all satisfied policies of the determining effect (T-POL-008-c), whether schema parsing emits warnings we must treat as errors, and decimal `==` semantics (would move decimal `[*]` equality from facts to native sets). → resolved (M0: L-L1): as designed; `new_decimal` needs a fraction (§2.10); decimal `[*]` equality uses native sets.
2. OpenShell: key names inside `SandboxTemplate.resources` for the Docker driver (`cpu_limit`/`memory_limit` per `lib.rs:6080-6094` are the driver-side names; the proto Struct mapping is to confirm). → resolved (M0: L-G6): only `limits.{cpu, memory}` (§2.8).
3. OpenShell: behaviour when an MCP body exceeds `mcp.max_body_bytes` (expected: deny before middleware). → resolved (M0: L-D4): stopped before the middleware via `json_rpc_max_body_bytes`, but as a connection close, not a 403 (§3.4).
4. Whether `path` selection works for several `protocol: mcp` endpoints on one host:port (doc 10 §3.9 has the fallback; the intent shape is unchanged either way). → resolved (M0: L-D3): the most specific `path` wins; a tool allowed on another endpoint's path is denied by L7.
5. Which MCP notifications real clients send beyond ENF-006's defaults (which now include `notifications/cancelled`, R16), from the M0 spike. → resolved (M0: L-D7): Python/TS SDKs, LangGraph adapters and Claude Code send nothing outside the defaults (`progressToken` in `_meta`, no `notifications/progress`); no change.
6. OpenShell behaviour for `protocol: tcp` egress endpoints (no L7 inspection) — only relevant if O9 is accepted. — not covered by an M0 item; still open.

**[decision]** (recommendation stated)

1. Parser: `saphyr` (its event parser `saphyr-parser`) + our own spanned deserialisation — recommended (spans for diagnostics; `serde_yaml` is unmaintained).
2. Prefilter excludes tools no allow/ask rule can match (§3.3) — recommended for defence in depth; the cost is a non-`arc_*` 403 for calls that can never succeed.
3. `allow_run_grant` defaults to `false` — recommended (approver widening must be opted into per rule).
4. Injected `FORT_AGENT` and `FORT_TOOL_<SERVER>_URL` env vars — recommended.
5. Env names that look like secrets are a warning (W0101), not an error — recommended (false positives such as `TOKENIZER_PATH` are common).
6. Apply-time DNS check emits a warning, not an error — recommended.
7. Ask is compiled as `forbid` + annotation (not `permit`) — recommended (fails closed if annotations are ignored).
8. Per-tool Cedar actions with per-action context types — recommended (only way to get strictly validated typed arguments).
9. No "ask by default" posture in v0 — recommended (incompatible with POL-008 as written).
10. **O3** Per-rule `ask.step_up: any | oidc`, default `any` (a linked Slack press counts as the step-up) — recommended (RESOLUTIONS O3).
11. **O9** Opaque `protocol: tcp` egress allowed for explicit `host:ports` — recommended (RESOLUTIONS O9; never to backends, providers or the forbidden set, no credential injection, every addition a widening).

---

## 10. Issues for the lead

1. **OpenShell defaults to `enforcement: audit`** (`schema.mdx:159`): an endpoint without it only logs. Architecture §F1's compiler guarantees should list `enforcement: enforce`; proposed as POL-019 (doc 10 §3.9 already emits it). → resolved: R13, POL-019.
2. **`compile` and `compile_runtime_policy` signatures.** Architecture §C has `compile(bundle)`; server-side checks need `CompileEnv` (registered providers and their hosts, tool secrets, forbidden destinations). `compile_runtime_policy(ir, agent, env)` also needs `generation` and `bundle_hash` for POL-006; this doc proposes `DeployContext { agent_id, generation, bundle_hash, host }`. → resolved: architecture §C now carries `compile(source, &CompileEnv)` and `compile_runtime_policy(&RuntimeIntent, &DeployContext)`.
3. **`PolicyEngine` trait gaps**: needs `load_authz` (doc 05) and `export`; `Verdict` needs an `Error` variant (fail-closed engine errors) plus engine id, bundle hash and IR version so POL-010/LED-006 hold structurally. → resolved: architecture §C lists `load_authz`, `export` and `Verdict::Error`.
4. **POL-003 should require `command`**: OpenShell turns an omitted command into a login shell (`proto/openshell.proto:1065-1068`). Folded into proposed POL-021; consider amending POL-003 instead. → resolved: R13, POL-003 amended; POL-021 keeps only the YAML rules.
5. **POL-012's reserved list is incomplete** for the seams the roadmap needs (agent-to-agent, filesystem/command policy, tool pinning, masking). Proposed POL-020; alternatively extend POL-012's list. → resolved: R28, POL-020 (now incl. `calls`).
6. **Restart semantics and generation**: SPEC says the reconciler "restarts on crash"; OpenShell has its own `restart_policy`. Doc 06 must decide who restarts and whether a crash restart bumps `generation` (recommend: no — generation changes only when Fort creates a new sandbox; otherwise `run` grants would vanish on every crash). → resolved: R10/R11, RTM-015.
7. **SPEC §4.3 "every denial carries a reason code"** conflicts with defence-in-depth prefiltering (§3.3): calls to tools no rule can allow are denied by OpenShell without an `arc_*` code. Owner to choose; recommendation is prefiltering. → resolved: R31 (SPEC §4.3 reworded); prefiltering kept.
8. **`mcp.max_body_bytes` upper bound**: doc 10 allows ≤ 4 MiB; architecture §A registers the middleware with `max_payload_bytes = 1048576`. A body larger than the middleware limit cannot be evaluated, so this doc caps the value at 1 MiB. Doc 10 should align, or `max_payload_bytes` must be raised. → resolved: R14 (1 MiB everywhere).
9. **Doc 10 alignment**: path `projects/<p>/tool-servers/` (not `tools/`); `tools:` (declared tool list) is added and required; `credentials[].env` required; `resources` names (`cpus`, `memory_mb`) are used for agents too. Doc 10's §3.9 example `deny_rules: tool: "*delete*"` must become exact names (OpenShell tool globs treat `.` as a separator, so `*delete*` would not match `k8s.delete_pod`). → resolved: design/10 aligned (R34).
10. **Bundles table columns**: add `ir_hash`, `ir_version`, `compiler_version`, `cedar_schema`, `cedar_policies` (doc 15). → resolved: design/15 is authoritative.
11. **ENF-006 default methods** may need `notifications/cancelled` (and `notifications/progress`) once the M0 spike shows what clients send; otherwise agents may see spurious denials on cancellation. → resolved: R16 (defaults include `notifications/cancelled`).
12. **POL-007 residual risk**: a hostname that resolves (now or later) into a backend CIDR is only a warning at apply time; doc 12 should list it with the mitigation "declare backends by CIDR and keep egress hostnames exact". → resolved: design/12 threat 5.
13. **JCS and large integers**: RFC 8785 serialises numbers as IEEE doubles, so integers above 2^53 lose precision in the canonical call (doc 02, MCP-003). This doc's conversion rejects such integers as `Int` (side rule applies); doc 02 should state how the grant hash treats them. → resolved: MCP-007, R17.
