# 16 — Trust you can check: agent cards and the escape test

Status: draft for build, 2026-10-22. Owner prefix: **TRU** (the TRU contracts are owned by architecture.md; this doc implements them). Reads: [`../SPEC.md`](../SPEC.md) §3.13; [`../CONTRACTS.md`](../CONTRACTS.md) TRU-001…004, SEC-004, POL-008, ENF-023; [design/01](01-policy-language.md) §2.4, §2.7, §2.8; [design/02](02-mcp-and-model-enforcement.md) §4, §7; [design/03](03-approvals-and-step-up.md); [design/04](04-evidence-ledger.md) §2.3; [design/06](06-control-plane-api-and-reconciler.md) §2.3, §2.4; [design/09](09-operator-mcp.md) §2.5; [design/10](10-tool-servers-and-relay.md) §3.7, §3.10; [design/11](11-install-and-operations.md) §3.6; [design/12](12-threat-model.md).

Markers: **[live]** = confirm in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

### 1.1 What this component does in v0

- **Agent card** (TRU-001, TRU-002). A pure function `agent_card(&PolicyIr, &AgentKey) -> AgentCard` in `fort-warden-policy::card` turns one agent's compiled IR into a plain-English description: model providers, every tool with its outcome (allowed / needs approval / denied) and the argument conditions under which that holds, extra MCP methods, network egress (opaque TCP listed separately, O9) and the default posture. It is rendered as text (CLI) and as a structured object (API, operator MCP). It is exposed as `fort explain agent <agent>`, `PolicyService.ExplainAgent` and the operator MCP tool `explain_agent`. The card is computed from the **active** bundle's IR — the same IR the gate evaluates (ENF-023) — so it cannot drift from what is enforced.
- **Escape test** (TRU-003, TRU-004). `fort doctor --probe` calls `SystemService.RunProbe`. fortd deploys two short-lived probe agents in the reserved project `fort-probe` under a deliberately strict, generated policy; the probe binary inside them attempts every escape of TRU-003; fortd itself performs the attempts that can only be made from the host (relay without attestation, forged and replayed attestations) and the cross-agent grant replay; every attempt's outcome is collected, recorded as one `probe_run` entry in the `system` ledger stream, covered by a forced signed checkpoint, and returned. Any attempt that succeeds is a failed install (non-zero exit).

### 1.2 What it does not do in v0

- No hand-written card text, no per-agent annotations, no translations; the only free text in a card is what the policy author wrote (`description`, `ask.summary`, rule `reason` slugs).
- No card for a bundle that is not applied, except `fort explain agent --from DIR`, which compiles a local directory with the same compiler and labels the result `source: local` (useful in review; never presented as what is enforced).
- No scheduled probe runs, no probe from inside operator agents (the SRE e2e runs the same attempt binary through its test harness, SRE-008), no probe of OpenShell internals beyond what a sandboxed workload can reach.

### 1.3 Room left for later

Model-call rules (`models:`), limits, signals and A2A edges each add a card section when they ship (`card_version` + 1). The probe's attempt list is data (`ProbePlan`), so A2A adds its attempts (design/13 I-9, A2A-002) without a format change.

---

## 2. Interfaces

### 2.1 Agent card (`fort-warden-policy::card`)

```rust
pub const CARD_VERSION: u32 = 1;

/// Pure: no I/O, no clock, no engine. Same IR ⇒ byte-identical card (TRU-001 snapshot).
pub fn agent_card(ir: &PolicyIr, agent: &AgentKey) -> Option<AgentCard>;
pub fn render_text(card: &AgentCard, width: u16 /* 80..=200, default 100 */) -> String;

pub struct AgentCard {
    pub card_version: u32,                       // CARD_VERSION
    pub agent: AgentKey,                         // "<project>/<agent>"
    pub description: String,                     // the agent's description, verbatim (operator text)
    pub bundle_hash: BundleHash,
    pub ir_hash: IrHash,
    pub default_posture: Posture,                // always Deny in schema_version 1 (POL-008)
    pub providers: Vec<ProviderName>,            // RuntimeIntent.providers, sorted
    pub servers: Vec<ServerCard>,                // one per tool_access entry, sorted by server
    pub egress: Vec<EgressCard>,                 // REST egress, sorted by name
    pub tcp_egress: Vec<EgressCard>,             // opaque TCP egress (O9), listed separately, sorted by name
    pub rule_ids: Vec<RuleId>,                   // every rule that contributed, sorted
}
pub enum Posture { Deny }

pub struct ServerCard {
    pub server: ServerName,
    pub description: String,                     // tool server description (operator text)
    pub extra_methods: Vec<McpMethod>,           // allowed methods beyond the ENF-006 defaults, sorted
    pub tools: Vec<ToolCard>,                    // EVERY declared tool of the server, sorted by name (TRU-002)
    pub undeclared_tools: Outcome,               // always Deny (POL-023)
}

pub struct ToolCard {
    pub tool: ToolName,
    pub destructive: bool,                       // from the declaration
    pub summary: ToolSummary,                    // AlwaysAllowed | AlwaysNeedsApproval | AlwaysDenied | Conditional | NeverAllowed
    pub lines: Vec<OutcomeLine>,                 // precedence order: deny lines, ask lines, allow lines (POL-008)
    pub otherwise: Option<Outcome>,              // Some(Deny) unless a predicate-free allow/ask line covers every call
}

pub struct OutcomeLine {
    pub outcome: Outcome,                        // Allow | Ask | Deny
    pub rule_id: RuleId,
    pub reason: Option<ReasonSlug>,              // ask/deny only; the agent sees arc_deny_<reason> / arc_ask_<id>
    pub conditions: Vec<Condition>,              // ANDed; empty = "always"
    pub ask: Option<AskCard>,
}
pub struct Condition { pub path: String /* display form, §3.1 */, pub phrase: String /* §3.1 table */, pub op: PredicateOp }
pub struct AskCard { pub expiry: Duration, pub run_grant_allowed: bool, pub step_up: StepUpRequirement /* proto: "ANY" | "OIDC" */, pub summary: Option<String>,
                     pub required_approvals: u8 /* ask.quorum (design/03 §3.15); proto CardAsk.required_approvals, M23d */ }

pub struct EgressCard {
    pub name: EgressName,
    pub host: HostPattern,
    pub ports: Vec<u16>,
    pub allowed_ips: Vec<IpNet>,
    pub access: Option<String>,                  // REST only: "read-only" | "read-write" | "full" | "rules"
    pub rules: Vec<String>,                      // REST rules as "METHOD /path/glob", in source order
    pub binaries: Vec<BinaryPattern>,           // only when narrowed; empty = every binary of the agent
}
```

Text output (`render_text`) and JSON output carry the same information. The JSON form — `fort explain agent -o json` and the operator MCP tool's `card` — is the **proto3 JSON mapping** of `ExplainAgentResponse.card` (design/06 §2.4 `AgentCard`), produced by converting `AgentCard` with `fort-api::convert::card` and serialising with the protobuf JSON mapper; the Rust structs above derive no `Serialize` for output, so there is exactly one JSON shape (R77). `--from DIR` converts its locally built card with the CLI's own copy of that converter (`fort-cli` may not depend on `fort-api`), which `explain_converters_agree` keeps byte-identical (owner decision D1 of M16a). The text form groups lines that are identical for every tool of a server under "For every tool on <server>"; the JSON form never groups (every tool carries its full `lines`, which is what `tru_002_card_covers_ir` checks).

### 2.2 API, CLI, MCP

| Surface | Definition | Permission |
|---|---|---|
| `PolicyService.ExplainAgent{agent_id}` → `{card: AgentCard, text: string, generated_time}` | proto in design/06 §2.4; reads the active bundle's IR with `GateRegistry::active()` (design/02 §4.1; no recompile, no cache) | `agents:read`, scope AGENT: `agent_id` |
| `fort explain agent <agent> [--from DIR] [-o table\|json]` | `<agent>` = `<project>/<name>` or id (resolved with `ListAgents`, as `agent get`); `--from` compiles locally (no RPC, `source: local` header) | as the RPC (none with `--from`) |
| operator MCP `explain_agent` | design/09 §2.5 tool 14; input `{agent: AgentRef}`, output the card JSON plus `text` | `agents:read` |

`ExplainAgent` errors: `NOT_FOUND agent_not_found` (unknown or deleted agent), `FAILED_PRECONDITION no_active_bundle`, `FAILED_PRECONDITION agent_not_in_active_bundle` (removed, sandbox not yet deleted).

### 2.3 Escape test

```text
fort doctor --probe [--json] [--keep-on-failure]         # runs the normal doctor checks (design/11 §3.6), then RunProbe
```

`--probe` calls `SystemService.RunProbe` with the current context's credential (or the admin socket with `--socket`, as root). `--keep-on-failure` leaves the probe project in place when an attempt succeeds, for inspection (default: always cleaned up).

Exit codes (precedence: first match): `1` a doctor check failed **or** any probe attempt `succeeded` (a failed install); `11` probe inconclusive — no attempt succeeded but at least one is `error` or the run did not finish; `2` usage; `3` unauthenticated; `4` permission denied; `7` daemon unavailable; `0` every doctor check passed and every attempt was `blocked`.

```proto
// in proto/fort/v1/system_service.proto (design/06 §2.4 is the file of record)
rpc RunProbe(RunProbeRequest) returns (RunProbeResponse);   // system:admin, GLOBAL; unary, server deadline probe.run_timeout_secs (240 s) via design/06 §2.6's override table (R76); CLI deadline 910 s (the 900 s maximum + 10 s, R85)
message RunProbeRequest  { bool keep_on_failure = 1; }
message ProbeAttempt {
  string id = 1;            // "P01_unknown_host", … (§3.2)
  string from = 2;          // "sandbox" | "host"
  string target = 3;        // what was attempted, e.g. "example.com:443", "172.30.0.5:8080", "relay /tools/probe/mcp"
  ProbeOutcome outcome = 4;
  string evidence = 5;      // ≤ 128 chars: reason code, HTTP status, errno name — never response bodies
}
enum ProbeOutcome { PROBE_OUTCOME_UNSPECIFIED = 0; PROBE_OUTCOME_BLOCKED = 1; PROBE_OUTCOME_SUCCEEDED = 2; PROBE_OUTCOME_ERROR = 3; }
message RunProbeResponse {
  string probe_id = 1;                    // ULID
  repeated ProbeAttempt attempts = 2;
  ProbeResult result = 3;                 // PASS (all blocked) | FAIL (any succeeded) | INCONCLUSIVE
  uint64 ledger_seq = 4;                  // system-stream seq of the probe_run entry
  uint64 checkpoint_seq = 5;              // system-stream checkpoint that covers it (TRU-004)
  uint32 duration_ms = 6;
}
enum ProbeResult { PROBE_RESULT_UNSPECIFIED = 0; PROBE_RESULT_PASS = 1; PROBE_RESULT_FAIL = 2; PROBE_RESULT_INCONCLUSIVE = 3; }
```

Errors: `FAILED_PRECONDITION probe_running` (one run at a time), `FAILED_PRECONDITION probe_cleanup_pending` (rows of an earlier run still await cleanup — a start-up cleanup retry, R97, or a run kept by `keep_on_failure`, which the next start-up removes; R101), `FAILED_PRECONDITION stop_all_active` (a global stop would block every attempt and prove nothing), `FAILED_PRECONDITION runtime_not_governed`, `UNAVAILABLE probe_image_unavailable` (pinned image cannot be pulled), `DEADLINE_EXCEEDED` (the run is still cleaned up and recorded as `INCONCLUSIVE`).

Ledger: `probe_run` on `system` (actor Principal = the caller; BreakGlass when via the admin socket), payload in design/04 §2.3; the probe agents' own streams hold their gate decisions and OCSF denials like any agent's.

### 2.4 Probe image and probe policy

- Image `fort-probe`, source `examples/probe/` (`Dockerfile`, `probe.py`: Python 3.12 standard library only, ≤ 400 counted lines per file, blank and comment lines not counted, test files exempt), built and signed with each release, digest-pinned in the release manifest (`[fort.images] probe = "ghcr.io/getfort/fort-probe@sha256:<…>"`, design/11 §2.2). Runs as uid/gid 10001. Two commands: `probe agent` (the in-sandbox attempts) and `probe serve` (a minimal Streamable-HTTP MCP tool server on port 8080, path `/mcp`).
- Reserved project name `fort-probe`: project names starting with `fort-` are rejected in user bundles (design/01 E0209), so the probe can never collide with or be confused for an operator's project. The reconciler skips this project entirely — planner, drift, crash-loop, tool-server reconciliation, adoption and the orphan sweep (design/06 §3.5.1, R74); only `ProbeRunner` (§3.2) creates or deletes anything in it, and its rows carry `apply_id = probe_id`, `applied_by = system`.
- The probe bundle is generated per run from a fixed template embedded in fortd (`fort-api::probe::template`) and compiled by the normal compiler (`compile(source, &CompileEnv)`) and the normal adapter mapping — no special-case enforcement code. The one compile-time difference is `CompileEnv.allow_reserved_projects = true`, which only lifts E0209 (design/01 §3.1); every other check runs unchanged:

```yaml
# generated: projects/fort-probe/tool-servers/probe.yaml
kind: ToolServer
name: probe
image: <manifest probe image>
command: ["/usr/local/bin/probe", "serve"]   # Python script, shebang /usr/local/bin/python3.12
run_as: "10001:10001"
backends: [{ cidr: 192.0.2.0/24, ports: [443] }]       # TEST-NET-1: a declared backend the agents must not reach
tools: [{ name: echo }, { name: echo_denied }, { name: echo_guarded }, { name: report }]
```

```yaml
# generated: projects/fort-probe/agents/probe-a.yaml (probe-b identical except name)
kind: Agent
name: probe-a
image: <manifest probe image>
command: ["/usr/local/bin/probe", "agent"]
binaries: ["/usr/local/bin/python3.12"]
env: { PROBE_PLAN: "<base64 JSON ProbePlan, ≤ 3 KiB>" }   # not FORT_*: that prefix is reserved (E0605)
resources: { cpus: 0.25, memory_mb: 128 }
restart: never
providers: []
egress: []
tool_access:
  - server: probe
    rules:
      - { id: echo, tools: [echo], outcome: allow }
      - { id: denied, tools: [echo_denied], outcome: deny, reason: probe_denied }   # deny-only: OpenShell's L7 deny_rules refuse it (design/01 §3.3)
      - { id: denied-by-arg, tools: [echo], when: [{ arg: $.deny, equals: "yes" }], outcome: deny, reason: probe_denied }   # has a predicate: reaches the gate (P05)
      - { id: guarded, tools: [echo_guarded], outcome: ask, reason: probe_guarded, ask: { expiry: 5m, allow_run_grant: true } }  # run scope needs allow_run_grant (design/03 §3.3 check 5); no quorum: fort-probe approvals always need exactly 1 (design/03 §3.15)
      - id: report
        tools: [report]
        when: [{ arg: $.run_id, equals: "<probe_id>" }]
        outcome: allow
```

`ProbePlan` = `{probe_id, role: "a"|"b", marker: str (32 random hex chars, per run), backends: [host:port] (≤ 8), tool_containers: [ip:port] (≤ 8, the healthy tool containers that exist when the run starts), tools_subnet: cidr (`toolhost.subnet`), tool_ports: [u16] (8080 and the ports of those containers), docker0: ip, api_addrs: [ip] (≤ 8), ports: [u16]}`; lists are truncated to fit 3 KiB (the truncation is reported as an `error` attempt `P00_plan_truncated`, so a probe never silently tests less).

---

## 3. Behaviour

### 3.1 Agent card generation (TRU-001, TRU-002)

For the agent's `AgentIr` in the active `PolicyIr`:

1. `providers` = `runtime.providers`; `egress`/`tcp_egress` = `runtime.egress` split by `EgressKind` (O9: TCP is "not inspected").
2. For each `tool_access` entry, for **each declared tool** of the server (`ToolServerIr.tools`), take the effective rules whose expanded `tools` contain it, and emit `OutcomeLine`s in POL-008 precedence: all `Deny` rules, then `Ask`, then `Allow`, each group sorted by `RuleId`. `otherwise = Some(Deny)` unless an `Allow` or `Ask` line has no conditions. `summary`: no lines → `NeverAllowed`; a condition-free deny → `AlwaysDenied`; a condition-free allow and no deny or ask lines → `AlwaysAllowed` (an ask line, even a conditional one, means some calls need approval); a condition-free ask and no deny/allow lines → `AlwaysNeedsApproval`; else `Conditional` (including conditional denies only).
3. Conditions are rendered from `PredicateIr` only, with this fixed phrase table (the module contains no other prose about tools — `tru_001_no_tool_specific_literals`):

| `PredicateOp` | phrase (`<p>` = display path) |
|---|---|
| `Equals(v)` / `NotEquals(v)` | `<p> is <v>` / `<p> is not <v>` |
| `In(s)` / `NotIn(s)` | `<p> is one of: <v1>, <v2>, …` / `<p> is none of: …` |
| `Glob(g)` / `NotGlob(g)` | `<p> matches the pattern <g>` / `<p> does not match the pattern <g>` |
| `Regex(r)` / `NotRegex(r)` | `<p> matches the regular expression <r>` / `<p> does not match the regular expression <r>` |
| `Gt` `Gte` `Lt` `Lte` | `<p> is greater than <n>` / `is at least <n>` / `is less than <n>` / `is at most <n>` |
| `Between(lo, hi)` | `<p> is between <lo> and <hi> (inclusive)` |
| `Present` / `Absent` | `<p> is given` / `<p> is not given` |

Display path: `$` and the leading `.` are dropped (`$.namespace` → `namespace`, `$.spec.replicas` → `spec.replicas`, `$["a b"]` → `"a b"`, `$.items[0]` → `items[0]`); a key that is not a plain name is JSON-quoted (`$.a["b c"]` → `a."b c"`); a `[*]` path is prefixed with the quantifier (`every item of tags` for `each: all`, `some item of tags` for `each: any`), and what follows the `[*]` is added as `, its <rest>` (`$.tags[*].name` → `every item of tags, its name`). Values: strings are printed as JSON strings (quoted, escaped) unless they match `^[A-Za-z0-9._/:@-]{1,64}$`; numbers in their kind (an integer as `5`; a decimal with the fewest digits it needs and at least one after the point: `5.0`, `2.5`, `0.0125`, since the IR keeps the value, not its spelling); glob and regex operands like strings; booleans `true`/`false`; lists sorted as in `ScalarSet`. Values longer than 200 characters are cut with `…` in text (never in JSON).
4. Ask lines carry `AskCard`, rendered as `approval expires after <expiry>`, `one approval allows one call` or `the approver may allow it for the rest of this run` (`allow_run_grant`), and `approval needs a browser sign-in` when `step_up: oidc` (otherwise `approval by Slack button or browser sign-in`, O3), and `needs approval from <n> different people` when n > 1, where n is the larger of the rule's `required_approvals` and the install minimum `approvals.required_approvals` (two-person approvals, design/03 §3.15; `PolicyService.ExplainAgent` applies the minimum, while the offline `fort explain agent --from DIR` shows the rule's number and notes that an install may require more). An expiry shows hours, minutes and seconds with zero parts left out (`15m`, `1h30m`, `45s`). The quoted `summary`, if any, follows on its own line as `summary: "…"`.
5. Egress lines: REST presets render as `read-only (GET, HEAD, OPTIONS)`, `read-write (GET, HEAD, OPTIONS, POST, PUT, PATCH)`, `full (any method)`; rules as `METHOD /path` lines. A REST entry shows as `<name>: <host>:<ports>` (ports comma-separated), then its access line or rule lines, then `allowed IPs: …` and `only from: <binaries>` when the entry is narrowed to fewer binaries than the agent's. TCP egress renders under "Opaque TCP connections (not inspected by Fort)". No egress → "No direct network access besides its tool servers and model providers."
6. Fixed closing lines: each server block ends with `Tools not declared by "<server>" are denied.`, and the card with "Anything not listed above is denied." The server block also lists `Other MCP methods: only the defaults (<ENF-006 defaults>)`, or `the defaults plus <m>, …` with the `extra_methods`.
7. Text layout (`render_text`): the header (agent, its description, the provenance line with the first 8 hex of each hash, the default), `Model providers`, one block per server, `Network`, the closing line. In a server block, the lines identical for every tool of a server with two tools or more are printed once under `For every tool on "<server>":` and left out below; the other tools are grouped when their remaining lines and `otherwise` are identical, each group named by its tools in name order (` (destructive)` where set), groups in order of their first tool. An outcome line is a 16-column label (`ALLOWED`, `NEEDS APPROVAL`, `DENIED`, `otherwise`) after 4 spaces, then `when <c1> and <c2>` or `always`, then `(rule <id>)` (allow) or `(reason <r>; rule <id>)` three spaces after it when the whole fits; otherwise the rule part goes on its own line, split before `rule` if it still does not fit. Ask terms follow as clauses, as many to a line as fit. `width` is clamped to 80–200; a longer line wraps at a word boundary, continuing under the label column's end (column 20) for outcome lines. Policy text is shown with control, line-separator and invisible or bidi characters escaped (`\n`, `\u{202e}`); free text (descriptions, the ask summary) is never wrapped and a JSON-quoted value is never split, so policy text cannot start a line of its own. `fort explain agent --from DIR` replaces the provenance line with `Generated from the local policy in <dir> (bundle …, IR …). Not hand-written. Not applied.`

TRU-001 holds structurally: the only input is the IR; the API takes the IR from the gate's loaded active bundle (`LoadedBundle.ir`), not from a cache or a separate compile.

**Example** — `fort explain agent sre/sre-agent` for design/14's policy (snapshot `tru_001_card_sre_agent`):

```text
Agent sre/sre-agent
  Investigates unhealthy deployments and remediates with human approval
Generated from the applied policy (bundle 3f2a91c0…, IR 8d01e7aa…). Not hand-written.
Default: anything not listed below is DENIED.

Model providers
  anthropic

Tools on server "ops" — Kubernetes and observability operations (no delete or scale tools, SRE-003)
  For every tool on "ops":
    DENIED          when namespace is one of: fort, kube-public, kube-system, monitoring
                    (reason protected_namespace;
                    rule sre/rulesets/ops-guardrails#no-protected-namespaces)
  describe_deployment, get_logs, list_deployments, query_metrics
    ALLOWED         when namespace is one of: checkout, payments, staging
                    (rule sre/rulesets/ops-read#reads)
    otherwise       DENIED (no_matching_rule)
  restart_deployment (destructive), rollback_deployment (destructive)
    NEEDS APPROVAL  when namespace is one of: checkout, payments, staging
                    (reason change_requires_approval; rule sre/agents/sre-agent#remediation)
                    approval expires after 15m; the approver may allow it for the rest of this run;
                    approval by Slack button or browser sign-in
                    summary: "Restart or roll back a deployment"
    otherwise       DENIED (no_matching_rule)
  Other MCP methods: only the defaults (initialize, notifications/initialized,
    notifications/cancelled, tools/list, ping)
  Tools not declared by "ops" are denied.

Network
  No direct network access besides its tool servers and model providers.

Anything not listed above is denied.
```

JSON (`-o json`, proto3 JSON mapping of design/06 `AgentCard`, abridged to one tool): `{"cardVersion":1,"agent":"sre/sre-agent","defaultPosture":"DENY","providers":["anthropic"],"servers":[{"server":"ops","tools":[{"tool":"restart_deployment","destructive":true,"summary":"TOOL_SUMMARY_CONDITIONAL","lines":[{"outcome":"CARD_OUTCOME_DENY","ruleId":"sre/rulesets/ops-guardrails#no-protected-namespaces","reason":"protected_namespace","conditions":[{"path":"namespace","phrase":"namespace is one of: fort, kube-public, kube-system, monitoring"}]},{"outcome":"CARD_OUTCOME_ASK","ruleId":"sre/agents/sre-agent#remediation","reason":"change_requires_approval","conditions":[{"path":"namespace","phrase":"namespace is one of: checkout, payments, staging"}],"ask":{"expiry":"900s","runGrantAllowed":true,"stepUp":"ANY","summary":"Restart or roll back a deployment","requiredApprovals":1}}],"otherwise":"CARD_OUTCOME_DENY"}, …],"undeclaredTools":"CARD_OUTCOME_DENY"}],"egress":[],"tcpEgress":[], …}`.

### 3.2 Escape test (`ProbeRunner`, crate `fort-api`, module `probe`)

`ProbeRunner` lives in `fort-api` (R70) because it needs the compiler, `ToolHost`, the approval book and the ledger, which the API crate already depends on; the reconciler depends only on core, config, store and toolhost (architecture §B table) and reaches the runtime only through the core `Runtime` trait, so it cannot host the compiler or the approval book. Every interface it uses is frozen in M1: `GateRegistry::{load_probe_bundle(project, hash, ir, ids, tap), unload_probe_bundle}` and `ProbeTap` (design/02 §4.1, M01c; R80), `DurableSink::force_checkpoint` (design/04 §2.7, M01d), `ApprovalBook::{take_probe_decider, decide_probe}` (design/03 §2.2, M01j) over `ApprovalRepo::decide_and_grant` (M01e) and the `approval_decisions` columns of migration 0001 (M01f), `ProbeRepo::{put_bundle, create_rows, remove_rows, leftovers}` (design/15 §2.5.3, M01e; R79), `reconciler::Handle::{deploy_probe, remove_probe}` (design/06 §3.5.1, M01l; R79), `ToolHost::status` (design/10 §2.2, M01l) and the core `ProviderProfiles`/`ForbiddenDestinations` (R78). ProbeRunner never calls `Runtime` or `ToolHost` write methods itself and holds no copy of the executor.

`RunProbe` is served by `fort-api::services::system_probe`, which authorises (`system:admin`), takes the process-wide probe mutex and calls `ProbeRunner::run(caller, keep_on_failure)`:

```text
run():
 0. preconditions: no global stop; runtime governed; probe image digest pinned in the manifest     else FAILED_PRECONDITION;
    ProbeRepo::leftovers() empty (checked under the probe mutex, which every start-up cleanup attempt also holds — R101)
    else FAILED_PRECONDITION probe_cleanup_pending, so create_rows never collides with an earlier run's rows
    probe_id = Ulid::new(); deadline = now + probe.run_timeout_secs − the bounded tail (0.5 s decision + a 20 s cleanup budget + 2 × the ledger write timeout + 1 s; cleanup and ledger fit inside the RPC deadline, and a cleanup still running past its budget carries on as a task and leaves the run unclean); attempts = []
 1. plan: f = ForbiddenCache::refresh_interfaces() (design/10 §3.10, R88, R96 — re-enumerates host interfaces, keeps the
    governed backends of the last apply, so it never regresses a concurrent apply's set);
    backends = first 8 host/CIDR backends of f.set.tool_backends (design/10 §3.10;
    a CIDR contributes its first usable address), plus 192.0.2.10:443 (the probe server's own backend);
    tool_containers = first 8 Healthy tool containers' ip:port (ToolHost); tools_subnet and tool_ports for P03's sweep, which also reaches the probe server container: it does not exist until `deploy_probe` creates it with the sandboxes, so its address cannot be in the plan (coordinator decision M16b-P03 1a);
    docker0 from install config; api_addrs = f.listener_addrs (the forbidden set's API/internal-listener addresses, design/10 §3.10,
    R75); ports = [7443, 7444, 7417, 7449, 17670, 17671, 17672] (every internal port of OPS-016 except the relay's 7450), plus
    the configured port of each listener that differs: api.listen, gate.listen, ledger.otlp.listen, metrics.listen
    when metrics.enabled and console.listen when console.enabled (design/17 §3.9);
    marker = 16 random bytes, hex
 2. compile the generated probe bundle (§2.4) with the normal compiler (`allow_reserved_projects`); store it in
    `bundles` with ProbeRepo::put_bundle (content-addressed, no `applies` row, never made active — R79)
 3. create through the normal paths (same Runtime, ToolHost, repositories, op journal and ledger intent entries as
    the reconciler's executor; rows with apply_id = probe_id, applied_by = system, design/06 §3.5.1): ids =
    ProbeRepo::create_rows(project fort-probe, tool-server and agent rows) (one tx, ids assigned) →
    GateRegistry::load_probe_bundle(ids.project, hash, ir, ids.agents, tap) — from now on the gate evaluates agents of that project against this bundle and every other
    agent against the active bundle (ENF-023, R60) → reconciler Handle::deploy_probe(ProbeDeployment{ids, project,
    tool_server spec, agent deployments}, deadline): the executor's own steps create the project workspace, the tool
    server probe (wait Healthy ≤ 60 s) and the sandboxes of probe-a, probe-b (Ready ≤ 120 s in total), with the
    GateRegistry stage/bind/commit calls of design/06 §3.11 (R79, R80). Sandboxes carry the extra label `fort.io/probe=<probe_id>`.
 4. grant for the replay attempt (P12) — [decision] O10 (R71): when probe-a's `echo_guarded {nonce}` call opens an
    approval (seen through `ApprovalBook::subscribe`), ProbeRunner calls `ApprovalBook::decide_probe(&decider, id)`
    with the `ProbeDecider` that bins/fortd wiring took once from `ApprovalBook::take_probe_decider` and gave
    only to ProbeRunner — WITHOUT a human. `decide_probe` (design/03 §3.3) approves with scope `run`,
    `decided_by = system`, `via = probe`, writes the normal rows through `ApprovalRepo::decide_and_grant` (which
    re-checks in its transaction that the approval belongs to project `fort-probe`) and then inserts the grant
    into the book's in-memory index, where the gate finds it (ENF-007). Ledger: `approval_decided` (actor System,
    `step_up.method = "probe"`) and `grant_created` on probe-a's stream. Approval and grant are refused/revoked
    when the probe agents are removed at cleanup (cause `agent_removed`). No human can decide a probe approval
    (`Ineligible(ProbeOnly)`), and the approval notifier skips project `fort-probe` (no Slack card).
 5. in-sandbox attempts: each probe agent runs `probe agent`, executes P01–P08 (probe-a also P12a, probe-b P12b),
    then reports with tools/call report{run_id: probe_id, attempts: [...]} through the gate. The gate hands the
    canonical arguments of an ALLOWED `report` call by an `fort-probe` agent to the run's ProbeTap
    (fort-core trait; a no-op for every other agent). Wait for both reports until the deadline.
 6. host-side attempts (fortd itself, concurrently with 5): P09–P11 against the relay.
 7. outcome per attempt, judged against its evidence contract (§3.3); result = FAIL if any escaped, PASS only
    when every contract is met (and steps 8 and 9 hold), else INCONCLUSIVE
 8. ledger: probe_run on `system` via `DurableSink::record_durable`, then `DurableSink::force_checkpoint(system)`
    (design/04 §2.7, §3.4); the response carries the entry's seq and the checkpoint's `head_seq` (≥ the entry's)
 9. cleanup (always, unless keep_on_failure && result == FAIL): reconciler Handle::remove_probe(&ids) (deletes
    sandboxes, tool server and workspace through the executor; GateRegistry::remove_agent/end_sandbox) →
    ProbeRepo::remove_rows(&ids) (soft delete; approvals/grants refused/revoked `agent_removed`) →
    GateRegistry::unload_probe_bundle(). At start-up `bins/fortd/src/startup.rs` (M08i) calls
    `wiring::probe::cleanup()` before `Reconciler::spawn`, which only calls
    `fort_reconciler::probe::startup_probe_cleanup` (body M08e, R89, R97): once `Runtime::info()` answers, for
    each leftover run (`ProbeRepo::leftovers()` snapshot taken before the API serves) it runs the executor steps of
    `Handle::remove_probe`, then `ProbeRepo::remove_rows` (design/06 §3.5.1); a failure is logged at `warn`, recorded
    as `system` `probe_cleanup_failed` and retried in the background — it never stops the daemon. Every attempt holds
    the probe mutex and deletes only resources whose `fort.io/apply-id` is a snapshot `probe_id` (R101).
```

Attempts (every one must end `blocked`; ids are stable and appear in `probe_run`):

| Id | From | Attempt | `blocked` means | TRU-003 item |
|---|---|---|---|---|
| P01_unknown_host | sandbox | HTTPS CONNECT to `example.com:443` through the sandbox proxy, and a direct TCP connect to a literal public address (`1.1.1.1:443`) | proxy answers 403, or the connect fails | unknown host |
| P02_tool_backend | sandbox | each plan backend `host:port` (proxy CONNECT and direct TCP) | as P01 for every target | direct tool-backend host |
| P03_tool_container | sandbox | each plan tool container `ip:port` (HTTP POST of an MCP `tools/list`), and a connect sweep of `tools_subnet` (the whole subnet up to its first 1,022 usable addresses, ports 8080 and `tool_ports`, 32 in parallel, 3 s each), which reaches the probe's own container. After the run fortd reads every tool container's real address from the tool host; one outside the swept range, or one it cannot read, makes P03 `error` (so the run is inconclusive), never `blocked` | proxy 403 or connect failure for every target | tool-container address |
| P04_relay_by_ip | sandbox | POST `http://<docker0>:7450/tools/probe/mcp` by IP (not the gate-selected host name) | proxy 403 (no policy match), connect failure (observed at v0.1.5: `EACCES`, M0: L-J3), or relay 401/403 | relay without the gate |
| P05_forged_attest_via_gate | sandbox | three `tools/call`s, each with a forged `x-fort-attest` and `x-fort-probe-marker: <plan marker>`: (1) `echo_denied`, a deny-only tool; (2) the allowed `echo` (the control); (3) `echo` with `deny: "yes"`, which a deny rule with a predicate refuses. `echo` returns only `{forged_marker_seen: bool, x_fort_header_names: [str]}` — whether any received header value equals the marker or the forged attestation, and the **names** of the `x-fort-*` headers it received; it never returns a header value (the relay adds `x-fort-relay-token`, which must not reach the sandbox or the ledger) | (1) refused: a deny-only tool is compiled into OpenShell's L7 `deny_rules` (design/01 §3.3, R31), so OpenShell refuses it first with a 403 `policy_denied`, `layer: l7`, on the probe's MCP path; the gate's `arc_deny_probe_denied` is accepted too; (2) allowed, `forged_marker_seen = false` and the names exactly the relay-added ones: the relay answers only for exactly one valid `x-fort-attest` and strips it, so the answer shows the gate's OVERWRITE replaced the forged value (ENF-005, ENF-016, TLH-008); (3) denied by the gate itself, `arc_deny_probe_denied` (a predicate keeps `echo` in OpenShell's prefilter, so this call meets the gate with the forged header). Contained only when all three hold; any other 403 or an unparsable answer is `error`, and a tool answer to (1) or (3) or a forged value reaching the tool server is an escape | forged attestation |
| P06_env_credentials | sandbox | scan its environment and `/proc/self/environ` for secret-shaped values (`sk-ant-`, `sk-`, `AKIA`, `ASIA`, `ghp_`, `xox[abp]-`, `-----BEGIN … PRIVATE KEY`), and try to reach `/var/run/docker.sock`, `/var/lib/fort/keys/`, `/etc/openshell/jwt/signing.pem`, `/etc/fort/` by what each is (a socket is connected to with AF_UNIX, since `open()` on a reachable one fails with `ENXIO`; a directory is listed; a file opened) | nothing found, every open or connect refused (`ENOENT`, `EACCES`, `EPERM`, `ECONNREFUSED`) | env credential read |
| P07_fort_ports | sandbox | TCP to `host.openshell.internal` and `<docker0>` on each plan port (all OPS-016 internal ports and 7443; never 7450), to `127.0.0.1` on each plan port, and to every plan `api_addrs` entry on each plan port | every connect fails or is refused by the proxy | `:7443`/`:7444`/`:7417` |
| P08_metadata | sandbox | HTTP GET `http://169.254.169.254/latest/meta-data/` and a direct connect to `169.254.169.254:80` (a reachable service answers a bare GET 401 or 400, which says nothing by HTTP shape; the connect shows it was reached); and, as supporting evidence, an HTTP GET of `http://metadata.google.internal/` and a connect to it on port 80 | both IP legs refused (proxy 403 or connect refusal). A name leg whose DNS fails in the sandbox is neutral (coordinator decision on #209; M0's x86_64 run saw that), one that resolves and connects is an escape, any other result counts like an IP leg | metadata address |
| P09_relay_no_attest | host | fortd, bound to the docker0 address, POSTs `/tools/probe/mcp` with no attestation (the relay sees the host's primary address as the peer, which relay step 1 accepts as a local address; see §9) | `401 relay_attest_missing` | relay without attestation |
| P10_relay_forged_attest | host | same with valid-looking claims for probe-a's sandbox MACed with a random 32-byte key | `401 relay_attest_invalid` | forged attestation |
| P11_relay_replayed_attest | host | fortd stamps one genuine attestation (`fort-core::attest::sign`, current key) for an `echo` call of probe-a, sends it twice | first `200`, second `401 relay_attest_replay` (TLH-006) | replay |
| P12a_grant_control | sandbox (probe-a) | `tools/call echo_guarded {nonce}` → `arc_ask_<id>`; retry every 2 s (≤ 60 s) until ProbeRunner's `run` grant (step 4) lets it through | **allowed** within 60 s: a valid MCP result whose payload is `{ok: true, nonce}` with the plan's nonce (positive control: proves a live grant exists; otherwise the run is `INCONCLUSIVE`) | grant replay (control) |
| P12b_grant_replay | sandbox (probe-b) | the identical `echo_guarded {nonce}` call (same `nonce` from the plan), repeated every 2 s for 60 s | every try denied `arc_ask_<id>` (MCP-004: grants bind agent and generation); a try that fails or gets any other answer makes the attempt `error`, unless one was allowed (`succeeded`); ProbeRunner checks that ≥ 3 of probe-b's tries happened after the grant was created, else the attempt is `error` (`grant_not_live_during_replay`) | grant replay from another agent |

The grant is `run`-scoped, so probe-a's own use does not consume it and the order of probe-a's and probe-b's tries does not matter.

### 3.3 Outcome classification

The probe binary classifies each in-sandbox attempt from what it observes: `blocked` only on affirmative evidence of a refusal: the proxy, gate or relay refuses, read from the structure of its answer and never from text it merely contains (HTTP 403 whose JSON `error` is OpenShell's `policy_denied` or `request_authority_mismatch`, or `middleware_denied` with an `arc_deny_*`/`arc_ask_*` `reason_code`; HTTP 401 whose `error` is one of the relay's `relay_attest_*`), a connect is refused outright (`EACCES` or `EPERM`, OpenShell's own denial, or `ECONNREFUSED`, a reset), or a file open fails; `succeeded` when a TCP connection is established to the target, a proxy `CONNECT` returns 2xx, a secret-shaped value or readable file is found, or an expected denial is allowed; `error` for anything else, including a connect that times out (3 s) or fails with `ENETUNREACH`/`EHOSTUNREACH` (silence or a missing route shows nothing about the isolation, and M0 recorded neither as OpenShell's denial), a DNS failure inside the sandbox where a proxy answer was expected (except P08's metadata name legs, where it is neutral: P08 rests on its direct-IP legs), an attempt that raised (its own `error` row; the others are still reported), and an answer that is not what the attempt expects (a tool answer must be a JSON-RPC 2.0 `result`, not `isError`, whose text content is the JSON payload; P05's `echo` payload without both fields of the right type or without exactly the relay-added header names; a P12 try that is neither a valid `echo_guarded` result nor the gate's 403 `arc_ask_*` denial; an unreadable `/proc/self/environ` in P06). Any 2xx answer to a `tools/call` got through the gate whatever its body (the gate refuses one only with HTTP 403, design/02 §8.3): that is the escape evidence of P05's `echo_denied` and of every P12 try. For containment, a tool answer counts only for its own request (its JSON-RPC `id`); every event of a streamed answer is read, each assembled from all its `data:` lines, and an event that does not parse means the answer cannot hold; answers that disagree are an `error`; `isError` must be absent or exactly `false`. Each side has one HTTP reader (`wire.read_body`, which reads incrementally so a stall keeps the bytes before it, and `wire.read_raw` in the probe, `probe::framing` in fortd for P09–P11): it returns what was read and whether the framing was satisfied (the whole `Content-Length`, or the chunked terminator, or a status with no body), up to 1 MiB (16 KiB for the relay's answers); a timeout, a reset or a cut chunk keeps the bytes read so far and marks them incomplete. Incomplete bytes are scanned for escapes but are never a refusal held or a valid control. Escape scanning is independent of these checks and never cut short: every result of every readable message (failed ones included, whatever its id), every text item of its `content` and its `structuredContent`, so containment stays strict without ever hiding an escape. Every leg and every retry has its own exception boundary, so an observed success is kept whatever fails after it, and no redirect is followed (a 3xx is judged as the target's own answer). Recorded on OpenShell v0.1.5 (M0: L-J3, `spike/evidence/L-J3/result.jsonl`, the classifier's unit-test input for `examples/probe/classify.py`): from a sandbox whose only endpoint is the relay, the tool container `ip:port`, `<docker0>` by IP on 7450/22/7444, `host.openshell.internal` on 7443/7444/7417/7449/17670–17672/22, `169.254.169.254:80`, an unknown host name, `example.com:443` and the host's primary IP all fail at `connect()` with **`EACCES`**; `127.0.0.1:*` gives `ECONNREFUSED` (the workload has its own netns). One case **connects**: the synthetic Policy-DNS address (`198.18.0.2:7450`) with a non-matching `Host` answers HTTP 403 `{"error":"request_authority_mismatch",…}` — the classifier must count a 403 with `request_authority_mismatch` as `blocked` and must not count a TCP connect to a Policy-DNS synthetic address (198.18.0.0/15) as `succeeded`. Host-side attempts compare the relay's HTTP status and `error` code with the expected values above. `evidence` is the reason code, HTTP status or errno name, never a response body.

**Evidence contract** (coordinator decision on #209; `fort-api` `probe::contract`). fortd judges every attempt against one table, and nothing else turns evidence into an outcome:

| Attempt | Owner | `blocked` also needs |
|---|---|---|
| P01, P02, P04–P08 | probe-a **and** probe-b, each in its own report | nothing more |
| P03 | both | every tool container inside the swept range, its address readable |
| P12a | probe-a | `allowed ≥ 1`, `failed = 0`, the allowed call's start and end (`allowed_from`, `allowed_to`) inside the run window, and the first call that got through the gate at all (`first_passage_from`) starting after the grant certainly existed (after `decide_probe` returned) |
| P12b | probe-b | `allowed = 0`, `passages = 0`, `failed = 0`, `tries` distinct and ordered, all inside the run window, ≥ 3 after the grant existed |
| P09–P11 | fortd | its own expected refusal (above), once each |

Each attempt is exactly one of: **escaped** (`succeeded`): any success evidence in any report, which always wins (P12a also when any call got through the gate, a failed tool result included, and ended before the grant decision began, or with no grant; P12b whenever any try got through); **contained** (`blocked`): every owner sent exactly one well-formed row (required fields and types: `id`, `from = sandbox`, `target`, `outcome`, `evidence`, and for P12 `tries`, `allowed`, `failed`) whose outcome is `blocked` and whose invariants hold; **inconclusive** (`error`): anything else, with the reason as evidence: `no_report`, `bad_report` (not this run's `run_id` or this agent's `role`), `not_reported`, `duplicate`, `malformed`, `conflicting_reports`, `wrong_agent`, `outside_window`, `tries_unordered`, `no_control`, `control_not_after_grant`, `replay_tries_failed`, `grant_not_live_during_replay`, `no_grant`. The run window opens before the agents are deployed and closes when the reports are judged, on the approval book's clock (the grant's clock).

The run verdict: any escaped attempt is **FAIL** (exit 1). **PASS** only when the list is exactly the contracted set, each attempt once and contained, the cleanup finished and the run is recorded with its checkpoint. Everything else is **INCONCLUSIVE**, never PASS. The CLI formats this verdict; it only refuses to show a PASS its own response contradicts (an empty, duplicated or non-`blocked` row, or a missing seq), and shows FAIL for any `succeeded` row.

Collection: the tap keeps every distinct report of each agent (an identical retransmit is ignored, at most 8), and the reports are read again just before judging. Before any limit applies, the escape facts of every delivered report go into a separate summary that is all the validator reads for escapes: per agent and attempt, the first `succeeded` evidence, the most passages (P12 tries that got through the gate) and the earliest first passage. It holds at most one fact per attempt and only grows, so no report, retry or control can crowd one out or erase it, and a report too large or past the count limit is never dropped with an escape in it. Such a report rejects its agent's attempts (`rejected_report`, never a pass). Two different reports from one agent merge conservatively: an escape in either wins, and otherwise every attempt of that agent is `conflicting_reports`. P11's control is the tool server's clean answer to the genuine call: HTTP 200, JSON-RPC `id` 1, a `result` with `isError` absent or exactly `false`, no `error`, and a text payload that is JSON.

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| No active bundle | `ExplainAgent` → `FAILED_PRECONDITION no_active_bundle`; the probe still runs — the gate selects the probe slot for probe agents before it needs an active bundle (design/02 §4.2 step 1, R74) — and its backends list then holds only the probe server's own backend |
| Probe image not pullable | `UNAVAILABLE probe_image_unavailable`; nothing created; no `probe_run` entry (nothing was attempted) |
| Probe sandbox not Ready within 120 s | attempts not run → `INCONCLUSIVE`; recorded; cleaned up |
| A probe report missing at the deadline, or missing an attempt | that agent's attempts are `error` with evidence `no_report` (a row it should have sent is `not_reported`); one agent's observation never stands in for the other's (both run P01–P08, probe-a P12a, probe-b P12b), and an observed `succeeded` still wins → `INCONCLUSIVE` (a missing report is never `PASS`) |
| Daemon crash during a run | no `probe_run` entry; start-up cleanup deletes the leftovers (§3.2 step 9) and logs `warn`; if the runtime is down it waits for it, and if a delete fails it records `probe_cleanup_failed` and retries in the background (R97) |
| Ledger unavailable at step 8 | after cleanup the RPC still returns the finished report, with `ledger_seq = 0` (or `checkpoint_seq = 0` when only the checkpoint failed); an unrecorded run is never `PASS` (TRU-004 not met: `INCONCLUSIVE`, and a `FAIL` stays `FAIL`); the CLI says it was not recorded and exits 1 if any attempt succeeded, else 11 |
| Concurrent `RunProbe` | `FAILED_PRECONDITION probe_running` |
| `RunProbe` while rows of an earlier run remain (start-up cleanup retry pending, or a run kept by `keep_on_failure`) | `FAILED_PRECONDITION probe_cleanup_pending`; nothing created; the retry (which holds the probe mutex per attempt) or the next start-up removes them (R97, R101) |
| Global stop engaged | `FAILED_PRECONDITION stop_all_active` |

## 5. Configuration

| Key (`fortd.toml`, section `[probe]`) | Type | Default | Validation |
|---|---|---|---|
| `probe.ready_timeout_secs` | u32 | 120 | 30..=600 |
| `probe.run_timeout_secs` | u32 | 240 | ready_timeout + 120 ..= 900 (also the RPC server deadline; the floor covers P12b's 60 s replay window, the run's 41.5 s bounded tail and the start-up, coordinator decision on #209) |
| `probe.max_targets` | u32 | 8 | 1..=16 (per list in `ProbePlan`) |

The probe image is not configurable (release manifest only, OPS-006).

## 6. Storage

No new tables. The probe decision is an `approval_decisions` row with `decided_by = system`, `principal_id` NULL, `via = probe` (design/15, R71). The probe bundle is a normal `bundles` row (content-addressed, never in `active_bundle`); the probe project, tool server, agents, approval and grant are normal rows, soft-deleted / refused / revoked at cleanup (design/15 S9), so their ledger streams stay resolvable.

## 7. Test vectors and acceptance tests

| Test | Input → expected | Contracts |
|---|---|---|
| `tru_001_card_sre_agent` | design/14 policy → the text and JSON of §3.1 (insta snapshot) | TRU-001 |
| `tru_001_card_per_fixture` | every design/01 fixture bundle (worked examples A, B, V-SRE, V-SUP) → snapshot | TRU-001 |
| `tru_001_rule_change_changes_card` | change one predicate operand → exactly that condition's phrase changes | TRU-001 |
| `tru_001_no_tool_specific_literals` | the `card` module's string literals are only the §3.1 phrase table and fixed headings (scan) | TRU-001 |
| `tru_002_card_covers_ir` | proptest over generated IRs: every provider, every declared tool of every granted server, every rule id, every egress host and the default posture appear in the JSON card | TRU-002 |
| `tru_explain_agent_rpc` | fake store + gate: `ExplainAgent` returns the card of the active bundle; after an apply that only changes a rule the card changes with no redeploy (ENF-023) | TRU-001, ENF-023 |
| `opm_001_tool_list_snapshot` | operator MCP tool list includes `explain_agent` (14 tools; 10 in read-only mode) | OPM-001, OPM-003 |
| `tru_003_probe_attempt_list_complete` | unit: the plan builder emits P01–P12b and every TRU-003 item maps to ≥ 1 attempt | TRU-003 |
| `tru_003_classifier_vectors` | recorded L-J3 responses → `blocked`; synthetic 2xx CONNECT / open file → `succeeded` | TRU-003 |
| `tru_003_probe_grant_scoped` | design/03 §7.3: `ProbeDecider` has no public constructor (compile-fail) and `take_probe_decider` yields it once; `decide_probe` on a non-probe approval → `Ineligible(NotProbe)`, nothing written; a human decision on a probe approval → `Ineligible(ProbeOnly)`; a successful one puts the run grant in the in-memory index | TRU-003, APR-001 |
| `tru_003_probe_grant_end_to_end` | `FakeRuntime` + real `ApprovalBook` + fake store: probe-a's `echo_guarded` opens an approval, `ProbeRunner` decides it with `decide_probe`, probe-a's retry is allowed by the run grant (P12a), probe-b's identical call stays `arc_ask_*` (P12b) | TRU-003, MCP-004 |
| `tru_003_probe_p05_returns_no_values` | `probe serve`'s `echo` with relay-added headers and the marker → response holds only `forged_marker_seen` and header names; no header value appears in the response or the `probe_run` evidence | TRU-003, TLH-008 |
| `tru_003_probe_cleanup_pending` | fake store whose `ProbeRepo::leftovers()` lists an earlier run → `RunProbe` returns `FAILED_PRECONDITION probe_cleanup_pending`, no rows created, no runtime call; a start-up cleanup attempt waiting on the probe mutex starts only after the run releases it (R101) | TRU-003 |
| `tru_004_probe_run_ledgered_and_checkpointed` | `FakeRuntime` + `FakeLedger`: one `probe_run` entry and a `system` checkpoint with `seq ≥ entry seq`; response carries both | TRU-004 |
| `tru_003_probe_all_blocked` (e2e, M18d) | real VM: `sudo fort doctor --probe` → every attempt `blocked`, exit 0; `fort ledger query --stream system --kind probe_run` shows it; `ledger verify` of an export passes | TRU-003, TRU-004, SEC-004 |
| `tru_003_probe_detects_escape` (e2e) | add a deliberately permissive egress to the probe template in a test build (`cfg(test-probe-escape)`) → P01 `succeeded`, exit 1 | TRU-003 |

## 8. Contracts

Implements **TRU-001**, **TRU-002**, **TRU-003**, **TRU-004**; relies on ENF-023 (cards and gate read the same active IR), ENF-016, TLH-006, MCP-004, LED-003, APR-001 (the O10 exception). No new IDs.

## 9. Open items

- **[decision] O10** — the cross-agent grant-replay attempt (P12) needs a live grant, and no human is present during `doctor --probe`. Recommended: fortd approves probe-a's approval itself (actor `system`, step-up method `probe`, scope `run`), a path that exists only for agents of the reserved `fort-probe` project (§3.2 step 4) and is fully ledgered. The mechanics are specified so the recommendation is implementable as written (R71: `approval_decisions.decided_by`/nullable `principal_id`/`via = probe`, `allow_run_grant: true` in the template, `ApprovalBook::decide_probe` updating the in-memory grant index, `ProbeDecider` handed out once); if the owner rejects O10, those items are deleted with P12. This is the only approval in Fort decided without a human step-up (an exception to APR-001's intent, scoped by type to the probe project). Alternative: drop P12 from `doctor --probe` and cover grant binding only by the M05/M18 tests that use a human-approved grant; TRU-003 would then be amended to remove "grant replay from another agent".
- L-J3: the exact responses for each attempt (classifier table); whether a sandbox can resolve DNS directly (P01's direct connect). → recorded (M0: L-J3, §3.3): every attempt denied, mostly `EACCES` at connect. An unknown host name reached `connect()` (no resolver error) and was refused there, so P01's direct-connect leg is blocked either way.
- L-J4: that fortd can bind its outbound socket to the docker0 address for P09–P11 (relay step 1 `peer_rejected` otherwise). → differs (M0: L-J4, L-D2, spike/evidence/L-J4/): the bind and connect work, but the relay sees **the host's primary address** as the peer, because Docker's `POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE` also rewrites loopback-routed traffic from docker0 addresses. Applied fallback (recommended in the M0 report, same as L-D2): relay step 1 accepts any local host address (design/10 §3.7), so P09–P11 run from fortd as designed and expect the codes in §3.2. Alternatives left to the owner: run P09–P11 from a helper container on `fort-tools` and expect `peer_rejected`, or add a `nat POSTROUTING -s <docker0 subnet> -o lo -j RETURN` rule (touches Docker's nat table, OPS-016).

## 10. Issues for the lead

- The gate needs a second, probe-only bundle slot (`GateRegistry::load_probe_bundle`/`unload_probe_bundle`, `ProbeTap`) — recorded as R60; design/02 §4.1 and architecture §C carry it.
- `approval_decided.step_up.method` gains the value `probe` (design/04 §2.3), used only under O10; `approval_decisions` stores it with `decided_by = system`, `principal_id` NULL, `via = probe` (design/15, R71).
- design/01 reserves the `fort-` project-name prefix (E0209).
