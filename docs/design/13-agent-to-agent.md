# 13 — Agent-to-agent channels (designed now, built right after v0)

Status: draft, 2026-10-22. Built in the first release after v0; v0 ships only the seams listed in §1.3. Crates: `fort-toolhost` (relay: A2A forwarding, in-flight registry), `fort-warden-gate` (A2A routing, chain checks, strictest-of verdicts), `fort-warden-policy` / `fort-warden-cedar` (schema additions, Cedar entities — coordinated with design 01), `fort-openshell` (`ExposeService` client and interceptor rule — coordinated with designs 06 and 07). Contract prefix owned: **A2A**.

Read first: SPEC §3.12; architecture §A (relay, attestation), §I (seams: relay paths `/agents/<id>/mcp`, `agents.parent_id`); design 02 (gate pipeline, attestation §7, grant hash §5.5); design 03 (approvals, stop switch); design 10 (relay).

Markers: **[live]** = confirm in the M0 spike (it is cheap to test then, even though the feature ships later); **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

### 1.1 What this feature does

Agent B exposes an MCP server. Agent A calls B's tools through the **same supervisor proxy, gate and relay** that govern A's calls to Fort-run tool servers. Policy on both sides decides which agent may call which tools of which other agent, with what arguments; `ask` works exactly as for tool servers (design 03); both agents' ledger streams carry linked entries. Fort governs the **edges** between agents — never their plans, schedules or workflows (SPEC §1: not an orchestrator).

It also defines **sub-agents**: an agent declared with a `parent` is limited to fewer powers than its parent, the tree has depth and size caps, and stopping the parent stops the tree.

### 1.2 What it does not do

- No orchestration, task queues, scheduling, retries on behalf of agents, or agent discovery beyond what policy names.
- No dynamic spawning: every agent, including a sub-agent, is declared in the bundle and reconciled.
- No cross-project calls in the first A2A release (**[decision]**, §3.1).
- No inspection of B's responses (no response middleware in v0; tool pinning/result scanning later).
- No non-MCP protocols between agents (no raw HTTP, no gRPC, no Google A2A protocol). Those would be added as further relay kinds later.

### 1.3 Seams present in v0 (must ship in v0)

| Seam | Where |
|---|---|
| Path `^/agents/<ulid>/mcp$` routed by the gate to `arc_deny_a2a_not_enabled` | design 02 §4.3 |
| `ToolCallContext.caller_chain` (design 01 §2.9, R91), `AgentView.ancestors`, `DecisionContext.chain` (empty) | design 01 §2.9; design 02 §4.1, §4.3 |
| `StopSet::covering(agent, ancestors)` and `arc_stop_tree` | design 03 §2.1 |
| Attestation extension claim `x` (absent in v0) | design 02 §7.1 |
| `approvals.caller_chain_json` column (NULL) | design 03 §6.1 |
| `agents.parent_id` column (NULL) | architecture §I |
| Reserved bundle keys `exposes`, `calls`, `parent` rejected with "not yet supported" | design 01 POL-020 (R28) |

---

## 2. Interfaces

### 2.1 Policy schema additions (proposed to design 01, which owns the base schema)

The YAML below is illustrative (a single list for readability); design 01 owns the final syntax — one file per agent under `projects/<p>/agents/`, its rule and predicate grammar — and the A2A release adds these keys there. Key names are proposals. The rule grammar for agent tools is **the same grammar** design 01 defines for tool-server tools; only the server reference differs (`agent:<name>` instead of a tool-server name).

```yaml
agents:
  - name: incident-analyst                     # callee
    image: ghcr.io/acme/incident-analyst@sha256:…
    binaries: [/usr/local/bin/analyst]
    exposes:
      mcp:
        port: 8080                             # loopback TCP port inside B's sandbox; 1024..=65535
        path: /mcp                             # default "/mcp"; ^/[A-Za-z0-9/_.-]{0,127}$
        token_env: FORT_A2A_TOKEN              # env var for B's inbound bearer (default shown); a provider credential placeholder (A2A-003, §2.7)
        max_inflight: 8                        # concurrent inbound calls; 1..=64; default 8
        call_timeout: 10m                      # per inbound call; 1s..=1h; default 10m
        accept_from: [sre]                     # caller agent names in the same project; required, non-empty; no wildcards
        tools:                                 # tools B offers; anything else is denied for every caller
          - name: summarize_incident
          - name: lookup_runbook
            rules: []                          # optional callee-side rules (allow/ask/deny with argument conditions)
        methods: []                            # extra MCP methods beyond design 02's default allowlist (e.g. resources/read)

  - name: sre                                  # caller
    calls:
      - agent: incident-analyst
        tools:
          - name: summarize_incident
            rules: []                          # caller-side rules (same grammar); none = allow per design 01 defaults
    a2a:
      max_outbound_inflight: 8                 # concurrent outbound A2A calls; 1..=64; default 8
      max_depth: 3                             # longest chain this agent's outbound calls may extend; 1..=4; default 3

  - name: sre-triage                           # sub-agent
    parent: sre                                # same project; parent must be declared; no cycles
    calls: […]                                 # must be a subset of the parent's (A2A-009)
```

Bundle-level limits:

```yaml
limits:                                        # NOTE: `limits` is reserved and rejected in v0 (POL-012);
  delegation_depth: 1                          # max sub-agent depth below a root agent; 1..=3; default 1
  delegation_children: 4                       # max declared children per parent; 1..=16; default 4
```

Because POL-012 rejects `limits` in v0, the A2A release either un-reserves exactly these two keys or moves them under a new `a2a:` top-level section — design 01's call (Issues I-6).

Compiler validation (design 01 implements; listed here as the A2A requirements):

1. `exposes.mcp.accept_from` names existing agents of the same project; `calls[].agent` names an agent with `exposes.mcp`; both sides must agree: A may list B only if B's `accept_from` lists A (A2A-001). A one-sided declaration is an error, not a silent deny, so mistakes surface at `fort validate`.
2. Every tool in `calls[].tools` is in the callee's `exposes.mcp.tools`.
3. No agent calls itself; the static call graph (A → B edges) may contain cycles (runtime cycle checks are on the in-flight graph, §3.5), but a self-edge is rejected.
4. `parent` exists, same project, no parent cycles, depth ≤ `delegation_depth`, children per parent ≤ `delegation_children` (A2A-009).
5. A child declares no tool server, callee agent, tool, MCP method, provider or egress host its parent lacks, and no `exposes` that its parent lacks (A2A-009). Rule-level narrowing is enforced at runtime (strictest-of, A2A-008), not by proving Cedar subsumption.
6. POL-007 extension: no agent gets egress to the gateway's service-routing listener or to any address of another agent's sandbox; the only path between agents is the relay (A2A-002).

### 2.2 IR additions (`fort-warden-policy`)

```rust
pub struct AgentExposure {
    pub port: u16, pub path: String, pub token_env: String,
    pub max_inflight: u16, pub call_timeout: Duration,
    pub accept_from: BTreeSet<AgentName>,
    pub tools: BTreeMap<ToolName, Vec<RuleIr>>,      // callee-side rules (may be empty)
    pub methods: MethodAllowlist,
}
pub struct AgentCall { pub callee: AgentName, pub tools: BTreeMap<ToolName, Vec<RuleIr>> }
pub struct AgentA2a { pub max_outbound_inflight: u16, pub max_depth: u8 }
// AgentIr gains: exposes: Option<AgentExposure>, calls: Vec<AgentCall>, a2a: AgentA2a, parent: Option<AgentName>
```

### 2.3 Cedar model additions (`fort-warden-cedar`, coordinated with design 01)

Design 01's Cedar model is authoritative: namespace `Fort::Tools`, one action per declared tool with a per-action context type, ask compiled as `forbid` with annotations (design 01 §2.10). A2A extends it with an `AgentServer` entity (the MCP server an agent exposes) and per-tool callee actions (`call:<project>/agent:<callee>/<tool>`); the snippet below is conceptual and shows only the two-sided-consent shape.

```cedar
namespace Fort {
  entity Agent in [Project] = { name: String, generation: Long, ancestors: Set<Agent> };
  entity AgentServer in [Agent];                       // the MCP server an agent exposes; one per agent
  entity Tool in [ToolServer, AgentServer] = { name: String };
  action call_tool appliesTo {
    principal: Agent,
    resource: Tool,
    context: { arguments: Record?, caller_chain: Set<Agent>, depth: Long, callee?: Agent }
  };
}
```

Compilation (both sides end up in one policy set, so Cedar's forbid-overrides-permit gives two-sided consent for free):

```cedar
// from sre.calls[incident-analyst].tools[summarize_incident] (+ its rules as conditions)
permit (principal == Fort::Agent::"<sre id>", action == Fort::Action::"call_tool",
        resource == Fort::Tool::"agent:<analyst id>/summarize_incident");
// from incident-analyst.exposes.mcp.accept_from
forbid (principal, action == Fort::Action::"call_tool", resource in Fort::AgentServer::"<analyst id>")
  unless { principal in [Fort::Agent::"<sre id>"] };
// from exposes.mcp.tools (anything not offered)
forbid (principal, action == Fort::Action::"call_tool", resource in Fort::AgentServer::"<analyst id>")
  unless { resource in [Fort::Tool::"agent:<analyst id>/summarize_incident", Fort::Tool::"agent:<analyst id>/lookup_runbook"] };
// callee-side ask rules compile to the same ask mechanism design 01 uses for tool rules
```

Caller identity is `principal` (A, from the sandbox binding — never from the request); callee identity is the resource's `AgentServer` (B, from the relay path). Both are also in `context` for rules that care about the chain (`context.depth`, `context.caller_chain`).

### 2.4 Gate and relay types

```rust
// fort-core::gate — additions
pub enum ServerKind { ToolServer { project: ProjectId, name: String }, Agent { id: AgentId } }

pub struct A2aCall {                        // carried in DecisionContext for agent targets
    pub caller: AgentId, pub caller_gen: Generation,
    pub callee: AgentId, pub callee_gen: Generation,
    pub depth: u8,                          // 1 = a call not made while the caller serves any inbound A2A call
    pub roots: SmallVec<[DecisionId; 2]>,   // root decision ids of the in-flight chains attributed to this call
    pub chain: SmallVec<[AgentId; 4]>,      // union of agents on the attributed chains (for cycle checks and Cedar context)
}

// fort-core::gate declares the neutral trait `Inflight` with the five methods below (R78: the gate and the stop switch
// call it and may not depend on fort-toolhost); fort-toolhost::a2a implements it as InflightRegistry, injected by
// fortd. A2aCall, Attribution, Reservation and A2aRefusal are core::gate data. Built after v0 (seam only).
pub struct InflightRegistry { /* Mutex<HashMap<DecisionId, InflightCall>> + per-agent counters */ }
pub struct InflightCall {
    pub did: DecisionId, pub caller: AgentId, pub callee: AgentId,
    pub depth: u8, pub roots: SmallVec<[DecisionId; 2]>, pub chain: SmallVec<[AgentId; 4]>,
    pub state: InflightState,               // Reserved (stamped, not yet at relay) | Forwarding | Done
    pub reserved_at: MonotonicInstant,
}
impl InflightRegistry {
    pub fn attribute(&self, caller: AgentId) -> Attribution;             // chains in which `caller` is currently a callee
    pub fn reserve(&self, call: &A2aCall, did: DecisionId) -> Result<Reservation, A2aRefusal>;   // caps, cycles (§3.5)
    pub fn start(&self, did: DecisionId) -> Result<(), A2aRefusal>;      // relay, after attestation verified
    pub fn finish(&self, did: DecisionId);                               // relay, when the response ends or fails
    pub fn abort_for(&self, agent: AgentId) -> Vec<DecisionId>;          // stop switch: cancel in-flight calls of/through agent
}
pub enum A2aRefusal { Depth, Cycle, CallerBusy, CalleeBusy, CalleeUnavailable, TreeStopped }
```

The registry implements the gate's `Limiter` seam (architecture §C): `check_and_reserve` = `reserve`, `release` = `finish` for denied requests; reserved entries that never reach the relay are dropped after `attest.max_skew_past` (30 s).

### 2.5 Attestation extension (design 02 §7.1, claim `x`)

```json
"x": { "a2a": { "callee": "<B id>", "callee_gen": 2, "depth": 1, "roots": ["<did>"] } }
```

The relay refuses an A2A path whose attestation lacks `x.a2a` or whose `x.a2a.callee` differs from the path.

### 2.6 Caller header towards B (optional for B to verify)

```text
x-fort-a2a: v1.<b64url(JCS(claims))>.<b64url(HMAC-SHA256(token_B, "fort/a2a-caller/v1." ‖ b64url(JCS(claims))))>
claims = { v: 1, caller, caller_gen, callee, callee_gen, did, depth, root, ts }
```

B's server can verify the caller identity with its own inbound token as the key. Verifying is optional; requiring the bearer is not (A2A-003). Under the 2026-10-23 decision (§2.7) B holds only a placeholder for that token, so both this HMAC and the bearer comparison are part of the open item in §8.

### 2.7 Per-callee bearer

```text
token_B = "arc_a2a_" ‖ b64url-nopad( HMAC-SHA256( k_a2a, "fort/a2a-token/v1" ‖ 0x00 ‖ callee_agent_id ‖ 0x00 ‖ u64be(callee_generation) ) )
k_a2a   = 32 random bytes, /var/lib/fort/keys/a2a.key (0600)       — new key (Issues I-5)
```

Derived by Fort and never stored by Fort; rotates with every generation of B. **Delivery (owner decision 2026-10-23, A2A-003 option b):** fortd registers it as a provider credential for B, so it reaches B's sandbox as an OpenShell placeholder in `token_env` (`openshell:resolve:env:…`), like a model API key (design/08 §3.7); OpenShell holds the value in its credential store. It is not put into `SandboxSpec.environment` (`proto/openshell.proto:1047`), because M0 L-M5 (`spike/evidence/L-M5/`) showed that environment values reach the workload and do not appear in the gateway journal, the OTLP export or `docker inspect`, but `spec.environment` is **not** a secret field: the operator principal reads it back with `GetSandbox`, and the validate interceptor sees it in `CreateSandbox`'s `proposed_operation`. fortd's adapter and interceptor still treat `spec.environment` as secret-bearing (never log or ledger values). **Open before A2A is built:** a placeholder is resolved only on B's egress, so B's server never holds `token_B` itself and cannot do the exact comparison required below or verify the §2.6 HMAC as written; the A2A design must say how B verifies the inbound bearer under this decision (§8). Intended (pending the §8 open item, which may change how it is met): B's MCP server rejects any request whose `Authorization` is not exactly `Bearer <token_B>` (constant-time compare). With environment delivery a compromised B learned only its own inbound token; under the placeholder decision B does not hold it at all.

### 2.8 Module layout (ARC-008: every file < 400 counted lines)

`fort-toolhost/src/a2a/{registry.rs, forward.rs, headers.rs, ledger.rs}`; `fort-warden-gate/src/a2a/{route.rs, chain.rs, verdict.rs}`; `fort-warden-policy/src/a2a.rs` (IR + validation rules §2.1); `fort-openshell/src/services.rs` (`ExposeService`/`DeleteService` client).

---

## 3. Behaviour

### 3.1 Routing: how the relay reaches B

**Constraint.** B's workload container has `network=none` (architecture §A); nothing outside its sandbox can open a socket to it directly. OpenShell v0.1.5 offers one inbound path: **service routing** through the gateway.

**Evaluation of the options at v0.1.5:**

| Option | Facts (source) | Verdict |
|---|---|---|
| **Gateway service routing (`ExposeService`)** | `ExposeService{sandbox, name, target_port, domain, authorization_mode}` registers a route (`proto/openshell.proto:1796-1811`). The gateway routes HTTP whose `Host` is `<workspace>--<sandbox>--<service>.<base_domain>` (`crates/openshell-server/src/service_routing.rs:200-232`; default base domain `openshell.localhost`, `crates/openshell-core/src/config.rs:47`) through the supervisor relay to `127.0.0.1:<target_port>` **inside the sandbox** (`service_routing.rs:35,535-552`). Service requests are intercepted by a layer in front of the HTTP router and never reach the authenticated gRPC path (`crates/openshell-server/src/http.rs:180-212`; RFC 0017 states it: "Service requests bypass control-plane RPC authorization", `rfc/0017-sandbox-service-exposure/README.md:53`) — application requests bypass OpenShell auth. `Authorization` is **stripped** unless the route uses `SERVICE_AUTHORIZATION_MODE_BEARER_PASSTHROUGH`, which forwards exactly one syntactically valid bearer (`service_routing.rs:743-816`, `proto/openshell.proto:4085-4092`); `cf-access-jwt-assertion` and client-cert headers are always stripped. **Plaintext** service HTTP is accepted when both the listener and the peer are loopback, enabled by default (`crates/openshell-server/src/lib.rs:1147-1152`, `config.rs:1161-1163`), with a browser cross-origin check that rejects requests carrying a foreign `Origin`/`Referer`/`Sec-Fetch-Site` (`http.rs:234-259`). Routes require `domain = true` and a `Ready` sandbox (`service_routing.rs:350-411`). **Confirmed in M0** (L-M1, L-M2; `spike/evidence/L-M1/`, `L-M2/`), with `enable_loopback_service_http = true` in `gateway.toml` (v0 renders `false`, design/11 §3.8.1, so the A2A release must change it): `ExposeService{sandbox, name, target_port: 8080}` on the Docker driver returns `http://<workspace>--<sandbox>--<service>.openshell.localhost:17670/`; a plain-HTTP (or HTTPS) request to `127.0.0.1:17670` with that `Host` reaches the server on the `network=none` workload's own `127.0.0.1:8080` through the supervisor relay; the workload sees `Host: 127.0.0.1:8080` and an added `x-request-id`. `STRIP` removes `Authorization`; `BEARER_PASSTHROUGH` delivers `Authorization: Bearer …` unchanged; no `Origin`/`Referer` → allowed, same-service `Origin` → allowed, foreign `Origin` or `Referer` → 403 "Cross-origin service request rejected". The inbound path does **not** pass through B's egress proxy or any middleware. Unclaimed relay channels are capped at 32 per sandbox and 256 per gateway (`crates/openshell-server/src/supervisor_session.rs:76-81`); upstream connections are pooled, 8 idle per endpoint (`service_routing.rs:41-42`). | **Use it**, from the host only, with a bearer. |
| RFC 0017 supervisor app listener | Draft; not in v0.1.5 (`rfc/0017-sandbox-service-exposure/README.md:5`). Would add per-supervisor listeners, discovery, ingress policy. | Not available; revisit when shipped (§5). |
| Direct Docker networking to B | Requires changing the sandbox network shape OpenShell creates. | Rejected: reimplements isolation (SPEC §1). |
| B dials out to the relay (reverse tunnel) | B would need a custom transport. | Rejected: zero change inside agents. |
| `ExecSandbox` stdio bridge | One process per call, exec rights into B. | Rejected: heavy, broad privilege. |

**Recommendation: relay-from-host.** fortd's relay is the only client of B's route:

```text
A sandbox ──POST http://host.openshell.internal:7450/agents/<B>/mcp──▶ A's supervisor proxy
   ──▶ fort-mcp middleware (gate: A's policy + B's exposure, chain checks) ──ALLOW + attest(x.a2a)──    ▶
relay <docker0>:7450 ── verify attest; InflightRegistry.start ──▶
   plaintext HTTP/1.1 to 127.0.0.1:<gateway port>
      Host: <workspace>--<B sandbox name>--a2a.<base_domain>
      Authorization: Bearer <token_B>
      x-fort-a2a: <caller claims>
   ──▶ gateway service routing ──▶ B's supervisor relay ──▶ 127.0.0.1:<exposes.mcp.port><path> inside B
response (JSON or SSE stream) flows back the same way; InflightRegistry.finish at end of stream
```

Rules the relay applies on the B-side request (design 10 implements):

- Copy method, path suffix rewritten to `exposes.mcp.path`, body, and the end-to-end MCP headers (`content-type`, `accept`, `mcp-protocol-version`, `mcp-session-id`, `mcp-method`, `mcp-name`, `last-event-id`).
- Drop everything else from A's request, in particular `origin`, `referer`, `sec-fetch-*` (they would trip the gateway's cross-origin check), `authorization`, `cookie` and every `x-fort-*` header; then add `Authorization`, `x-fort-a2a`.
- Timeouts: connect 5 s; time to response headers 30 s; whole call `exposes.mcp.call_timeout` (10 min); idle between SSE events 120 s. On timeout the relay closes both sides and records `a2a_call_failed{reason: timeout}`.
- Gateway answers 404/412/502 (route missing, sandbox not ready, unreachable) → relay answers A with `503` and JSON `{"error":"fort_callee_unavailable","reason_code":"arc_fail_a2a_callee_unavailable"}` (relay-originated, so A sees it as an HTTP error from the relay).

Why the bearer is mandatory: anything on the VM that can reach the gateway's loopback listener — any local user, any process — can send a request with the right `Host` header, and the gateway applies no authentication to it. The per-callee bearer is the only thing that turns B's route into "callable by the relay only" (A2A-003). The gateway listener MUST bind loopback only (design 11); tool containers on the `fort-tools` bridge cannot reach `127.0.0.1` on the host.

**Exposure lifecycle (reconciler, design 06).** After B's sandbox reaches `Ready`: `ExposeService{sandbox: B, name: "a2a", target_port: exposes.mcp.port, domain: true, authorization_mode: BEARER_PASSTHROUGH, request_id: <uuid>}`; on generation change or removal: `DeleteService`. Our interceptor always denies `ExposeService` in v0 (ICP-002, R27); the A2A release adds an fortd-only exception: allow `ExposeService`/`DeleteService` **only** from fortd's operator principal, only `name = "a2a"`, only `authorization_mode = BEARER_PASSTHROUGH`, only `domain = true`, and only `target_port` equal to the bound agent's declared port; deny everything else (A2A-004; Issues I-1).

**Cross-project calls** are rejected in the first release (**[decision]**, recommended): projects map to OpenShell workspaces and RBAC scopes; letting policy in one project name agents in another needs a cross-project consent model that belongs with multi-org work.

### 3.2 Gate pipeline for an agent target

Design 02's pipeline, with these differences (A2A path `^/agents/<ulid>/mcp$`):

```text
step 3 (route):
  callee = agents.load().get(path_id)                                  else arc_deny_a2a_callee_unknown
  callee.project == caller.project                                     else arc_deny_a2a_callee_unknown
  callee has a live sandbox binding with an exposure                   else arc_fail_a2a_callee_unavailable
  exposure bundle = callee's bundle (may differ from caller's while one of them rolls out)
  server = ServerRef{scheme, host, port, path} + callee_generation     // §3.6 grant hash
step 4a (chain, before signals):
  att   = inflight.attribute(caller)                                   // chains in which the caller is serving an inbound call
  depth = 1 + max(att.depths, default 0)
  chain = att.chain ∪ {caller}
  if callee ∈ chain                                  → arc_deny_a2a_cycle        (includes self-calls; A2A-006)
  if depth > min(caller.a2a.max_depth, global a2a.max_depth)  → arc_deny_a2a_depth  (A2A-005)
  if stops.covering_any(att.roots' agents) → arc_stop_tree                       (A2A-010)
step 6 (policy):
  verdict_caller = engine.decide_tool_call(caller bundle, ctx{principal: caller, resource: agent:<callee>/<tool>, depth, chain})
  verdict_callee = engine.decide_tool_call(callee bundle, same ctx)   // accept_from + offered tools + callee rules
  verdict = strictest(verdict_caller, verdict_callee, ancestors' verdicts (§3.7))  // deny > ask > allow (A2A-008)
step 7 (grants/approvals): unchanged (approval opened under the caller; caller_chain recorded)
step 8 (attestation): x.a2a claims; inflight.reserve(call, did)
        CallerBusy → arc_deny_a2a_fanout ; CalleeBusy → arc_deny_a2a_busy (A2A-007)
```

The callee's verdict is evaluated with the active bundle's policy, like every gate decision (ENF-023, R58); the ledger entry records the active bundle hash and engine id plus both sandboxes' deployment bundle hashes.

Reason codes (reserved by design 02 under `arc_deny_a2a_*`):

| Code | Meaning |
|---|---|
| `arc_deny_a2a_not_enabled` | A2A disabled (v0, or `a2a.enabled = false`) |
| `arc_deny_a2a_callee_unknown` | no such agent in the caller's project |
| `arc_deny_a2a_cycle` | the call would close a cycle in the in-flight graph |
| `arc_deny_a2a_depth` | chain depth limit |
| `arc_deny_a2a_fanout` | caller's outbound in-flight cap |
| `arc_deny_a2a_busy` | callee's inbound in-flight cap |
| `arc_fail_a2a_callee_unavailable` | callee not running / route not ready (retry with backoff) |
| `arc_stop_tree` | an agent on an attributed chain, or an ancestor, is stopped |

### 3.3 Caller and callee identity

- **Caller** = the agent bound to the requesting sandbox (`SandboxBinding`, design 02 §4.1). It is never taken from headers or the body. The extension JWT ties the request to the sandbox (ENF-014).
- **Callee** = the agent id in the relay path, resolved against fortd's state; the path is part of the attested request (`p` claim) so it cannot change between gate and relay.
- At B, the caller is visible in `x-fort-a2a` (MAC'd with B's token). B never needs it for safety — Fort already enforced both sides — but B's own logic (e.g. audit, per-caller behaviour) may use it.

### 3.4 Ledger linking across streams (A2A-011)

| Stream | Entry | Written by | Key fields |
|---|---|---|---|
| `agent:<A>` | `tool_call_decided` (design 02 §10) | gate | `decision_id`, `server.kind = agent`, `callee_id`, `callee_generation`, `a2a: {depth, roots, chain}`, both bundle hashes |
| `agent:<B>` | `a2a_inbound` | relay, at forward | `decision_id` (same), `caller_id`, `caller_generation`, `depth`, `roots`, `tool`, `grant_hash`, `peer: {stream: "agent:<A>", seq, hash}` |
| `agent:<B>` | `a2a_inbound_completed` | relay, at end | `decision_id`, `status` (HTTP), `response_bytes`, `duration_ms`, `outcome` (`ok`/`timeout`/`aborted_stop`/`callee_error`) |

`peer.seq`/`peer.hash` are filled by the ledger appender (doc 04): it appends A's entry first (the gate enqueues before the relay sees the request) and keeps a bounded map `decision_id → (stream, seq, hash)` (TTL 5 min, 100 k entries) to resolve the link when B's entry arrives; if the map misses (restart), the entry carries `peer: {stream, decision_id}` only and `fort ledger verify` resolves it by search. Thus an auditor can walk A → B and B → A and detect a deleted or altered entry on either side.

### 3.5 Loop, fan-out and depth limits (attribution without agent cooperation)

B is a black box: Fort cannot see which of B's outbound calls is caused by which inbound call. Attribution is therefore **conservative**:

- An outbound A2A call from B made while B is serving one or more inbound A2A calls is attributed to **all** of them: its depth is `1 + max(depth of those)`, its chain is the union of their chains, its roots are the union of their roots.
- An outbound call from B made while B serves no inbound A2A call starts a new chain (`depth = 1`, `roots = [own did]`).
- **Cycles:** deny if the callee is already on any attributed chain (A → B → A, A → B → C → A) or equals the caller.
- **Depth:** deny if depth exceeds the caller's `a2a.max_depth` (default 3) or the global `a2a.max_depth` (default 3, hard ceiling 4).
- **Fan-out:** per-agent concurrent outbound A2A calls ≤ `a2a.max_outbound_inflight` (8); per-callee concurrent inbound ≤ `exposes.mcp.max_inflight` (8); global concurrent A2A calls ≤ `a2a.max_total_inflight` (256, below OpenShell's 256 pending relays per gateway).
- **Rate:** per-agent A2A calls per minute ≤ `a2a.max_calls_per_minute` (120), through the `Limiter` seam.

Over-attribution can produce false positives (B serving A and D concurrently: a call B makes for D is also checked against A's chain). That is the safe direction (deny, never allow) and is documented in the agent integration guide. A later refinement may let B propagate `x-fort-a2a`'s `did` in its outbound requests so the relay can attribute exactly; the propagated value is only a hint and is accepted only if it names a call B is serving right now (§6).

### 3.6 Approvals and grants on A2A calls (A2A-012)

`ask` from either side opens one approval under the **caller** (A), recorded with `caller_chain`. The grant hash uses design 02 §5.5 with the server object extended by the callee generation, so a grant approved against one build of B never executes against a redeployed B:

```text
server = {"callee_generation": <n>, "host", "path": "/agents/<B id>/mcp", "port", "scheme"}
```

Vector (caller `01JB8Z5Q3W4X6Y7Z8A9BCDEFGH` gen 3, callee `01JB8Z9K2M3N4P5Q6R7S8T9V0W` gen 2):

```text
body:      {"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"summarize_incident","arguments":{"incident":"INC-42"}}}
canonical: {"arguments":{"incident":"INC-42"},"server":{"callee_generation":2,"host":"host.openshell.internal","path":"/agents/01JB8Z9K2M3N4P5Q6R7S8T9V0W/mcp","port":7450,"scheme":"http"},"tool":"summarize_incident"}
grant_hash: 7564e43e6e4f1d70b8e86cc22c8352a994854d9d324435fd4227410c31dff48e
same call, callee generation 3: 8a6fdd792a5748ddcf01c2bf68568bad3c53c26c74dc80d9dc5a7b7c5a07dd05
```

Pending approvals and grants of A also become `refused`/`revoked(superseded)` when **B** changes generation (A2A-012), via `ApprovalBook::supersede_callee(B, new_gen)`. Anti-self-approval (APR-003) adds rule (d): the applier of B's current bundle may not approve calls into B either.

### 3.7 Sub-agents (fewer powers only, caps, one stop ends the tree)

Inspired by the governed-delegation idea that limits pass down and only narrow:

- **Declaration:** `parent: <name>`; `agents.parent_id` stores it; `AgentView.ancestors` is the chain parent-first (≤ 3).
- **Fewer powers, statically:** compiler rule 5 (§2.1).
- **Fewer powers, at runtime:** for every call of a child, the gate evaluates the child's policy **and each ancestor's policy** for the same call context (with the ancestor as principal) and takes the strictest verdict (A2A-008). An ancestor that does not list the server, tool or callee yields `deny` by default (POL-008), so a child can never do what its parent could not. Providers and egress are enforced statically (the child's runtime policy is compiled from its own subset).
- **Caps:** depth ≤ `limits.delegation_depth` (default 1, max 3), declared children per parent ≤ `limits.delegation_children` (default 4, max 16).
- **One stop ends the tree:** `StopSet::covering(child, ancestors)` returns `arc_stop_tree` when any ancestor is stopped (A2A-010); `stop(parent)` also refuses the descendants' pending approvals, revokes their grants and makes the reconciler stop their sandboxes (STP-005/006 applied to the tree). Releasing the parent releases the tree only for descendants that have no stop of their own.
- **Approvals:** a child's ask is approved like any other; additionally the applier of any ancestor's current bundle may not approve it (APR-003 extended).

### 3.8 Stop and in-flight A2A calls

`stop(A)`: in addition to design 03 §3.13, `InflightRegistry::abort_for(A)` closes every in-flight call where A is caller (relay closes both sides; `a2a_inbound_completed{outcome: aborted_stop}` in B's stream) and marks chains rooted at or passing through A as stopped, so B's outbound calls attributed to them are denied `arc_stop_tree`. B itself keeps running (it is a peer, not a child) unless it is a descendant of A.

### 3.9 Failure modes

| Failure | Behaviour |
|---|---|
| B not running / not Ready / route not yet exposed | gate `arc_fail_a2a_callee_unavailable` if known at decision time; else relay 503 `arc_fail_a2a_callee_unavailable`. |
| B rejects the bearer (misconfigured server) | B's 401 is returned to A unchanged; `a2a_inbound_completed{status: 401}`; `fort doctor` flags exposures whose last N calls were 401. |
| B hangs | relay timeouts (§3.1); entry `outcome: timeout`. |
| Gateway restart | in-flight calls fail; A sees a relay 502/503. Routes persist in the gateway store, but the restart also restarts B (every sandbox restarts, design/11 §3.15), so B's route answers again only once B is Ready (M0 L-M4). After `DeleteSandbox` the route returns 404 "Service endpoint not found" and `GetService` → `NotFound`. |
| fortd restart | in-flight registry is lost; all in-flight A2A connections were through the relay (same process) and are closed; nothing to recover. |
| Ledger cannot record the B-side entry | the relay refuses to forward (`503`, `arc_fail_ledger_backpressure`) — no unrecorded inbound call (LED-005 applied to the relay). |
| Callee route reached by a non-relay local process | rejected by B's bearer check; the gateway still emits its OCSF service event (`emit_service_http_failure` etc.) which lands in B's stream via OTLP. |

---

## 4. Configuration (`[a2a]` in `fortd.toml`; only read when the feature is enabled)

| Key | Type | Default | Validation |
|---|---|---|---|
| `a2a.enabled` | bool | false | — |
| `a2a.gateway_service_addr` | socket addr | `127.0.0.1:<gateway port from gateway.toml>` | MUST be loopback |
| `a2a.base_domain` | string | `openshell.localhost` | MUST be one of the gateway's service-routing base domains |
| `a2a.service_name` | string | `a2a` | `^[a-z0-9-]{1,32}$`, no `--` |
| `a2a.key_path` | path | `/var/lib/fort/keys/a2a.key` | 32 bytes, 0600 |
| `a2a.max_depth` | u8 | 3 | 1..=4 |
| `a2a.max_total_inflight` | u32 | 256 | 1..=256 |
| `a2a.max_calls_per_minute` | u32 | 120 | 1..=6000 (per agent) |
| `a2a.connect_timeout` | duration | 5s | 1s..=30s |
| `a2a.header_timeout` | duration | 30s | 1s..=120s |
| `a2a.sse_idle_timeout` | duration | 120s | 10s..=600s |
| `a2a.link_cache_ttl` | duration | 5m | ledger peer-link map |

Per-agent keys (`exposes.mcp.*`, `a2a.max_outbound_inflight`, `a2a.max_depth`) come from the bundle (§2.1).

Storage: `agents.parent_id` (exists, reserved), `approvals.caller_chain_json` (exists, reserved); new column `agents.exposure_json` is **not** needed (exposure lives in the bundle IR); the gateway owns route state. Design 15 is authoritative.

---

## 5. What OpenShell could add that would make this simpler

1. **RFC 0017 app listener with ingress policy and middleware on the inbound path** — B's supervisor could apply B's own policy (and our middleware) to inbound calls; the gateway hop and the plaintext loopback route would disappear.
2. **Authenticated service routes** — an option to require a gateway-minted token (e.g. an extension-JWT audience per route, or mTLS from a named client) on a route, instead of "no auth, strip `Authorization`". Today the callee must authenticate the caller itself.
3. **Per-route disable of plaintext loopback HTTP** (today a global `enable_loopback_service_http`).
4. **Sandbox-to-sandbox egress primitive** — a policy endpoint naming another sandbox's service, routed internally and selectable by middleware; the relay would no longer be needed for A2A.
5. **Causality in `RequestContext`** — the supervisor could tag an outbound request with the id of the inbound service request the workload was serving (when one is in flight), enabling exact chain attribution instead of §3.5's conservative rule.
6. **Sandbox labels in `RequestContext`** — the middleware would get agent id/generation directly instead of from our sandbox map.
7. **Response middleware with SSE framing** — needed to inspect B's results (tool-result scanning, taint) without buffering whole streams.
8. **Interceptor `current_state` populated** (`crates/openshell-server/src/multiplex.rs:695-702`) — our `ExposeService` rule could validate against the stored sandbox instead of fortd's own state.

---

## 6. Contracts (A2A prefix; new)

- **A2A-001** — An agent-to-agent call is allowed only if the caller's policy names the callee and the tool and the callee's exposure accepts the caller and offers the tool; the compiler rejects one-sided declarations. *Test:* compile fixtures + gate matrix.
- **A2A-002** — Agents reach each other only through the relay path `/agents/<id>/mcp` and the gate; the compiler emits no egress from an agent to the gateway's service listener or to another agent's sandbox. *Test:* compile snapshot + `doctor --probe` attempt (TRU-003 extension).
- **A2A-003** — The relay reaches a callee only through its service route with the callee's current-generation bearer; the bearer is derived per callee and generation, delivered only into the callee's sandbox and never as a plain `SandboxSpec.environment` value (owner decision 2026-10-23: a provider credential placeholder, design/13 §2.7; open: how the callee verifies it, design/13 §8), and never sent to a caller or logged. *Test:* e2e env scan of caller sandboxes + `GetSandbox` of the callee shows no bearer in `spec.environment` + log scrub.
- **A2A-004** — The interceptor allows `ExposeService`/`DeleteService` only from fortd's operator principal, with name `a2a`, `domain = true`, `BEARER_PASSTHROUGH`, and the declared port of the bound agent; all other exposures are denied. *Test:* mock gateway.
- **A2A-005** — A call whose attributed chain depth would exceed the caller's or the global maximum is denied `arc_deny_a2a_depth`. *Test:* chain fixtures.
- **A2A-006** — A call whose callee is the caller or is already on any attributed in-flight chain is denied `arc_deny_a2a_cycle`. *Test:* A→A, A→B→A, A→B→C→A.
- **A2A-007** — Outbound in-flight per caller, inbound in-flight per callee and total in-flight A2A calls are capped; excess calls are denied `arc_deny_a2a_fanout` / `arc_deny_a2a_busy`. *Test:* load test.
- **A2A-008** — The verdict of an A2A call is the strictest of the caller's, the callee's and (for sub-agents) every ancestor's verdict for the same call. *Test:* property test over random rule sets.
- **A2A-009** — The compiler rejects a sub-agent that declares any server, callee, tool, method, provider, egress host or exposure its parent lacks, a parent cycle, depth above `delegation_depth`, or more than `delegation_children` children. *Test:* negative fixtures.
- **A2A-010** — A stop covers the agent's declared descendants (`arc_stop_tree`), aborts the agent's in-flight outbound A2A calls, and denies calls attributed to chains through it. *Test:* stop during a chain.
- **A2A-011** — The caller's decision entry and the callee's inbound entry share the decision id, and the inbound entry records the caller entry's stream, sequence and hash. *Test:* e2e export + `ledger verify` with a deleted entry on either side.
- **A2A-012** — An A2A grant binds the caller agent and generation and the callee generation; a generation change of either side refuses pending approvals and revokes grants for that edge. *Test:* vectors §3.6 + supersede test.
- **A2A-013** — The relay never forwards an A2A request without a valid attestation carrying `x.a2a` that matches the path, and records the inbound entry before forwarding. *Test:* unit + backpressure test.
- **A2A-014** — Agent-to-agent calls are confined to one project. *Test:* compile fixture + gate test with a forged cross-project path.

---

## 7. Test vectors and acceptance tests

### 7.1 Vectors

Grant hash: §3.6. Per-callee bearer and caller header:

```text
k_a2a      = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
callee     = 01JB8Z9K2M3N4P5Q6R7S8T9V0W, callee_generation = 2
token_B    = arc_a2a_dAiB5rq__5djTLq3OHmweN7TbGPa2aON9b2p98zegaE
claims     = {"callee":"01JB8Z9K2M3N4P5Q6R7S8T9V0W","callee_gen":2,"caller":"01JB8Z5Q3W4X6Y7Z8A9BCDEFGH","caller_gen":3,"depth":1,"did":"01JBA0000000000000000000AT","root":"01JBA0000000000000000000AT","ts":1792656000,"v":1}
x-fort-a2a = v1.eyJjYWxsZWUiOiIwMUpCOFo5SzJNM040UDVRNlI3UzhUOVYwVyIsImNhbGxlZV9nZW4iOjIsImNhbGxlciI6IjAxSkI4WjVRM1c0WDZZN1o4QTlCQ0RFRkdIIiwiY2FsbGVyX2dlbiI6MywiZGVwdGgiOjEsImRpZCI6IjAxSkJBMDAwMDAwMDAwMDAwMDAwMDAwMEFUIiwicm9vdCI6IjAxSkJBMDAwMDAwMDAwMDAwMDAwMDAwMEFUIiwidHMiOjE3OTI2NTYwMDAsInYiOjF9._jp9XmWoO5dvL8jKS0bH1GNLYWJrNQNkMhWHLOmZZgI
               (HMAC key = the UTF-8 bytes of token_B)
```

### 7.2 Chain attribution table (InflightRegistry unit tests)

| In flight before | New call | Expected |
|---|---|---|
| none | A → B | allow, depth 1 |
| A→B (d1) | B → C | allow, depth 2, roots [A→B] |
| A→B (d1), B→C (d2) | C → A | `arc_deny_a2a_cycle` |
| A→B (d1) | B → B | `arc_deny_a2a_cycle` |
| A→B, B→C, C→D (d3) | D → E, max_depth 3 | `arc_deny_a2a_depth` |
| A→B (d1), D→B (d1) | B → C | allow, depth 2, roots [A→B, D→B] |
| same, then `stop(A)` | B → C | `arc_stop_tree` |
| 8 × A→B in flight, B.max_inflight 8 | A → B | `arc_deny_a2a_busy` |
| 8 × A→* in flight | A → C | `arc_deny_a2a_fanout` |

### 7.3 Acceptance (M-A2A milestone, real OpenShell)

1. Two agents, A `calls` B, B `accept_from` A: A's `tools/call summarize_incident` reaches B; ledger shows linked entries; `ledger verify` passes; deleting B's entry makes verify fail on both streams.
2. Remove A from B's `accept_from` → `fort validate` fails (one-sided).
3. A local process `curl -H 'Host: default--b--a2a.openshell.localhost' http://127.0.0.1:<gw>/mcp` → 401 from B (no bearer); with a wrong bearer → 401.
4. Callee ask rule → approval under A; approve → retry allowed once; redeploy B → A's run grant revoked.
5. A → B → A loop by construction → second hop `arc_deny_a2a_cycle`.
6. Sub-agent with a tool its parent lacks → compile error; sub-agent's call the parent's rule denies → denied at runtime; `stop(parent)` → child calls `arc_stop_tree`, child sandbox stopped.
7. `doctor --probe` from A: direct connection to the gateway service listener and to B's sandbox → blocked.

---

## 8. Open items

- Resolved in M0 (L-M1): `ExposeService` on the Docker driver with a `network=none` workload: the supervisor relay reaches the workload's `127.0.0.1:<port>` (needs `enable_loopback_service_http = true`, §3.1).
- Resolved in M0 (L-M2): `BEARER_PASSTHROUGH` delivers the bearer unchanged (`STRIP` removes it); plaintext loopback service HTTP from the host works; a request without `Origin`/`Referer` passes the cross-origin check, a foreign one gets 403.
- Resolved in M0 (L-M3): through service routing a 150 s non-streaming response completed and a 600 s SSE stream delivered every event unbuffered (max inter-arrival gap 1.02 s, server→client lag ≤ 24 ms); no gateway or supervisor cut-off.
- Resolved in M0 (L-M4): routes survive a gateway restart (the sandbox itself restarts and the route works once Ready) and are withdrawn on sandbox deletion (404, `GetService` NotFound).
- Recorded in M0 (L-M5): `SandboxSpec.environment` is visible to the workload and not logged by OpenShell, but readable back by the operator via `GetSandbox` and visible to the validate interceptor. → decided (owner, 2026-10-23, A2A-003 option b): deliver the per-callee bearer as a provider credential placeholder, not in the environment. **Open (A2A design, before it is built):** how B's server verifies the inbound `Authorization: Bearer <token_B>` and the optional `x-fort-a2a` HMAC (§2.6) when its process holds only the placeholder (§2.7); OpenShell placeholder substitution on inbound service traffic was not tested in M0.
- Recorded in M0 (L-M6): 40 concurrent 3 s inbound requests to one exposed service all succeeded; the 32-per-sandbox pending-relay cap was not hit at 40 (higher load not tried). The egress side of a sandbox is limited to 96 concurrent network streams (L-C8, design/12 §3.3), which bounds A's outbound A2A calls together with its other egress; keep `a2a.max_outbound_inflight` (8) well below it.
- **[decision]** Relay-from-host over gateway service routing with a per-callee bearer (§3.1). Recommended.
- **[decision]** Conservative chain attribution (all in-flight inbound chains) instead of requiring agents to propagate context (§3.5). Recommended.
- **[decision]** Two-sided consent with compile-time rejection of one-sided declarations (A2A-001). Recommended.
- **[decision]** Same-project only in the first A2A release (A2A-014). Recommended.
- **[decision]** Callee generation in the A2A grant hash (A2A-012). Recommended.
- **[decision]** Defaults: max depth 3 (ceiling 4), outbound/inbound in-flight 8, total 256, 120 calls/min/agent, sub-agent depth 1, 4 children. Recommended.

---

## 9. Issues for the lead

Status after the consolidation round ([RESOLUTIONS.md](RESOLUTIONS.md)):

- **I-1** Resolved by R27: ICP-002 always denies `ExposeService` in v0; the A2A release adds the fortd-only exception A2A-004 (design 07).
- **I-2** Architecture §A notes the post-v0 A2A path (relay → gateway loopback service listener → callee supervisor); the gateway binds loopback only (design 11).
- **I-3** Kept for the A2A release: MCP-002/MCP-004 wording gains the callee generation for agent targets.
- **I-4** Kept for the A2A release: design 10's relay gains the A2A mode.
- **I-5** Resolved by R25: `/var/lib/fort/keys/a2a.key` is reserved post-v0 (not created by v0 `fort up`).
- **I-6** Resolved by R28: `exposes`, `calls`, `parent` are reserved and rejected in v0 (POL-020); the sub-agent caps' home (`limits.delegation_*` or an `a2a:` section) is decided with design 01 at the A2A release.
- **I-7**, **I-8** Kept for the A2A release (reconciler exposure lifecycle; design 04 kinds `a2a_inbound`, `a2a_inbound_completed`, `peer` links).
- **I-9** Kept for the A2A release: TRU-003's probe list gains the gateway service-routing listener and another agent's route without the relay.
