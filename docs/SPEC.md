# Fort — a secure home for autonomous agents in your cloud, under your controls

Status: draft v0.3, 2026-10-22. Name: Fort (replaces Cocoon, 2026-10-21). GitHub: getfort/fort (moved from spawningpool on 2026-11-24). CLI: `fort`. Daemon: `fortd`. npm: `@spawningpool/fort`. PyPI: `fort`. Runtime: NVIDIA OpenShell, pinned to v0.1.5.

This is the product spec. How it is built lives in [`architecture.md`](architecture.md), the rules the code must obey in [`CONTRACTS.md`](CONTRACTS.md), per-component designs in [`design/`](design/), and the work breakdown in [`build-plan.md`](build-plan.md).

---

## 1. What we are building

**One-liner.** A source-available environment, installed in the customer's own cloud, where long-running autonomous agents — any container, any framework, any LLM provider — run in sandboxes and can only do what the customer allows: which models, which tools with which arguments, which actions need a human's sign-off, and a tamper-evident record of everything they did.

**The picture.** A platform team deploys an SRE agent into Fort. It can read logs and metrics. It must ask before restarting or rolling back a service, and a named human approves from Slack or their MCP client. It is never allowed to delete anything. Its model key never enters its container. Every call it makes, allowed or not, is in a hash-chained ledger an auditor can verify offline. Later, several agents live in the same environment and call each other through the same governed channel.

**Goal.** Customers should feel completely safe running agents in their own cloud — and that feeling must come from things they can check, not from our promises: deny-by-default, keys never inside the agent, human sign-off on risky actions, an instant stop, an evidence record they verify themselves, and code they can read. Every design choice is judged against this.

**Positioning.** OpenShell (NVIDIA, Apache-2.0) is the runtime: it isolates the agent, holds egress to default-deny, keeps credentials out of the sandbox, and multi-tenants a host or cluster. At v0.1.5 it has no per-action approvals (only approvals of proposed network rules), no argument-level tool policy, no operator console and no cross-gateway management. That is a gap today, not a promise to stay out: RFC 0011 calls administrative UIs "a follow-on" and leaves federation across gateways to "a separate concern"; MCP tool-argument matching is "not supported yet" ([OpenShell PR #1938](https://github.com/NVIDIA/OpenShell/pull/1938)); a maintainer said a web UI "is being developed out of this repo already by Red Hat" ([issue #2192](https://github.com/NVIDIA/OpenShell/issues/2192), 2026-08-20); and an open issue proposes per-request human approval in middleware ([#4406](https://github.com/NVIDIA/OpenShell/issues/4406)). Fort is that layer, built only against OpenShell's published extension points, source-available, no enterprise-only directory.

**Who runs it.** A platform or security team at a company that wants autonomous agents working against real systems (production infrastructure, internal APIs, data) and has been told to make that safe. Typical first agent: SRE/DevOps, support operations, data operations, internal automation. **First market: Japan** — Japanese financial institutions and fintechs, with Korea next (owner, 2026-11-04); the Japan pack in §5 is the first work after v0.

**What it is not.**
- Not a sandbox runtime. OpenShell is; we never reimplement isolation, egress or the credential broker.
- Not an orchestrator or workflow engine. Agents bring their own logic (LangGraph, CrewAI, Temporal, plain code, a headless harness). Fort governs what they can touch and the channels between them, not their plan.
- Not an interactive coding-session product. Running a developer's Claude Code session in the cloud may come later as a feature; it is not the product.
- Not a detector. Detectors, scanners and alarms plug in as signals that can only raise risk (hold or stop), never allow.
- Not a SaaS. Everything runs in the customer's cloud. No phone-home.

---

## 2. Architecture (summary)

```
 customer cloud — one Linux VM in v0 (Kubernetes in v0.x)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │  operators ──▶ fortd      ◀── Slack (approvals)                           │
 │  (CLI, MCP,    API · policy (Cedar) · approvals · ledger · RBAC ·         │
 │   console)     reconciler · tool-server host · relay                      │
 │                  │ gateway API (operator mTLS)      ▲ OCSF events (OTLP)   │
 │                  │ interceptor (unix socket)        │ middleware (gRPC)    │
 │                  ▼                                  │                      │
 │            OpenShell gateway ── sandbox lifecycle ──┘                      │
 │                  │                                                         │
 │     ┌────────────▼─────────────┐        ┌──────────────────────────┐       │
 │     │ agent sandbox (any image)│──MCP──▶│ relay ─▶ tool servers     │       │
 │     │ supervisor proxy: deny-  │ via our│ (Fort-run, hold the       │       │
 │     │ by-default egress, keys  │ gate   │  real credentials)        │       │
 │     │ swapped in at the edge   │        └──────────────────────────┘       │
 │     └────────────┬─────────────┘                                           │
 │                  └──▶ allowed LLM providers (key injected outside)          │
 └──────────────────────────────────────────────────────────────────────────┘
```

**Fort** is the whole environment — the product. Inside it, **Warden** is the part that decides and enforces what agents may do: the policy language and compiler, the Cedar engine, the MCP gate, approvals and grants, and the stop switch. Warden is what users see act ("Warden blocked `delete_namespace`", "Warden asks Sara to approve a restart"). It is a component of Fort, never a separate product or install.

Other parts of Fort: control-plane API, gateway interceptor, evidence ledger, identity and RBAC, agent reconciler, tool-server host and relay, operator MCP server, Slack notifier, CLI. Full detail, interfaces and data model: [`architecture.md`](architecture.md).

**Integration contract with OpenShell.** Only published surfaces: gateway gRPC API, gateway interceptors (RFC 0010), supervisor middleware (RFC 0009), OCSF events, provider profiles. Never internals. All OpenShell types live in one adapter crate, so the runtime can be swapped later. No second backend in v0.

**One policy source, one decision on record.** OpenShell enforces network, credential and MCP-method rules; Fort enforces argument-level tool policy, approvals and the stop switch. Both are generated from the same applied policy bundle, and every ledger entry records which layer decided, the bundle hash and the engine version.

---

**Optional local-account track (M25, adopted; feature incomplete).** The
[owner adopted design/18 §7](https://github.com/spawningpool/fort/pull/332#issuecomment-6848682451)
for named browser users without an external IdP. M25a adds identity and storage
foundations only. Local login/sessions (M25b), fresh approval confirmation (M25c),
protected installation/screens (M25d) and AWS/GCP delivery (M25e) must land before
this is a working onboarding path. The descriptions below distinguish that
adopted target from the existing OIDC/service-account installation.
## 3. The controls

Each control: what it does, what OpenShell already gives, what Fort adds.

### 3.1 Sandbox
- OpenShell: every agent runs in its own sandbox (Docker in v0; microVM and Kubernetes later). Non-root, Landlock, seccomp, no network of its own.
- Fort: the sandbox shape (image digest, resources, which binaries may talk to the network) is declared per agent in the policy repo.

### 3.2 Network
- OpenShell: default-deny egress, per binary, L4/L7, DNS.
- Fort: per-agent egress allowlists as code; the compiler refuses any bundle that would let an agent reach a governed tool's backend directly (which would bypass argument policy).

### 3.3 Secrets and credentials
- OpenShell: credential broker — the agent sees placeholders; real values are injected by the proxy only for approved hosts.
- Fort: credentials are registered through Fort (streamed straight to OpenShell, never stored by us) and bound to agents by policy; tool-server credentials live outside every sandbox.

### 3.4 MCP and tools
- OpenShell: static allow/deny by MCP method and tool name.
- Fort: argument-level `allow / ask / deny` (`deploy.restart` only for `env=staging`; `db.query` only `SELECT`; nothing matching `*delete*`). Tool MCP servers are run by Fort outside the sandboxes and reached only through a relay that accepts calls our gate allowed.
- v0 limit: tool-server containers have unrestricted outbound network (except the VM itself and cloud metadata); restricting them to their declared backends is planned for v0.x. *(Decided: OWNER decision O5, accepted as recommended, in [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md).)*

### 3.5 Approvals
- `ask` blocks one specific action until a human approves it. Because OpenShell's hook cannot wait for a human, the flow is: deny now with an approval id → a human approves → a one-time grant bound to a hash of that exact call → the agent's retry goes through.
- Every approval needs a fresh human step-up the AI cannot fake: an OIDC confirmation in a browser, a Slack button pressed by a mapped Slack user, or (M25c) a new password verification on the dedicated local confirmation page, bound to that decision. Local proof never satisfies an OIDC-only rule. The operator MCP server and CLI can start an approval, not finish it alone. No one approves their own request.
- Default grant: this exact call, once. The approver may widen it to "same tool and arguments for the rest of this agent's run". Expiry = deny.
- Two-person approvals: a rule can require two (up to five) different people to approve, for example a large bank transfer. Each approver signs in on their own; the action goes through only after the last one approves, and one deny stops it.

### 3.6 Model access
- Six providers in v0: Anthropic, OpenAI, OpenAI-compatible (vLLM, NIM, Ollama, OpenRouter…), AWS Bedrock, Google Vertex, Azure OpenAI.
- Each agent declares which providers it may use. Keys never enter the sandbox; the proxy refuses any other provider host whatever code runs inside.
- AWS Bedrock: SigV4 signing by the proxy works only through a policy endpoint with `credential_signing` plus an AWS-credential profile (OpenShell's stock Bedrock profile is bridge-only); Fort compiles that path. Google Vertex: the gateway mints access tokens from a service-account key; SDKs that rely on Application Default Credentials are not supported in v0 (the agent must send the injected token). Details: [`design/08`](design/08-model-providers.md).
- Model-name allowlists (relevant behind gateway providers like OpenRouter) come later.

### 3.7 Agent deployments
- Agents are declared as code (image, binaries, providers, tools, policy). `fort apply` reconciles: creates, updates, restarts on crash, stops what was removed. Each run has a generation number; every change goes to the ledger.

### 3.8 Stop switch
- Stop one agent or all of them, immediately, from CLI, MCP or Slack. Survives restarts. Pending approvals of a stopped agent are refused. Release requires admin.

### 3.9 Users, roles and permissions
- People sign in with the company IdP (OIDC); IdP groups map to roles. The adopted M25 track adds optional named local browser accounts with direct bindings, no IdP groups and no human API tokens. Service-account API tokens remain the CLI/MCP path without SSO; legacy bootstrap tokens retain their existing rules.
- Fine-grained permissions (`agents:read`, `agents:create`, `approvals:decide`, `policy:apply`, `ledger:export`, …); built-in roles admin, operator, approver, viewer; custom roles. Bindings are global or per project. Roles are managed through Fort's identity API, never in the agent policy repo, so deploying agents cannot grant anyone admin.

### 3.10 Evidence ledger
- Append-only, hash-chained ledger per agent, built from Fort's own decisions plus OpenShell's OCSF events. Signed checkpoints. Offline verification on an auditor's laptop. Gaps (events OpenShell reports dropped) are recorded explicitly. If the ledger cannot record a decision, the action is denied.

### 3.11 Operator surface
- An MCP server (`fort mcp`) any MCP client can use: list agents, explain a denial, show and start approvals, query and verify the ledger, diff policy. The CLI covers the same ground.
- An operator console in the browser (enabled by default, explicitly disableable, served by `fortd`): everything the CLI does, for a person signed in with the company IdP, or a local account once M25b is delivered. Like the CLI and the MCP server, it can start an approval but never finish one; finishing still needs the human step-up, including the separate local confirmation page once M25c is delivered. Built in parallel with v0 (design/17, M22).

### 3.12 Agent-to-agent (designed in v0, built right after)
- Agent B exposes an MCP server; agent A calls it through the same relay and gate. Policy decides which agent may call which tools of which other agent, with what arguments; ask works the same; both agents' ledger streams link. Fort governs the edges, not the workflow.

### 3.13 Trust you can check
- **Agent card.** `fort explain agent <name>` (and the operator MCP server) prints, in plain words generated from the applied policy, what an agent can and cannot do: which providers, which tools and with what limits, what needs approval, what is always denied, where it can connect. Never hand-written, so it can't drift from what is enforced.
- **Escape test.** `fort doctor --probe` launches a short-lived probe agent under a deliberately strict policy that tries to escape: unknown hosts, direct access to a tool's backend, the relay without the gate, a forged attestation, replaying a grant, reading credentials from its environment, reaching Fort's own ports. It reports each attempt and its outcome, and records the run in the ledger as signed evidence. Any attempt that succeeds is a failed install.

### 3.14 Later controls (seams exist in v0)
Detector, scanner and SIEM/EDR signals; rate, count, spend and token limits; model-name allowlists; two-person policy changes; tool pinning and scanning; outbound leak scanning and masking; taint/provenance; rule simulation and replay; traps and canaries; sub-agents; evidence packs and control maps; filesystem and command policy. Target releases in [`roadmap.md`](roadmap.md).

---

## 4. Installation and adoption

The product succeeds if a platform engineer gets a governed agent running in their cloud, and sees its first denied or approved action, within an afternoon — without reading the architecture doc.

### 4.1 Entry points
1. **One cloud VM (v0).** `curl … | sh` then `fort up` on Ubuntu 24.04 (x86_64 or arm64). It installs the pinned OpenShell gateway, writes its config (our middleware, interceptor, OTLP export, telemetry off), creates keys, and starts both services under systemd. A Mac works the same way for development.
2. **Kubernetes (v0.x).** Helm chart, bundled or attached to an existing OpenShell gateway.
3. **Existing OpenShell gateways (v0.x).** `fort attach` checks the gateway and prints the config the operator must add (OpenShell registers extensions only in its config file).

After install nobody needs to log in to the VM for daily work: approvals happen in Slack (with a phone SSO step-up), and operators use the MCP server or CLI from their own machines over the network with company SSO. The VM is only touched for install, upgrades (a reinstall in v0) and emergencies. A guided onboarding flow (first-run setup page or cloud launch templates) is planned for v0.x ([`roadmap.md`](roadmap.md)).

**Adopted no-SSO alternative (M25d/e, not available from foundations alone).**
An explicit local-mode install supplies an initial username and expiring,
single-use password through a private operator-owned file, or a dedicated AWS/GCP
secret-store handoff. First browser use requires permanent-password setup before
normal access. Root-assisted named-account creation/reset is audited; ordinary
admins cannot retrieve replacement credentials. Cloud configuration and Terraform
outputs carry references and retrieval instructions only, never password values.
Daily local sign-in and approvals then need no VM access; provider/tool-secret CLI
setup uses an explicitly provisioned scoped service account. OIDC remains optional
alongside local mode; console exposure and TLS requirements still apply.
### 4.2 First-hour flow

The flow below uses the SRE example, which comes after v0 runs completely (owner, 2026-11-07, §6). In v0 itself, step 3 is `fort init`, and the user adds their own agent.

1. `fort up` on a VM.
2. `fort login` (OIDC device flow) and `fort provider add anthropic`.
3. `fort init --example sre` writes a policy repo with the SRE agent, its ops tool server and safe defaults.
4. `fort apply`. The agent starts.
5. The agent tries to restart a deployment → the approver gets a Slack message → approves with a step-up → the retry goes through. It tries to delete something → denied. `fort ledger verify` proves the record.

### 4.3 Adoption principles
- **Safe by default, loud about it.** Unlisted egress denied; destructive tools default to ask or deny; Fort's denials carry an `arc_*` reason code the agent can act on; denials by OpenShell's own layer (network policy, MCP prefilter, credential binding) carry OpenShell's codes; both land in the ledger.
- **No second config system.** The policy repo is the only thing users edit; OpenShell policy is generated.
- **Zero change inside agents.** Agents call their models and tools normally; enforcement is outside.
- **Works without a dashboard.** CLI + MCP + policy repo + CI is the whole product; the operator console starts by default and can be explicitly disabled; CLI and MCP remain usable without it.
- **Upgrade story.** Pinned OpenShell version per release; in v0 a new version is a reinstall, with `fort upgrade` and rollback after v0; weekly conformance against OpenShell stable (after v0).
- **Source-available.** Licensed as RESOLUTIONS R120 records (`LICENSE`, `LICENSE-TRIAL`, `COMMERCIAL-LICENSE.md`); not open source. No `ee/`, no feature gates.

### 4.4 Docs and launch
- Docs: VM install, policy reference, RBAC guide, approvals guide, ledger verification, threat model, support matrix. "Deploy a governed SRE agent" follows with the SRE example, after v0.
- Launch: Show HN with the SRE demo (after v0); OpenShell discussions; platform/SRE communities.
- Contribution path: example agents, tool servers and policy packs.

---

## 5. Milestones

**v0 — "a governed agent in your cloud"**
- One-VM install (`fort up`), Ubuntu 24.04, Docker driver.
- Agents as any OCI image, declared as code, reconciled.
- Six LLM providers, keys outside the sandbox, per-agent provider allowlist.
- Fort-run tool servers behind the relay; MCP argument-level allow/ask/deny.
- Approvals with human step-up (OIDC browser or Slack), grants bound to the exact call.
- Two-person approvals: a rule can require several different people to approve one call (`ask.quorum`), each with their own step-up (owner, 2026-11-04; [`design/03`](design/03-approvals-and-step-up.md) §3.15).
- Stop switch. Evidence ledger with offline verification.
- OIDC + local tokens, permissions, built-in and custom roles, global or per-project bindings.
- Operator MCP server, CLI, Slack notifier. The operator console is built in parallel (M22) and ships when ready; v0 does not wait for it.
- Trust you can check: plain-English agent cards and the `doctor --probe` escape test.

**Separate adopted M25 track:** optional local browser accounts, protected
first-account setup and AWS/GCP no-SSO onboarding. It adds no unrelated v0
prerequisite and is incomplete until M25e acceptance (design/18, build-plan §6b).

**After v0 runs completely** (owner, 2026-11-07: "The SRE AND the PAYMENTS DEMO TOOLS are after v0 is running completely"):
- `fort init --example sre`, the SRE reference agent and its demo (demo script, the demo in CI), and the "deploy a governed SRE agent" guide. The merged SRE code stays in the repository.
- The payments example (`fort init --example payments`) and its console demo scenario.
- Weekly conformance against OpenShell stable, the console's end-to-end tests, and the contract-coverage and hygiene checks.
- Upgrade, rollback and uninstall (`fort upgrade`, `fort upgrade --rollback`, `fort uninstall`, with `fort logs` and `fort admin recover`) (owner, 2026-11-08, asked "Move upgrade, rollback and uninstall (M15e2) past v0 too?": "Move past v0"). In v0, moving to a new version is a reinstall, and so is recovering from a lost admin login (`fort admin recover` is after v0: owner, 2026-11-09, `Decision: M15e2 admin recover 1a`); backup and restore (`fort backup`) stay.
- The `/fort stop` Slack slash command (owner, 2026-11-10, in chat to the coordinator: "i dont want this feature yet", then "Close it, past v0"). In v0, Slack stops an agent with the "Stop agent" button on its approval cards, and the console, CLI, operator MCP and API stop agents as before.

How these rank against the Japan pack is not decided. Cards: [`build-plan.md`](build-plan.md) §6.1.

**First after v0 — the Japan pack.** Settled (owner, 2026-11-04): Japan is Fort's first market, so Japan work ships before any other post-v0 work, including agent-to-agent. Contents (owner `Decision:` on PR #174): an evidence pack mapped to the FISC safety standards and the FSA's AI discussion paper; Japanese data masking and regulator mappings; Japanese user docs and a security questionnaire ([`roadmap.md`](roadmap.md) §1). Two-person (four-eyes) approvals, first in the pack, moved into v0 on 2026-11-04.

**Then** — governed agent-to-agent channels.

**v0.x** — Kubernetes/Helm and `attach`; signals (detectors, SIEM/EDR alarms); limits (rate, count, spend, tokens); model-name allowlists; tool pinning and scanning; leak scanning and masking; rule simulation; traps; Postgres.

**v1** — two-person policy changes (four-eyes approvals moved into v0), signed policy bundles, taint/provenance, evidence packs and control maps (the FISC/FSA map moves to the Japan pack), device signer and passkeys, GitOps controller.

**Later** — payments, cross-company agent trust, other regional packs (Korea next). Out until someone asks: Windows, a second runtime backend, any hosted offering.

---

## 6. Decisions log

2026-10-21
- **Name: Arcology** — a self-contained city with its own controlled systems housing many inhabitants. Replaced Cocoon (temporary connotation; crowded name in AI sandboxing). *Superseded 2026-10-23: renamed Fort.*
- **Runtime: OpenShell**, published surfaces only, never reimplement isolation/egress/broker, no second backend in v0.
- **Stack: Rust core** (middleware, interceptor, control plane, CLI). TypeScript dashboard and Go Terraform provider later.
- **Policy: Cedar behind a replaceable engine interface**, YAML front door; the ledger records engine and version so past evidence survives an engine change.
- **Operator surface: an MCP server**, not a console. Dashboard optional and later.
- **Hook plugins only if needed**, never enforcing.

2026-10-22
- **Reframe:** long-running autonomous agents in the customer's cloud, any image, any provider. Interactive coding sessions are not the product.
- **v0 target: one Linux VM** (Ubuntu 24.04) with OpenShell's Docker driver; Kubernetes in v0.x.
- **Agents are declared as code** and reconciled by `fort apply`.
- **Model access: six providers; v0 controls are keys + provider list.** Model-name allowlists later.
- **Tool servers are run by Fort outside the sandboxes** behind a governed relay.
- **Approvals stay in v0**, with a fresh human step-up per approval (OIDC browser or mapped Slack user); MCP and CLI can only start them. Default grant one call once; opt-in widening to the rest of the run.
- **People: OIDC + local tokens. Authorisation: permissions + built-in and custom roles evaluated by Cedar, scoped global or per project. Roles live in the identity API, not the policy repo.**
- **Packaging: one daemon (`fortd`) + SQLite** behind repository traits.
- **Multi-agent: designed now, built right after v0**, as governed agent-to-agent MCP channels — not orchestration.
- **Flagship example: an SRE agent.**
- **Budgets:** fine as a feature (later). "Never budgets" means budgets must never be the product or its positioning.
- **Warden** names the decide-and-enforce part of Fort (policy, Cedar, MCP gate, approvals and grants, stop switch). Used in user-facing messages and docs; crates `fort-warden-*`. Still one product.
- **Plugins are separate gRPC services** (any language, crash-isolated, versioned contract), like OpenShell's extensions; built-ins use the same traits in-process. The plugin host ships with the first plugin kind (v0.x).
- **Schema reserves `org_id`** on every tenant-scoped table (always `default` in v0) so one install can serve several organisations later.
- **Owner decisions O1–O12 accepted as recommended** (design/RESOLUTIONS.md): fresh sign-in for widening applies; strict anti-self-approval; Slack button counts as step-up (rules can require SSO); deny also needs step-up; tool-server egress open in v0 (restricted in v0.x); ledger kept forever by default; SRE demo on Python + Anthropic SDK; deny mode decided at M0 (403 for `tools/call`, handshake methods per ENF-024); explicit TCP egress allowed; probe self-approval scoped to the probe project; last-changer self-approval rule for v0; no in-container probe for SRE in v0.
- **Goal:** customers feel completely safe running agents in their cloud, through things they can check. v0 adds **plain-English agent cards** and the **`doctor --probe` escape test**.
- **AgentGate parity:** Fort will cover the capabilities of AgentGate (a governed-action gate for banks), generalised and in its own code; seams in v0 ([`architecture.md`](architecture.md) §I), features later ([`roadmap.md`](roadmap.md)).
- **Design consolidation:** cross-doc conflicts between the component designs and their resolutions (R1–R85), plus the accepted OWNER decisions (O1–O12) with recommendations, are recorded in [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md).

2026-10-23
- **Name: Fort** (domain getfort.io) — a protected place where agents live and work under its rules; it says "secure" at a glance, where Arcology was hard to say and spell and did not signal security. Replaced Arcology. Screen: no live plain-FORT US mark for software (classes 9/42). Known neighbours: FORT Robotics (safety for physical AI) and Fortinet's FORTI- marks (Fortinet sued Fortanix over "Fort" in 2020 and lost at trial in 2022). Get an attorney clearance and file FORT in classes 9 and 42 before launch. The Warden name is unchanged.

2026-11-03
- **Operator console** (owner): a full browser console covering everything the CLI does, designed and built in parallel with v0 ("i want both in parallel"), replacing the later read-only statistics dashboard. Visual direction A, "Field Station". Optional and off by default; the console can start an approval but never finish one. Design: [`design/17`](design/17-operator-console.md); cards M22a–M22j. Supersedes the 2026-10-21 "Operator surface: an MCP server, not a console" for the console part; the MCP server stays.

2026-11-04
- **First market: Japan** (owner): Japanese financial institutions and fintechs first, Korea next. After v0 ships, the **Japan pack** is the first work, ahead of agent-to-agent. Supersedes "regional packs later, only if a user asks" in the roadmap. AgentGate parity stays generalised beyond banks; v0 scope is unchanged.
- **Japan pack contents** (owner, `Decision:` on PR #174): two-person (four-eyes) approvals (from v1); an evidence pack mapped to FISC and the FSA AI discussion paper (from v1); Japanese data masking and regulator mappings (from later); Japanese docs and a security questionnaire. Japanese-language product text is out of the pack. §5 and the roadmap carry the same list.
- **Two-person approvals move into v0** (owner, in chat to the coordinator: "Yes, move it up"; confirmed by the owner's `Decision: two-person approvals in v0 1a 2a 3a 4a` on PR #179). Fintech and payments leads in Japan need an agent's large money transfer, such as a ¥12,500,000 bank transfer, to need two different people. A rule's `ask.quorum` sets how many; each approver has their own step-up and permission check, the grant exists only after the last approve, and one deny ends it. v0 does not require the approvers to come from different teams, and cannot exclude whoever prompted the agent; both come with the Japan pack (owner answers 2a, 3a). An install can require a minimum number of approvers for every approval (4a). Two-person **policy changes** stay v1. Supersedes the two-person-approvals item of the Japan pack above and of v1. Design: [`design/03`](design/03-approvals-and-step-up.md) §3.15; cards M23a–M23d and M22k.
- **Payments becomes the lead demo** (owner, 2026-11-04: "keep the SRE demo because it already exists but we must go towards fintech because thats the first customers and leads we have"). The SRE example and demo stay as they are. A payments example comes next to it: a payout agent whose large transfers need two approvers, and a refund agent (card M17e, `fort init --example payments`). The console's demo mode gets a payments scenario with JPY amounts (card M22l). For fintech customers, the payments example leads. Its timing is superseded by the 2026-11-07 entry below: both examples come after v0 runs completely.

2026-11-07
- **The examples and demo tooling move past v0** (owner, in chat to the coordinator: "The SRE AND the PAYMENTS DEMO TOOLS are after v0 is running completely", and "perfect all you can push past v0 is good"). After v0 runs completely: the SRE `demo.sh` and the demo in CI (M17d, M19a), the payments example (M17e) and its console scenario (M22l), the weekly OpenShell conformance (M19b), the console's end-to-end tests (M22j), the contract-coverage and hygiene checks (M01m, M01n), and the "deploy a governed SRE agent" guide. v0's proof is the M18b, M18c and M18d end-to-end suites and the unit suites, not the SRE demo. The merged SRE code (M17a–M17c) stays. Supersedes the 2026-11-04 timing of the payments example; the payments-first positioning stands. Cards: [`build-plan.md`](build-plan.md) §6.1.

2026-11-08
- **Upgrade, rollback and uninstall move past v0** (owner, in chat to the coordinator, asked "Move upgrade, rollback and uninstall (M15e2) past v0 too?": "Move past v0"). Card M15e2 (`fort upgrade`, `--rollback`, `--resume`, `fort uninstall`, `fort logs`, `fort admin recover`) starts once v0 runs completely. v0 users reinstall to move to a new version; `fort up` and `fort backup` (M15e1) stay in v0. The contracts only that card proves, OPS-010 and OPS-014, are post-v0. Cards: [`build-plan.md`](build-plan.md) §6.1.

2026-11-09
- **`fort admin recover` moves past v0 with M15e2** (owner, `Decision: M15e2 admin recover 1a` on PR #205, asked whether to keep the break-glass command in v0 as its own small card; the owner first chose `1b`, then reversed to `1a`: nice to have, not essential). A v0 operator who is locked out of the admin account reinstalls. Cards: [`build-plan.md`](build-plan.md) §6.1.

2026-11-10
- **The `/fort stop` Slack slash command moves past v0** (owner, in chat to the coordinator: "i dont want this feature yet", then "Close it, past v0"). design/03 §3.13 listed it as one of the stop channels; it was never built, and its follow-up draft (PR #221, plans only) is closed. The "Stop agent" button on Slack approval cards stays in v0, and so do the console, CLI, operator MCP and API stops. STP-009's `slack` channel still covers the button. Cards: [`build-plan.md`](build-plan.md) §6.1.

## 7. Risks
- OpenShell is 0.1.x and the middleware contract is a research preview. Mitigation: published surfaces only, one adapter crate, pinned version, weekly conformance, M0 spike before design freeze.
- Argument-level control only holds where the agent cannot reach the tool's backend directly. Mitigation: tool servers run outside sandboxes; the compiler refuses bundles that open direct backend egress; documented in the threat model.
- The agent only sees a short reason code on denial (OpenShell drops free text); unattended agents must retry after approval. Mitigation: reason codes designed to be actionable; agent integration guide; M0 tests real agents.
- `fortd` down means governed tool calls fail closed. Mitigation: systemd watchdog, graceful restarts, documented outage window.
- A language model in the operator's client could be steered to approve. Mitigation: approvals need a human step-up outside the model.
- NVIDIA/Red Hat or a competitor (ShoreGuard, OneCLI, Accomplish) ships the same layer. Mitigation: source-available, ship the SRE flow, be ahead on approvals, tool policy and evidence.

## 8. Success measures (adoption, not revenue)
- New user to first governed agent with a denied or approved action in one afternoon (from docs feedback and issues; no telemetry).
- 10 organisations running Fort in their own cloud within 60 days of launch.
- Community-contributed example agents, tool servers and policy packs.
- Show HN front page; referenced from OpenShell's discussions as the control-plane option.

2026-11-12
- **Console default (SPA-515):** the owner directed continuation of real-agent onboarding with a working console, enabled unless explicitly turned off (owner's [`Decision:` on PR #324](https://github.com/spawningpool/fort/pull/324#issuecomment-6891668860); the legacy-record compatibility rule is [coordinator decision 6832930100](https://github.com/spawningpool/fort/pull/324#issuecomment-6832930100)). Fresh installations with the existing OIDC setup enable the safe loopback console. Explicit opt-out persists; ambiguous old absent/disabled installation records stay off until `fort up --console` once. This supersedes the earlier off-by-default choice; authentication and remote TLS protections are unchanged. Missing required OIDC refuses before installation changes.
