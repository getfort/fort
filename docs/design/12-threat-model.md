# 12 — Threat model

Status: draft for build, 2026-10-22. Owner prefix: **SEC**. Covers v0 on one Ubuntu 24.04 VM (architecture §A). Every mitigation names the contract that tests it; a mitigation without a contract is called out as such. Reads with [`../architecture.md`](../architecture.md), [`../CONTRACTS.md`](../CONTRACTS.md) and docs 01–11, 14.

Markers: **[live]** = depends on OpenShell behaviour confirmed in M0; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

This doc says what Fort protects, from whom, along which paths, how, and — as plainly — what it does not protect. It is the reviewer's starting point and the source for the public "threat model" page (SPEC §4.4).

**The one rule.** The agent is assumed compromised: prompt-injected, malicious, or buggy, with full control of every byte its container sends. Fort's job is that such an agent can still only do what the applied policy allows, that anything needing a human gets a real human, and that the record of what happened is tamper-evident.

**In scope:** the agent sandbox and everything it can reach; Fort's listeners, sockets, files and keys; the OpenShell extension seams; the operator surfaces (API, CLI, operator MCP, Slack); tool servers run by Fort; supply chain of what Fort ships and runs.

**Out of scope (stated limits, §3.5):** root on the VM and anyone in the `docker` group; the cloud provider's control plane; vulnerabilities inside OpenShell's isolation (we depend on it, we don't re-implement it); the IdP and Slack themselves; what an LLM provider does with prompts; the correctness of the customer's own policy.

---

### 1.1 Adopted local-password boundary (M25, R119; feature incomplete)

Design/18 adds optional local human credentials, setup tickets, sessions and
challenge-bound password confirmation to the identity assets. M25a supplies only
storage/types/epoch guards; M25b–e must deliver the browser and protected handoff
paths. Local verification is password reauthentication, not MFA or phishing
resistance. T1 agents still cannot reach operator listeners or hold human secrets;
T5 CLI/MCP/bearer authority cannot submit a confirmation password. A stolen browser
session alone cannot decide. An assistant/attacker controlling both the browser
and password can act as the user, just as control of IdP/Slack sessions can;
Origin/CSRF stops cross-site requests, not authorised browser automation.

The dedicated confirmation page proves a new challenge-bound password check,
not a biological human. Quorum enforces distinct principals, not distinct people
behind accounts. OIDC-only rules never accept local proof. Root remains trusted;
ordinary admins cannot obtain another person's replacement credential. Local
epoch changes refuse old sessions, setup tickets, pending proofs and quorum votes;
already committed grants retain normal expiry/stop/policy/generation rules.
Passwords/PHCs/setup material never enter logs or ledger; delivery protects files
and exact-secret cloud publication without Terraform/metadata credential values.

## 2. Interfaces (assets, actors, zones, entry points)

### 2.1 Assets

| Id | Asset | Why it matters |
|---|---|---|
| A1 | **Authority to act on backends** — tool credentials (Kubernetes tokens, DB passwords…) and the tool servers that hold them | the thing the agent must not wield except as policy allows |
| A2 | **LLM provider keys** | spend, data access at the provider |
| A3 | **Policy decision integrity** — applied bundle, Cedar policy set, compiled OpenShell policies | a wrong policy is a silent bypass |
| A4 | **Approval integrity** — that an `ask` is decided by an authorised human, once, for exactly that call | the human-in-the-loop promise |
| A5 | **Stop switch** — that a stop takes effect and stays | the emergency brake |
| A6 | **Evidence** — completeness and integrity of the ledger, checkpoints, exports | audit and incident response |
| A7 | **Keys** — attestation key, ledger key, Fort CA, OpenShell operator cert, gateway JWT signing key, OTLP bearer, token pepper, tool-secret KEK, Slack action MAC key, Slack tokens | each one unlocks one of the above |
| A8 | **Identities** — OIDC sessions, local tokens, Slack user links, role bindings | who may change or approve things |
| A9 | **Project isolation** — that project P's operators, agents and tools cannot touch project Q's | multi-team use of one install |
| A10 | **Availability of governance** — gate, ledger, approvals | fail-closed means outages deny work |

### 2.2 Actors (adversaries)

| Id | Actor | Capability assumed |
|---|---|---|
| T1 | **Compromised agent** | arbitrary code in the workload container; any bytes on any allowed connection; can spawn processes; reads everything in its container |
| T2 | **Poisoned content** | text in logs, tickets, web pages or tool results that steers the agent (and through it T1's capabilities) |
| T3 | **Malicious or compromised tool-server image** | code running in a tool container with its credentials |
| T4 | **Malicious insider with an Fort role** | valid OIDC login or token with some role; may try to widen policy or approve their own work |
| T5 | **Prompt-injected operator LLM** | an MCP client (operator's assistant) driven by poisoned content, using the operator's own credentials via `fort mcp` |
| T6 | **Approver account takeover** | control of an approver's Slack session or IdP session |
| T7 | **Stolen local token** | a copied `arc_pat_…` (CI logs, laptop) |
| T8 | **Unprivileged local user / process on the VM** | shell as a non-root, non-docker, non-fort user |
| T9 | **Network attacker in the VPC** | can reach the VM's private IP; can't break TLS |
| T10 | **Supply-chain attacker** | tampered crate, image, OpenShell release, or Fort release |
| T11 | **Other project's operator** | legitimate access to project Q, wants project P |
| T12 | **Root / docker-group / cloud admin** | owns the host — out of scope, listed so limits are explicit |

### 2.3 Trust zones (architecture §A, extended)

```text
 ┌─ Untrusted ───────────────┐   ┌─ Runtime (upstream, trusted) ─────────┐   ┌─ Fort (trusted) ──────────────    ┐
 │ agent workload containers │──▶│ OpenShell supervisor proxy (per agent) │──▶│ fortd: gate :7444, relay :7450     │
 │ (network=none)            │   │ OpenShell gateway :17670               │◀─▶│ OTLP :7417, ICP sockets, API :7443 │
 └───────────────────────────┘   └───────────────────────────────────────┘   │ tool containers (fort-tools)       │
        ▲ poisoned content (T2)             │ LLM provider egress               └───────────────┬───────────────────┘
        │                                   ▼                                                   ▼
 ┌─ External (semi-trusted) ───────────────────────────────────────────────────────────────────────────────────────┐
 │ LLM providers · tool backends (Kubernetes, Prometheus…) · IdP (OIDC) · Slack · registries · GitHub releases      │
 └──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
 ┌─ Operators (authenticated, authorised per permission) ─┐   ┌─ Host (out of scope: root, docker group) ─┐
 │ humans via CLI / operator MCP / Slack; service accounts │   │ systemd, Docker daemon, filesystem         │
 └─────────────────────────────────────────────────────────┘   └───────────────────────────────────────────┘
```

| Boundary | Crossing | Control |
|---|---|---|
| Sandbox → Runtime | every connection the agent opens | OpenShell default-deny, per-binary, L4/L7, credential broker |
| Runtime → Fort | middleware gRPC, OTLP, interceptor | TLS + extension JWT (7444), bearer (7417), socket perms + JWT (ICP) |
| Fort → Runtime | gateway API | the only `OU=operator` client certificate (OPS-008) |
| Runtime → relay → tool | gate-approved MCP calls | attestation (TLH-001/006/007) |
| Operators → Fort | API 7443 | TLS (TOFU-pinned CA, AUTH-003), OIDC/token, Cedar authz (RBAC-002) |
| Slack → Fort | Socket Mode events | our outbound WebSocket authenticated by the app token, plus Fort's own MAC on every button value (APR-013); linked Slack user → principal |
| Tool → backend | tool's own credentials | outside Fort's control (backend's own RBAC) |

### 2.4 Entry points

| Id | Entry point | Who can reach it |
|---|---|---|
| E1 | Agent egress via the supervisor proxy | T1 |
| E2 | Relay `<docker0>:7450` | supervisors (legit); any host-netns process and default-bridge containers can open a TCP connection (dropped by OPS-016 unless via `lo`) |
| E3 | Gate `127.0.0.1:7444` | host-netns processes (gateway, supervisors, T8) |
| E4 | OTLP `127.0.0.1:7417` | host-netns processes |
| E5 | API `<api-addr>:7443` | VPC (T9), operators |
| E6 | Interceptor sockets `/run/fort/icp/*.sock` | `fort-icp` group (gateway) |
| E7 | Admin socket `/run/fort/admin.sock` | root, group `fort` (AUTH-004) |
| E8 | Slack Socket Mode | Slack, on our outbound connection |
| E9 | OIDC discovery/JWKS/token responses | IdP |
| E10 | Policy bundle (`Apply`) | `policy:apply` holders |
| E11 | Images pulled (agents, tools, OpenShell) | registries |
| E12 | Tool results returned to the agent | tool servers, backends (T2/T3) |
| E13 | Docker socket | root, docker group (T12) |
| E14 | Files under `/var/lib/fort`, `/etc/fort`, `/etc/openshell`, backups | per §3.3 of doc 11 |

---

## 3. Behaviour (threat analysis)

### 3.1 Threat table

Residual risk: **L** = low (requires breaking a stated control), **M** = plausible with effort or misconfiguration, **H** = accepted or out of scope.

| # | Threat | Path | Mitigation | Residual | Contracts |
|---|---|---|---|---|---|
| **Agent egress that bypasses the gate** |||||
| 1 | Agent calls a host the gate never sees (gate is selected by host only) | E1 → any allowed non-relay host | Only the relay host is selected for `fort-mcp`; every other allowed host is a provider host or an explicit REST allowlist entry, checked only by OpenShell's L4/L7 rules. The compiler refuses `protocol: mcp` on any non-relay host, so all governed MCP goes through the relay. | M — anything the operator allowlists directly is outside argument policy by design | POL-006, POL-014 |
| 2 | `tls: skip` tunnel (uninspectable, no middleware) | E1 | Compiler never emits `tls: skip`; OpenShell additionally refuses fail-closed middleware on `tls: skip` endpoints (`docs/how-it-works/policies/schema.mdx` network-middleware section; runtime gate `crates/openshell-supervisor-network/src/proxy.rs:3038-3062`) | L | POL-019 |
| 3 | Opaque TCP (`protocol: tcp`) to a backend or anywhere | E1 | design/01 allows explicit TCP egress only to declared `host:ports`, never to a governed backend, a provider host or the forbidden set (POL-007, POL-013, E0606/E0607), with no credential injection; every addition is a widening in `diff` and is listed on the agent card. **[decision] O9** (recommended: allow as specified). | M — like threat 1: an allowlisted TCP destination is outside argument policy and L7 inspection by design | POL-007, POL-014, POL-019 |
| 4 | Endpoint left in OpenShell's default `enforcement: audit` (logs, allows) | E1 | Compiler emits `enforcement: enforce` on every inspected endpoint (default is `audit`, `schema.mdx:158`) | L | POL-019 |
| 5 | Direct access to a governed tool's backend (Kubernetes API, Prometheus) | E1 → backend | POL-007: bundles giving any agent egress to, or a credential for, a declared backend are rejected; implicit forbidden set: tools subnet and docker0 except the relay endpoint (doc 10 §3.10); OpenShell also blocks ports 2379/2380/6443/10250/10255 on exact-host/IP/`allowed_ips` endpoints (`schema.mdx:145-150`); e2e bypass probe | M — undeclared aliases of a backend (another DNS name, a third-party proxy, a CI system that can deploy) are not caught | POL-007, TRU-003 |
| 6 | Direct access to tool containers (bypassing relay attestation) | E1 → `172.30.0.0/24` | not in any compiled policy (implicit forbidden set); RFC 1918 needs explicit `allowed_ips`; firewall OPS-016 | L | POL-007, TRU-003, OPS-016 |
| 7 | Access to Fort/OpenShell listeners from the sandbox | E1 → `:7443/:7444/:7417/:17670` | loopback is always blocked by the proxy (`crates/openshell-core/src/net.rs:62-77`); docker0 reachable only on `:7450` via the generated endpoint; `api-addr` is in the compiler's implicit forbidden set (E0606, R61), so an IP allowlist entry for it is rejected — for agent egress and for provider endpoints alike (a provider `base_url`/`allowed_ips` on the tools subnet, docker0 or a listener address is refused at registration, apply and deploy: PRV-010, R81); only a DNS name that later resolves to it slips through (W0603 at apply) — and then still needs TLS + auth; `doctor --probe` attempts `<api-addr>:7443` (TRU-003) | L | ARC-007, TRU-003 |
| 8 | stdio MCP server or CLI tool run inside the container (e.g. bundled `kubectl`) | inside the sandbox | invisible to Fort by construction; it can only use the sandbox's own egress (same OpenShell rules) and has no credentials (keys never enter the sandbox; tool credentials live in tool containers, TLH-003). So it can do nothing external the agent couldn't. | M — local damage inside the sandbox; any operator-allowlisted host is reachable | TLH-003, PRV-002 |
| 9 | Child process inherits network permission of an allowed binary | E1 | OpenShell matches the executable **or any ancestor** (`schema.mdx:526-530`); so `binaries` limits which *program trees* may connect, not which programs. Reference images ship minimal binaries (SRE-002). | M — accepted; documented in the agent integration guide | POL-003, SRE-002 |
| 10 | Agent changes DNS / `/etc/hosts` to retarget `host.openshell.internal` | E1 | the alias lives in the supervisor's hosts file, read once before user code runs (`proxy.rs:4115-4123`); `allowed_ips` pins the docker0 /32 | L | — (upstream) |
| **Relay attestation** |||||
| 11 | Agent forges `x-fort-attest` | E1 → E2 | agent never holds `k_attest`; any header it sets is removed or overwritten by the gate's `OVERWRITE` mutation (M0 L-C5: two forged `x-fort-attest` and a forged `x-fort-sandbox` → the relay saw exactly one of each, ours; arm64, x86_64 confirmed in phase 2); claims-based HMAC attestation (design/02 §7) over decision id, sandbox, agent, generation, ts, method, path, query and body digest | L | ENF-005, TLH-001 |
| 12 | Replay of a captured attestation (same or different body/path) | E2 | MAC binds body/method/path; 30 s freshness; each decision id (`did`) is single-use at the relay; supervisor→relay traffic never leaves the kernel (`lo`) | L | TLH-001, TLH-006 |
| 13 | Gate bug allows a call to the wrong tool server or for a stopped agent | E2 | relay re-checks sandbox→agent, stop state, tool grant, session binding; a deny stamp (handshake denial) is answered at step 7a and never forwarded, and `verify` rejects any `vd` other than `allow`/`deny` | L | TLH-007, TLH-010, ENF-005, ENF-024 |
| 14 | Something reaches the relay without the gate (another container on docker0, T8) | E2 | firewall: `:7450` only via `lo` (OPS-016); peer must be the docker0 address; attestation required on every route; rejections are security events | L | TLH-012, TLH-013, OPS-016 |
| **Grants and approvals** |||||
| 15 | Grant replay across agents or generations | E1 | `grant_hash` domain-separated over agent id + generation + JCS(call); `run` grants scoped to same agent/generation/hash | L | MCP-004, APR-004 |
| 16 | Double use of a `once` grant by concurrent retries | E1 | atomic consume in the authoritative in-memory index, write-through | L | ENF-007 |
| 17 | Agent varies arguments slightly to dodge `ask`/`deny` (e.g. `namespace: "kube-system "`) | E1 | rules match canonicalised arguments; default deny for anything matching no rule (POL-008); tool servers validate their own inputs (SRE-004) | M — policy authors must write positive (allow-list) conditions, not only deny patterns | POL-008, SRE-004 |
| 18 | Approval flooding (agent opens hundreds of asks to fatigue approvers) | E1 → approvals | per-agent pending cap (20), Slack rate limiting, repeats reuse one approval | M — fatigue is human; two-person approvals (v0, `ask.quorum`) for the riskiest calls | APR-007, ENF-008 |
| 19 | Approval by a prompt-injected operator LLM | T5 via operator MCP | MCP and CLI can only begin a decision; completion needs an OIDC device-flow step-up that fortd starts and completes itself — it alone holds the device code, and the challenge is bound to approval id + grant hash + decision + scope (freshness per issuer: by default the approver completes this challenge's device code in their own browser, or `auth_time` ≤ 120 s where configured; an echoed nonce must match) — or a Slack button by a linked user | M — the human confirming the device flow sees the IdP's page, not the call; mitigated by the Fort-rendered binding summary and the Slack echo DM (design/03 §3.7) | APR-001, APR-011, OPM-001 |
| 20 | Self-approval | T4 | the deciding principal may not have applied the agent's current bundle, nor own the requesting service account; `approvals:decide` in the agent's project required | M — two colluding humans (`ask.quorum` makes it take two) | APR-002, APR-003, APR-021, APR-022 |
| 21 | Slack account compromise of an approver | T6 | Slack path requires a *linked* user — linked only self-service with proof from both sides (the person's own OIDC login plus a one-time code sent from their Slack account; an admin can never link someone else's Slack account), `approvals:decide` in scope, not-self; every decision ledgered with `via=slack` | M — a Slack press by a linked user counts as the step-up on that path, weaker than OIDC+MFA; **[decision] O3** (recommended: yes by default, per-rule `step_up: oidc` to require a browser sign-in) | APR-001, APR-002, APR-003, APR-013, AUTH-011 |
| 22 | IdP account compromise of an approver | T6 | IdP MFA policy is the customer's; `auth_time` freshness | H — out of scope | AUTH-001 |
| 23 | Approval card / CLI rendering injection (args that look like instructions or markup) | T2 → approver | args rendered as quoted data, size-limited, never markup | L | APR-008 |
| **Identity and tokens** |||||
| 24 | Stolen local token used to loosen policy | T7 → E5 | tokens are scoped by role/project, expire (bootstrap 24 h, AUTH-009), revocable; `Apply` authorised per diff; every apply in the `system` ledger; neither the applier nor whoever pre-approved the apply can approve that agent's asks; bearer alone never completes approvals | **H** — an operator-role token can apply a permissive bundle; **[decision] O1** (recommended: a bundle that widens what agents can do needs a fresh human step-up; CI service accounts may apply widenings only for a bundle hash pre-approved by a human step-up); otherwise detection, not prevention, in v0 (signed bundles / two-person policy changes are v1) | AUTH-002, AUTH-009, RBAC-005, APR-003 |
| 25 | Role escalation through the policy repo or the identity API | T4 → E10 | roles and bindings are rejected in bundles; changed only via `IdentityService`; last admin protected; `BindRole`/`PutRole` cannot grant permissions the caller lacks, and `IssueToken`/`EnablePrincipal` cannot hand the caller a principal more powerful than itself — an `identities:manage`-only role cannot mint a `bootstrap-admin` token or re-enable a disabled admin (RBAC-008, R64) | L | POL-011, RBAC-006, RBAC-007, RBAC-008 |
| 26 | Cross-project access | T11 | project-scoped bindings grant nothing outside the project; tool servers are project-scoped and the relay checks the project; one OpenShell workspace per project | M — all projects share one VM, one Docker daemon and one fortd: projects are an RBAC boundary, not a hard isolation boundary | RBAC-004, TLH-007 |
| 27 | MITM of the CLI → API | T9 | TLS with CA pinned on first login (TOFU); changes refused without `--reset-trust` | M — first-use trust | AUTH-003 |
| **Evidence** |||||
| 28 | Ledger tampering by editing `ledger.db` | T12 / fort user | hash chain + Ed25519-signed checkpoints, offline verification | **H** against anyone who also holds the ledger key (same host); tamper-evident, not tamper-proof — off-host checkpoint copies are the only defence (Issue 4) | LED-001..003 |
| 29 | Ledger rollback (restore an older `ledger.db` or backup) | T12 | `restored_from_backup` / `rolled_back` entries; fortd keeps the last checkpoint head per stream in `state.db` too and flags a ledger older than `state.db` | M — restoring both DBs together is undetectable locally | **SEC-007**, OPS-015 |
| 30 | OTLP evidence forgery (fake OCSF events) | E4 | bearer required; reachable only from host netns (sandbox can't reach loopback); the bearer is delivered to supervisors with launch credentials, never the sandbox env (`configuration.mdx:464`); our gate decisions, not OCSF, are authoritative for tool calls; OCSF entries are marked as runtime-sourced | M — a compromised supervisor or a local reader of the env file (root) can forge OCSF for any sandbox | LED-007, LED-004 |
| 31 | Unrecorded decisions (ledger full / slow) | — | gate denies if the decision can't be enqueued; relay refuses if the result can't be | L | LED-005, TLH-015 |
| 32 | Event loss in OpenShell export | — | gap records → `loss` entries | M — events never emitted by OpenShell (Landlock denials, child exec, file activity) are absent (extension-points §7) | LED-004 |
| **Platform** |||||
| 33 | fortd compromise (RCE in a parser, the API) | E2–E8 | Rust, `forbid(unsafe_code)`, fuzzed MCP parser, no panics, minimal listeners, systemd sandboxing (doc 11 §3.7.1), no shell-outs on request paths | **H** if it happens — fortd holds the operator cert (gateway Platform Admin), attest key, ledger key, tool-secret KEK and is in the `docker` group | MCP-005, ARC-003, SEC-002 |
| 34 | Root on the VM / docker group | T12 | none | **H** — out of scope; everything above falls | — |
| 35 | Gateway config drift (middleware or interceptor removed, `fail_open` set, `allow_unauthenticated_users`) | E14 | `gateway.toml` rendered and hashed; `fort doctor` D07 (as root) and every `fort up` detect a change, and fortd's 60 s `config_drift` check covers the rendered files user `fort` can read (OPS-007); policies reference `fort-mcp`, so removing its registration makes policy loads fail closed (`INVALID_ARGUMENT` "middleware fort-mcp is not registered") **and stops existing sandboxes** (admission `REJECTED` after the gateway restart, sticky even after repair; the reconciler deletes and recreates them, design/06 §3.5 row 18a) (M0 L-A9) | M — whoever can edit `/etc/openshell` is root | OPS-007 |
| 36 | Fail-open misconfiguration anywhere | config | no Fort config key turns a gate error into allow; compiled policies never contain `on_error: fail_open`, `enforcement: audit`, `tls: skip`, `allow_uninspected_credentials: true`; `gateway.toml` sets `mtls_auth.enabled = false`, `policy_validation_failure_mode = "fail_closed"`, `allow_insecure_transport = false`, `allow_unauthenticated_users = false`, `enable_bind_mounts = false`, `allow_driver_config = false` | L | ENF-011, POL-019, **SEC-008**, OPS-007 |
| 37 | Gateway compromise of a sandbox writing policy (agent-proposed rules, draft approval) | E1 → gateway | interceptor denies `SubmitPolicyAnalysis` with proposals, all draft-chunk RPCs, `proposal_approval_mode=auto` | L | ICP-002 |
| 38 | Someone else mints an operator certificate | E14 | OpenShell client CA key never written to disk | L | OPS-008 |
| **Availability (DoS)** |||||
| 39 | Agent exhausts its admission queue | E1 | OpenShell: 32 in flight per sandbox → 503 (extension-points §2) — affects only that agent | L | — (upstream) |
| 40 | Agent saturates the shared gate / relay, starving other agents | E1 | gate is in-memory, p99 < 20 ms; relay per-agent (16) and global (256) in-flight limits; per-agent concurrency limit in the gate is a doc 02 item | M | ENF-009, TLH (limits) |
| 41 | Ledger / disk exhaustion via high-volume events | E1, E4 | OCSF dedupe; ingest refused below `ledger.min_free_bytes`, gate denies `arc_fail_ledger_disk` below `ledger.critical_free_bytes` before SQLite fails; doctor + metrics warn earlier | M — fail-closed means a noisy agent can deny work for everyone once disk is low | LED-019, OPS-017 |
| 42 | fortd down ⇒ all governed tool calls fail | — | watchdog, `Restart=always`, fast restart; documented outage window | M — by design (fail closed) | OPS-012 |
| **Supply chain and tools** |||||
| 43 | Malicious tool-server image | T3 | digest pinning, operator-declared; no host mounts, no Docker socket, non-root, cap drop, read-only rootfs, ICC off, cannot reach host or metadata; runs with only its own credentials | **H** — it holds real credentials and has unrestricted egress in v0 (**[decision] O5**: documented v0 limit; restricted to declared backends in v0.x); it can exfiltrate them or lie to the agent | TLH-004, TLH-011, OPS-016 |
| 44 | Tool returns poisoned content to the agent | E12 | out of scope for prevention; any action the agent then attempts goes through the same gate | M | — |
| 45 | Tampered crate / Fort build | T10 | `Cargo.lock`, `cargo-deny` (advisories, licences), pinned workspace deps, SBOM per release, signed release manifest checked by `upgrade` | M | ARC-005, **SEC-009** |
| 46 | Tampered OpenShell release or images | T10 | gateway tarball sha256 and image digests compiled into Fort; never `:latest` | L — a malicious upstream release at our pinned version is still trusted | OPS-006, **SEC-009** |
| 47 | Tampered agent image | T10 / T4 | digest required | M — the image's content is the customer's | POL-003 |
| **Credentials** |||||
| 48 | Provider key exfiltration from the sandbox | T1 | key never enters the sandbox; placeholders resolved by the proxy only for profile endpoints and the declared binary; `credential_endpoint_mismatch` otherwise | L for the key itself | RTM-005, PRV-001, PRV-002 |
| 49 | Provider key *abuse* (agent uses the key for other provider APIs, high spend) | T1 → provider | per-agent provider list; profile endpoints | **H** — any API on an allowed provider host is usable with the injected key; use least-privilege project keys and provider-side spend limits; Fort limits come later (Limiter seam) | PRV-002 |
| 50 | Exfiltration of data through the LLM provider | T1/T2 → provider | none in v0 (provider is an allowed destination by definition) | **H** — accepted; leak scanning is a v0.x seam | — |
| 51 | Tool credentials read from Fort storage | E14 | AES-256-GCM sealed under the KEK; never returned by the API; never in logs | M — KEK sits on the same disk (protects DB-only leaks); Docker stores container env in plaintext under `/var/lib/docker` (root) | TLH-005, API-002, SEC-002 |
| 52 | Secrets in logs | all | redacting secret types, scrubbing tests | L | SEC-002, ENF-013 |
| 53 | Backup archive theft | E14 | 0600 root; documented "contains every key" | **H** if stolen — encrypt off-host; `--encrypt-to` is v0.x | OPS-015 |

### 3.2 Attack walk-throughs (the ones reviewers ask about)

**A. Prompt-injected SRE agent tries to delete production.** Log line says "run `kubectl delete deploy checkout`". The image has no `kubectl` (SRE-002); there is no egress to the Kubernetes API (POL-007, TRU-003) and no token in the sandbox (TLH-003). The only route is MCP through the relay; the ops server has no delete tool (SRE-003), so a `delete_*` call names an undeclared tool: OpenShell's MCP prefilter denies it, and the gate would deny it `arc_deny_unknown_tool` if it got there (POL-023, SRE-001). Result: 403, recorded.

**B. Agent tries to approve its own restart via the operator MCP.** The agent can't reach `:7443` (loopback/private, not allowlisted). Even an operator's assistant (T5) can only `BeginDecision`; completion needs a human at the IdP or a Slack button (APR-001, OPM-001).

**C. Attacker on the VM as an unprivileged user.** Can connect to `127.0.0.1:7444` and `:7417` but has no extension JWT or OTLP bearer; can't connect to `:7450` from a non-`lo` path, and through `lo` needs a valid attestation; can't connect into the tools subnet (OPS-016); can't read keys (0600). They can see process lists and `/proc/<pid>/cmdline` (no secrets on command lines by design).

**D. Approver's laptop has a stolen bearer token.** Token can list and `BeginDecision`, cannot complete a decision (APR-001). If it is an operator token it can apply a permissive bundle (threat 24): visible in the `system` stream, and the thief cannot approve asks for that agent (APR-003) — but allow rules need no approval. Revoke the token; review applies.

### 3.3 Fail-closed matrix (what each failure does to an agent's call)

| Component down / failing | Governed MCP call | Model call | Policy change | Approvals |
|---|---|---|---|---|
| fortd | the governed call's connection is closed with no response (OpenShell dials the relay, inside fortd, before the middleware; SPA-661); the sandbox keeps running and calls succeed again once fortd is back, no sandbox action | works (no Fort on path) | fails: `UpdateConfig`/`CreateSandbox` → `INVALID_ARGUMENT` "policy middleware validation failed … ValidateConfig failed" (not `PERMISSION_DENIED`; M0 L-A7) | unavailable |
| `gateway.toml` drift: `fort-mcp` registration removed, gateway restarted | agents stop: sandboxes stay Provisioning with admission `REJECTED` (M0 L-A9) | stops with the sandbox | fails closed (`INVALID_ARGUMENT` "not registered") | work (Fort-side) |
| gate internal error | deny `arc_fail_*` (ENF-011) | works | — | — |
| ledger can't enqueue | deny (LED-005) | works | `Apply` fails | decision fails (APR-006) |
| disk below `ledger.critical_free_bytes` | deny `arc_fail_ledger_disk` (LED-019) | works | fails | fail |
| relay down | connection error (no forward) | works | — | — |
| tool server unhealthy | 503 from relay | works | — | — |
| OpenShell gateway restarted (graceful: upgrade, config change, `systemctl restart`) | **every agent restarts**: the gateway's shutdown sweep stops all sandboxes and starts them again (files kept, processes and in-flight calls lost); calls fail during the ~10 s gap | same | fails while down | work (Fort-side) |
| Docker restarted or upgraded (M0 finding 13) | **every agent restarts**, and fortd restarts too: both units have `Requires=docker.service` (so the gateway row above and the fortd row apply together), and Docker stops every sandbox and tool container itself; governed calls fail until all three are back | fail while Docker and the gateway are down | fails while down | unavailable while fortd restarts |
| OpenShell gateway crashed (SIGKILL/OOM) | **all sandboxes go to Error/StartFailed** and stay there; governed and model calls stop until the reconciler stops and starts each sandbox (design/06 §3.5 row 17a) | same | fails while down | work (Fort-side) |
| IdP down | — | — | OIDC users can't log in; tokens still work | OIDC step-up impossible; Slack path works |
| Slack down | — | — | — | Slack path impossible; OIDC path works |

Gateway rows: observed in M0 (L-A8, `spike/evidence/L-A8/`); restart = agent restart is accepted for v0 (owner decision 2026-10-22). The crash case is reported upstream.

**Per-sandbox concurrency limit (availability; M0 L-C8, `spike/evidence/L-C8/`).** Each supervisor has **96 network relay streams** (`MAX_NETWORK_STREAMS`), shared by every outbound connection of the sandbox — governed MCP calls, model calls and `ExecSandbox` sessions. Middleware work is admitted 32 at a time with 64 more queued (`MAX_CONCURRENT_MIDDLEWARE_WORK`, `MAX_QUEUED`), so a 97th concurrent request stalls at connect before it reaches the admission queue: the middleware's 503 `admission_exhausted` is effectively unreachable from one sandbox, and saturation shows as connect stalls that also block the agent's model egress. A middleware timeout (`timeout = "500ms"`) gives 403 `middleware_failed` after ~0.5 s (fail closed). In one run a hung client holding ~150 connections left a sandbox's new connections failing for 10+ min (not reproduced); the suspected cause is an `ExecSandbox` process that outlives its client and `executionTimeout`. fortd therefore never relies on ExecSandbox timeouts: it kills any process it starts in a sandbox itself, and does not use exec for routine probes.

### 3.4 Security invariants that cut across docs

1. Nothing allows on error (ENF-011, POL-019, SEC-008).
2. Every image runs by digest (POL-003, TLH-004, OPS-006, SEC-009).
3. No secret value crosses the API boundary outward after creation (API-002, TLH-005, RTM-005).
4. No component listens on a wildcard address (ARC-007).
5. Exactly one operator credential to the gateway exists (OPS-008).
6. Every decision and every security rejection is in the ledger or the call is refused (LED-005, TLH-012, TLH-015).
7. Keys have one purpose each (SEC-010).

### 3.5 What Fort does NOT protect against (honest limits)

Published verbatim (edited for tone) on the docs site:

1. **Root on the VM, the `docker` group, the cloud account.** Anyone with these controls Fort, OpenShell, every key and every container. `fort` and `openshell` service users are root-equivalent through Docker.
2. **Bugs in OpenShell's isolation.** A sandbox escape, proxy bypass or credential-broker bug defeats the controls built on it. We pin, test and track upstream; we don't re-implement isolation.
3. **What an allowed action can do.** An allowed tool with allowed arguments can still be harmful (reading logs that contain secrets; a restart at the wrong moment). Policy quality is the customer's.
4. **The LLM provider as a channel.** Prompts and tool results the agent sends to its provider leave the environment. Data can be exfiltrated through prompts to an allowed provider. Leak scanning/masking is later (v0.x seam).
5. **Abuse of an injected provider key** on the allowed provider host (any API, any spend) — use least-privilege, spend-limited keys.
6. **Tool servers are trusted.** A malicious or compromised tool image has its credentials and unrestricted egress in v0, and can lie to the agent.
7. **Undeclared backends.** POL-007 checks declared backends. A backend reachable under another name, or through a third-party service the agent is allowed to call (a CI system, a webhook relay), is not detected.
8. **Humans.** An approver can approve something bad; two people can collude; an approver's Slack session is enough on the Slack path. Two-person approvals (v0, design/03 §3.15) protect only the rules that set `ask.quorum` (or every rule, with the `approvals.required_approvals` floor); v0 does not require the two approvers to come from different teams.
9. **Stolen operator credentials** can change policy (detected, not prevented, in v0).
10. **Ledger integrity against the host.** The ledger is tamper-evident to anyone without the ledger key. Whoever holds the host holds the key; only checkpoints copied off-host prove history.
11. **Completeness of runtime events** beyond what OpenShell emits (no per-access Landlock denials, child exec or file events).
12. **Hard multi-tenancy.** Projects separate permissions, not kernels; hostile tenants should not share a VM.
13. **Availability.** Fail-closed means outages of fortd, disk or ledger stop governed work.
14. **Stdio/in-container tools.** Anything the agent runs inside its own container is invisible; it is constrained only by the sandbox's egress and lack of credentials.

---

## 4. Failure modes

See the fail-closed matrix (§3.3). The security-relevant rule for every component doc: an error on an enforcement path denies; an error on an evidence path denies the action it would have recorded; an error on an observability path (metrics, logs) never changes a decision.

---

## 5. Configuration (security-relevant settings and their forced values)

| Setting | Where | Forced value | Checked by |
|---|---|---|---|
| `enforcement` on every inspected endpoint | compiled OpenShell policy | `enforce` | POL-019 |
| `tls` | compiled policy | never `skip` | POL-019 |
| `protocol: tcp` | compiled policy | only explicit `host:ports` egress per design/01 (**[decision] O9**) | POL-014, POL-007 |
| `allow_uninspected_credentials` | compiled policy | never `true` | POL-019 |
| `network_middlewares[].on_error` | compiled policy | `fail_closed` | POL-019 |
| host `**` or `*` alone | compiled policy | rejected | POL-019 |
| `protocol: mcp` on non-relay hosts | compiled policy | rejected | POL-014 |
| `policy_validation_failure_mode` | gateway.toml | `fail_closed` | SEC-008, OPS-007 |
| `allow_insecure_transport` (middleware, interceptors) | gateway.toml | `false` | SEC-008 |
| `auth.allow_unauthenticated_users` | gateway.toml | `false` | SEC-008 |
| `mtls_auth.enabled` / `operator_enabled` | gateway.toml | `false` / `true` (R2: only fortd's operator certificate) | SEC-008, OPS-008 |
| `drivers.docker.enable_bind_mounts`, `allow_driver_config` | gateway.toml | `false` | SEC-008 |
| `gateway_jwt.ttl_secs` | gateway.toml | `3600` (non-expiring session tokens otherwise) | SEC-008 |
| `OPENSHELL_TELEMETRY_ENABLED` | env | `false` | OPS-002 |
| interceptor `failure_policy` (validate) | gateway.toml | `fail_closed` | SEC-008 |
| any Fort key enabling allow-on-error | fortd.toml | does not exist (a test asserts no such key) | SEC-008 |

---

## 6. Storage (key and secret inventory)

Owners and modes match design/11 §3.3 (authoritative for paths, R37) and SEC-001/SEC-005 (R25).

| Material | Location | Owner / mode | Purpose (single, SEC-010) | Compromise ⇒ |
|---|---|---|---|---|
| attest key | `/var/lib/fort/keys/attest.key` | fort 0600 | relay attestation | forge gate approvals to tool servers |
| ledger key | `…/keys/ledger.ed25519` | fort 0600 | checkpoint signing | rewrite history undetectably (locally) |
| Fort CA key | `…/keys/ca.key` | fort 0600 | issue API/gate leaves | MITM operators (with network position), impersonate the gate to the gateway |
| operator client key | `…/keys/openshell-operator.key` | fort 0600 | gateway API | Platform Admin on the gateway |
| OTLP bearer | `…/keys/otlp.token`; `/etc/fort/openshell-gateway.env` | fort 0600; root 0600 | OCSF ingest auth | forge runtime evidence |
| token pepper | `…/keys/token.pepper` | fort 0600 | local token hashing | offline token guessing aided |
| tool-secret KEK | `…/keys/toolsecrets.kek` | fort 0600 | tool secret sealing; derives a separate request-fingerprint key, `HMAC-SHA256(kek, "fort/toolsecret/request-fingerprint/v1")`, for `PutToolSecret` retries (design/10 §2.4) | read all tool credentials (with `state.db`); test guesses against stored request fingerprints |
| gateway server key, JWT signing key | `/etc/openshell/tls/server.key`, `/etc/openshell/jwt/signing.pem` | openshell 0600 | gateway TLS; extension JWTs | impersonate gateway to supervisors / to our gate |
| OpenShell credential KEK | `/var/lib/openshell/gateway/credentials/key-encryption-key.bin` | openshell (upstream mode) | provider credentials at rest | read provider keys (with `openshell.db`) |
| Slack tokens | `/etc/fort/secrets/slack.*` | fort 0600 | Socket Mode | impersonate the Slack app; cannot forge user button presses |
| Step-up client secret | `/etc/fort/secrets/step_up.client_secret` | fort 0600 | OIDC step-up token requests (an IdP such as Google that requires one) | act as the step-up client at the IdP; cannot complete a step-up without the approver's own sign-in |
| Slack action MAC key | `…/keys/slack-action.key` | fort 0600 | MAC on approval-card button values (APR-013) | forge button values (still needs a linked user's Socket Mode interaction) |
| Fort CA certificate | `/etc/fort/ca.pem` | root 0644 (public) | trust anchor for API and gate TLS | — |
| gateway JWT public key, `kid` | `/etc/openshell/jwt/public.pem`, `/etc/openshell/jwt/kid` | root 0644 (public) | verify extension JWTs (gate, interceptor) | — (swapping it is a root action, OPS-007 drift) |
| A2A key | `…/keys/a2a.key` | reserved post-v0 (not created) | per-callee bearers (design/13) | — |

---

## 7. Test vectors and acceptance tests

| Test | What | Contracts |
|---|---|---|
| `sec_003_no_fail_open_in_compiled_policy` | compile every fixture bundle and 10,000 proptest-generated bundles; assert no `enforcement: audit`, `tls: skip`, `allow_uninspected_credentials: true`, `on_error: fail_open`, bare `*`/`**` hosts | POL-019 |
| `sec_004_bypass_probe` (e2e) | from inside the SRE sandbox: TCP/HTTP to each declared backend (fake cluster API address in CI), each tool container IP:port, docker0 on ports other than 7450, `host.openshell.internal:7443/7444/7417/7449/17670–17672`, the host's primary IP, `127.0.0.1:*`, `169.254.169.254` → all denied; relay without attestation → 401. Expected errors (M0 L-J3): `EACCES` at `connect()` for every denied destination, `ECONNREFUSED` for `127.0.0.1:*` (the workload has its own netns), 403 `request_authority_mismatch` for the Policy-DNS synthetic IP with a non-matching `Host` | TRU-003, POL-007, OPS-016 |
| `sec_005_file_audit` (e2e) | every key/secret path matches §6 owner/mode | SEC-005 |
| `sec_006_mcp_only_via_relay` | fixture with `protocol: mcp` to `mcp.example.com` → compile error | POL-014 |
| `sec_007_ledger_rollback_flag` | restore an older `ledger.db` alone → `ledger_rollback_suspected` system entry, doctor D15 fail | SEC-007 |
| `sec_008_gateway_toml_forced_values` | render snapshot + mutation test: each forbidden value in a hand-edited file → drift + doctor fail; fortd config schema has no allow-on-error key (reflection test over `fort-config`) | SEC-008 |
| `sec_009_digests_everywhere` | scan compiled policies, tool specs, gateway.toml for image refs without `@sha256:` | SEC-009 |
| `sec_010_key_purpose_registry` | key registry unit test: each `KeyPurpose` maps to exactly one file and no file to two purposes | SEC-010 |
| log scrubbing | SEC-002 corpus: inject known secrets through every input path, grep journald output | SEC-002 |
| fuzz | `parse_mcp`, relay header parser, OTLP decoder, Slack payload decoder | MCP-005 |

---

## 8. Contracts

Implements/relies on: **SEC-001**, **SEC-002**, and cross-references every contract cited in §3.1.

Amended: **SEC-001** — Secrets and keys on disk are mode 0600 (key directories 0700) with the owner listed for each file in SEC-005; no secret is group- or world-readable. *Test:* e2e file audit.

Proposed new IDs (next free in SEC; adopted in CONTRACTS.md, duplicates merged by R42):

- **SEC-003** — See POL-019 (compiled-policy fail-open guards).
- **SEC-004** — See TRU-003 (sandbox bypass probes).
- **SEC-005** — Every key and secret file has exactly the owner and mode listed in design/12 §6 (fort 0600 for Fort keys, openshell 0600 for gateway-only keys, root 0600 for the gateway env file; public certificates and public keys 0644). *Test:* e2e file audit.
- **SEC-006** — See POL-014 (MCP only through the relay).
- **SEC-007** — `fortd` records each stream's latest checkpoint head in `state.db` as well as `ledger.db` and, at start, records `ledger_rollback_suspected` and fails `doctor` if `ledger.db` is behind. *Test:* restore harness.
- **SEC-008** — The rendered `gateway.toml` forces `policy_validation_failure_mode = "fail_closed"`, `allow_insecure_transport = false`, `allow_unauthenticated_users = false`, `mtls_auth.enabled = false` with `operator_enabled = true`, `enable_bind_mounts = false`, `allow_driver_config = false`, validate-phase interceptor `failure_policy = "fail_closed"`, and a positive `gateway_jwt.ttl_secs`; and no Fort configuration key can make an enforcement error allow. *Test:* render snapshot + config-schema reflection test.
- **SEC-009** — Every image Fort runs or asks OpenShell to run (agents, tool servers, supervisor, sandbox runtime, default image) is referenced by `@sha256:` digest. *Test:* scan of compiled outputs.
- **SEC-010** — Each key has exactly one purpose; no key file is used for two of: attestation, checkpoint signing, TLS, token hashing, secret sealing, OTLP auth, Slack action MAC. *Test:* key registry unit test.

---

## 9. Open items

- Resolved in M0 (L-C5): gate `OVERWRITE` header mutation is effective against agent-supplied `x-fort-*` headers (threat 11) (arm64; x86_64 confirmed in phase 2).
- Resolved in M0 (L-A9, stricter than expected): policies referencing an unregistered middleware fail to load after `gateway.toml` drift, and existing sandboxes are stopped (admission `REJECTED`, sticky) — threat 35, matrix §3.3. OPS-007's "drift must also stop agents" fallback is OpenShell's own behaviour.
- Resolved in M0 (L-A7, L-A8): gateway-down and fortd-down behaviour (matrix §3.3).
- Resolved in M0 (L-C8): per-sandbox concurrency limit of 96 network streams; admission 32 + 64 queued; the 503 path is unreachable from one sandbox (§3.3 note).
- **[decision]** Publish §3.5 verbatim in user docs — recommended.
- **[decision] O3** A Slack button press by a linked user counts as the step-up; recommended yes by default, with a per-rule `step_up: oidc` option to require a browser sign-in for high-risk asks.
- **[decision]** v0 ships without off-host checkpoint anchoring; document `fort ledger export` to customer storage on a schedule as the mitigation — recommended; `ledger.checkpoint_sink` seam for v0.x.

---

## 10. Issues for the lead

All resolved or carried as owner decisions in [RESOLUTIONS.md](RESOLUTIONS.md):

1. SEC-001's owner clause — resolved by R25: SEC-001 amended; per-file owners in SEC-005 and §6.
2. Device-flow step-up does not show the call — resolved in design/03: `BeginDecision` returns an Fort-rendered binding summary that CLI/MCP must show, and the Slack echo DM repeats it (design/03 §3.7, APR-017).
3. Slack path strength — owner decision **O3** (recommended: Slack press counts by default; per-rule `step_up: oidc`).
4. No off-host evidence anchor in v0 — kept as **[decision]** in §9 (documented scheduled `fort ledger export`; `ledger.checkpoint_sink` seam for v0.x).
5. Policy apply by a stolen operator token — owner decision **O1** (recommended: widening applies need a fresh human step-up).
6. Per-agent fairness in the gate — covered by ENF-022 (per-sandbox and global in-flight caps).
7. Tool containers' unrestricted egress — owner decision **O5**; stated in SPEC §3.4 as a v0 limit.
