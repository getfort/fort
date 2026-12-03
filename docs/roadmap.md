# Fort roadmap

Status: 2026-11-11. Scope per release is set in [`SPEC.md`](SPEC.md) §5; the v0 work breakdown is [`build-plan.md`](build-plan.md). This file tracks everything *after* v0, and the capabilities Fort plans after v0, by area.

**AgentGate**, a colleague's private governed-action gate for Japanese financial institutions, is a reference for ideas only: Fort covers the same ground, generalised beyond banks and written in Fort's own code (owner decision, 2026-10-22); no code or text is copied. Japan is Fort's first market (owner, 2026-11-04): the Japan pack below is the first work after v0.

Release labels: **v0** · **JP** (the Japan pack, first after v0) · **A2A** (after the Japan pack) · **v0.x** (minor releases after v0) · **v1** · **later** · **out** (not planned).

---

## 1. After v0

### JP — the Japan pack (first after v0)
Settled (owner, 2026-11-04): Japan is the first market, so Japan work ships before any other post-v0 work, including A2A. The contents below are the owner's `Decision:` on PR #174. Japanese-language product text is not part of the pack.
- ~~Two-person (four-eyes) approvals~~: **moved into v0** (owner, 2026-11-04; SPEC §5, design/03 §3.15, cards M23a–M23d). Still to come for Japan (owner decisions 2a and 3a on PR #179): requiring the approvers to come from different teams (for example Treasury and Finance), and excluding the person who asked the agent (design/03 §3.15). Two-person policy changes stay v1.
- **Evidence pack mapped to the FISC safety standards and the FSA AI discussion paper:** the first control map (other crosswalks stay v1).
- **Japanese data masking and regulator mappings** (moved up from later).
- **Japanese user docs and a security questionnaire.**
- Korea follows with its own pack after the first Japanese references.

### A2A — governed agent-to-agent (after the Japan pack)
- Agent B exposes an MCP server; agent A calls it through the relay and gate ([`design/13`](design/13-agent-to-agent.md)).
- Caller/callee in policy; ask works across agents; linked ledger streams.
- Sub-agents: fewer powers only, depth and count caps, one stop ends the tree.

### v0.x
- **Easy onboarding.** Installing should not require SSH skills. `[decision]` between (or both):
  - *First-run setup page* served by `fortd` itself on first boot, unlocked by a one-time code printed in the VM's console/cloud-init log: connect the IdP, Slack and LLM providers, create the first admin, run the escape test. Stays inside the customer's cloud (no hosted service).
  - *Launch templates*: Terraform module, AWS/GCP/Azure one-click templates and a cloud-init file that bring up a ready VM, plus a static docs page that builds the right command. No Fort-run backend (SPEC: no hosted offering).
  v0 keeps the one-line install (`curl … | sh && fort up`).
- **Kubernetes:** Helm chart (bundled and attach), OpenShell Kubernetes driver, Postgres store.
- **`fort attach`** to an existing OpenShell gateway (verify + print config).
- **Signals:** detector plugs (e.g. prompt-injection classifiers), tool-description scanners, SIEM/EDR alarm intake — all can only raise to ask or stop.
- **Limits:** count, rate, step and time-window limits per agent and per tool; spend and token budgets (a feature, never the product).
- **Model-name allowlists** (`ModelCallGate`), useful behind gateway providers; prompt masking on model calls.
- **Tool pinning and scanning:** fingerprint each tool server's tool list, refuse changes until reviewed; scan descriptions for hidden instructions and lookalike characters.
- **Outbound leak scanning and masking** on tool-call arguments (secret-shaped strings, PII patterns).
- **Rule simulation and replay** against recorded calls; `policy diff` names every widening (basic diff ships in v0).
- **Traps:** canary values, honey records, decoy tools.
- **Filesystem and command policy** for agents (per-backend support matrix).
- **Key rotation** (`fort keys rotate`).
- **Approval as delegation** (owner, 2026-11-11): when a human approves a call, the call reaches the tool server with a short-lived token signed by Fort. The token names the agent, the approvers, the approval and the exact call. The backend can record who approved in its own logs, and can refuse a risky action that arrives without a valid token for that exact call. A later release adds the second step: the same approval mints a real short-lived backend credential tagged with the approver (Vault, cloud temporary credentials, OAuth token exchange), so risky actions need no standing credential. Today the backend sees only the tool server's standing credential and the relay's unsigned `x-fort-*` headers ([`design/10`](design/10-tool-servers-and-relay.md) §3.8).
- **Operator console extras** (design/17 §1.3, §9): hourly decision chart (`GetStats` time buckets), redirect step-up for `auth_time` issuers, secret upload from the browser, ledger export download. The console itself is built in parallel with v0 (M22).

### v1
- **Two-person rule:** two-person policy changes (quorum approvals moved into v0, 2026-11-04).
- **Signed policy bundles** and the signature-checking interceptor.
- **Taint / provenance:** where each risky argument value came from.
- **Evidence packs and control maps** (OWASP, NIST AI RMF, ISO 42001, EU AI Act crosswalks; the FISC/FSA map ships in JP), readiness report.
- **Device signer and passkeys** for approvals.
- **GitOps controller**, policy promotion across environments.
- **KMS/HSM** key backends; outside timestamps.

### later
- Payments (card networks, bank transfers, stablecoins, pay-per-use protocols, custody providers) through the same approval core.
- Cross-company trust: agent attestation (KYA), signed agent cards, reputation signals, gate-to-gate receipts.
- Other regional and sector packs (Korea next, after the first Japanese references; the Japan pack is JP).
- Browser and computer-use agents.
- Interactive coding sessions in the cloud (e.g. Claude Code) as a feature.

### out (until someone asks)
Windows hosts, a second runtime backend, any hosted offering.

---

## 2. Seams for later features

Where a later feature has a seam in v0, it is a trait, a reserved field or a reserved config key that makes the later feature additive. The seams are listed in [`architecture.md`](architecture.md) §I. Bank-specific regulatory paperwork, payment-rail specifics and blockchain reputation are all **later**, only if a user asks; Japan-specific masking and regulator mappings belong to the Japan pack (JP) since Japan became the first market (owner, 2026-11-04).
