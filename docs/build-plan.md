# Fort v0 build plan

Status: draft for build, 2026-10-22. Product scope: [`SPEC.md`](SPEC.md) §5. How it is built: [`architecture.md`](architecture.md). Rules the code obeys: [`CONTRACTS.md`](CONTRACTS.md). Coding rules: [`engineering-standards.md`](engineering-standards.md). Per-component designs: [`design/`](design/) (01–15) with the lead's cross-doc rulings in [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md). OpenShell facts: [`openshell-extension-points.md`](openshell-extension-points.md). After v0: [`roadmap.md`](roadmap.md).

This file is the work breakdown that cloud coding agents execute to build v0. Every task card is a self-contained brief: an agent that reads [`AGENTS.md`](../AGENTS.md), the card, and the sections the card lists can finish the task without asking a product or architecture question.

Markers: **[live]** = depends on an OpenShell (or IdP/Slack/library) behaviour that the M0 spike confirms; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`design/RESOLUTIONS.md`](design/RESOLUTIONS.md)); **OWNER Ox** = an owner decision from RESOLUTIONS.

---

## 1. How to use this plan

### 1.1 One task = one session = one branch = one PR

- **Task.** Each card below (`M<NN><letter>`, e.g. `M04b`) is one unit of work. Milestones are written M0–M22 in prose; task IDs pad the milestone to two digits so they sort. A card split before work (see **Splitting a card**) adds a digit: `M05b1`, `M05b2`.
- **Linear.** Every card is an issue in the Linear project **Fort** (SPA-185 = M00, SPA-186 = M01a … SPA-276 = M20b; blocked-by relations mirror Depends on). The coordinating session dispatches eligible cards to build lanes, following AGENTS.md "How cards run". New work discovered along the way gets its own issue.
- **Lane.** A build lane is one Claude Code session, usually in the cloud, started with the lane brief of §7 and an ordered list of cards. It works them one at a time, one branch and one PR per card. How many lanes run at once is set in AGENTS.md "How cards run".
- **Branch.** `m<NN>-<letter>-<slug>` from `main`, where `<slug>` is the card's **Title** field in lowercase kebab case: drop the words and, a, an, the, to, of and in, then keep the first five words (a hyphenated word counts as one). Example: card `M04b` "Gate pipeline: admission to verdict" → `m04-b-gate-pipeline-admission-verdict`. (AGENTS.md's `m<milestone>-<task>-<slug>` with the milestone zero-padded.)
- **PR.** One PR per task, title `M04b (SPA-xxx): <card title>`, description per AGENTS.md "How to work a task" step 6 and the report template in §7, and a first comment with the owner brief (AGENTS.md step 7).
- **Size.** Each card has a planning size, S, M or L. AGENTS.md step 8 defines them and holds the size limit; it is the only place either is written. Every card ships as **one PR**, never as stacked parts (owner, 2026-10-25).
- **Splitting a card.** A card whose plan won't fit in the size limit (AGENTS.md step 8) goes to the coordinating session with a split proposal (AGENTS.md "Escalations"). Once it decides, the lane replaces it with new cards `<ID>1`, `<ID>2`, … in one docs PR that passes the Codex gates like any other:
  - each new card owns part of the old card's files and contracts and can merge to `main` on its own;
  - the PR updates the dependency graph (§2.2), the parallelisation map (§2.3), Appendix A and Appendix B;
  - the new cards get Linear issues, with blocked-by relations (if Linear refuses, the PR says so).

  The branch slug follows the new card's title. Work already done stays on its branch; a new card that reuses it lists that code in its own plan.

### 1.2 What a card contains

| Field | Meaning |
|---|---|
| **ID / Title** | Task id and name; the branch and PR title derive from them. |
| **Goal** | What exists when the task is done, in 2–3 sentences. |
| **Read** | The exact doc sections the agent must read (on top of AGENTS.md's "Read first" list). design/15 is cited by section and table name; it is authoritative for every table, column and repository trait. |
| **Owns** | The only crates, modules and files the task may change. Anything else is out of scope; if it must change, follow "When the docs are wrong" in AGENTS.md (escalate on the PR). `Cargo.lock` and the generated `.sqlx/` query files may change as a consequence of owned changes. |
| **Interfaces it implements / must not change** | The M1-frozen public interfaces this task fills in, and the ones it must leave untouched. |
| **Contracts** | Every CONTRACTS.md ID the task must satisfy, each with the test that proves it (test names follow `<prefix>_<nnn>_<what>` or the design doc's vector id, and carry `// contract: <ID>`). |
| **Acceptance** | Commands and observable results a reviewer can re-run. Every card implicitly also requires `cargo xtask check` and `cargo nextest run --workspace` green. |
| **Depends on** | Tasks that must be merged first. "M0 sign-off" means the owner has signed the spike report (§3.6). |
| **Size** | S / M / L as above. |
| **Review tier** | A or B. Optional: when absent, the tier follows AGENTS.md "Review model" (which also forces Tier A by path). |
| **Can run in parallel with** | Tasks that touch disjoint files and have no dependency in either direction (see §2.3). |
| **Notes / [live] dependencies** | Spike items (`L-xx` ids from §3) whose outcome the task relies on, owner decisions, and traps. |

### 1.3 Dependencies and ordering

- **M00** (VM spike) and **M01a** start on day one. M0 is a human-run runbook on a real VM, not a cloud session.
- **M1** (contracts-first scaffold) must be fully merged before any feature task starts: every crate compiles with its public traits, types, error enums, docs, protos, migrations and fakes. After M1, public interfaces are frozen; changing one is an interface change (engineering-standards §4) and needs the owning design doc and architecture.md updated in the same PR plus owner review.
- **M0 sign-off gate.** M3 (inspection), M4 (gate + middleware shell), M8 (runtime adapter, reconciler, API, daemon — except the pure store cards M08f1a, M08f1b, M08f2 and M08j) and M9 (interceptor) start only after the owner signs the spike report. M06d, M10, M12, M15 and M17b also consume spike results (fixtures, digests, fallbacks) and list the exact `L-xx` items they need; their pure parts may start earlier only where the card says so.
- A task is **eligible** once every task in its **Depends on** list is merged to `main`; the graph in §2.2 is the same information. The coordinating session then gives it to a lane. Code starts only after Codex is clean at gate 2.

### 1.4 Reviews

Codex reviews every PR at three gates. The codex-gate merges, and the owner decides only what the gates cannot (AGENTS.md "How cards run", "Escalations" and "Review model"; adopted 2026-10-29).

- **Every PR:**
  - Codex is clean on the plan, the implementation plan and the code, all reviewed while the PR is a draft;
  - required CI checks are green (`rust (x86_64)`, `rust (arm64)`, `cargo deny`, `check`);
  - the owner brief with pasted Facts is the PR's first comment (AGENTS.md step 7);
  - no `OWNER DECISION NEEDED` is waiting for the owner.

  The codex-gate then merges it.
- **Tier A** also needs the owner's own `Approved at <head SHA>`, after the coordinating session's walkthrough of the brief's walkthrough files. The Tier A list (by card and by path) is canonical in AGENTS.md "Review model"; **Tier B** is everything else. The tier comes from the card as it is on `main`.
- **Contract, `[decision]` and frozen-interface changes** are decided before they are made, whatever the tier: by the owner if they change product behaviour or weaken a protection, otherwise by the coordinating session (AGENTS.md "Escalations").
- **Self-check before gate 3** (the author runs it):
  - the diff touches only **Owns**;
  - each listed contract has a named test that fails without the change;
  - acceptance commands re-run green;
  - no `unwrap`/`expect`/`panic`/`unsafe`/string SQL outside tests;
  - no secrets or argument values in logs;
  - files ≤ 500 counted lines;
  - the PR lists doc changes and `[live]` assumptions.
- **Later:** a human Rust reviewer for Tier A before v0 ships (owner to arrange).

### 1.5 What "done" means for a task

1. Every contract in the card has a test named after it (`// contract: ID`), green in CI.
2. The card's acceptance commands pass on CI (x86_64 and arm64), and coverage meets engineering-standards §7 (≥ 80 % lines for `fort-warden-policy`, `-inspect`, `-gate`, `-approvals`, `fort-ledger`, `fort-authz`; ≥ 60 % elsewhere), measured with `cargo llvm-cov nextest -p <crate> --fail-under-lines <n>`.
3. `cargo xtask check` passes (fmt, clippy `-D warnings`, check-size, check-deps, check-migrations, check-schema, check-sql-portable, store public-API denylist, deny, missing docs).
4. No `unimplemented!()`, `todo!()` or panicking stub remains in owned code; anything deliberately out of scope returns a typed error (`…Error::NotImplemented { what }`) and is listed in the PR under "Left open".
5. Docs changed by the task (the smallest fix matching reality) are in the same PR under "Doc changes"; anything that changes product behaviour, a contract or another crate's interface was decided before it was made, by the owner or the coordinating session (AGENTS.md "Escalations").
6. Any e2e test the card adds is merged and has run once on the e2e runners (§8.1) — cloud sessions cannot run them; the PR links the CI run.

---

## 2. Milestones

### 2.1 Overview

| Milestone | Scope | Design doc | Crates / paths | Tasks | Gate |
|---|---|---|---|---|---|
| **M0** | OpenShell v0.1.5 spike on a real Ubuntu 24.04 VM; design freeze | extension-points §12, every `[live]` | `spike/` (throwaway), `docs/spike/` | M00 | owner sign-off |
| **M1** | Contracts-first scaffold | architecture §B–E, all designs §2, design/15 | every crate, `proto/`, `third_party/`, `xtask/`, CI | M01a–M01l, M01o (M01m and M01n: post-v0, §6.1) | — |
| **M2** | Policy language, compiler, Cedar tool engine | 01 | `fort-warden-policy`, `fort-warden-cedar` | M02a–M02f | M1 |
| **M3** | MCP inspection, canonical call, grant hash, attestation codec | 02 §5, §7 | `fort-warden-inspect`, `fort-core::attest` | M03a–M03d | M1 + M0 sign-off |
| **M4** | Gate and supervisor-middleware shell | 02 §2–4, §6, §8 | `fort-warden-gate`, `fort-openshell::middleware` | M04a–M04e | M1 + M0 sign-off |
| **M5** | Approvals, grants, step-up orchestration, stop switch | 03 | `fort-warden-approvals`, store approval repos, `ApprovalService` | M05a–M05e | M1 |
| **M6** | Evidence ledger, OTLP/OCSF ingest, export, offline verify | 04 | `fort-ledger`, `fort-openshell::otlp`, ledger repo, `LedgerService` | M06a–M06g | M1 |
| **M7** | Identity: OIDC, local tokens, step-up providers, RBAC | 05 | `fort-authn`, `fort-authz`, `fort-warden-cedar::authz`, `IdentityService` | M07a–M07f | M1 |
| **M8** | Runtime adapter, IR→SandboxPolicy, reconciler, API, daemon, store maintenance | 06, 15 | `fort-openshell::{client,compile}`, `fort-reconciler`, `fort-api`, `bins/fortd`, store repos | M08a–M08j (including M08s1, M08s2, M08s3a/b and M08s4a/b, M08h3, M08h4, M08h5) | M1 + M0 sign-off (M08f1a, M08f1b, M08f2, M08j: M1 only) |
| **M9** | Gateway interceptor | 07 | `fort-warden-gate::control_plane`, `fort-openshell::interceptor` | M09a–M09b | M1 + M0 sign-off |
| **M10** | Model providers | 08 | `fort-openshell::profiles`, `ProviderService` | M10a–M10d | M1 (+ L-items) |
| **M11** | Operator MCP server | 09 | `fort-operator-mcp` | M11a–M11b | M1 |
| **M12** | Tool-server host and relay | 10 | `fort-toolhost` | M12a–M12d | M1 (+ L-items) |
| **M13** | CLI | 06 §2.11, R44 | `fort-cli`, `bins/fort` | M13a–M13c | M1 |
| **M14** | Slack notifier | 03 §3.7 | `fort-notify-slack` | M14a–M14b | M1 |
| **M15** | Install and operations (`fort up`, doctor, backup; upgrade, rollback and uninstall are post-v0, §6.1) | 11 | `fort-cli::ops`, `fort-openshell::render` | M15a–M15e1 (M15e2: post-v0) | M1 (+ L-items) |
| **M16** | Trust you can check: agent cards and `doctor --probe` | SPEC §3.13, TRU, design/16 | `fort-warden-policy::card`, `fort-api::probe`, `fort-cli`, probe image | M16a–M16b | M1 |
| **M17** | SRE reference agent, ops tool server, policy (M17a–M17c); post-v0 (§6.1): demo script (M17d), payments example (M17e) | 14 | `examples/sre`, `examples/payments` | M17a–M17c (M17d, M17e: post-v0) | M1 |
| **M18** | E2E harness and threat-model suite | 12, all designs §7 e2e | `xtask/src/e2e`, `tests/e2e/` | M18a–M18d | integration |
| **M19** | SRE flagship e2e and weekly OpenShell conformance (post-v0, §6.1) | 14 §3.4, 07 §10.9 | CI workflows | M19a–M19b | post-v0 |
| **M20** | Release pipeline and user documentation | 11 §2.2, architecture §H, SPEC §4.4 | `xtask/src/release`, release workflow, `docs/guide/` | M20a2 · M20a–M20b | v0 |
| **M21** | Agent-to-agent (post-v0 track, no cards yet) | 13 | relay, gate, policy | — | after v0 and the Japan pack |
| **M22** | Operator console (parallel track, §6a) | 17 | `fort-console`, `console/`, `bins/fortd::wiring::console` | M22a–M22l (M22j, M22l: post-v0, §6.1) | per card (§6a) |
| **M23** | Two-person approvals (moved into v0, owner 2026-11-04) | 03 §3.15, 01 | `fort-warden-policy`, `fort-warden-cedar`, `fort-core` (two fields), `fort-store`, `fort-ledger`, `fort-warden-approvals`, `fort-warden-gate`, `fort-config`, the approval displays | M23a–M23d | v0 |
| **M24** | Project bootstrap and the apply removal guard (follow-up from #192; owner decision `bootstrap 1a 2a`, 2026-11-07) | 06 §2.4, §3.13, 05, 04 | `ProjectService`, `fort-store` projects, `fort-core` (one ledger kind), `fort-api` apply, `fort-cli`, `console/src/pages/policy` | M24a–M24b | v0 |

| **M25** | Optional local accounts and AWS/GCP no-SSO onboarding (separate owner-requested track, §6b; feature SPA-526) | 18 | identity/store/authn/API/console/CLI, customer Terraform | M25a–M25e (SPA-530–SPA-534) | SPA-529 merged and owner decision recorded; then per card |
| **M26** | OpenShell upgrade v0.1.5 → v0.1.9 (post-v0, §6c; owner 2026-11-23: the first card after v0, before any pilot) | openshell-extension-points, 06, 07, 04 | `third_party/openshell`, `fort-openshell`, `fort-warden-gate::control_plane`, `fort-config` manifest | M26a (SPA-665) | the v0.0.0 tag |

M25 is a separate owner-requested track; it adds no unrelated v0 prerequisite. Its one tie to v0 is M08h5 (O1 for local accounts, owner question 5: yes): if the local-accounts cards ship in v0, M08h5 ships with them (§9).

Task count: the v0 tasks are M00, the cards of M01 to M20 and the four M23 cards (M23a–M23d, moved into v0 on 2026-11-04), the two M24 cards (M24a–M24b, project bootstrap, the follow-up from M17d on #192, owner 2026-11-07: `Decision: bootstrap 1a 2a`), less the cards §6.1 moves past v0 (owner, 2026-11-07). The parallel console track M22 (M22a–M22l) is not waited for, and M22j and M22l are post-v0. M08i was split into M08i1–M08i3 on 2026-11-07 (coordinator, #198), adding 2 v0 cards. The M08e2/M08e2b split (SPA-509, #316) adds 1 v0 card and reuses SPA-396/SPA-452; the M08e2/M08e2c split (SPA-576, coordinator, 2026-11-15) adds one more; the M08e2b split into M08s1, M08s2, M08s3a, M08s3b, M08s4a and M08s4b (coordinator, #323 and #383, 2026-11-16) adds five more. O1's step-up for widening applies (SPA-365) adds 3 v0 cards: M08h3 and M08h4, and M08h5, which sits in the local-accounts track and ships with it if that track ships in v0 (§9). Threat-model-driven tests live where they are cheapest: unit and property tests in the feature cards that own the code (e.g. `sec_003_no_fail_open_in_compiled_policy` in M08c, `sec_010_key_purpose_registry` in M15c), and the end-to-end attack suite in M18d.

### 2.2 Dependency graph

Edges point from a prerequisite to the task that needs it. `M1` stands for "all M01 tasks merged"; `M0✓` for the owner's sign-off of the spike report.

```mermaid
flowchart LR
  M00[M00 spike] --> M0S{{M0✓ sign-off}}
  M01a --> M01b & M01c & M01f
  M01b --> M01o
  M01o --> M01n
  M01n & M01c --> M01m
  M01c --> M01d
  M01c & M01d --> M01e & M01j
  M01e --> M01g
  M01a & M01d --> M01i
  M01d --> M01h
  M01c & M01d & M01e & M01h --> M01k
  M01h & M01e & M01d & M01i & M01j & M01k --> M01l
  M01b & M01f & M01g & M01i & M01j & M01k & M01l & M01o --> M1{{M1 done}}

  M1 --> M02a --> M02b --> M02c
  M1 --> M02d --> M02e & M02f
  M1 & M0S --> M03a --> M03b & M03c
  M1 & M0S --> M03d
  M02d & M03b --> M04a --> M04b
  M03c --> M04b
  M04b & M05a & M05b & M03d & M03c --> M04c --> M04e
  M1 & M0S --> M04d
  M1 --> M05a --> M05b & M05d
  M1 --> M05c
  M05b & M07c & M08g --> M05e
  M1 --> M06a --> M06b --> M06d & M06e
  M06a --> M06f
  M06b & M06f & M08g --> M06g
  M1 --> M06c
  M00 -.fixtures.-> M06d
  M1 --> M07a1 --> M07a2 --> M07c & M07f
  M1 --> M07b & M07d
  M07b & M07d & M08g --> M07e1 --> M07e2 --> M07e3
  M1 & M0S --> M08a --> M08b
  M02d & M0S --> M08c
  M02d & M0S --> M08d --> M08e1a
  M08e1a --> M08e1b
  M08e1a & M08e1b & M08b & M08c & M08f2 & M05d & M06b & M08i2 & M08i3 --> M08s1 --> M08s2 --> M08s3a --> M08s3b --> M08s4a --> M08s4b --> M08e2
  M08e1a & M08e1b & M08b & M08c & M08f2 & M05d & M06b & M08i2 & M08i3 & M08s4b & M08e2 --> M08e2c
  M08a --> M08e1a
  M1 --> M08f1a --> M08f1b --> M08f2
  M1 & M0S --> M08g --> M08h
  M02c & M08f1b & M08f2 & M12b1 --> M08h
  M08h & M05d --> M08h2
  M08h & M02e & M05e & M07c & M08i2 --> M08h3 --> M08h4
  M13b --> M08h4
  M08h4 --> M20a
  M08h4 & M25c --> M08h5 --> M25d
  M1 --> M08j
  M08j & M06e --> M08i1
  M08i1 & M08g & M08e1a & M08e1b & M08h & M08h2 & M08j & M04b & M05d & M06b & M07a1 & M07b & M15b1 --> M08i2 --> M08i3
  M1 & M0S --> M09a --> M09b
  M1 --> M10a --> M10b & M10c1
  M02c & M08c & M12b1 --> M10b
  M08b & M09b & M08h2 --> M10c1 --> M10c2 --> M10c3
  M08g & M08h & M12b1 --> M10c2
  M1 --> M10d
  M1 & M07f --> M11a --> M11b
  M05b --> M11b & M13c
  M1 --> M12a1 & M12b1 & M12b2a
  M12a1 & M08f1b & M08g --> M12a2
  M12b2a --> M12b2b
  M12b1 & M12b2b --> M12b3a --> M12b3b
  M12b3b & M12a1 --> M12b3c
  M1 & M03d & M12b3a --> M12c
  M12a1 & M12b3c & M08g & M08f1b --> M12d
  M1 & M07f --> M13a --> M13b & M13c
  M02c & M02e --> M13b
  M06f --> M13c
  M05b & M07c --> M14a
  M05b --> M14b
  M1 --> M15a & M15c
  M15a & M15c --> M15b1 --> M15b2 --> M15d & M15e1
  M15e1 --> M15e2
  M07b --> M15b2
  M02d & M04a & M08h & M11b & M13b --> M16a
  M15d & M12c & M08i2 & M08f2 & M04c & M05b & M05c & M12b1 & M12b3c & M08s4b & M08e2 & M08e2c --> M16b
  M01a --> M17a & M17b
  M02c & M08c & M10b --> M17c
  M13b & M13c & M17a & M17b & M17c --> M17d
  M15b2 & M08i2 --> M18a --> M18b & M18c & M18d
  M04c & M09b & M10c3 & M12d --> M18b
  M16b & M18b --> M18d
  M15d & M15e1 & M06e & M08e1b & M08i3 & M08s4b & M08e2 & M08e2c --> M18c
  M17d & M18a --> M19a
  M18a --> M19b
  M18a --> M20a2
  M18b & M18c & M18d & M04e & M20a2 --> M20a
  M15e1 & M16a & M16b --> M20b
  M07a1 & M08g & M08f1a --> M22a --> M22b
  M08i2 --> M22b
  M22c --> M22d & M22e & M22f & M22g & M22h & M22i
  M22b & M22d & M22e & M22f & M22g & M22h & M22i & M18a --> M22j
  M05e & M06g & M07e3 & M08h & M08h2 & M10c3 & M12a2 & M12d & M16a & M16b --> M22j
  M22e & M23d --> M22k
  M22d & M22e & M22f & M22k --> M22l
  M17a & M17c & M23c --> M17e
  M02b & M02d & M02e & M02f --> M23a
  M05c & M06a & M06f --> M23b
  M23a & M23b & M05b & M04c --> M23c
  M23c & M05e & M11b & M13c & M14a & M14b & M16a --> M23d
  M08h & M12a2 & M13b --> M24a
  M08h & M13b & M22f --> M24b
  SPA529[SPA-529 planning merge + owner decision] --> M25a
  M07c & M07e3 & M22a & M23c --> M25a
  M25a --> M25b --> M25c --> M25d --> M25e
  M15f --> M25e
  M15f --> M15g
```

The post-v0 cards of §6.1 (M01m, M01n, M15e2, M17d, M17e, M19a, M19b, M22j, M22l) stay in the graph so their own order is kept, but no v0 card depends on them (owner, 2026-11-07).

### 2.3 Parallelisation map

**File-ownership rule for shared crates.** Several crates are touched by multiple milestones. After M1 each of their modules has exactly one owning task at a time; two tasks that own different modules of the same crate can run in parallel. `lib.rs` of these crates (module declarations and re-exports) is written once in M1 and is not edited by feature tasks; a feature task that needs a new module asks for it in its PR (interface change).

| Shared crate | Module → owning task |
|---|---|
| `fort-core` | frozen after M01c/M01d (incl. `policy_ir`, R69); function bodies of `attest` → M03d and of `write_intent` (the `WriteIntents` registry) → M09a; `policy_ir` `AskOptions.required_approvals` and `IR_VERSION` → M23a, the ledger kind `approval_decision_recorded` (payload, `EntryKind`, `check` rule) → M23b (R115); M08e2b owns the accepted Runtime global-policy method, M08e2 the three runtime ledger kinds; nothing else is edited by feature tasks · `stepup.rs` `ApplyBinding` and the `bundle_preapproved` kind with the optional `bundle_applied.authorised_by` (additive) → M08h3 |
| `fort-store` | `src/sqlite/{projects,bundles,labels}.rs` and the read side of `agents.rs` → M08f1a · `applies.rs` (or `applies/*.rs`), `commit_apply` in `bundles.rs` and the bundle-label writer in `labels.rs` → M08f1b · the lifecycle methods of `agents.rs`, `{sandboxes,runtime_ops,probe}.rs`, `src/conformance/{agents,probe}.rs` → M08f2 · `src/sqlite/{shells.rs,mod.rs}`: each store card removes only its own stand-ins and adds only its own `mod` lines (rebase in merge order) · `meta.rs`, `maintenance.rs` → M08j (no `settings`/`plugins`/`integration_outbox` modules in v0, R66) · `{approvals,grants,stepup,stops,outbox}.rs` → M05c · `ledger.rs` → M06c · `{principals,principal_groups,tokens,roles,bindings,slack_links}.rs` → M07e1 · `providers.rs` → M10c1 · `tool_secrets.rs` → M12a1 · `tool_servers.rs` → M12d · `api_requests.rs` and migration `0004_api_requests.sql` → M08h2 · `src/sqlite/{pool,migrate,backup,disk}.rs` and `free_bytes` in `sqlite/ledger.rs` → M08i1 · `RuntimeOpRepo::unsettled_writes`/runtime-op SQL/conformance → M08e2b, then `SandboxMapRepo::link_expecting`/sandbox SQL/conformance → M08e2 (shared trait file in merge order) · `migrations/*` → M01f only (later schema changes take the next number at rebase and need owner review) · `src/sqlite/apply_step_ups.rs`, the `ApplyStepUpRepo` trait and migration `0009_apply_step_ups.sql` → M08h3 · `StageApply.step_up_use` and its conditional update in `stage_apply` → M08h4 |
| `fort-openshell` | `client/*` → M08b; the global-policy method/fake support → M08e2b · `compile/*` (except `compile/providers.rs`) → M08c · `compile/providers.rs`, `profiles/*` → M10a/M10b · `middleware/*` → M04d · `interceptor/*` (except `interceptor/profiles.rs`) → M09b · `interceptor/profiles.rs` → M10c1 · `otlp/*` → M06d · `render/*` → M15a |
| `fort-testkit` | one file per fake: `clock.rs`, `repos/*`, `runtime.rs`, `ledger.rs` → M01g · `openshell_server.rs` → M08a · `supervisor.rs` (MockSupervisor) → M04d · `gateway.rs` (MockGateway) → M09b · `idp.rs` → M07a1 (its `idp/device.rs` → M07a2, `idp/code.rs` → M22a) · `otlp.rs` → M06d · `docker.rs` → M12b2a · `model_server.rs` → M10d · `slack.rs` → M14a · `api.rs` + `mcp_client.rs` → M11a · runtime/unsettled-op fake support → M08e2b, then sandbox-link/status/adoption support → M08e2 (shared files in merge order) · the `FakeStore` `stage_apply` consume of a step-up use → M08h4 |
| `fort-api` | `authz/*`, `error.rs`, `pagination.rs`, `watch/*`, `services/http.rs`, `server.rs` → M08g · `services/{policy,apply,project,agent,system}.rs` → M08h · `services/agent_control.rs` → M08h2 · `services/approval.rs` → M05e · `services/{ledger,ledger_export}.rs` → M06g · `services/{identity,identity_roles}.rs` → M07e3 · `services/provider_catalog.rs` → M10c1 · `services/provider.rs` and `provider_{register,job,checks,collect,lint}.rs` → M10c2 · `services/provider_{rotate,delete,upkeep}.rs` → M10c3 · `services/tool.rs` → M12d · `services/tool_secrets.rs` → M12a2 · `services/policy_explain.rs` → M16a · `CreateProject` in `services/project.rs` → M24a · the removal check in `services/apply.rs` → M24b · `services/system_probe.rs`, `probe/*` → M16b · `convert/<x>.rs` → the task owning service `<x>` · `services/apply_stepup.rs` → M08h3 · step 6b, the approver check and the proof consume in `services/{apply,apply_commit,apply_proof}.rs` → M08h4 |
| `fort-cli` | `lib.rs`, `args.rs`, `output.rs`, `client.rs`, `trust.rs`, `cmd/{login,status}.rs` → M13a · `cmd/{bundle,project,agent,tool}.rs` → M13b · `cmd/{approval,ledger,provider,identity,role,system}.rs` → M13c · `cmd/mcp.rs` → M11b · `ops/*`, `cmd/ops.rs` → M15b1/M15b2/M15d/M15e1/M15e2 (by file) · `cmd/explain.rs` → M16a · `ops/probe.rs` → M16b · `cmd/bundle.rs` step-up flow and `--pre-approve`, `cmd/bundle/step_up.rs` → M08h4 |
| `fort-console` | `{login,session,guard,grpcweb,config}.rs` → M22a · `{assets,headers,serve}.rs` → M22b |
| `fort-reconciler` | executor → M08e1a/M08e1b; restrictive actor/control/evidence/discovery and target hooks → M08e2b; watcher/adoption/drift/status modules and consuming hooks, and the amendments to the control/enforcer/store files that the six answers on #323 assign → M08e2; probe modules and the `register_probe` hook → M08e2c; shared `deps/lib/worker/queue/exec` edits strictly in that merge order, preserving M08i3 heartbeat hooks |
| `bins/fortd` | `wiring/store.rs` → M08i1 · `main.rs`, `startup.rs`, `shutdown.rs`, `tasks.rs`, `notify.rs`, `keys.rs`, `wiring/{api,reconciler,ledger,approvals,console}.rs` → M08i2 · `watchdog.rs` → M08i3 · restriction-control/probe-repo construction and bootstrap integration → M08e2b, then the status handover → M08e2 and start-up probe-cleanup wiring → M08e2c; `AdoptGate` and tool adoption remain as merged (coordinator decision, #191 §6) · `wiring/<component>.rs` → the task that implements that component (`gate` M04d, `interceptor` M09b, `otlp` M06d, `relay` M12c, `toolhost` M12b1 (forbidden cache) and M12b3c (tool host), `slack` M14a, `providers` M10c1/M10c2/M10c3 (by part), `maintenance` M08j, `probe` M16b, `console` M22b) · step-up repo, service wiring and sweeper in `wiring/{api,approvals}.rs` → M08h3 · the start-up test apply helper → M08h4 |

**M25 ownership follows merged foundations, in card order (§6b).** No two M25
cards run concurrently; do not overlap another lane editing these modules.

| Shared surface | M25 owning card and bounded part |
|---|---|
| fort-core / proto / config / design rules | M25a vocabulary and approved rules; M25b password limits; M25c local proof integration; M25d installer configuration |
| fort-store / fort-testkit | M25a local repositories, additive migration, fake/conformance and epoch-guarded decisions |
| fort-authn / fort-authz | M25a compile-only shared-kind matches; M25b verifier/setup/caller/session identity support; M25c local challenge provider; M08h5 the apply variant of the local challenge provider, after M25c |
| fort-api / fort-warden-approvals | M25a compile-only matches; M25b verified console entry; M25c bound decision/quorum integration; M25d root provisioning handlers |
| fort-console / fortd | M25a compile-only matches; M25b local sessions/routes/wiring; M25c dedicated confirmation; M25d installer integration; M08h5 the apply confirmation page and wiring, after M25c |
| fort-cli / console UI / user guides | M25d protected provision/recovery, operational service-account setup, browser pages/e2e; M25e cloud handoff finalisation only as necessary |
| deploy/terraform/customer | M15g `oci/**` and one shared test row after M15f · M25e local mode, publication adapter, scoped IAM, templates/tests/docs after M15f |

**Waves.** Tasks in the same wave touch disjoint files, so they *may* run at the same time; what actually runs is limited by the lane cap in AGENTS.md "How cards run". A task may also start later than its wave; it can never start earlier than its dependencies.

| Wave | Runs in parallel | Notes |
|---|---|---|
| 0 | **M00** (VM, human) · **M01a** | M00 runs for about two weeks beside everything up to the M0 gate |
| 1 | M01b · M01c · M01f · M17a · M17b | all after M01a; M17a/M17b are Python and touch only `examples/sre/` |
| 1b | M01d · M01o | M01d after M01c (uses its ids and `policy_ir`, R69); M01o after M01b |
| 2 | M01e · M01h · M01i · M01j | after M01c + M01d (M01i also M01a; M01h names `fort_core::Permission`, R92, R95) |
| 3 | M01g · M01k | after M01e (+ M01h for M01k) |
| 3b | M01l | after M01h, M01e, M01d, M01i, M01j and M01k (it composes both bins from every skeleton) |
| 4 — feature start (M1 done) | M02a · M02d · M05a · M05c · M06a · M06c · M07a1 · M07b · M07d · M08f1a · M08j · M10a · M10d · M12a1 · M12b1 · M12b2a · M15a · M15c | 18 cards; no two share a module |
| 5 | M02b · M02e · M02f · M05b · M05d · M06b · M06f · M07a2 · M07c · M07f · M08f1b · M12b2b · M15b1 · *(after M0✓)* M03a · M03d · M04d · M08a · M08c · M08d · M08g · M09a | M0-gated tasks join as soon as the owner signs |
| 6 | M02c · M03b · M03c · M06d · M06e · M08b · M08e1a · M08f2 · M09b · M11a · M12a2 · M12b3a · M13a · M14a · M14b · M15b2 | |
| 7 | M04a · M05e · M06g · M07e1 · M08e1b · M08h · M10b · M11b · M12b3b · M12c · M13b · M13c · M15d · M15e1 | |
| 8 | M04b · M07e2 · M08h2 · M10c1 · M12b3c · M17c | M07e2 after M07e1 |
| 9 | M04c · M07e3 · M08i1 · M08i2 · M10c2 · M12d | M08i2 is the single daemon-composition task, after M08i1; M08i1 can start now, since M08j and M06e have merged; M07e3 after M07e2 |
| 10 | M04e · M08i3 · M10c3 · M16a · M18a | |
| 10b | M08h3 · M08h4 | O1 (SPA-365): M08h3 after M08h, M02e, M05e, M07c and M08i2 (all merged); M08h4 after M08h3 and M13b. Both are Tier A. M08h4 edits `services/apply.rs`, `apply_commit.rs`, `apply_proof.rs`, `cmd/bundle*` and the e2e apply helper: run it alone on those files; it updates the e2e apply helpers already on `main`, and M20a waits for it |
| R1 | M08s1 → M08s2 → M08s3a → M08s3b → M08s4a → M08s4b | after every declared runtime/store/stop/daemon prerequisite, including M08i3; independent restrictive foundation, one part at a time (#323 split); each part can be cut while the one before it is in review |
| R2 | M08e2 | after M08s4b merges; watchers/adoption/drift/status and required retention |
| R2c | M08e2c | after M08e2 merges; probe deployment/removal/cleanup and probe delete retention |
| R3 | M16b | after both reconciler deliveries and its other prerequisites; M18c also waits for both |
| 11 | M18b · M18c · M18d · M20a2 | e2e cards are written in cloud sessions and run on the e2e runners; M20a2 needs only M18a; M18d starts after M18b (shared driver agent) |
| 12 | M20a · M20b | release and user docs |
| C1 | M22c · M22a | console track (§6a), demo order first; M22c needs only the frozen protos, M22a needs M07a1, M08g, M08f1a (all merged) |
| C2 | M22d · M22e · M22f, then M22b · M22g · M22h · M22i | page cards after M22c only (fake transport), owning disjoint `console/src/pages/<screen>/` folders; M22b after M22a + M08i2 |
| C3 | M22j · M22k | M22j after every other M22 card and M18a; M22k after M22e and M23d |
| Q1 | M23a · M23b | two-person approvals (owner, 2026-11-04); every dependency is merged, so both can start at once, in parallel |
| Q2 | M23c | after M23a and M23b |
| Q3 | M23d | after M23c and M16a |
| Post-v0 | M01m · M01n · M15e2 · M17d · M17e · M19a · M19b · M22j · M22l | §6.1: start once v0 runs completely, in the order their dependencies give (M15e2 after M15e1 has merged; M17e after M23c; M22l after M22d, M22e, M22f and M22k; M22j after every other M22 card and M18a) |
| L1–L5 | M25a → M25b → M25c → M25d → M25e | separate owner-requested local-account track (§6b); SPA-529 merged and owner decision recorded; follow card dependencies; no unrelated v0 prerequisite; M25d also waits for M08h5 (row L3b) |
| L3b | M08h5 | O1 for local accounts (SPA-365 Q5, v0): after M08h4 and M25c; M25d waits for it (its no-SSO acceptance makes a widening first apply); edits M25c's local provider file, so rebase in merge order; ships with M25 if M25 ships in v0 (§9); Tier A |
| B1 | M24a · M24b | project bootstrap (follow-up from #192), after the owner's Decision there; M24a after M08h, M12a2 and M13b; M24b after M22f; both edit `docs/CONTRACTS.md` and RESOLUTIONS, so rebase in merge order |

**Critical path.** M01a → M01c → M01d → M01e → M01g → (M1) → M03a → M03b → M04a → M04b → M08i2 → M18a → M18b → M20a, with M0 sign-off gating M03a. M04c (grants and batches) runs beside M08i2 and must merge before M18b. No SRE or payments card is on it: M17d, M17e and M19a are post-v0 (§6.1). Keep the critical-path cards staffed first. Runtime completion also requires the merged daemon/watchdog → M08e2b → M08e2 chain before M16b and M18c; the earlier daemon merge does not waive that release work.

**Pairs that must not run together** (same files despite no dependency edge): M15b1, M15b2, M15d, M15e1 and M15e2 all own different files under `fort-cli/src/ops/` and may run together, but each edits `cmd/ops.rs` only in the subcommand block it owns — rebase in merge order. M08h and M12d both register services in `fort-api` but the router in `lib.rs` already registers every service from M01l, so they do not conflict.

---

## 3. M0 — spike on a real Ubuntu 24.04 VM (design-freeze gate)

**M00 is a runbook, not a cloud-session task.** It needs a real VM with Docker 28+ and OpenShell v0.1.5, a Slack test workspace and IdP test tenants. A human (or a Claude Code session running *on* the VM with the owner watching) executes it. Throwaway code for the spike — a minimal middleware, interceptor, OTLP sink, relay echo and MCP echo server — lives in `spike/`, a separate Cargo workspace excluded from the root workspace and from CI; nothing in `spike/` is ever moved into `crates/`. It is deleted after v0 ships.

- **ID:** M00 · **Branch:** `m00-a-openshell-spike` · **Owner:** project owner (signs off) · **Executor:** a human with root on the VM.
- **Outputs:** (1) `docs/spike/M0-report.md` — one row per `L-xx` item below: result (`confirmed` / `differs` / `blocked`), evidence path, doc/contract change made; (2) an updated [`openshell-extension-points.md`](openshell-extension-points.md) (every `[live]` resolved or re-stated, a new §13 "Confirmed in M0" with evidence paths, R32's corrections applied); (3) `[live]` markers removed or replaced in every design doc the results touch, in the same PR, with contract changes split into separate PRs for owner sign-off; (4) captured fixtures in `spike/fixtures/` (OTLP payloads, OCSF bodies, interceptor ProtoJSON, 403 bodies, extension-JWT samples, `GetGatewayInfo` output) that feature tasks copy into their own test directories; (5) the release-manifest values (tarball SHA-256s and image digests per arch) for design/11 §2.2.
- **Exit criterion:** every `L-xx` row is `confirmed` or `differs` with the fallback applied in the docs; no row is `blocked` unless the owner accepts it in writing in the report (with the card ids it blocks). The owner signs the report (§3.6) before M3, M4, M8 or M9 start.

### 3.1 Environment

M0 runs in two phases, which keeps cloud cost to a day or two:

1. **Phase 1, local (most of M0).** An Ubuntu 24.04 arm64 VM on the owner's Apple Silicon Mac via Lima: `spike/lima/fort-m0.yaml` (4 vCPU, 12 GiB, 100 GiB, Docker from Docker's apt repo, the repo mounted read-write). Every item runs here except those listed for phase 2. Do **not** run M0 against OpenShell installed directly on macOS (Homebrew gateway + Docker Desktop): there the gateway runs on macOS and the supervisors in Docker Desktop's hidden VM, so loopback, `docker0`, systemd and nftables differ from the target and the results would not transfer. L-A11 is the only item about that path.
2. **Phase 2, GCP (final confirmation).** One x86_64 VM created with Terraform from `deploy/terraform/gcp-vm/` (e2-standard-4, 120 GB pd-balanced, own VPC, SSH from the owner's IP only, no service account), destroyed after sign-off. It re-runs a short **x86_64 confirmation set**: baseline bring-up, L-A1 (x86_64 values), L-A2, L-A5, L-C1, L-C5, L-D1, L-D2, L-E1, L-H1, L-J1–L-J4 (incl. GCP's metadata server at `169.254.169.254` denied from sandboxes and tool containers), L-L8 (disk throughput on pd-balanced). It also runs any phase-1 item whose result could depend on architecture or the cloud network.

| Item | Value |
|---|---|
| VM | Ubuntu 24.04 LTS, kernel 6.8. Phase 1: arm64 Lima VM on the Mac. Phase 2: GCP x86_64 VM (Terraform). The **arm64** subset therefore runs in phase 1 at no cost. |
| Docker | Docker Engine 28+ (current stable) from Docker's apt repository, cgroup v2, overlay2, default `bridge`/`docker0` |
| OpenShell | gateway release tarball `openshell-gateway-<triple>.tar.gz` **v0.1.5** (commit `bdb956f`) and its `openshell-gateway-checksums-sha256.txt`; supervisor, sandbox-runtime and default images pulled by tag once, then pinned by the digest recorded in L-A1 |
| Toolchain | Rust 1.95.0, Python 3.12 + `uv`, Node 22 + Claude Code (latest), `grpcurl`, `tcpdump`, `nft`, `jq`, `openssl` (inspection only) |
| Accounts | Slack test workspace with a Socket Mode app; IdP test tenants: Keycloak 26 (Docker, local), Okta developer, Entra ID test tenant, Auth0, Google Workspace test; Anthropic API key; optional AWS/GCP/Azure test accounts for L-I items |
| Evidence | `spike/evidence/<L-id>/` — commands run (`cmd.txt`), outputs, `journalctl` excerpts, pcaps; secrets redacted before commit |

### 3.2 Spike tools (`spike/`, throwaway)

> **Kept at tag `m00-spike-tools`.** After M0 the tools below (the `spike/` workspace, scripts, request files, config, IdP realms, images, lib-checks) were left out of `main`: PR #74 merged only the report, `spike/evidence/` and `spike/fixtures/`. Check out tag `m00-spike-tools` to reproduce a run.

Build these first (≈ one day); they are deliberately minimal and log everything to JSONL under `/var/log/spike/`.

| Tool | What it does | Used by |
|---|---|---|
| `spike/opshell-protos` | copies `proto/` from OpenShell v0.1.5 and generates tonic stubs (client + server) | all Rust tools |
| `spike/middleware` | tonic `SupervisorMiddleware` on `https://127.0.0.1:7444` (rustls, private CA): `Describe` (protocol 1.0, contract capability, `HTTP_REQUEST/PRE_CREDENTIALS`, `max_payload_bytes` from flag), `ValidateConfig` (logs caller JWT claims + config, accept/deny by flag), `EvaluateHttpRequest` (logs context, config Struct as JSON, target, headers, body SHA-256 and length, JWT header+claims; decision from a rules file: `allow`, `deny <reason_code>`, `sleep <ms>`; on allow writes `x-fort-attest: spike.<n>` and `x-fort-sandbox: <sid>` with `OVERWRITE`) | L-C*, L-D*, L-E* |
| `spike/interceptor` | tonic gateway interceptor on two Unix sockets (`validate.sock`, `audit.sock`, group `fort-icp`): `Describe` (manifests from a TOML file), `Evaluate` (logs method, principal map, phase, ProtoJSON operation/response, JWT, `SO_PEERCRED`; validate answers from a rules file), `SnapshotProviderProfiles` (serves YAML profiles from a directory) | L-B*, L-F*, L-I* |
| `spike/otlp-sink` | OTLP logs `LogsService` on `127.0.0.1:7417` (cleartext h2): checks a bearer, writes every request as raw protobuf + JSON (`event_name`, attributes, body) | L-H* |
| `spike/relay-echo` | axum HTTP/1.1 on `<docker0>:7450`: logs peer address, method, path, query, every header, body SHA-256; answers MCP `initialize`/`tools/list`/`tools/call` with fixed JSON-RPC results (JSON-response mode); optional SSE mode that emits one event per second for N minutes | L-C5, L-C6, L-D* |
| `spike/mcp-echo` | the same in Python with the official MCP SDK server, stateless JSON-response mode (shape of design/14's ops server) | L-D8, L-E* |
| `spike/opclient` | hand-built tonic channel with the operator client certificate (no `openshell-sdk`): `GetGatewayInfo`, workspace/sandbox CRUD with `request_id`, `UpdateConfig`, `ListSandboxPolicies`, `GetSandboxPolicyStatus`, `WatchSandbox`, provider CRUD | L-B*, L-G* |
| `spike/config/` | `gateway.toml` variants rendered by hand from design/11 §3.8.1 (two interceptor registrations, middleware, OTLP, Docker driver with `host_gateway_ip`), plus `gateway.env` | all |
| `spike/images/` | `agent-claude` (Claude Code, non-root `USER 10001`, real binary path), `agent-py` (Python 3.12 + `anthropic` + `httpx` + MCP SDK client, entrypoint `/usr/local/bin/python3.12`), `probe` (busybox `nc`, `wget`) | L-E*, L-I*, L-J* |

**Baseline bring-up (do once, record in `spike/evidence/baseline/`).** Install Docker 28; create users `openshell` (groups `docker`, `fort-icp`) and a `spike` user standing in for `fort`; generate the OpenShell PKI by hand per design/11 §3.5 (ephemeral client CA whose key is deleted after signing the server cert and exactly one `OU=operator` cert); write the gateway JWT key pair; install the gateway tarball under `/opt/openshell/releases/0.1.5/`; write a system unit per design/11 §3.7.2; start spike tools, then the gateway; confirm `GetGatewayInfo` lists the middleware and both interceptors.

### 3.3 Items, by area

Each row: **ID** · **Question (source)** · **Procedure** · **Expected** · **If confirmed / if it differs → update**. "Remove `[live]`" means delete the marker at the cited place and record the evidence path in extension-points §13.

#### A. Install, gateway process, host

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-A1 | Artefact hashes and digests for v0.1.5 (design/11 §2.2, §9) **arm64** | `sha256sum` the gateway tarball for x86_64 and aarch64; `docker buildx imagetools inspect` the supervisor, sandbox-runtime and default images; record multi-arch index digests | values recorded | fill `release-manifest.toml` values in design/11 §2.2 (feeds M15a, M20a); differs = n/a |
| L-A2 | Gateway as non-root `openshell` in group `docker` under `ProtectSystem=full` (design/11 §3.7, §9) | run the system unit from design/11 §3.7.2; create/start/delete a sandbox | gateway healthy, sandboxes run | remove `[live]` at design/11 §3.7 · differs: loosen the listed directive, record which one and why in design/11 §3.7 |
| L-A3 | `[openshell.gateway.credential_storage] key_encryption_key_path` accepted (design/11 §9) | set it in `gateway.toml`; `openshell-gateway config preflight` | accepted; KEK file used | remove `[live]` · differs: omit the key, document the default path in design/11 §3.8.1 |
| L-A4 | Telemetry off (ext §12.10, OPS-002, ARC-006) | run 10 min with `OPENSHELL_TELEMETRY_ENABLED=false` and `nft` logging all egress; repeat 2 min without it | no connection to `events.telemetry.data.nvidia.com` with the flag; connections without it | remove `[live]` in ext §10 · differs: **stop** — owner decision (block the host in the firewall, report upstream); OPS-002 test changes |
| L-A5 | AppArmor: workload qualifies under Docker's default profile on 24.04 (design/11 §3.8.1, §9) | create the canary sandbox (deny-all policy) from the pinned default image | `Ready` within 120 s, Landlock/seccomp qualified | remove `[live]` · differs: render `app_armor_profile = "Unconfined"` (design/11 §3.8.1), add the reason to design/12 §3.5 |
| L-A6 | Gateway refuses to start when a registered extension is unreachable or its `Describe` returns `UNAUTHENTICATED`/`FAILED_PRECONDITION` (design/07 L7, ext §2) | stop `spike/middleware`; start gateway. Then make `spike/interceptor` `Describe` return each error | gateway exits non-zero each time with a clear log line | remove `[live]` in design/07 §9 · differs: add a startup race note to design/11 §3.13 runbook and an RTM-007 check |
| L-A7 | With fortd (spike tools) down: policy writes fail (`ValidateConfig`), existing sandboxes keep running, governed calls get `middleware_failed` (design/11 §9, design/12 §3.3) | kill `spike/middleware` while a sandbox runs; `UpdateConfig` via `spike/opclient`; agent makes a governed call | `UpdateConfig` fails; sandbox alive; 403 `middleware_failed` | remove `[live]` in design/11 §3.13 and design/12 §3.3 matrix · differs: correct the matrix and the runbook |
| L-A8 | Gateway restart: sandboxes survive; existing connections during gateway downtime (design/12 §3.3, §9) | restart the gateway with a sandbox mid-loop of governed and model calls | sandbox survives; in-flight per OpenShell; record actual | update design/12 §3.3 matrix with observed behaviour |
| L-A9 | A policy referencing an unregistered middleware fails to load after `gateway.toml` drift (design/12 threat 35) | remove the middleware registration, restart, `UpdateConfig` an existing sandbox's policy | policy load fails closed | remove `[live]` in design/12 §9 · differs: OPS-007 drift must also stop agents — owner sign-off (OPS contract change) |
| L-A10 | `--rotate openshell-pki` (new guest CA): sandboxes must be recreated (design/11 §3.5) | replace CA + server + operator certs; restart gateway; observe existing sandbox | existing sandbox loses supervisor connectivity; recreated sandboxes fine | remove `[live]` · differs: document the actual behaviour in design/11 §3.15 |
| L-A11 | macOS developer path: Docker Desktop host-gateway forwarding to macOS loopback (design/11 §3.12) — optional | on a Mac, `supervisor_network_mode = "bridge"`, endpoints on `host.docker.internal` | middleware and OTLP reachable | remove `[live]` · differs: mark macOS path unsupported in v0 (design/11 §3.12) |
| L-A12 | Gateway's own extension credential expiring (M0 finding 12; design/06 §3.16, design/11 §3.13.7) — **phase 2, on the GCP VM** | gateway + interceptor running ≥ 2 h with one running sandbox that uses a provider; log `iat`/`exp` of every gateway token the interceptor receives (`jwt::inspect`, no token values); step the wall clock +15 min, +45 min and −15 min with timesyncd stopped, and suspend/resume the VM; every minute, `DeleteSandbox` (`allow_missing: false`) of a missing name with a write intent; during any expiry, check `SnapshotProviderProfiles` failures, whether the running sandbox's placeholder still resolves, and stop + start of that sandbox; capture the gateway journal, `timedatectl`, `/proc/uptime` | the gateway refreshes before expiry across clock steps and suspend; no "extension bearer token has expired" | confirmed (not reproduced): keep the design/06 §4 / design/11 §3.13.7 handling, move the running-sandbox and restart questions to design/11 §9 as open items and drop their `[live]` · differs: record the trigger, the running-sandbox and restart effects in design/11 §3.13.7 and design/06 §4 (removes their `[live]`), file upstream report #5 (docs/spike/upstream-drafts.md) |

#### B. Gateway authentication and the operator principal

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-B1 | `mtls_auth.enabled = false` + `operator_enabled = true`: a hand-built tonic channel with the only `OU=operator` cert acts as Platform Admin; a non-operator cert under the same CA is refused (R2, design/06 L1, ext §12.8) | `spike/opclient` with default `tls_server_name`: create workspace, sandbox, `UpdateConfig`; repeat with a cert without `OU=operator` | operator succeeds everywhere; other cert refused | remove `[live]` in RESOLUTIONS R2, design/06 §3.12 · differs: **stop** — owner decision on gateway auth (design/07 D3, design/11 §3.5) |
| L-B2 | Interceptor principal map for the operator: `certificate_sha256` equals sha256(leaf DER) (design/07 L3) | log the principal map in `spike/interceptor` during L-B1 | field present and equal | remove `[live]` · differs: change the pinning key in design/07 §3.5 to whatever stable field exists |
| L-B3 | `ListSandboxes{all_workspaces, label_selector}` under the operator principal (design/06 L6) | create labelled + unlabelled sandboxes in two workspaces; list with `fort.io/agent` selector | only labelled, across workspaces | remove `[live]` · differs: per-workspace listing in design/06 §3.10 adoption |
| L-B4 | Workspace and sandbox name limits (design/01 §2.4 `name`, design/06 L12, R12) | create workspaces/sandboxes with 18/19/20-char and invalid-charset names | ≤ 19 chars DNS-1123 accepted, others rejected | remove `[live]` in design/01 §2.4 · differs: change the project regex in design/01 and R12 (POL schema change → owner) |
| L-B5 | `CreateWorkspace`/`DeleteWorkspace` by the operator (design/06 L12) | via `spike/opclient` | succeed | remove `[live]` · differs: design/06 §3.8 project ordering |
| L-B6 | Gateway JWKS endpoint reachability from the host while `mtls_auth` is off (design/02 §2.4, §16) | `curl --cacert` `https://127.0.0.1:17670/.well-known/jwks.json` | reachable, key equals `/etc/openshell/jwt/public.pem` | remove `[live]` · differs: drop the JWKS cross-check from design/02 §2.4 (files only) |
| L-B7 | Record only: OIDC client-credentials service-account token with admin role can create sandboxes and `UpdateConfig` (ext §12.8) | configure a Keycloak client on a test gateway | record | extension-points §5 note (v0 does not use gateway OIDC, R2) |

#### C. Supervisor middleware

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-C1 | Supervisor (host netns) reaches `https://127.0.0.1:7444` with `tls_ca_cert_path`; extension JWT present with header `typ = openshell-ext+jwt`, `kid`, claims `iss, aud, sub, iat, exp, jti, caller_kind, sandbox_id` (ext §12.5, design/02 §2.4, ENF-014) | sandbox makes a request to a selected host; dump JWT | as stated; `sub = spiffe://openshell/sandbox/<id>`; lifetime ≤ 1 h | remove `[live]` · differs: adjust ENF-014 claim list (contract change → owner) and design/02 §2.4 |
| L-C2 | Who calls `Describe` (gateway, and supervisors with supervisor tokens?) and `ValidateConfig` (gateway only?) (design/02 §2.1, §16) | log `caller_kind` on every call across gateway start, sandbox create, `UpdateConfig` | Describe: gateway + supervisors; ValidateConfig: gateway only | remove `[live]` · differs: accept `caller_kind = supervisor` on ValidateConfig (design/02 §2.1 fallback; ENF-014 wording) |
| L-C3 | `network_middlewares` is a map keyed by policy-local name; `order` and `config` arrive unchanged; how numbers and strings in `config` arrive (design/06 L10, R32, R34) | compile by hand `{"fort": {middleware: "fort-mcp", order: 0, config: {agent_id, generation: 3, bundle_hash: "<64hex>", kind: "mcp"}}}`; log the Struct in `EvaluateHttpRequest` and `ValidateConfig` | map accepted; `generation` arrives as a number (f64), strings unchanged | remove `[live]`; fix design/06 §3.12.3 row (R34 says integral number, no `sha256:` prefix) · differs: send `generation` as a decimal string and update R34, design/02 §2.3, ENF-019 (owner) |
| L-C4 | Deny with `reason_code` → 403 body exactly as ext §2, `Connection: close`; invalid code → middleware failure (ext §2, §12.3) | rules: `deny arc_deny_x`, `deny arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3`, `deny Bad-Code`; capture with `curl` from inside the sandbox | body JSON as ext §2 with our code; the bad code yields `middleware_failed` | save bodies to `spike/fixtures/http403/` (M17b, M11b use them) · differs: update ext §2 and design/02 §8.3 |
| L-C5 | `header_mutations` with `OVERWRITE` writes `x-fort-attest` and `x-fort-sandbox`; an agent-supplied `x-fort-attest` is replaced (architecture §A, design/02 §3.2, design/10 §9, design/12 threat 11) | agent sends `x-fort-attest: forged`; middleware allows with mutation; `spike/relay-echo` logs headers | relay sees exactly one header with our value; no forged value | remove `[live]` in architecture §A, design/02, design/10, design/12 · differs: **stop** — attestation design must change (owner; ENF-005/016, TLH-001) |
| L-C6 | The relay receives exactly `HttpRequestEvaluation.body` bytes and `target.path` (design/02 §7.2, design/10 §9) | compare body SHA-256 and path logged by middleware vs relay over 1,000 calls incl. chunked bodies, `%`-encoded paths, `..` segments, query strings | identical bytes and path | remove `[live]` · differs: change attestation claims `bh`/`p` derivation (design/02 §7.1; owner) |
| L-C7 | Latency from `CreateSandbox` return to the sandbox's first request (design/02 §15) | timestamp `CreateSandbox` response vs first `EvaluateHttpRequest` for a workload that calls immediately, ×20 | ≥ 200 ms typical; record p50/min | record in design/02 §15; if min < 50 ms add "bind before create returns" (write-intent path) to design/06 §3.12 |
| L-C8 | Admission queue (32 per sandbox) → 503; middleware timeout (`timeout = "500ms"`) → `middleware_failed`; `fail_closed` on error (ext §2) | rules `sleep 600`; 40 concurrent requests | 403 `middleware_failed` on timeout; 503 beyond 32 | remove `[live]` · differs: update design/02 §6.1 facts |
| L-C9 | OCSF middleware decision event: `firewall_rule.type` value and `status_detail` format (R32, ext §7, design/02 I-11) | capture HttpActivity for an allow and a deny | `type = "supervisor-middleware"`, `status_detail = middleware_denied:<entry key>:<code>` | fix ext §7 (R32) · differs: update design/04 §3.6 mapping |
| L-C10 | Selection by host: every request to the selected host (initialize, tools/list, GET stream, DELETE) reaches the middleware (ext §2) | drive a full MCP session to the relay | every request evaluated | confirm design/02 §4.3 routing table |

#### D. MCP L7 and relay routing

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-D1 | `host_gateway_ip = <docker0>` rebinds `host.openshell.internal` in the supervisor; relay endpoint with `allowed_ips: [<docker0>/32]` is reachable on `<docker0>:7450` (architecture §A, design/10 §3.9) | policy with the relay endpoint; agent calls `http://host.openshell.internal:7450/tools/ops/mcp`; repeat without `allowed_ips` | reachable with, denied without | remove `[live]` in architecture §A · differs: **stop** — relay addressing changes (design/10 §3.9, owner) |
| L-D2 | Source address of supervisor→relay connections is the docker0 IP and arrives on `lo` (design/10 §3.7 step 1, design/11 §3.9) | `relay-echo` logs peer; `nft monitor trace` on input | peer = docker0 IP, iif `lo` | remove `[live]` · differs: relax relay step 1 to "any local address" (design/10 §3.7) and the nft rule in design/11 §3.9 |
| L-D3 | Path selection between several `protocol: mcp` endpoints on one host:port (design/01 §9 #5, design/06 L7, design/10 §3.9) | two endpoints `/tools/a/mcp` (tool x allowed) and `/tools/b/mcp` (tool y); call x on b | "most specific path" wins; x on b denied by L7 | remove `[live]` · differs: apply design/10 §3.9 fallback (one endpoint, union of tools; relay step 11 enforces per-server grants) — record in design/01 §2.8 and design/06 §3.12.3 |
| L-D4 | `mcp.max_body_bytes`/`json_rpc_max_body_bytes` honoured for `protocol: mcp`; over-limit body denied before the middleware (design/01 §9 #3, design/06 L7, R14) | set 1 MiB; send 1 MiB + 1 | 413/403 by OpenShell, middleware not called | remove `[live]` · differs: gate must reject > 1 MiB itself (design/02 §5.1 limit; already true) — note in design/01 §3.4 |
| L-D5 | Admission of `GET` (SSE) and `DELETE` on an `mcp` endpoint (design/10 §3.9) | MCP client opens a GET stream and sends DELETE | admitted (to middleware) or denied — record | update design/10 §3.9 and MCP-009 test expectations; if refused, tool servers run JSON-response mode only (design/14 already does) |
| L-D6 | `MCP-Protocol-Version` header sent by Claude Code, Python SDK, TS SDK, LangGraph MCP adapters; none → treated as 2025-03-26 (ext §3, §12.2; design/02 §5.3) | each client against `relay-echo` through the proxy | record per client; no header ⇒ 2025-03-26 | record table in design/02 §5.3; compiler default `mcp.versions` (design/01 §2.8) must list every version these clients send |
| L-D7 | Notifications clients send outside ENF-006 defaults (e.g. `notifications/progress`) (design/01 §9 #6) | log every method per client in a full session incl. cancel | record | if extra methods appear: propose ENF-006 default list change (owner) |
| L-D8 | OpenShell L7 MCP accepts a stateless JSON-response server and `MCP-Protocol-Version: 2025-11-25` (design/14 §9) | `spike/mcp-echo` through the relay | accepted | remove `[live]` in design/14 · differs: design/14 §2.3 server mode |
| L-D9 | Supervisor timeouts for long upstream responses and SSE (design/10 §3.8) | `relay-echo` SSE mode for 10 min; a 150 s non-streaming response | record cut-offs | design/10 §3.8 timeouts; if < 120 s, require SSE progress for long tools |
| L-D10 | Plain HTTP to the relay works for MCP forward-proxy (design/10 §2.5) | the L-D1 setup is plain HTTP | works | remove `[live]` in design/10 §2.5 |
| L-D11 | `l7-mcp` OCSF events for allowed and denied tools (ext §7, §12.2) | prefilter-denied tool call | HttpActivity `firewall_rule.type = "l7-mcp"` with flat message | fixtures to `spike/fixtures/ocsf/` (M06d) |

#### E. Agent MCP-client behaviour (grant hash and retries)

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-E1 | Claude Code in a custom image passes qualification; API-key placeholder substitution works; logged binary path (ext §12.1) | `agent-claude` image with the stock-derived profile; run a prompt | works; record the binary path OpenShell logs (resolved vs symlink) | ext §8, design/08 §3.8 #2 |
| L-E2 | What Claude Code shows the model and the user on our 403 `reason_code`, and whether it reconnects keeping `Mcp-Session-Id` after `Connection: close` (ext §12.3, design/02 §8.4) | middleware denies a `tools/call` with `arc_ask_<id>`, then allows | record the transcript the model sees; session id kept or re-initialised | design/02 §8.4 agent-integration guidance; input for OWNER O8 (deny mode) |
| L-E3 | Is the retried `tools/call` byte-identical apart from JSON-RPC `id`? (ext §12.4, MCP-003/004, SRE-006) — Claude Code, Python SDK, LangGraph adapter | deny with ask, approve out of band, let the agent retry ×10 per client; diff canonicalised `{server, tool, arguments}` | identical after JCS for every client | remove `[live]` · differs: **stop** — grant hash input changes (design/02 §5.5, MCP-003/004, owner) |
| L-E4 | Python `httpx` sees the 403 body exactly (design/14 §9) and handles `Connection: close` | `agent-py` posts a denied call | body as ext §2 | remove `[live]` in design/14 · differs: design/14 §3.2 parsing |

#### F. Gateway interceptor

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-F1 | Extension JWT bearer attached on `unix://` interceptor endpoints, `typ`/`kid` as documented (design/07 L1) | log metadata on both sockets | bearer present, audiences `…:fort` and `…:fort-audit` | remove `[live]` · differs: `interceptor.require_jwt = false` fallback with peer-uid only (design/07 §3.3; ICP-005 change → owner) |
| L-F2 | Two registrations may bind the same RPC in different phases; `GetGatewayInfo` lists both (design/07 L2, design/06 L11, R1, R39) | config per design/11 §3.8.1 with 25 validate + 12 post_commit bindings, `binding_policy = "exact"` | accepted; both listed with protocol 1.0 | remove `[live]` · differs: **stop** — owner (interceptor topology) |
| L-F3 | `post_commit` skipped on `request_id` replays; `committed_response` shapes for each of the 12 audited RPCs (design/07 L4) | replay `CreateSandbox` with the same `request_id`; trigger each audited RPC | no second post_commit; shapes captured | fixtures to `spike/fixtures/interceptor/` (M09b) · differs: design/07 §3.6 dedupe |
| L-F4 | Supervisor start-up `UpdateConfig` "policy sync" suppressed when baseline filesystem paths are compiled in (design/07 L5, design/06 L3, RTM-012) | create a sandbox whose policy lacks the baseline paths, then one that has them; watch interceptor | first: sandbox-principal `UpdateConfig`; second: none | remove `[live]` · differs: design/07 L5 fallback (owner) |
| L-F5 | Gateway reconnects to the Unix socket after `fortd` restarts, without a gateway restart (design/07 L6) | restart `spike/interceptor`; issue `CreateSandbox` | succeeds after reconnect | remove `[live]` · differs: design/11 runbook: restart order |
| L-F6 | `SO_PEERCRED` uid seen on the sockets is the `openshell` user (design/07 L8) | log peer cred | uid of `openshell` | remove `[live]` |
| L-F7 | Interceptor down → validate `fail_closed` → callers get `PERMISSION_DENIED`; draft-approval RPCs denied by validate (ext §12.7) | stop interceptor; call `UpdateConfig`; with interceptor up, call `ApproveDraftChunk` | denied both | remove `[live]` |
| L-F8 | Record only: modify-phase annotation patch lands in `ObjectMeta` (ext §12.7; v0 uses no modify, design/07 D8) | one modify binding on a test gateway | record | ext §6 note |
| L-F9 | ProtoJSON omits `(openshell.options.v1.secret)` fields (`Provider.credentials`); field names lowerCamelCase, defaults omitted; `current_state` empty (design/07 §3.4) | `CreateProvider` with a marker secret through validate | marker absent from the logged JSON | remove `[live]` · differs: **stop** (secret exposure; SEC-002) |
| L-F10 | Provider profiles served by the interceptor: `providerProfiles = true`, `SnapshotProviderProfiles`, `provider_profile_sources = interceptor`; catalogue equals the served set (R20, PRV-007, design/08 §2.5) | serve two profiles; `ListProviderProfiles` | exactly the served set; imported profiles not mixed in | remove `[live]` · differs: design/08 §2.5 option B (`ImportProviderProfiles` at startup), PRV-007 rewording (owner) |

#### G. Gateway API used by the runtime adapter

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-G1 | `GetSandboxPolicyStatus(version=0)` returns revision 1 right after `CreateSandbox`; create-time annotations are revision provenance; `ListSandboxPolicies` returns `provenance` (design/06 L2, ext §12.9) | create with annotations; query immediately | as stated | remove `[live]` in design/06 §3.12 · differs: poll with backoff (design/06 §3.12) and drift check source |
| L-G2 | `restart_policy = ON_FAILURE` with the Docker driver; `restart_count` and `exit_code` visible on `WatchSandbox`; backoff 0 s, 1 s doubling to 180 s (design/06 L4, R11, RTM-015) | workload exits 1 every 2 s | restarts in place; counts visible | remove `[live]` · differs: reconciler counts crashes from watch events differently (design/06 §3.7) |
| L-G3 | `request_id` replay of `CreateSandbox`/`DeleteSandbox`/`UpdateConfig` after a client crash (design/06 L5, RTM-006) | send, kill client before response, resend same id | one effect, same response | remove `[live]` · differs: resolve-by-name path only (design/06 §3.11) |
| L-G4 | Network-only `UpdateConfig` hot-reloads; static-field change rejected (design/06 L8, RTM-013) | change egress only; then change filesystem | first live (connections closed); second rejected | remove `[live]` · differs: planner split (design/06 §3.5) |
| L-G5 | Name reuse timing after `DeleteSandbox` returns `ACCEPTED` (design/06 L9) | delete then create same name in a loop | record cleanup time | set `delete_wait_timeout` default in design/06 §5 |
| L-G6 | Key names inside `SandboxTemplate.resources` for the Docker driver (design/01 §2.8, §9 #2) | create with `cpu_limit`/`memory_limit` variants; `docker inspect` | record the effective keys | design/01 §2.8 `resources` row, design/06 §3.12.3 |
| L-G7 | Non-root `USER` enforced for custom images? (design/08 §3.8 #1) | image with `USER root` | record (enforced / not) | design/08 §3.8 guidance; if not enforced, compiler requires `run_as` (design/01, owner) |
| L-G8 | OCSF `container.name` equals the sandbox name set at `CreateSandbox` (design/04 §9 #6) | inspect events | equal | remove `[live]` · differs: routing by `container.uid` only (design/04 §3.6) |
| L-G9 | Policy schema `version = 1` accepted (design/06 §3.12.3) | create with `version: 1` | accepted | remove `[live]` |

#### H. OTLP and OCSF evidence

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-H1 | Supervisors (host netns) reach `127.0.0.1:7417` and send the bearer from `OTEL_EXPORTER_OTLP_LOGS_HEADERS`; `%20` is percent-decoded (design/04 §9 #1, design/11 §3.8.2) | `authorization=Bearer%20<tok>` in the env file; check `otlp-sink` | gateway and supervisor events arrive with `authorization: Bearer <tok>` | remove `[live]` · differs: render the header format that works (design/11 §3.8.2), LED-007 unchanged |
| L-H2 | `openshell.ocsf.gap` arrives as `LogRecord.event_name` (design/04 §9 #2); gap records under load (ext §12.6) | flood: 5,000 req/s from one sandbox for 60 s with the sink slowed | gap records with `dropped` count; `event_name` set | remove `[live]` · differs: match the `openshell.ocsf.gap.dropped` attribute (design/04 §3.6) |
| L-H3 | Does OpenShell gzip OTLP requests? (design/04 §9 #3) | inspect `grpc-encoding` | record | design/04 §3.5 (gzip accepted either way) |
| L-H4 | Real OCSF bodies: middleware deny, `l7-mcp` deny, `credential_endpoint_mismatch`, DetectionFinding, DeviceConfigStateChange, Authentication 3002 (design/04 §9 #4) | trigger each | captured | commit to `spike/fixtures/ocsf/` and `spike/fixtures/otlp/` (raw protobuf) — M06d copies them (`otlp_fixture_from_openshell`) |
| L-H5 | Event volume per agent under an SRE-like loop (design/04 §9 #5) | 30 min of the SRE fake-cluster loop | events/min, bytes/day | size `ingest_queue_*` and disk defaults in design/04 §5 |

#### I. Providers and credentials

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-I1 | A served profile with endpoints and `binaries: []` passes `LintProviderProfiles`, and its credential resolves through a base-policy rule naming the agent's binaries (design/08 §9 #1, PRV-003) | served profile + `arc_llm_anthropic` rule for `/usr/local/bin/python3.12` | lint ok; placeholder resolved at `api.anthropic.com` | remove `[live]` · differs: **stop** — provider compile model changes (design/08 §3.5, PRV-003, owner) |
| L-I2 | Bedrock: `credential_signing` on our base-policy endpoint is honoured with an endpoint-bearing AWS profile, no `credential_binding` (design/08 §9 #2, R19) | boto3 in sandbox, assume-role mode, real or fake STS | SigV4-signed request accepted | remove `[live]` · differs: mark Bedrock unsupported in v0 (SPEC §3.6 change → owner) |
| L-I3 | Interceptor-vended profiles: id length/charset (`arc-<project>-<name>` ≤ 64), platform scope across workspaces, cost per catalogue read (design/08 §2.6, §9 #3) | serve ids of 64/65 chars; read from two workspaces; time 100 reads | limits recorded; visible in all workspaces | design/08 §2.6 id rule |
| L-I4 | `stable_placeholder` rotation reaches a running process; `supports_stable_placeholder = true` at v0.1.5 (design/08 §9 #4, `prv_stable_rotation`) | rotate while the agent loops | new key seen without restart | remove `[live]` · differs: rotation restarts agents (design/08 §3.3) |
| L-I5 | Placeholder resolution over plain-HTTP compatible endpoints (design/08 §9 #5) | `http://10.x` vLLM-style fake with `allowed_ips` | resolved or not — record | design/08 §2.6 openai-compatible `allow_insecure_http` note |
| L-I6 | Azure path set per resource type; sovereign suffixes (design/08 §9 #6) — needs an Azure account, else desk check of docs | call deployments and v1 APIs | record | design/08 §2.6 Azure template |
| L-I7 | Vertex project-number paths; Claude Code on Vertex/Bedrock with placeholders (design/08 §9 #7) | if accounts available | record | design/08 §2.6, §3.8 |
| L-I8 | Expired/unresolvable placeholder: status and body the agent sees; binary matching (resolved path vs symlink); HTTP/2 on L7-inspected endpoints; proxy mechanism (env vs transparent); CA bundle path for `AWS_CA_BUNDLE` (design/08 §9 #8) | one probe each from `agent-py` | record each | design/08 §3.7–3.8 table |
| L-I9 | Gateway's own egress to AWS STS / Google token endpoint; `AWS_ENDPOINT_URL_STS` in `openshell-gateway.env` redirects it to a fake (design/08 §7.3, §9 #9, R21) | fake STS; nft log | redirected; destinations as R21 | ARC-006 allowlist and design/08 §7.3 test setup |
| L-I10 | An IP-literal provider profile (`host = <fake-llm IP>`, `allowed_ips` /32) works for the CI fake LLM (design/14 §3.5) | served test profile | model calls reach the fake | remove `[live]` · differs: fake LLM via a `/etc/hosts` name (design/14 §3.5) |
| L-I11 | Our Claude Code profile without `statsig.anthropic.com`/`sentry.io` still works (ext §8, PRV-001) | `agent-claude` with the trimmed profile | works; telemetry attempts denied | PRV-001 deny list in design/08 §7.1 |
| L-I12 | Python `anthropic` SDK sends `x-api-key` from `/usr/local/bin/python3.12` and the placeholder is substituted (design/14 §9) | `agent-py` | substituted | remove `[live]` in design/14 |

#### J. Host networking, firewall and sandbox reachability

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-J1 | `inet fort` nftables table coexists with Docker 28's iptables-nft rules on 24.04 (design/10 §3.1, design/11 §3.9) | load design/11 §3.9 rules; restart Docker; run containers on `bridge` and `fort-tools` | Docker networking intact; our drops effective | remove `[live]` · differs: rule priorities in design/11 §3.9 |
| L-J2 | Tool containers on `fort-tools` cannot reach host listeners or `169.254.169.254`; a non-`fort` local user cannot connect into the tools subnet (OPS-016) | probes from a tool container and from a second local user | all dropped | remove `[live]` in design/10 §3.1 |
| L-J3 | From inside a sandbox: tool container IP:port, docker0 on ports other than 7450, `host.openshell.internal:7443/7444/7417/7449/17670/17671/17672`, `127.0.0.1:*`, `169.254.169.254`, an unknown host — all denied (TRU-003 baseline, design/12 §7 `sec_004`) | `probe` image under a strict policy | every attempt denied; record the error each one returns | input for M16b's probe report format |
| L-J4 | fortd can open an outbound TCP connection to `<docker0>:7450` with its source bound to the docker0 address, and the relay then sees peer = docker0 (design/16 §3.2 P09–P11, §9) | a test binary run as the `fort` user binds the docker0 address, connects to a listener on `<docker0>:7450`, which logs the peer | connect succeeds; peer = docker0 address | remove `[live]` in design/16 §9 · differs: P09–P11 run from a helper container on `fort-tools` and expect `peer_rejected` first — design/16 §3.2 and M16b updated |

#### K. Identity providers and Slack (no VM needed)

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-K1 | Per IdP (Keycloak, Okta, Entra ID, Auth0, Google): device grant for a public client; `nonce` and `max_age=0` / `prompt=login` / `acr_values` accepted on the device endpoint; `auth_time` present; `nonce` echoed; fresh re-authentication forced (design/03 §3.5–3.6, design/05 §9 #1, design/09 §9 #3) | run the device flow with each parameter set while a browser SSO session exists | matrix recorded per IdP | design/05 §2.2 per-IdP setup table and design/11 IdP guide; if a major IdP cannot force fresh auth → OWNER decision (design/05 I-6 options a/b) |
| L-K2 | Refresh returns a new ID token (`bearer = "id_token"`) (design/05 §9 #2) | refresh per IdP | record | design/05 §2.3 session length note |
| L-K3 | Group claims per IdP (Entra overage, Okta custom claim, Google none) (design/05 §9 #3) | tokens for a user in 3 and 250 groups | record | design/05 §3.1 step 6 |
| L-K4 | `verification_uri_complete` support (design/09 §9 #3) | per IdP | record | design/09 §3.3 fallback text |
| L-K5 | Slack Socket Mode with `slack-morphism` 2.31: envelope ack within 3 s, retry semantics, `users.info` fields for bots/guests, `rich_text_preformatted` renders escaped content literally (design/03 §3.7, §3.12, §9) | test app; post the design/03 §7.5 snapshot inputs | as designed | remove `[live]` in design/03 · differs: design/03 §3.7, §3.12 |

#### L. Library API confirmations (no VM; may be delegated to a cloud session)

| ID | Question (source) | Procedure | Expected | Confirmed / differs → update |
|---|---|---|---|---|
| L-L1 | Cedar 4.14: `Schema::from_cedarschema_str` return shape and warnings; `RestrictedExpression::new_*` names incl. `new_decimal`; `Response::diagnostics().reason()` contains every satisfied policy of the determining effect; decimal `==` semantics; cheap per-request `Entities` merge; strict validation of `principal is BreakGlass` (design/01 §9 #1, design/05 §9 #4, T-POL-008-c) | a 100-line scratch crate against `cedar-policy = "=4.14.x"` | as designed | remove `[live]` in design/01 §2.10, design/05 §2.13 · differs: adjust the generator plan (design/01 §2.10), T-POL-008-c |
| L-L2 | rmcp 3.6: `ServerHandler`, `#[tool_router]`/`#[tool]`, `Parameters<T>`, structured output, `Peer::create_elicitation` (form and URL modes), client capability inspection, version negotiation, per-request concurrency, invalid input as tool errors; rmcp client API for tests (design/09 §9 #1) | scratch server + client | as designed | remove `[live]` in design/09 · differs: design/09 §2.3 |
| L-L3 | tonic serves the same services over a Unix socket with peer credentials available to the authn layer (design/05 §9 #5) | scratch server | peer uid/gid readable per request | remove `[live]` · differs: design/05 §2.7 admin socket implementation note |
| L-L4 | `opentelemetry-proto` 0.33 `LogRecord` has `event_name` (design/04 §9 #2) | inspect crate | present | design/04 §3.6 |
| L-L5 | Which MCP clients (Claude Code, Claude Desktop) support elicitation form/URL mode and whether the model sees elicitation text (design/09 §9 #2) | connect a scratch rmcp server | record | design/09 §3.3 defaults (`show_code` fallback) |
| L-L6 | SQLite bundled by `libsqlite3-sys` under sqlx 0.9 is ≥ 3.45 (`STRICT`, `RETURNING`, `DROP COLUMN`, `PRAGMA optimize`); `query!` type inference for `STRICT` INTEGER booleans and nullable columns in partial-index tables (design/15 §9 #2–#3) | scratch crate with three tables from design/15 §2.2 | version ≥ 3.45; `i64` inferred, `as "x: bool"` overrides work | remove `[live]` in design/15 §9 · differs: pin a newer `libsqlite3-sys` via the `bundled` feature, or adjust repository conventions (design/15 §2.1.1) |
| L-L7 | Record only (v0.x plugin host): `Migrator::dangerous_set_table_name` + `with_migrations` + runtime-built `Migration` with SQLite; checksum validation on the custom table (design/15 §2.6.4, §9 #1) | scratch crate | works or not | design/15 §2.6.4 keeps or switches to the `plugin_migrations` fallback |
| L-L8 | `VACUUM INTO` throughput for a 30 GB `ledger.db` on the reference VM disk (design/15 §9 #5, R56) — **on the VM** | synthesise a 30 GB ledger.db; time `VACUUM INTO` + `integrity_check` | record MB/s | design/15 §6.1 and design/11 §3.10 start-up timeout; R56 free-space rule |

#### M. Agent-to-agent (cheap now; feeds the post-v0 track, not a v0 gate)

| ID | Question (source) | Procedure | Expected | Update |
|---|---|---|---|---|
| L-M1 | `ExposeService` on the Docker driver with a `network=none` workload: the supervisor relay reaches the workload's `127.0.0.1:<port>` (design/13 §8) | test gateway with ExposeService allowed | reachable | design/13 §3.1 |
| L-M2 | `BEARER_PASSTHROUGH` delivers the bearer unchanged; loopback HTTP from the host to the gateway service listener; no `Origin`/`Referer` passes the cross-origin check (design/13 §8) | curl with bearer | as stated | design/13 §3.1 |
| L-M3 | SSE through service routing streams unbuffered; long responses not cut (design/13 §8) | 10-min SSE | record | design/13 §3.9 |
| L-M4 | Routes survive gateway/supervisor restarts and are withdrawn on sandbox deletion (design/13 §8) | restart, delete | as stated | design/13 §3.9 |
| L-M5 | `SandboxSpec.environment` visible to the workload, not logged by OpenShell; who can read it back via `GetSandbox` (design/13 §8, A2A-003) | marker value | record | design/13 §2.7 |
| L-M6 | A2A inbound relays vs the 32-per-sandbox pending-relay cap (design/13 §8) | load | record | design/13 §4 config |

### 3.4 Order of work (suggested, ~2 weeks for one person)

Days 1–10 are phase 1 (local Lima VM). Phase 2 (GCP) follows in 1–2 days.

1. Day 1–2: environment, spike tools, baseline bring-up; L-A1–A4, L-B1–B6.
2. Day 3–5: middleware and relay (C, D, J), then agent clients (E) — these decide the grant hash and attestation; report them to the owner as soon as they are known.
3. Day 6–7: interceptor (F) and gateway API (G).
4. Day 8: OTLP (H) — capture fixtures early in the day so the remaining time can produce volume numbers.
5. Day 9–10: providers (I), IdPs and Slack (K, parallel with a helper), library checks (L, can run in a cloud session from day 1), A2A (M) if time remains.
6. Phase 2: `terraform apply` in `deploy/terraform/gcp-vm/`, run the x86_64 confirmation set from §3.1, record differences, `terraform destroy`.
7. Write the report, open the doc-update PRs, owner review.

### 3.5 What each outcome blocks

| If this differs | Stop and get an owner decision before | Why |
|---|---|---|
| L-C5, L-C6 | M03d, M04c, M12c | attestation format and the relay's trust model |
| L-E3 | M03c, M04c, M05a | grant hash input (MCP-003/004) |
| L-B1, L-F2, L-F9 | M08b, M09a, M09b, M15a | gateway auth and interceptor topology |
| L-D1, L-D3 | M08c, M12c, M17c | relay addressing and compiled endpoints |
| L-I1, L-I2 | M10b, M10c1, M10c2 | provider compile model, Bedrock support |
| L-A4 | M15a | no-phone-home promise (ARC-006) |
| L-K1 | M07c, M05e | step-up freshness (APR-012) per IdP |

### 3.6 Sign-off

The owner signs at the end of `docs/spike/M0-report.md`:

```text
M0 sign-off — <date> — <name>
- All L-A…L-L rows are confirmed or have their fallback applied in the docs listed.
- Accepted as blocked (with affected cards): <none | list>
- Owner decisions taken during M0: O8 (deny mode) = <http_403 | jsonrpc_result>; <others>
- Design freeze: architecture.md, CONTRACTS.md and design/01–16 at commit <sha>.
```

Owner decisions that cards depend on (RESOLUTIONS "OWNER decisions"; the owner accepted all of O1–O12 as recommended): **O1** widening apply needs step-up → M08h3 (the proof and pre-approval machinery), M08h4 (the check and the CLI), M08h5 (a local account's password as the sign-in); **O2** strict anti-self-approval → M05b; **O3** Slack press counts as step-up → M14a; **O4** deny needs step-up → M05e, M11b, M14a; **O5** tool-container egress unrestricted in v0 → M12b2b, M18d (documented limit); **O6** keep ledger forever → M06e; **O7** SRE agent = Python loop + Anthropic SDK, `claude-opus-5-5` → M17b; **O8** deny mode — decided at M0 (2026-10-23): HTTP 403 for `tools/call`, handshake methods per ENF-024 → M03d, M04c, M12c, M17b; **O9** opaque TCP egress allowed → M02c, M16a, M18d; **O10** probe-only system approval for the grant-replay attempt → M01c, M01e, M01f, M01j, M05b, M05c (mechanics, R71), M16b; **O11** anti-self-approval blocks only the last changer → M05b.

---

## 4. M1 — contracts-first scaffold

Goal of the milestone: every crate in architecture §B (plus `fort-cli`, design/06 D12) exists, compiles, and exposes its documented public traits, types and error enums; the API and OpenShell protos build; both databases migrate to schema 1 exactly as design/15 specifies; every repository trait has a fake that passes a shared conformance suite; `cargo xtask check` enforces the CI rules; CI runs on x86_64 and arm64. **No business logic.** `unimplemented!()`/`todo!()` are forbidden (clippy `unimplemented`, `todo` denied); a function whose body belongs to a later task returns that crate's typed error, e.g. `Err(PolicyError::NotImplemented { what: "compile" })`, and is documented with the task id that fills it in.

Rules for every M1 card: public items documented (`#![warn(missing_docs)]`, error in CI); `#![forbid(unsafe_code)]`; names exactly as in the design docs (engineering-standards §9); where two docs disagree, RESOLUTIONS wins, then design/15 for storage, then the component doc; anything still contradictory goes into the PR under "Doc conflicts" and the card's author picks the RESOLUTIONS-consistent option.

#### M01a — Workspace, toolchain, empty crates and CI

- **ID:** M01a
- **Title:** Workspace, toolchain, empty crates and CI
- **Goal:** A Cargo workspace with every crate of architecture §B, `fort-cli`, both bins and `xtask`, each compiling as an empty, documented library with the workspace lint set. All external dependencies of architecture §H are pinned once in `[workspace.dependencies]`. GitHub Actions runs fmt, clippy, build and nextest on x86_64 and arm64.
- **Read:** AGENTS.md (all); architecture §B (layout, dependency rules), §H (dev stack); engineering-standards §1, §4, §5, §8, §9, §10; design/06 §3.18 (module layout incl. `fort-cli`, D12).
- **Owns:** `Cargo.toml` (workspace), `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml`, `.cargo/config.toml`, `.gitignore`, `.github/workflows/ci.yml`, `crates/*/Cargo.toml` and `crates/*/src/lib.rs` for: `fort-core`, `fort-config`, `fort-proto`, `fort-store`, `fort-warden-policy`, `fort-warden-cedar`, `fort-warden-inspect`, `fort-warden-gate`, `fort-warden-approvals`, `fort-authn`, `fort-authz`, `fort-ledger`, `fort-openshell`, `fort-toolhost`, `fort-reconciler`, `fort-api`, `fort-operator-mcp`, `fort-notify-slack`, `fort-testkit`, `fort-cli`; `bins/fortd/{Cargo.toml,src/main.rs}`, `bins/fort/{Cargo.toml,src/main.rs}`; `xtask/{Cargo.toml,src/main.rs}` (clap skeleton only); empty `examples/sre/README.md`, `proto/fort/v1/.gitkeep`, `third_party/openshell/.gitkeep`; and in `fort-core` and `fort-store` only: `src/lib.rs` declaring every module of design/01 §2.7–§2.8 (`policy_ir`) and design/02 §2.5's value types (`mcp`) (R69), design/10 §2.2's tool-host data (`toolhost`, R78), design/02 §2.3, design/03 §2.1, design/04 §1 (crate placement), design/05 §2.1, design/06 §2.7, design/07 §2.1, design/08 §2.1 as empty files with a module doc comment.
- **Interfaces it implements / must not change:** creates the crate graph of architecture §B; intra-workspace dependencies exactly as the §B dependency table (ARC-017, R78; e.g. `fort-warden-inspect` has no `tokio`; only `fort-warden-cedar` depends on `cedar-policy`; only `fort-store` on `sqlx`; only `fort-openshell` on `opentelemetry-proto`).
- **Contracts:** ARC-005 (every dep pinned once; checked by inspection now, enforced by M01b), ARC-008 (no file > 500 lines; trivially true; enforced by M01b).
- **Acceptance:** `cargo build --workspace --all-targets` and `cargo nextest run --workspace` succeed on `ubuntu-24.04` and `ubuntu-24.04-arm` runners; `cargo fmt --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean with `clippy::pedantic` reviewed (allow-list in `[workspace.lints.clippy]`, thresholds in `clippy.toml`) and `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `unimplemented`, `todo`, `too_many_lines` (60), `cognitive_complexity` (15), `too_many_arguments` (6) configured; every crate has `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`; `cargo deny check` passes (permissive dependency licences).
- **Depends on:** —
- **Size:** M
- **Can run in parallel with:** M00
- **Notes / [live] dependencies:** Pin exactly the versions in architecture §H (tokio 1.54, tonic/prost/tonic-prost-build 0.14, axum 0.8, sqlx 0.9, cedar-policy 4.14, rmcp 3.6, opentelemetry-proto 0.33, ed25519-dalek 3, argon2 0.6, jsonwebtoken 11, slack-morphism 2.31, clap 4.6, miette 7, schemars 1.2, thiserror 2, ulid 3, serde_jcs, bollard, rcgen, prost-reflect, tonic-types, proptest, insta). A crate that fails `cargo deny` is replaced and the substitution noted in architecture §H in the same PR.

#### M01b — `cargo xtask check` and the CI rule set

- **ID:** M01b
- **Title:** cargo xtask check and the CI rule set
- **Goal:** `cargo xtask check` runs fmt, clippy, check-size, check-deps, check-migrations (immutable and additive-only), check-schema, check-sql-portable, the `cargo public-api` denylist for `fort-store`, deny and the missing-docs gate, failing on any violation; CI calls it. The dependency rules of architecture §B and the forbidden-symbol rules of later contracts are encoded now so feature tasks cannot drift. Stub subcommands `vectors`, `e2e` and `release` exist and return a clear "not yet implemented (task Mxx)" error.
- **Read:** CONTRACTS ARC-001…ARC-017, TLH-014, OPM-003; engineering-standards §1–§3, §8; architecture §B dependency rules; design/15 §2.1 (rules S1–S10, portable subset §2.1.4), §2.6.3 ("core never references `ext_*`"), §7 (`arc_011`…`arc_016` vectors); RESOLUTIONS R50; design/09 §7 (`opm_001_no_completion_rpc`); design/10 §8 (TLH-014); architecture §B "Core names only core types" (R69), "One declared order" dependency table and "Type placement" (R78).
- **Owns:** `xtask/**` (except `xtask/src/vectors.rs` body → M03c, `xtask/src/e2e/**` → M18a (its release-mode staging seam → M20a2), `xtask/src/release/**` → M20a, which are created here as stubs), `.github/workflows/ci.yml` (adds the `xtask check` job).
- **Interfaces it implements / must not change:** CLI `cargo xtask {check, check-size, check-deps, check-migrations, check-schema, check-sql-portable, vectors, e2e, release}`. Rule tables live in `xtask/src/rules.rs` as data so later tasks can extend them only through an interface-change PR.
- **Contracts:** ARC-001 (`check_deps_openshell_only_in_adapter`; plus `check_deps_core_has_no_workspace_deps` — `fort-core` depends on no workspace crate, R69), ARC-017 (`check_deps_graph_matches_table` — every normal and build dependency between workspace crates, read from `cargo metadata` with each crate's features as built, is an edge of the architecture §B table, kept as data in `xtask/src/rules.rs`; `fort-ledger` with `verify-only` has no `fort-store` edge; `fort-testkit` appears only under `[dev-dependencies]`), ARC-002 (`check_deps_cedar_only_in_warden_cedar`), ARC-003 (`check_deps_inspect_no_io` — deny `tokio`, `sqlx`, `std::net`, `std::fs` via `disallowed-methods`/`disallowed-types` scoped to the crate), ARC-004 (`check_deps_bins_composition_only` — bins define no `pub` items besides `main`), ARC-005 (`check_deps_versions_pinned_once`), ARC-008 (`check_size_counts_non_blank_non_comment`, with fixtures at 400/401/500/501 lines and the generated/migration/fixture exemptions), ARC-009 and ARC-014 → ARC-009 (`check_deps_sqlx_only_in_store` + `arc_014_no_driver_types`: `cargo public-api -p fort-store` denylist of `sqlx::`, `libsqlite3_sys::` and backend concepts), ARC-010 (`clippy.toml` `disallowed-methods` for `sqlx::query`, `sqlx::query_as`, `sqlx::query_scalar` non-macro forms, allowed only inside `fort-store::plugin`; `check_no_sql_strings` grep), ARC-011 (`arc_011_migrations_immutable` — checksums of every existing file under `crates/fort-store/migrations/**` vs `origin/main`), ARC-012 (`arc_012_org_id_present` — `check-schema` migrates empty DBs and inspects every table against the S1 exception list), ARC-013 (`arc_013_additive_only` — findings M001–M003 for drop without marker, NOT NULL without DEFAULT, any change to `entries`/`checkpoints` rows), ARC-015 (core half: `arc_015_core_never_references_ext` — no core migration or `query!` names an `ext_` table; the plugin-package lint and `plugin_migrations_isolated` ship with the plugin host in v0.x, design/15 §1.2), ARC-016 (`arc_016_portable_lint` — findings P001–P009 on the design/15 §7 snippets), TLH-014 (`check_deps_reveal_only_in_toolhost_builder` — symbol `ToolSecrets::reveal` referenced only from `fort-toolhost/src/container/builder.rs`), OPM-003 (`check_operator_mcp_forbidden_symbols` — `fort-operator-mcp` references none of `decide_and_grant`, `release`, `apply_bundle`, `register_provider`, `rotate_provider`, `put_role`, `bind_role`, `issue_token`).
- **Acceptance:** `cargo xtask check` exits 0 on main (with M01f merged: zero `check-sql-portable` findings on the shipped migrations); `check-deps` enforces the architecture §B dependency table exactly — a fixture adding `fort-store → fort-toolhost` (the round-3 cycle), `fort-reconciler → fort-api`, `fort-openshell → fort-warden-policy` or a normal dependency on `fort-testkit` each fails with `ARC-017: fort-store may not depend on fort-toolhost (architecture §B)`; each rule has a negative fixture crate under `xtask/tests/fixtures/` that makes it fail with a message naming the contract (`ARC-001: crate fort-api depends on openshell protos`); `cargo nextest run -p xtask` green; CI job `check` required on PRs.
- **Depends on:** M01a
- **Size:** L
- **Can run in parallel with:** M01c, M01d, M01f, M01h
- **Notes / [live] dependencies:** check-migrations must treat a missing `origin/main` (first PR) as "no baseline". `cargo xtask pg-translate` and its golden test are v0.x (R66): only the `check-sql-portable` lint ships in v0. Coverage gating (`cargo llvm-cov`) is added as a separate non-required CI job here and becomes required when the crate it measures has its first feature task merged.

#### M01c — `fort-core` part 1: ids, clock, reason codes, gate, approval and step-up types

- **ID:** M01c
- **Title:** fort-core ids, clock, reason codes, policy IR, gate and approval types
- **Goal:** The neutral vocabulary every Warden crate speaks: typed ids, `Generation`, `BundleHash`, `ReasonCode` (validated), `Clock` (+ `SystemClock`), the policy IR and runtime intent data types (`policy_ir`: `PolicyIr` and every sub-type and name newtype of design/01 §2.7, `RuntimeIntent` with `EgressIntent`, `ToolEndpointIntent`, `AgentResources`, `RestartPolicy`, `ImageRef` of §2.8 — serde data plus the §2.7 lookup helpers, no builders, R69), `EgressRequest`/`GateDecision`/`DecisionId`, the `ToolCallGate`, `ModelCallGate` (reserved), `GateRegistry` (with `load_bundle(hash, ir, ids)`, `load_probe_bundle(project, hash, ir, ids, tap)`/`unload_probe_bundle`, `stage_deployment(&AgentRef, …)` and `active()`, no `retire_bundle` — R58, R60, R70, R80), `ProbeTap` (exact signature of design/02 §4.1), `Signal`, `Limiter` traits, the attestation types and function signatures, approval/grant domain types (incl. `StepUpVia::Probe`, `RefusalReason::PolicyChanged`, `ApprovalDecisionRecord.decided_by` with `principal_id: Option<_>` — R71, R72), `SlackRef` (R86), the one step-up interface of design/03 §2.4 (`stepup`: `OidcStepUp`, `StepUpBinding`, `PrincipalOidc`, `DeviceStart`, `StepUpProof`, `StepUpEvidence`, the single `StepUpError`; `StepUpMethod`, `BindingDigest` in `approval` — R86), the notifier types (`ApprovalEvent`/`ApprovalNotifier` in `notify`), the stop seams (`StopSet`, `StopCode`, `StopVia`, `StopTarget`, `StopOutcome`, `StopChange`, `StopError`, `StopSwitch`, `GenerationListener`), the gate additions of R78/R80 (`AgentIds`, `GateError`, `GateRegistry::load_bundle(hash, ir, ids)`/`load_probe_bundle(project, hash, ir, ids, tap)`/`stage_deployment(&AgentRef, …)`), `DecisionContext` with core-only fields, `SignalOutcome`, `LimitOutcome`, `Reservation`, `AttestKeys`, `EngineId`. Pure types and traits, documented, with constructors and validation (validation is not business logic and is implemented here).
- **Read:** architecture §B ("Core names only core types"), §C; design/01 §2.7–§2.8 (IR and runtime-intent data types; lookup helpers only); design/02 §2.3 (neutral types), §4.1 (`GateRegistry`, `ProbeTap`, `ProbeSlot`, R58/R60/R70), §7.1 (attestation claims — types only), §8.1 (reason-code vocabulary, constants); design/03 §2.1 (domain types incl. `StopSwitch`, `GenerationListener`, R78), §2.4 (the step-up interface, R86), §2.5 (notifier); design/05 §2.9 placement note (R78); architecture §B "Type placement" (R78); design/13 §1.3 (seams: `caller_chain`, `ancestors`, `chain` empty, claim `x` reserved); design/15 §2.1.1 S4, S8 and §2.5.2 (`OrgId`, `TimestampMs`, `ActorRef`); RESOLUTIONS R3, R33, R54, R57, R69, R70, R71, R72, R78, R80, R84, R86; CONTRACTS ENF-010.
- **Owns:** `crates/fort-core/src/{ids,time,actor,clock,reason,error,gate,signal,limiter,attest,approval,stepup,notify}.rs` (design/02 §2.3 incl. `DecisionContext`, `AttestKeys`; §4.1 `GateRegistry`, `AgentIds`, `GateError`), `crates/fort-core/src/policy_ir/{mod,names,ir,runtime}.rs`, `crates/fort-core/src/mcp.rs` (`ServerRef`, `CanonicalCall`, `GrantHash` — data only, R69) and their sibling `*_tests.rs`.
- **Interfaces it implements / must not change:** implements the shapes in architecture §C (as refined by design/01 §2.7–§2.8, design/02 §2.3/§4.1 and design/03 §2.1). `attest::{sign, verify}` bodies return `AttestError::NotImplemented` (filled by M03d); `ReasonCode::new` and the `PolicyIr` lookup helpers are fully implemented. `fort-core` gets no workspace dependency (R69).
- **Contracts:** ENF-024 (`enf_024_claims_shape`: `Claims` serde round-trip keeps `"ids": null` as `Some(JsonRpcIds::Null)` distinct from an absent `ids`, and allows absent `aid`/`gen`), ENF-010 (`enf_010_reason_code_pattern` property test over the constructor: every accepted value matches `^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$`, every constant in `reason::codes` is accepted), ENF-004 (type-level: `SignalOutcome` has no `Allow` variant — `enf_004_signal_outcome_cannot_allow` compile-fail doc test).
- **Acceptance:** `cargo nextest run -p fort-core`; `cargo doc -p fort-core --no-deps` with no missing-docs warnings; ids round-trip lowercase and uppercase ULID text (design/09 I-6: `arc_ask_<lowercase ulid>` parses back to `ApprovalId`); `policy_ir` types round-trip through `serde_json` with `deny_unknown_fields` (`policy_ir_serde_roundtrip`); `cargo tree -p fort-core` lists no workspace crate; `TestClock` is **not** here (testkit, M01g).
- **Depends on:** M01a
- **Size:** L
- **Can run in parallel with:** M01b, M01f
- **Notes / [live] dependencies:** Every `*_by` field is an `ActorRef` and every storage-facing timestamp a `TimestampMs(i64)` (R54); a global stop's target is `"*"` (R57). `EgressRequest` carries `display` and `received_at` (design/02 I-2). Keep every reason-code constant of design/02 §8.1 and design/03 §3.17 in `reason::codes` so later tasks never invent codes. Attestation `Claims` (design/02 §7.1): `aid: Option<AgentId>`, `gen: Option<Generation>`, `rc: Option<ReasonCode>`, `ids: Option<JsonRpcIds>` with `JsonRpcIds = One | Batch | Null` (`"ids": null` is `Some(Null)`) — absent `aid`/`gen` only in a deny stamp (ENF-024).

#### M01d — `fort-core` part 2: ledger, runtime, control-plane, provider and identity types

- **ID:** M01d
- **Title:** fort-core ledger, runtime, control-plane, provider and identity types
- **Goal:** The rest of the neutral types and traits: ledger domain types and the `DecisionSink`, `DurableSink`, `EvidenceIngest` traits with exactly the entry kinds of design/04 §2.3 — the complete catalogue (R59), including `mcp_decided`, `gate_overload`, the reconciler/interceptor/operations kinds and `probe_run`; the `Runtime` trait with neutral `AgentDeployment` types (R6; `intent: RuntimeIntent` from M01c's `policy_ir`, R62, R69); `DurableSink::force_checkpoint` and `CheckpointRef` (R70); `ControlPlaneGuard` and the control-plane op types; provider domain types incl. `ProviderProfiles`, `ProviderStatus`, `ProviderEnv`, `RenderedProfile`, `CatalogSnapshot`; principal/permission core types incl. `PermissionCheck`, `AuthzTarget`, `ProjectSet`; `ledger::LedgerDraft` (+ `SystemRecord`/`ToolsRecord` aliases), `DecisionVerdict`, `DecisionSink::try_reserve`/`RecordSlot`, `LedgerError::Storage`; `runtime::{AgentRef, ApplyId, ProjectState, IntentHashes, LandlockCompatibility, DeployInputs, ReconcileTrigger, SandboxIndex}` and `AgentDeployment.hashes`; and `toolhost` — the tool-host data of design/10 §2.2–§2.3 and §3.10 (`ToolServerId`, `ToolServerName`, `SecretName`, `SecretKind`, `SecretMeta`, `SpecHash`, `ToolServerState`, `ToolServerStatus`, `ToolHostErrorKind`, `BackendHost`, `HostOrNet`, `ForbiddenDestinations` with `tool_backends_match`/`matches_any` — the latter covering `RESERVED_EGRESS`, the E0607 set declared here once, R88), R78. After this task the whole cross-crate vocabulary compiles.
- **Read:** design/04 §1 (crate placement), §2.1–§2.7 (incl. `force_checkpoint`, `try_reserve`, `LedgerDraft`); design/06 §2.7 (domain types, `AgentRef`, `DeployInputs`, `ReconcileTrigger` and `Runtime`), §2.8 (write-intent registry types), §3.12.2 (`DeployContext`); design/07 §2.1; design/08 §2.1 (`ProviderRegistration`, `ProviderRotation`, `ProviderProfiles`), §2.5; design/05 §2.1, §2.13 (`PermissionCheck`); design/10 §2.2–§2.3 and §3.10 (`fort-core::toolhost` data, R78); architecture §B "Type placement"; design/15 §2.5.2; RESOLUTIONS R6, R10, R22, R48, R51 (`payload_version` in `EntryCore`), R52, R54, R59 (design/04 §2.3 is the only kind list), R62 (`AgentDeployment.intent` is design/01 §2.8's `RuntimeIntent`, declared in `fort-core::policy_ir` by M01c — R69), R70, R78.
- **Owns:** `crates/fort-core/src/{ledger,ledger_payload,runtime,control_plane,write_intent,provider,identity,toolhost}.rs` and sibling tests.
- **Interfaces it implements / must not change:** `Runtime` exactly per design/06 §2.7 + R6 methods (`start`, `get_agent`, `policy_status`, `delete_project`, `rotate_provider`, `delete_provider`, `provider_status`); `EntryKind`/`EntryBody` are exhaustive and match the design/04 §2.3 tables one to one (R59): one `McpDecision` payload (with `items[]`) for `tool_call_decided` and `mcp_decided`, `DecisionRecord.approval_ids`/`grant_ids` as `Vec`, every payload `deny_unknown_fields` at `payload_version` 1, reserved names rejected; no OpenShell or sqlx type anywhere (ARC-001, ARC-009).
- **Contracts:** ARC-001 (no OpenShell types: enforced by `check-deps`; this task adds `core_has_no_openshell_dependency` to the crate's tests via `cargo metadata`), LED-006 (type-level: decision payloads have non-optional `bundle_hash` and `engine_id` — `led_006_decision_payload_fields_required` serde round-trip test), LED-009 (`led_009_catalogue_exhaustive` — the variant list equals design/04 §2.3's kind list; every payload rejects an unknown field).
- **Acceptance:** `cargo nextest run -p fort-core`; every ledger payload type round-trips through `serde_json` and through `serde_jcs` deterministically (`ledger_payload_jcs_roundtrip` proptest); `cargo doc` clean.
- **Depends on:** M01a, M01c (ids and `policy_ir`, R69)
- **Size:** L
- **Can run in parallel with:** M01b, M01f, M01m, M01n, M01o
- **Notes / [live] dependencies:** Kind names follow design/04 §2.3 exactly (R52, R59: `stop_applied`/`stop_released`, `grant_created`/`grant_revoked`, `identity_changed`/`role_changed` with a `change` value, `tool_server_*`, `tool_secret_*`, `tool_call_result`, `relay_rejected`, design/06's `agent_*` reconciler kinds; there is no `restarted`, `stopped`, `deleted`, `sandbox_exited` or `grant_consumed`); `probe_run` is in the enum now so M16b does not touch frozen core types; `Runtime::register_provider`/`rotate_provider` take `ProviderRegistration`/`ProviderRotation` (R48).

#### M01e — `fort-store` repository traits, errors and the conformance suite

- **ID:** M01e
- **Title:** Store repository traits, errors and conformance suite
- **Goal:** Every repository trait and unit-of-work method that any design doc requires, returning `fort-core` domain types and a single `StoreError` enum, plus a reusable conformance suite (`fort_store::conformance::<Repo>::run(impl)`) that any implementation — fake or SQLite — must pass. The SQLite implementation types exist and return `StoreError::NotImplemented`.
- **Read:** engineering-standards §2; design/15 §2.5 (table → trait map, shared store types, every trait and its main methods, unit-of-work table) — authoritative; architecture §C (`fort-store`); design/01 §6; design/03 §2.3; design/04 §2.8; design/05 §6; design/06 §2.9; design/08 §6.1; design/10 §2.3, §6; design/06 §3.5.1 (`desired_all` excludes `fort-probe`); RESOLUTIONS R4, R50, R53, R55, R66 (no `SettingsRepo`, `PluginRepo` or `IntegrationOutboxRepo` in v0 — tables only), R78 (store names only core or `fort-store::types` types; the store-local type list of design/15 §2.5.2), R79 (`ProbeRepo`), R80 (`commit_apply` returns `AgentIds`), R71 (`DecisionUnit.decided_by`, `principal_id: Option`, `DecideRow::{NotProbe, ProbeOnly}`), R86 and R98 (`DecisionUnit.binding_digest: Option<BindingDigest>`, bound in `decide_and_grant`'s challenge condition), R103 (`DecideRow::ChallengeMismatch` when that condition matches 0 rows; the tx rolls back), R72 (`ApprovalRepo::refuse_and_revoke`), R73 (`commit_apply` sets `agents.policy_apply_id`), R90 (`AgentRepo::refresh_intent_hashes`).
- **Owns:** `crates/fort-store/src/{lib.rs,error.rs,types.rs,maintenance.rs,repos/*.rs,conformance/*.rs,sqlite/mod.rs,plugin/mod.rs}` (trait impl shells only; `plugin` is an empty, documented module reserved for v0.x).
- **Interfaces it implements / must not change:** exactly the traits of design/15 §2.5.1/§2.5.3: `MetaRepo`, `LabelRepo`, `LedgerOutboxRepo`, `ProjectRepo`, `BundleRepo` (incl. `stage_apply`, `commit_apply`, `abort_apply`, `staged_applies`), `AgentRepo`, `SandboxMapRepo`, `RuntimeOpRepo`, `ToolServerRepo`, `ToolSecretRepo`, `ProviderRepo`, `IdentityRepo`, `StepUpRepo`, `ApprovalRepo` (incl. `refuse_and_revoke`, and `decide_and_grant` taking design/03 §2.3's `DecisionUnit` with the probe variant), `GrantRepo`, `StopRepo`, `LedgerRepo`, `ProbeRepo` (R79); `fort_store::types::{Page, PageOf, PageToken, StoreError}` and every store-local record type of design/15 §2.5.2; `Maintenance`. Every other type in a signature comes from `fort-core` (incl. `fort-core::toolhost` and `LedgerDraft`, M01d) — never from `fort-toolhost` or another workspace crate (R78). Every method is one transaction; the unit-of-work methods of design/15 §2.5.4 write their `ledger_outbox` rows themselves. No driver type or backend concept in any public signature.
- **Contracts:** ARC-009 (`arc_014_no_driver_types` passes for the new public API; ARC-014 is folded into ARC-009), ARC-010 (no query code yet; lint config from M01b applies).
- **Acceptance:** `cargo nextest run -p fort-store` (conformance suite compiles; its self-test runs it against a trivial in-module reference fake for one repo to prove the harness works); `cargo doc -p fort-store` clean.
- **Depends on:** M01c, M01d
- **Size:** L
- **Can run in parallel with:** M01h, M01i, M01j, M01m, M01n, M01o
- **Notes / [live] dependencies:** The conformance suite is the behavioural spec of each repo: idempotent `put` by hash, uniqueness constraints (one pending approval per `(agent, generation, grant_hash)`, at most one live sandbox per agent — RTM-008), outbox exactly-once semantics, gapless ledger `seq`, `decide_and_grant` refusing `via = probe` outside project `fort-probe` and any other `via` inside it (R71), `decide_rechecks_challenge_binding` (wrong digest, consumed challenge, expired challenge → `DecideRow::ChallengeMismatch`; Some/None mismatch → `Constraint("decision_binding_digest")`; each writes nothing — design/15 §7, R103), `commit_apply` moving `policy_apply_id` on a rules-only change (R73). Feature tasks that implement SQLite repos must pass it unchanged.

#### M01f — Migrations 0001 for `state.db` and `ledger.db`, SQLite open/migrate/backup skeleton

- **ID:** M01f
- **Title:** Migrations 0001 and SQLite skeleton
- **Goal:** `crates/fort-store/migrations/state/0001_initial.sql` and `migrations/ledger/0001_initial.sql` contain exactly the DDL of design/15 §2.2 and §2.3 (schema version 1, `STRICT` tables, ledger immutability triggers inside the `arc:dialect sqlite` block), embedded with `sqlx::migrate!()`; the SQLite opener sets `auto_vacuum = INCREMENTAL` on file creation and every runtime pragma of design/15 §2.1.3 on every connection (one writer + read pool of 8); `migrate` and `backup` functions exist with signatures from engineering-standards §3 and OPS-004 (bodies filled in M08i1). The `.sqlx/` offline metadata directory exists so CI builds without a database.
- **Read:** design/15 §2.1 (rules, pragmas, portable subset), §2.2 (`state.db` 0001 DDL), §2.3 (`ledger.db` 0001 DDL), §2.4 (reconciled differences), §3.1, §7 — authoritative; engineering-standards §3; design/04 §6; RESOLUTIONS R4, R26, R50, R51, R71, R72, R73; CONTRACTS ARC-011, ARC-012, ARC-013, ARC-016, LED-002, OPS-004.
- **Owns:** `crates/fort-store/migrations/**`, `crates/fort-store/src/sqlite/{pool,migrate,backup}.rs` (signatures + pool opener implemented; migrate/backup bodies return `StoreError::NotImplemented`), `crates/fort-store/tests/migrations.rs`, `.sqlx/`.
- **Interfaces it implements / must not change:** schema version 1 of both databases. After merge these two files are immutable forever (ARC-011).
- **Contracts:** ARC-011 (`arc_011_migrations_immutable` baseline), ARC-012 (`arc_012_org_id_present`), ARC-013 (the 0001 files pass `arc_013_additive_only` trivially as the baseline), ARC-016 (`arc_016_portable_lint` — zero findings on both files), LED-002 (`led_002_triggers` — UPDATE/DELETE on `entries` abort outside purge; checkpoints delete always aborts), `schema_snapshot`, `enf_008_one_pending` and `stp_one_active_stop` (index-level vectors of design/15 §7).
- **Acceptance:** `cargo nextest run -p fort-store --test migrations`: applies both sets to a temp file DB; `PRAGMA integrity_check` = ok; `sqlite_schema` dump equals `tests/snapshots/{state,ledger}_schema_v1.snap`; `cargo xtask check-migrations check-schema check-sql-portable` green.
- **Depends on:** M01a (design/15 is on main)
- **Size:** M (SQL files are counted)
- **Can run in parallel with:** M01b, M01c, M01d, M01e, M01h
- **Notes / [live] dependencies:** A2A seams ship in v0: `agents.parent_id` (NULL) and `approvals.caller_chain_json` (NULL) (design/13 §1.3); `plugins`, `labels`, `settings`, `integration_outbox` exist with no v0 producer except labels (R66: the three unused tables get no repository, fake or purge until their first feature). `approvals.widen_allowed` defaults to `0` (design/15, fail-safe). `approval_decisions` has `decided_by` (ActorRef), nullable `principal_id` and `via` in `oidc`, `slack`, `probe` with the probe CHECKs (R71; no `IN` CHECK and one probe decision per approval, R107); `agents.policy_apply_id` (R73); `refusal_reason` admits `policy_changed` (R72). L-L6 (bundled SQLite ≥ 3.45, `query!` inference for STRICT booleans) must be confirmed before merge.

#### M01g — `fort-testkit` skeleton: test clock, repository fakes, fake runtime and ledger

- **ID:** M01g
- **Title:** Testkit skeleton with repository fakes
- **Goal:** `fort-testkit` provides `TestClock`, an in-memory fake for every repository trait that passes the M01e conformance suite, a `FakeRuntime` skeleton (in-memory sandboxes/workspaces/providers, call recording, `fail_next`), a `FakeLedger` implementing `DecisionSink`/`DurableSink` (records entries, `fail_next_append`, backpressure toggle), and principal fixtures. Higher crates can now be tested without SQLite or OpenShell.
- **Read:** engineering-standards §2 ("every repository has a fake"), §7; design/06 §7.1 (`FakeRuntime` behaviour list); design/04 §2.7; design/05 §7 (principal fixtures); design/02 §13.3 (what gate tests need from fakes).
- **Owns:** `crates/fort-testkit/src/{lib.rs,clock.rs,fixtures.rs,repos/*.rs,runtime.rs,ledger.rs}`, `crates/fort-testkit/tests/conformance.rs`.
- **Interfaces it implements / must not change:** implements every repo trait (M01e), `Runtime` (M01d), `DecisionSink`/`DurableSink` (M01d), `Clock` (M01c). Out-of-band helpers on `FakeRuntime` (`oob_update_policy`, `oob_start`, `oob_set_global_policy`, `oob_delete`) exist with working bodies.
- **Contracts:** ARC-009 (fakes depend on no `sqlx`; checked by check-deps), conformance for every repo (`conformance_<repo>_fake` tests).
- **Acceptance:** `cargo nextest run -p fort-testkit` — the full conformance suite passes for every fake; coverage ≥ 60 %.
- **Depends on:** M01e
- **Size:** L
- **Can run in parallel with:** M01k, M01l
- **Notes / [live] dependencies:** No fakes for `settings`, `plugins` or `integration_outbox` (no trait in v0, R66). Mock supervisor, mock gateway, fake OpenShell server, fake IdP, OTLP client, fake Docker, fake model server, fake Slack and fake API are added by the feature tasks listed in §2.3; create their files now only as `//! Added by Mxx` stubs so module lists don't conflict.

#### M01h — `proto/fort/v1`, buf, and the RBAC-003 build check

- **ID:** M01h
- **Title:** Fort API protos and the permission build check
- **Goal:** Every proto file of design/06 §2.1/§2.4 with the RPC set of design/06 §2.3 as amended by RESOLUTIONS R7 and R45, each RPC carrying `(fort.v1.permission)` and `(fort.v1.scope)` options; `buf lint` (STANDARD) passes; `fort-proto/build.rs` (crate `fort-proto`, R78) generates tonic client and server code and fails the build if any RPC lacks a permission option (RBAC-003). `buf breaking` is wired for later releases.
- **Read:** design/06 §2.1–§2.6 (the only proto text, R63; `fort-proto::rules`, R92); design/03 §2.6 and design/05 §2.14 (required fields — `Approval.decisions`/`canonical_jcs`/`grant_hash_prefix`, `BeginDecisionRequest.comment`, `Subject` oneof with issuer-bearing groups); design/04 §2.9 (ledger proto); design/08 §2.3 (provider proto); design/10 §2.4 (tool RPCs); design/16 §2.2–§2.3 (`ExplainAgent`, `RunProbe`); RESOLUTIONS R7, R8, R44, R45, R63; CONTRACTS API-003, RBAC-003.
- **Owns:** `proto/fort/v1/*.proto`, `buf.yaml`, `buf.gen.yaml` (if used), `crates/fort-proto/**` (`build.rs`, `src/lib.rs` with the generated code and `permissions.rs`, and the handwritten `src/rules.rs` declaring `MethodRule`, `RulePermission`, `RuleScope` — design/06 §2.6, R92), `.github/workflows/ci.yml` (buf job only).
- **Interfaces it implements / must not change:** the whole `fort.v1` package. RPC names per R45: `StopAgent`, `StopAll`, `ReleaseAgent`, `ReleaseAll`; `ApprovalService.{BeginDecision, GetChallenge, CancelChallenge}` and no client RPC that completes a decision (RESOLUTIONS "Step-up completion is daemon-side"); `PolicyService.ExplainAgent` (`agents:read`, AGENT scope) and `SystemService.RunProbe` (`system:admin`) from design/16 — their handlers return `UNIMPLEMENTED` until M16a/M16b; `SystemService.{Health, GetAuthConfig}` declare `none`; `PolicyService.GetRule`; `LedgerService.ListStreams`; `ProjectService`; `IdentityService` additions of R7; client-streaming `RegisterProvider`/`RotateProvider`; `ToolService` secret/log/restart RPCs.
- **Contracts:** API-003 (`buf lint` job; `buf breaking --against` the last release tag, skipped until the first tag), RBAC-003 (`rbac_003_build_fails_without_permission` — fixture proto without the option makes `build.rs` fail naming the method; V10 of design/06 §7.2; `step_up` value reserved, no v0 RPC uses it).
- **Acceptance:** `buf lint` clean; `cargo build -p fort-proto` generates code; `cargo tree -p fort-proto` shows no workspace crate except `fort-core` (R92); `cargo nextest run -p fort-proto -E 'test(rbac_003)'`; a generated `permissions.rs` table lists every RPC with its permission and scope source (consumed by M08g).
- **Depends on:** M01a, M01d (`rules::RulePermission` names `fort_core::Permission` and `Permission::ALL`, R92, R95)
- **Size:** L (proto text ≈ 900 lines copied from the design docs)
- **Can run in parallel with:** M01b, M01e, M01f, M01i, M01j, M01m, M01n, M01o
- **Notes / [live] dependencies:** RESOLUTIONS wins over any proto sketch in docs 03/04/05/08 that still uses pre-R7/R45 names; align the sketch in the same PR (doc change, listed). R47 fixes the ledger RPC scope sources.

#### M01i — Vendored OpenShell protos and the `fort-openshell` skeleton

- **ID:** M01i
- **Title:** Vendored OpenShell protos and adapter skeleton
- **Goal:** OpenShell v0.1.5 `proto/` vendored under `third_party/openshell/proto/` with `NOTICE` (Apache-2.0 attribution, upstream commit `bdb956f`), generated by `fort-openshell/build.rs` into client and server stubs; the crate's module tree (`client`, `compile`, `middleware`, `interceptor`, `otlp`, `profiles`, `render`) exists with public types and typed-error stubs; `OpenShellRuntime` implements `Runtime` returning `RuntimeError::NotImplemented`.
- **Read:** architecture §B (`fort-openshell` row), §C; openshell-extension-points §2, §4, §6, §7, §11; design/02 §14 (middleware modules); design/04 §1 (otlp placement); design/06 §3.18 (client, compile modules); design/07 §2.5; design/08 §2.4, §2.6; design/11 §3.8; RESOLUTIONS R22, R32.
- **Owns:** `third_party/openshell/**`, `crates/fort-openshell/**` (skeleton only: `build.rs`, `src/lib.rs`, every module's `mod.rs` and public type declarations).
- **Interfaces it implements / must not change:** the adapter's public surface consumed by `bins/fortd` (constructors for the middleware server, interceptor servers, OTLP receiver, `OpenShellRuntime`, compile and render entry points). No OpenShell type appears in any public signature that other crates call — they take/return `fort-core` types (ARC-001).
- **Contracts:** ARC-001 (`check-deps` rule from M01b passes: only this crate depends on the generated protos and `opentelemetry-proto`).
- **Acceptance:** `cargo build -p fort-openshell` with no system `protoc` (the pure-Rust `protox` compiler, as fort-proto); `cargo nextest run -p fort-openshell`; `third_party/openshell/NOTICE` names the upstream licence and commit; a test asserts the descriptor set contains `openshell.middleware.v1.SupervisorMiddleware`, the gateway interceptor service and `openshell.v1.OpenShell`.
- **Depends on:** M01a, M01d
- **Size:** M (vendored and generated code exempt)
- **Can run in parallel with:** M01e, M01h, M01j
- **Notes / [live] dependencies:** Use a generated client (not `openshell-sdk`), design/06 D1.

#### M01j — Warden crate skeletons: policy, cedar, inspect, gate, approvals

- **ID:** M01j
- **Title:** Warden crate skeletons
- **Goal:** The five `fort-warden-*` crates expose their documented public API with typed-error stubs: re-exports of core's `PolicyIr`/`RuntimeIntent` (`fort-warden-policy::ir`, R69), `PolicyEngine`, `Verdict` (incl. `Error` variant), `Diagnostic`/`DiagCode`, `compile`/`validate`/`diff`/`hash` signatures (design/01); `CedarEngine` implementing `PolicyEngine`; inspect's `HttpView`, `ParseLimits`, `McpMessage`, `ParseError`, `CanonicalCall` and `GrantHash` (re-exported from core, R69), `parse_mcp`, `canonical_call`, `grant_hash`, `call_hash` (design/02 §2.5); the gate's `Gate` type, config and `ToolCallGate` impl stub (design/02 §4.1, §9); the approvals `ApprovalBook` facade, `StopSet`, sweeper and decide signatures incl. `decide(DecisionInput)` (`DecisionInput` built only from core types, R86), `CurrentAsk` and `CurrentAskResult` (both in `book`, R84, R86), `decide_probe`, `take_probe_decider`, `ProbeDecider` (no public constructor), `rebase` and `set_probe_project` (design/03 §2.2, §2.8; R71, R72, R84), implementing the core `StopSwitch` and `GenerationListener` and taking injected `PermissionCheck` and `ReconcileTrigger` (R78); `CompileEnv.engine: Arc<dyn PolicyEngine>` so warden-policy never depends on warden-cedar (R78). A `ReferenceEngine` type (reference evaluator wrapped as `PolicyEngine`) is declared for tests.
- **Read:** design/01 §2.7–§2.11, §3.1 (`CompileEnv`), §6.1; design/02 §2.5, §4.1, §9, §14; design/03 §2.1, §2.2, §2.8, §5; architecture §B dependency table and "Type placement"; RESOLUTIONS R69, R71, R72, R78, R84, R86; design/07 §2.2 (`control_plane` module of the gate crate); design/01 Issues 2–3 (`CompileEnv`, `DeployContext`, `load_authz`, `export`).
- **Owns:** `crates/fort-warden-policy/src/**`, `crates/fort-warden-cedar/src/**`, `crates/fort-warden-inspect/src/**`, `crates/fort-warden-gate/src/**`, `crates/fort-warden-approvals/src/**` (skeleton files per each doc's module layout; bodies return `NotImplemented`).
- **Interfaces it implements / must not change:** `PolicyEngine` per design/01 §2.9 (incl. `load_authz`, `export`, `decide_model_call` reserved); `ToolCallGate` (core); `ControlPlaneGuard` impl type in `fort-warden-gate::control_plane`.
- **Contracts:** ARC-002 (only `fort-warden-cedar` depends on `cedar-policy`), ARC-003 (inspect has no async/I/O deps).
- **Acceptance:** `cargo build -p fort-warden-policy -p fort-warden-cedar -p fort-warden-inspect -p fort-warden-gate -p fort-warden-approvals`; `cargo xtask check-deps` green; `cargo doc` clean for all five.
- **Depends on:** M01c, M01d
- **Size:** L
- **Can run in parallel with:** M01e, M01h, M01i, M01k, M01m, M01n, M01o
- **Notes / [live] dependencies:** Module files follow the layouts exactly (design/01 §6.1, design/02 §14, design/03 §2.8) so feature cards can own them file by file; also create the stub `fort-warden-policy/src/card/mod.rs` (filled by M16a). `RuntimeIntent` is design/01 §2.8 only (R62); the gate's `LoadedBundle` carries `ir: Arc<PolicyIr>` (core type) and there is one active bundle plus a probe-only `ProbeSlot`, no per-sandbox bundle map (R58, R60, R70). `fort-warden-policy` must not redeclare any IR type (R69).

#### M01k — Platform crate skeletons A: config, authn, authz, ledger, notify-slack

- **ID:** M01k
- **Title:** Platform skeletons: config, identity, ledger, Slack
- **Goal:** `fort-config` holds the complete `fortd.toml` schema (every section and key with type, default and validation from each design doc's §5) and the CLI config types, with TOML loading and `FORT_*` env overrides implemented; `fort-authn`, `fort-authz`, `fort-ledger` and `fort-notify-slack` expose their documented types, traits and error enums with typed-error stubs; workspace dependencies exactly as the architecture §B table (authz → authn; notify-slack → authn and warden-approvals; authn → proto; ledger's `verify-only` feature without the store, R78).
- **Read:** design/06 §5 (file schema and section owners), design/02 §9, design/03 §5, design/04 §5, design/05 §2.2, §2.3, §5, design/07 §5, design/08 §5, design/09 §5, design/10 §5, design/11 §5, design/12 §5 (forced values); design/04 §1 (ledger module layout); design/05 module layout (§6 end); design/03 §2.8 (Slack modules); RESOLUTIONS R37, R40.
- **Owns:** `crates/fort-config/**` (full implementation: types, defaults, validation, load, env override), `crates/fort-authn/src/**`, `crates/fort-authz/src/**`, `crates/fort-ledger/src/**`, `crates/fort-notify-slack/src/**` (skeletons).
- **Interfaces it implements / must not change:** `fort_config::{DaemonConfig, CliConfig, load}`; per-section structs named after their owning doc; `keys.rs` declares `KeyPurpose` and the key-file paths of R25/R37 (registry body and uniqueness checks: M15c); no key can make an enforcement error allow (SEC-008 second clause).
- **Contracts:** SEC-008 (`sec_008_config_schema_has_no_fail_open_key` — reflection test over `DaemonConfig`'s schemars schema: no key named or documented as fail-open/allow-on-error; `gate.jwt.required = false` only accepted when `FORT_DEV=1`, ENF-002), OPS-018 (`config_invalid_is_typed_error` — invalid config yields `ConfigError` mapped to exit 78 by the bin later).
- **Acceptance:** `cargo nextest run -p fort-config` (defaults snapshot equals the union of every design doc's §5 table; unknown keys rejected; env override precedence); coverage ≥ 60 %; other crates build and document cleanly.
- **Depends on:** M01c, M01d, M01e, M01h
- **Size:** L
- **Can run in parallel with:** M01g, M01j
- **Notes / [live] dependencies:** Paths default to design/11 §3.3/§3.5 (R37). Where a design doc's key name conflicts with design/06 §5's owner table, the owner doc wins; list conflicts in the PR.

#### M01l — Platform crate skeletons B: toolhost, reconciler, api, operator-mcp, cli, bins

- **ID:** M01l
- **Title:** Platform skeletons: toolhost, reconciler, API, MCP, CLI, bins
- **Goal:** `fort-toolhost` (`ToolHost` trait, `ToolServerSpec`, `ToolHostError`, `ToolSecrets`, relay types, and the `forbidden` module's `build_forbidden`/`ForbiddenBuild`/`ForbiddenCache` (with `refresh_interfaces`, R96)/`HostInterfaces`/`SystemInterfaces` signatures — R88, R99), `fort-reconciler` (`Reconciler::spawn`, `Handle` with `enqueue`, `enqueue_all`, `deploy_probe`, `remove_probe` and the core `ReconcileTrigger` impl — R79; config), `fort-api` (router registering every service with handlers that return `ApiError::NotImplemented` → `UNIMPLEMENTED` + `ErrorDetail`), `fort-operator-mcp` (`serve`, `McpConfig`, `DaemonClient`), `fort-cli` (clap tree of every command in design/06 §2.11 + design/11 §2.1 with R44 spelling, each returning a typed "not implemented" error) and both bins composing them. `fortd` starts, logs "not implemented" for each unwired component and exits 1; `fort --help` prints the full command tree.
- **Read:** design/10 §2.2–§2.5 (the only `ToolHost`, incl. `subscribe`); design/06 §2.10, §2.11, §3.1, §3.5.1 (`deploy_probe`/`remove_probe`, start-up cleanup), §3.11 ("Gate registry calls"), §3.18; architecture §B dependency table; design/10 §3.10 (`forbidden` module, R88); RESOLUTIONS R78, R79, R88, R89, R96, R97, R99, R101, R104; design/09 §2.1–§2.3; design/11 §2.1; RESOLUTIONS R40, R44; CONTRACTS ARC-004.
- **Owns:** `crates/fort-toolhost/src/**`, `crates/fort-reconciler/src/**`, `crates/fort-api/src/**`, `crates/fort-operator-mcp/src/**`, `crates/fort-cli/src/**`, `bins/fortd/src/{main.rs,wiring/*.rs}`, `bins/fort/src/main.rs`.
- **Interfaces it implements / must not change:** `fort-reconciler::config_drift::ConfigDriftWatcher::spawn` stub (body: M15d); the composition seams: `bins/fortd/src/wiring/<component>.rs` has one `pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError>` per component (gate, interceptor, otlp, relay, toolhost, slack, providers, api, reconciler, ledger, approvals, probe) so later tasks own one file each (§2.3); `wiring/probe.rs` also declares `pub(crate) async fn cleanup(deps: &Deps, runs: Vec<ProbeIds>, lock: ProbeMutex, tasks: &TaskTracker)`, written here as its final one-line body — a call to `fort_reconciler::probe::startup_probe_cleanup(&ReconcilerDeps, Arc<dyn ProbeRepo>, Vec<ProbeIds>, ProbeMutex, &TaskTracker) -> u32` (`ProbeMutex` = `Arc<tokio::sync::Mutex<()>>`, declared in `fort_reconciler::probe`, R101), which wraps `cleanup_probe_leftovers(&ReconcilerDeps, &dyn ProbeRepo, &[ProbeIds]) -> Result<u32, ReconcileError>`; this card freezes both signatures (and `ReconcilerDeps`, which is `Clone`, `ReconcileError` and `ProbeMutex`) and M08e bodies them (called by M08i2's start-up runtime task before `Reconciler::spawn`; R79, R89, R97, R101). The reconciler, API, CLI and operator MCP use the generated client/server from `fort-proto` (R78).
- **Contracts:** ARC-004 (`check_deps_bins_composition_only` green; bins contain only `main` and private wiring), RBAC-003 (router registers exactly the RPCs of the generated permission table — `api_router_covers_every_rpc` test).
- **Acceptance:** `cargo build --workspace`; `cargo run -p fort -- --help` snapshot (`insta`) lists every command of design/06 §2.11 and design/11 §2.1 with R44 spelling; `cargo nextest run -p fort-api -p fort-cli`; `cargo xtask check` green.
- **Depends on:** M01h, M01e, M01d, M01i, M01j, M01k (it composes both bins from every skeleton and names `fort_config::CliContext`)
- **Size:** L
- **Can run in parallel with:** M01g
- **Notes / [live] dependencies:** `fort-cli` is listed in architecture §B (design/06 D12).

#### M01m — Contract coverage and PR size checks

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **Status:** **Parked** until after M2 (owner, 2026-10-25); not part of M1.
- **ID:** M01m
- **Title:** Contract coverage and PR size checks
- **Goal:** `cargo xtask check-contracts` proves mechanically that a task tested what its card promised, so the owner does not have to (AGENTS.md "Review model"). It reads every card in `docs/build-plan.md` (ID → the contract IDs in its **Contracts** field and its **Size**) and every ID in `docs/CONTRACTS.md`, and scans `crates/**`, `bins/**` and `xtask/**` (excluding `xtask/tests/fixtures/**`) for `// contract: <ID>` tags on test functions, reading only the leading ID (`// contract: ARC-011 (baseline; …)` is ARC-011); tags on `#[ignore]`d tests do not count. It fails when (a) a tag names an ID that is not in CONTRACTS.md; (b) in CI, a pull request that changes `crates/`, `bins/`, `xtask/`, `proto/` or `third_party/` has no card ID at the start of its title (`M04b (SPA-xxx): …`); or (c) in CI on a pull request for a card, a contract in that card's **Contracts** field has no tagged test added or modified in the PR's diff, unless the card marks it "(tested in Mxxy)" or "(existing test)". It also prints, without failing: the PR's changed lines of non-generated code against the card's size (counted as AGENTS.md step 8 says), and a repo-wide list of contracts with no test yet. `cargo xtask check` runs it as an eleventh step.
- **Read:** AGENTS.md "How to work a task" and "Review model"; this plan §1.1 (size), §1.2 (the **Contracts** field format), §1.4, §1.5; CONTRACTS.md (ID format `<AREA>-<nnn>`); the M01b card and `xtask/src/{check,rules}.rs` (how steps and rule tables are added).
- **Owns:** `xtask/src/contracts.rs`, `xtask/src/contracts/**`, `xtask/src/rules/contracts.rs`, `xtask/tests/contracts.rs`, `xtask/tests/fixtures/contracts/**`, one step added in `xtask/src/check.rs`, one subcommand in `xtask/src/main.rs` (including its `NAMES` entry), one `mod` line each in `xtask/src/lib.rs` and `xtask/src/rules.rs`, and the `check` job in `.github/workflows/ci.yml` (passes the PR title, and fetches the base ref deep enough for a merge base). M01h edits a different job (buf) in the same file; rebase in merge order.
- **Interfaces it implements / must not change:** CLI `cargo xtask check-contracts [--card <ID>] [--base <ref>]`; with no `--card`, the card comes from the `FORT_PR_TITLE` environment variable that CI sets, and outside a PR only checks (a) and prints the report. `--base` defaults to `origin/main`; with an empty diff against `--base`, (c) is skipped and only (a) runs. A title `FU (SPA-xxx): …` (a follow-up PR with no card) satisfies (b) and skips (c). Existing `cargo xtask` subcommands are unchanged.
- **Contracts:** ARC-018 (`arc_018_card_contracts_have_tests` — a fixture card listing a contract with no tagged test in the diff fails naming the card and the ID; `arc_018_unknown_contract_tag` — a tag naming a missing ID fails; `arc_018_pr_title_names_card` — a fixture PR touching `crates/` without a card ID fails). The size report is informational and tested by `size_report_excludes_generated` (no contract).
- **Acceptance:** `cargo nextest run -p xtask --test contracts`; `cargo xtask check-contracts --card M01c --base <the commit before M01c's merge>` passes (M01c's ENF-010 and ENF-004 tests carry tags); a fixture PR title `M99z (SPA-0): x` with a missing tag fails; `cargo xtask check` green with eleven steps.
- **Depends on:** M01b, M01c, M01n (all three of M01o, M01n and M01m edit `xtask/` and `ci.yml`; they run in that order)
- **Size:** M
- **Review tier:** A (it changes the enforcement machinery: `.github/**` and `xtask/**`)
- **Can run in parallel with:** M01d, M01e, M01h, M01j
- **Notes / [live] dependencies:** Added 2026-10-24 when the owner adopted the review model. Cards written before then name tests in their **Contracts** field; the check keys on the contract IDs, not the test names. A contract may be satisfied by a test in another crate (e.g. `xtask`), so the scan is workspace-wide. Doctests count when the tag is in the doc comment of the item that holds the `compile_fail` block.


#### M01o — Harden the CI checks against bypasses

- **ID:** M01o
- **Title:** Harden the CI checks against bypasses
- **Goal:** Close the bypasses of `cargo xtask check` that the 2026-10-24 retroactive review proved: each one let a contract violation pass with exit code 0. After this task, each listed bypass has a negative fixture under `xtask/tests/fixtures/` that fails with a message naming its contract. Specifically:
  1. **File walkers** skip `target`, `third_party`, `node_modules` and dot-directories only at the repository root. Under `crates/` and `bins/`, every file a module tree can reach is scanned, including folders named `target/`, `generated/` or `fixtures/` inside `src/`. `include!`/`include_str!` of a non-`.rs` file, and `#[path]` pointing outside the crate or at a non-`.rs` file, fail (ARC-008, ARC-009, ARC-010, TLH-014, OPM-003).
  2. **`.cargo/config.toml`** may contain only the `xtask` alias: no `[env]`, `[build]`, `[target]` or other `[alias]` entries. The generated clippy configuration reaches clippy through an argument that `.cargo/config.toml` cannot override (ARC-003, ARC-010).
  3. **Exclusive-crate rules** (ARC-001 OpenShell/OTLP protos, ARC-002 cedar, ARC-009 sqlx) check every member's full normal and build dependency closure (`cargo tree -e normal,build --target all`), not only direct dependencies. A `path` dependency must point at a workspace member, and the root `Cargo.toml` may not use `[workspace] exclude`, `[patch]` or `[replace]` (ARC-005, ARC-017).
  4. **Source rules** match text with whitespace removed (`clippy :: disallowed_methods`). A `*_tests.rs`/`tests.rs` file counts as test code only when its parent declares it under `#[cfg(test)]`. TLH-014 and OPM-003 also catch function-pointer references (`let f = X::release_all`) and method names passed to `macro_rules!` invocations. In `fort-warden-inspect`, any path through `std::fs`, `std::net` or `std::process`, including an aliased `std` (`use std as s`), fails (ARC-003).
  5. **SQL rules**: a renamed import of an sqlx query macro (`use sqlx::query as q`) and direct `sqlx_macros::` use fail. Migration folders other than `migrations/state` and `migrations/ledger` fail, and so do `.sql` files outside `fort-store`. SQL keywords outside the store match case-insensitively (ARC-009, ARC-011, ARC-013, ARC-016).
  6. **Size exemptions** apply only to listed generated outputs and to `tests/fixtures/`, never to a `src/**/generated` or `src/**/fixtures` folder (ARC-008).
  7. **CI tools are version-pinned:** `cargo-nextest`, `cargo-deny` and `cargo-llvm-cov` install as `tool@x.y.z`, each a release at least two weeks old.
  8. **Advisory ignores are scoped:** `deny.toml` `[bans]` allows `rsa` only as a dependency of `openidconnect`, and `crypto-bigint` 0.5 only through `elliptic-curve` under `openidconnect`, so a new crate pulling either in fails `cargo deny`.
- **Read:** AGENTS.md ("Review model": Tier A by path); CONTRACTS ARC-001…ARC-017, TLH-014, OPM-003; the M01b card; `xtask/src/{fsutil,size,source_rules,tools,check}.rs`, `xtask/src/rules/**`, `xtask/src/deps/**`, `xtask/src/sql/**`; `deny.toml`; `.github/workflows/ci.yml`. The retroactive review findings (from the owner's coordinating session) are pasted into the session brief; reproduce each one as a fixture before fixing it.
- **Owns:** `xtask/**`, `.cargo/config.toml`, `deny.toml`, the tool-install steps of `.github/workflows/ci.yml`, and this card and the M01n card in `docs/build-plan.md`.
- **Interfaces it implements / must not change:** the `cargo xtask` subcommands and their exit codes are unchanged; only the rules become stricter. Rule tables stay as data in `xtask/src/rules*`.
- **Contracts:** the existing tests of ARC-001, ARC-002, ARC-003, ARC-005, ARC-008, ARC-009, ARC-010, ARC-011, ARC-013, ARC-016, ARC-017, TLH-014 and OPM-003 gain one negative fixture per bypass above, each named `<contract>_bypass_<what>` (e.g. `arc_008_bypass_target_dir_in_src`).
- **Acceptance:** `cargo nextest run -p xtask`; every bypass fixture fails with a message naming its contract; `cargo xtask check` and `cargo deny check` are green on `main`'s code; the CI log shows each pinned tool version.
- **Depends on:** M01b
- **Size:** L
- **Review tier:** A
- **Can run in parallel with:** M01d, M01e, M01h, M01j
- **Notes / [live] dependencies:** Added 2026-10-24 from the retroactive review of PRs #1, #6 and #8. The Facts pathspec and Tier A path list in AGENTS.md were already widened to `xtask/**`, `.cargo/**`, `clippy.toml` and `rustfmt.toml` in the commit that added this card. Prefer structural fixes (scan everything reachable, check full closures) over adding more name patterns. Runs before M01n and M01m, which also edit `xtask/` and `ci.yml`.

#### M01n — Code hygiene checks: writing, unused dependencies, duplicates, mutation testing, security scans

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **Status:** **Parked** until after M2 (owner, 2026-10-25); not part of M1.
- **ID:** M01n
- **Title:** Code hygiene checks
- **Goal:** One CI job, `hygiene`, plus `cargo xtask hygiene` to run it locally, fails a pull request that adds any of the following:
  1. **Prose lint** on Markdown lines changed in the PR, using Vale with a Fort style in `.vale/styles/Fort/`. It enforces the mechanical writing rules: an AI-vocabulary word list, em and en dashes, curly quotes, filler phrases, chatbot phrases, title-case headings, and a plain-word list. Passive "by" constructions are warnings only. Code blocks, inline code, Mermaid and ASCII diagrams, and tables are skipped. Unchanged lines are never reported.
  2. **Unused dependencies**, via `cargo-machete`. The M1 skeleton crates' declared-but-unused dependencies are removed in this task, and the task that first uses each one re-adds it. A dependency that must stay goes in `[package.metadata.cargo-machete] ignored` with a comment naming the card that will use it.
  3. **Duplicate code**, via `jscpd`. Clones of 50 tokens or more that touch lines changed in the PR fail. Scope is `crates/**/src`, `bins/**/src` and `xtask/src`, excluding `*_tests.rs`, `tests/` and fixtures. The repo-wide duplication percentage is printed.
  4. **Mutation testing on the diff**, via `cargo-mutants --in-diff`, on the crates the PR changes. A missed mutant fails, except in files listed in a reviewed `.cargo/mutants.toml` exclusion with a reason. Timeout and unviable mutants don't count.
  5. **Security scans**: Semgrep (`p/rust` and `p/secrets`, run with `--metrics=off`) on changed files, and gitleaks on the PR's commits. A `.gitleaks.toml` allowlist covers OpenShell `gateway-token-id` UUIDs and the spike's `SPIKE-` placeholder keys.
  6. **Writing rules for people and agents**: a new "Writing" section in `docs/engineering-standards.md` states Fort's prose rules for docs, PR descriptions, owner briefs and doc comments, in Fort's own words. It credits pstack `unslop` (MIT) as the source. AGENTS.md step 7 points to it.

  `knip` is not added, because Fort has no JavaScript or TypeScript. Add it in the task that creates the TypeScript dashboard (logged as a follow-up).
- **Read:** AGENTS.md; `docs/engineering-standards.md`; pstack `unslop` rules (`~/.claude/plugins/cache/cursor-plugins/pstack/*/skills/unslop/SKILL.md`, or https://github.com/cursor/plugins/tree/main/pstack/skills/unslop); the retroactive review's tool results (pasted into the session brief); `.github/workflows/ci.yml`; `xtask/src/{main,check}.rs`.
- **Owns:** `.vale.ini`, `.vale/**`, `.jscpd.json`, `.gitleaks.toml`, `.cargo/mutants.toml`, `xtask/src/hygiene.rs`, `xtask/src/hygiene/**`, `xtask/tests/hygiene.rs`, `xtask/tests/fixtures/hygiene/**`, one subcommand in `xtask/src/main.rs`, one `mod` line in `xtask/src/lib.rs`, the new `hygiene` job in `.github/workflows/ci.yml`, the "Writing" section of `docs/engineering-standards.md`, one sentence in AGENTS.md step 7, and the `[dependencies]` and `[package.metadata.cargo-machete]` tables of member `Cargo.toml` files (removals only).
- **Interfaces it implements / must not change:** CLI `cargo xtask hygiene [--base <ref>]`, where `--base` defaults to `origin/main`. Every tool is pinned to an exact version at least two weeks old: Vale, `jscpd` (run via `npx` with a pinned Node), `cargo-machete`, `cargo-mutants`, Semgrep and gitleaks. Existing subcommands are unchanged. `hygiene` is not a step of `cargo xtask check`, because it needs non-Rust tools.
- **Contracts:** none. The checks are tested with fixtures: `hygiene_prose_changed_lines_only`, `hygiene_unused_dep_fails`, `hygiene_new_clone_fails`, `hygiene_missed_mutant_fails`, `hygiene_gitleaks_allowlist`.
- **Acceptance:** `cargo nextest run -p xtask --test hygiene`; `cargo xtask hygiene` is green on `main` after the unused-dependency removals; the `hygiene` CI job is green on this PR and prints each tool's version.
- **Depends on:** M01o
- **Size:** L
- **Review tier:** A
- **Can run in parallel with:** M01d, M01e, M01h, M01j
- **Notes / [live] dependencies:** Added 2026-10-24 at the owner's request. Before this task the retroactive review measured 0.13 % duplication, 182 unused skeleton dependencies, an 85 % mutation score for fort-core and fort-store (37 missed mutants, fixed by the core/store follow-up PR), no real secrets (114 false positives) and two Semgrep info notes. After merge, the owner adds `hygiene` to the required checks.
---

## 5. Feature milestones M2–M17

### M2 — Policy language, compiler and Cedar tool engine (design/01)

Crates: `fort-warden-policy`, `fort-warden-cedar` (tools module). Coverage bar 80 % (policy). Cedar's authorisation module for humans is M07d.

#### M02a — Bundle source, canonical form and strict YAML

- **ID:** M02a
- **Title:** Bundle source, canonical form and strict YAML
- **Goal:** Read a policy repo directory or tar into the canonical bundle form, compute its `sha256` hash identically on every platform, and parse each YAML document with the strict dialect (no anchors, aliases, merge keys, tags, duplicate keys, explicit nulls, multi-docs; size and depth limits) into spanned values ready for schema validation.
- **Read:** design/01 §2.1–§2.3, §3.1 steps 1–3, §2.11 (diagnostic codes E01xx), §7.1, §9 [decision] 1 (`saphyr`); CONTRACTS POL-001, POL-021.
- **Owns:** `crates/fort-warden-policy/src/source/{layout,normalize,tar,hash}.rs`, `src/yaml/{parse,spanned}.rs`, `src/diag.rs`, `tests/vectors/bundle/**`, sibling tests.
- **Interfaces it implements / must not change:** `BundleSource`, `bundle_hash()`, the `Diagnostic` type from M01j (unchanged).
- **Contracts:** POL-001 (T-POL-001-a…f; `-f` runs on the CI matrix Linux x86_64, arm64 and a macOS job), POL-021 (T-POL-021-a).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(pol_001) | test(pol_021)'`; golden `basic.sha256` reviewed by the owner; fuzz target `fuzz_targets/yaml_parse.rs` builds and runs 60 s in CI without panic.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M02d, M02e, M02f, M05a, M06a, M07a1, M07b, M07d
- **Notes / [live] dependencies:** none.

#### M02b — Schema documents and reserved keys

- **ID:** M02b
- **Title:** Policy schema documents and reserved keys
- **Goal:** Deserialise every document kind of schema_version 1 (root, project, agent, egress, tool_access, tool_server, ruleset, rule, predicate, JSONPath) from spanned YAML with unknown-field rejection, required fields, and every reserved key (POL-012, POL-020, R28, A2A seams `exposes`, `calls`, `parent`) rejected with "not yet supported". Project names follow R12.
- **Read:** design/01 §2.4 (full schema), §2.5–§2.6 (worked examples), §2.11, §7.1–§7.2 (T-POL-002/003/011/012/020); RESOLUTIONS R12, R13 (`command` required), R28; design/13 §1.3.
- **Owns:** `crates/fort-warden-policy/src/schema/*.rs`, `tests/vectors/schema/**`.
- **Interfaces it implements / must not change:** schema types consumed by `resolve/` (M02c); must not change `PolicyIr` (M01j).
- **Contracts:** POL-002 (T-POL-002-* ≥ 25 fixtures), POL-003 (T-POL-003-a), POL-011 (T-POL-011-a), POL-012 (T-POL-012-a), POL-020 (T-POL-020-a).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(pol_002) | test(pol_003) | test(pol_011) | test(pol_012) | test(pol_020)'`; both worked examples parse with zero diagnostics; diagnostics point at the exact span (`insta` snapshots of rendered diagnostics).
- **Depends on:** M02a
- **Size:** L
- **Can run in parallel with:** M02d, M02e, M02f
- **Notes / [live] dependencies:** L-B4 (workspace name limit) — if the spike changes the limit, R12's regex changes here.

#### M02c — Resolution, security checks and the compile pipeline

- **ID:** M02c
- **Title:** Policy resolution, security checks and compile pipeline
- **Goal:** Do three things.
  1. Resolve references: rulesets, tool servers, declared tools and kinds.
  2. Run every security check:
     - backend overlap (POL-007) against the full forbidden set, including every listener address (R75); an IPv6 CIDR that contains IPv4 space (`::/0`, mapped, compatible, NAT64, 6to4) overlaps the IPv4 entries it contains (design/01 `cidr` row; use `IpNet::overlaps_ipv4`, not the network address);
     - provider-host overlap (POL-013);
     - egress protocol and relay-only MCP (POL-014);
     - regex bounds (POL-015);
     - env checks;
     - opaque TCP per O9;
     - E0209 unless `CompileEnv.allow_reserved_projects` (R74).
  3. Orchestrate `compile(bundle, CompileEnv) -> Result<PolicyIr, Vec<Diagnostic>>` end to end.
- **Read:** design/01 §2.7–§2.8, §2.11 (E0209), §3.1, §3.4, §7.2, Issues 2, 9, 12; design/10 §3.10 (backend-host set); RESOLUTIONS R14, R15, R41, R74, R75, O9; CONTRACTS POL-004, POL-007, POL-013, POL-014, POL-015, POL-023.
- **Owns:** `crates/fort-warden-policy/src/resolve/{refs,tools,kinds}.rs`, `src/checks/{hosts,backends,env}.rs`, `src/compile.rs`, `tests/vectors/security/**`.
- **Interfaces it implements / must not change:** `compile`, `validate`, `CompileEnv` (M01j); `checks/providers.rs` is M10b's.
- **Contracts:** POL-004 (resolution half: `pol_004_provider_names_resolve` — undeclared provider name ⇒ diagnostic; compile half in M10b), POL-007 (T-POL-007-a…h except -h, which is M10b), POL-013 (T-POL-013-a), POL-014 (T-POL-014-a; also `sec_006_mcp_only_via_relay` — SEC-006 → POL-014), POL-015 (T-POL-015-a), POL-023 (compile half: undeclared tools never reach the IR's allow sets — `pol_023_undeclared_tool_absent_from_ir`); `reserved_project_only_with_flag` (E0209 for `fort-probe` by default; compiles with `allow_reserved_projects`; nothing else differs).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(pol_004) | test(pol_007) | test(pol_013) | test(pol_014) | test(pol_015) | test(pol_023) | test(sec_006) | test(reserved_project)'`; worked example A compiles to an IR whose JSON snapshot is reviewed; coverage of the crate ≥ 80 % after this card.
- **Depends on:** M02b
- **Size:** L
- **Can run in parallel with:** M02e, M02f, M03b, M03c
- **Notes / [live] dependencies:** L-D3 (path selection) does not change the IR (design/01 §9 #5), only the adapter mapping in M08c.

#### M02d — IR, runtime intent and the reference evaluator

- **ID:** M02d
- **Title:** Policy IR, runtime intent and reference evaluator
- **Goal:** Implement the `PolicyIr` builder, `ir_hash`, the pure `intent_hashes(&RuntimeIntent, LandlockCompatibility) -> Result<IntentHashes, HashError>` (design/06 §3.4; moved from the adapter, R78) and the `RuntimeIntent` derivation (what the adapter consumes) over the core IR types (R69), and the normative engine-neutral reference evaluator with its argument conversion rules; wrap it as `ReferenceEngine: PolicyEngine` for tests. Decision precedence, malformed-value handling and determinism are proven by property tests.
- **Read:** design/01 §2.7–§2.9, §3.2 (normative reference semantics), §7.3 (decision vectors), §7.4 (T-POL-008-a/b, T-POL-009-a, T-POL-016-a, T-POL-022-a reference side, T-POL-023-a); RESOLUTIONS R33 (reason slugs), R69; CONTRACTS POL-008, POL-009, POL-016, POL-022, POL-023.
- **Owns:** `crates/fort-warden-policy/src/ir/{build,runtime,hash}.rs`, `src/eval/{resolve,convert,reference}.rs`, `src/engine.rs`, `tests/vectors/decisions/**`.
- **Interfaces it implements / must not change:** core IR types unchanged — builders and `ir_hash` only (`PolicyIr`, `RuntimeIntent` are declared in `fort-core::policy_ir` by M01c, R69; design/01 §2.8 is the only definition and design/06 §3.12.2 copies it, R62); `PolicyEngine`, `Verdict` (M01j shapes; additive helper functions only).
- **Contracts:** POL-008 (T-POL-008-a, T-POL-008-b), POL-009 (T-POL-009-a), POL-016 (T-POL-016-a), POL-022 (reference side: `pol_022_reference_vectors` — V-SRE-01…18 and V-SUP-01…08 exact), POL-023 (T-POL-023-a), POL-010 (`Verdict` carries engine id, bundle hash, IR version — T-POL-010-a against `ReferenceEngine`).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(pol_008) | test(pol_009) | test(pol_010) | test(pol_016) | test(pol_022) | test(pol_023)'`; proptest cases ≥ 10,000 per property in CI's nightly profile, 1,000 on PRs.
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M02a, M02b, M02c, M05a, M06a
- **Notes / [live] dependencies:** Vectors are built from IR fixtures directly so this card does not wait for the compiler.

#### M02e — Policy diff and widening classification

- **ID:** M02e
- **Title:** Policy diff and widening classification
- **Goal:** `diff(from: &PolicyIr, to: &PolicyIr) -> DiffReport` classifying every change with its D-code, reporting every widening (never truncated) and treating anything it cannot prove non-widening as a widening. Used by `fort policy diff`, `ApplyBundle` (O1 step-up on widening) and the operator MCP `policy_diff`.
- **Read:** design/01 §3.6, §2.11 (D-codes), §7.4 (T-POL-017-a/b); RESOLUTIONS O1, O9 (TCP egress additions are widenings), R55 (a removed and re-added project, agent or tool server is a delete plus a create, never a change); CONTRACTS POL-017.
- **Owns:** `crates/fort-warden-policy/src/diff/{model,agents,rules,egress,report}.rs`, `tests/vectors/diff/**`.
- **Interfaces it implements / must not change:** `diff`, `DiffReport` (M01j).
- **Contracts:** POL-017 (T-POL-017-a, T-POL-017-b using the reference evaluator as oracle).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(pol_017)'`; report JSON snapshot for worked example A → A + one widened rule.
- **Depends on:** M02d
- **Size:** M
- **Can run in parallel with:** M02a, M02b, M02c, M02f
- **Notes / [live] dependencies:** none.

#### M02f — Cedar tool-decision engine

- **ID:** M02f
- **Title:** Cedar tool-decision engine
- **Goal:** `CedarEngine` generates the Cedar schema and policies for agent tool decisions from the IR (per-tool actions, slots, facts, ask as `forbid` + annotation), validates them in strict mode (warnings are errors), and decides tool calls with exactly the reference evaluator's outcome; every evaluation or request-validation error is a deny.
- **Read:** design/01 §2.9, §2.10, §3.5, §3.7, §7.4 (T-POL-008-c, T-POL-018-a/b, T-POL-022-a), §9 [decision] 7–8; CONTRACTS POL-008, POL-010, POL-018, POL-022.
- **Owns:** `crates/fort-warden-cedar/src/{engine.rs,validate.rs,tools/*.rs}` and tests (not `src/authz/*`, which is M07d).
- **Interfaces it implements / must not change:** `PolicyEngine::{id, load, decide_tool_call, export}` for `CedarEngine`; `authorize`/`load_authz` keep delegating to `authz::*` stubs.
- **Contracts:** POL-018 (T-POL-018-a, T-POL-018-b), POL-022 (T-POL-022-a: differential proptest vs `ReferenceEngine`, 100k cases nightly / 5k on PRs), POL-010 (T-POL-010-a for `CedarEngine`, `id() == "cedar@4.14.x"`), POL-008 (T-POL-008-c, all satisfied forbids reported).
- **Acceptance:** `cargo nextest run -p fort-warden-cedar`; decision vectors V-SRE-*/V-SUP-* pass under Cedar; coverage ≥ 80 % for the tools module; `cargo xtask check-deps` (ARC-002) green.
- **Depends on:** M02d
- **Size:** L
- **Can run in parallel with:** M02a, M02b, M02c, M02e
- **Notes / [live] dependencies:** L-L1 (Cedar 4.14 API names, `reason()` completeness, decimal equality). If L-L1 differs, follow design/01 §9 [live] 1 fallbacks recorded in the spike report.

### M3 — MCP inspection, canonical call, grant hash, attestation (design/02 §5, §7)

**Gate: M0 sign-off** (L-D6, L-E3, L-C5, L-C6). Crate: `fort-warden-inspect` (pure: no I/O, no async, ARC-003; coverage 80 %), plus `fort-core::attest`.

#### M03a — Strict JSON parser and limits

- **ID:** M03a
- **Title:** Strict JSON parser and limits
- **Goal:** A strict JSON deserialiser into `JsonValue` that rejects invalid UTF-8, BOM, trailing data, duplicate keys, lone surrogates, depth > 64, > 100,000 values, strings > 1 MiB, non-finite numbers and magnitudes above 2^53−1, with typed errors; plus `ParseLimits` and the error → reason-code map.
- **Read:** design/02 §5.2, §8.2, §13.1 (number vectors R1, R3), §16 [decision] (2^53); RESOLUTIONS R17; CONTRACTS MCP-005, MCP-006, MCP-007.
- **Owns:** `crates/fort-warden-inspect/src/{json,limits,error}.rs`, `fuzz/fuzz_targets/json.rs`, tests.
- **Interfaces it implements / must not change:** `JsonValue`, `ParseError`, `ParseLimits` (M01j).
- **Contracts:** MCP-006 (`mcp_006_*` vectors + `mcp_006_differential_serde_json` proptest: for inputs both accept, values are equal), MCP-007 (vectors R1, R3), MCP-005 (fuzz target, no panic, no timeout: 10 min weekly in M04e's `fuzz.yml`; 60 s on PRs by the SPA-318 CI job; until that job exists, 60 s locally with the output on the PR — owner decision on #102).
- **Acceptance:** `cargo nextest run -p fort-warden-inspect -E 'test(mcp_006) | test(mcp_007)'`; `cargo +nightly fuzz run json -- -max_total_time=60`; `cargo xtask check-deps` (ARC-003) green.
- **Depends on:** M1, M0 sign-off
- **Size:** M
- **Can run in parallel with:** M03d, M04d, M08a, M08c, M08d, M08g, M09a
- **Notes / [live] dependencies:** none beyond the gate.

#### M03b — HTTP view, revision selection, JSON-RPC classification

- **ID:** M03b
- **Title:** MCP HTTP rules, revision selection and JSON-RPC classification
- **Goal:** `parse_mcp(&HttpView, &ParseLimits) -> Result<McpMessage, ParseError>` handling POST bodies (single request or 2025-03-26 batch of 1–64 with no `initialize`), GET streams and DELETE as transport operations, `MCP-Protocol-Version` selection exactly as OpenShell v0.1.5, and `tools/call` extraction with `params` limited to `name`, `arguments`, `_meta`.
- **Read:** design/02 §5.1, §5.3, §5.4, §13.2; RESOLUTIONS R16, R18; openshell-extension-points §3; spike L-D5, L-D6, L-D7; CONTRACTS MCP-001, MCP-008, MCP-009, ENF-021.
- **Owns:** `crates/fort-warden-inspect/src/{http,revision,jsonrpc,toolcall,model}.rs`, `fuzz/fuzz_targets/parse_mcp.rs`, tests.
- **Interfaces it implements / must not change:** `parse_mcp`, `HttpView`, `McpMessage`, `McpToolCall` (M01j).
- **Contracts:** MCP-001 (§13.2 vectors), MCP-008 (revision vectors), MCP-009 (GET/DELETE vectors), ENF-021 (parse side: extra `params` keys ⇒ `ParseError::ToolCallParamsUnsupported`; gate maps it in M04b — `enf_021_params_extra_keys_rejected`), MCP-005 (fuzz target `parse_mcp`).
- **Acceptance:** `cargo nextest run -p fort-warden-inspect -E 'test(mcp_001) | test(mcp_008) | test(mcp_009) | test(enf_021)'`; fuzz 60 s on PRs.
- **Depends on:** M03a
- **Size:** M
- **Can run in parallel with:** M03c, M03d, M02c
- **Notes / [live] dependencies:** L-D5 (GET/DELETE admission) and L-D6 (headers real clients send) — vectors must include each client's observed headers from `spike/fixtures/`.

#### M03c — Canonical call, grant hash, call hash and `cargo xtask vectors`

- **ID:** M03c
- **Title:** Canonical call, grant hash and cross-platform vectors
- **Goal:** RFC 8785 serialisation of `{server, tool, arguments}` (server from the request target, never the body; `id` and `_meta` excluded), `grant_hash` with the fixed byte encoding, `call_hash`, and `cargo xtask vectors` that reproduces design/02 §13.1 and the ledger's `call` vector byte for byte on every CI platform.
- **Read:** design/02 §5.5, §13.1; design/04 §7.1 (`call` vector), Issues 8; CONTRACTS MCP-002, MCP-003, MCP-004, MCP-010.
- **Owns:** `crates/fort-warden-inspect/src/{canonical,grant}.rs`, `xtask/src/vectors.rs`, `xtask/vectors/canonical/*.json`, tests.
- **Interfaces it implements / must not change:** `canonical_call`, `grant_hash`, `call_hash`, `ServerRef`, `GrantHash` (M01j).
- **Contracts:** MCP-002 (`mcp_002_server_from_target`), MCP-003 (§13.1 JCS vectors), MCP-004 (vectors + `mcp_004_grant_hash_domain_separation` proptest: different agent or generation never collides), MCP-010 (`cargo xtask vectors` on x86_64, arm64, macOS).
- **Acceptance:** `cargo xtask vectors` exits 0 on all three CI platforms; `cargo nextest run -p fort-warden-inspect -E 'test(mcp_002) | test(mcp_003) | test(mcp_004)'`; crate coverage ≥ 80 %.
- **Depends on:** M03a
- **Size:** M
- **Can run in parallel with:** M03b, M03d, M02c
- **Notes / [live] dependencies:** L-E3 (retry byte-identity) is the premise of the grant hash; if it differed, the owner's decision in the spike report defines the canonical form used here.

#### M03d — Attestation codec in `fort-core::attest`

- **ID:** M03d
- **Title:** Attestation codec (sign and verify)
- **Goal:** The pure, shared implementation of the claims-based relay attestation: `sign(key, claims) -> HeaderValue` and `verify(keys, header, request_view, now, window) -> Result<Verified, AttestError>` with key id, freshness window, body/method/path/query binding and the reserved `x` claim; interop vectors in `xtask/vectors/attest/*.json` that both the gate (M04c) and the relay (M12c) run.
- **Read:** design/02 §7 (all), §3.2; design/10 §3.7 steps 2–6; design/13 §2.5 (claim `x`, absent in v0); RESOLUTIONS R3; CONTRACTS ENF-005, ENF-024 (deny stamps), TLH-001.
- **Owns:** `crates/fort-core/src/attest.rs` (bodies), `crates/fort-core/src/attest_tests.rs`, `xtask/vectors/attest/**`.
- **Interfaces it implements / must not change:** `attest::{sign, verify, Claims, AttestError, AttestKey}` as frozen in M01c and amended by the retro-review follow-up (`AttestError::VerdictNotAllow`, `AttestKey::new(Zeroizing<[u8; 32]>)`, `Freshness::accepts`) and by ENF-024 (owner decision D3, 2026-10-23). `verify` runs design/02 §7.2 steps 1–7 and calls `check_claims` for steps 5–7; an `Ok` is `Verified::Allow` or `Verified::HandshakeDenial` (a well-formed deny stamp, `vd = deny` with `rc` and `ids`), which the relay answers and never forwards (design/10 §3.7 step 7a), so callers `match` on `Verified`, never act on `is_ok()` alone; `vd = ask` is `VerdictNotAllow` and malformed claim combinations are `Malformed`; `verify_never_accepts_a_reserved_verdict` covers `ask` (drop its `NotImplemented` arm). **Prerequisite (done by SPA-328, PR #107, owner decision (a)):** `Claims` carries `rc`, `ids: JsonRpcIds = One(RpcId) | Batch | Null` and optional `aid`/`generation`; `Claims::check_shape` holds the design/02 §7.1 shape rules; `check_claims` and `verify` return `Verified { Allow(AllowClaims), HandshakeDenial(DenyStamp) }`, so no allow-shaped value exists for a deny stamp; `AttestError::NotAllow` is gone (`ask` is `VerdictNotAllow`). This card fills `sign` and `verify` against that interface.
- **Contracts:** ENF-005 (codec half: `enf_005_attest_roundtrip`, `enf_005_deny_claims_need_rc` — `sign` accepts `vd = "deny"` only with an `rc` claim and `rc` only with `vd = "deny"`; `vd = "ask"` refused in v0 (`VerdictNotAllow`); `vd = "deny"` without the deny-stamp fields → `Malformed`), ENF-024 (codec half: deny-stamp vectors in `xtask/vectors/attest` — positive: single id, batch ids, `ids = null`, unknown sandbox without `aid`/`gen`; negative: deny without `rc` or `ids`, `rc`/`ids` with allow, allow without `aid`/`gen`, unknown `vd` → Malformed in both `sign` and `verify`), TLH-001 (verification algorithm: `tlh_001_vectors` — body tamper, path swap, method swap, sandbox swap, stale −31 s, future +6 s, wrong kid, malformed; positive cases: past −30 s and future +5 s accepted at the window edges, design/02 §9).
- **Acceptance:** `cargo nextest run -p fort-core -E 'test(attest)'`; the design/02 §7.3 vector reproduced exactly; constant-time MAC comparison (`subtle`/`hmac::verify_slice`).
- **Depends on:** M1, M0 sign-off, the attest interface follow-up (SPA-328)
- **Size:** S
- **Can run in parallel with:** M03a, M03b, M03c, M04d
- **Notes / [live] dependencies:** L-C5 (header written with OVERWRITE) and L-C6 (body/path byte identity). Single-use `did` enforcement is the relay's (TLH-006, M12c), not the codec's.

### M4 — Gate and supervisor-middleware shell (design/02 §2–§4, §6, §8)

**Gate: M0 sign-off** (L-C1…C10). Crates: `fort-warden-gate` (coverage 80 %), `fort-openshell::middleware`.

#### M04a — Gate state, registry, routing, method rules and reason codes

- **ID:** M04a
- **Title:** Gate state, registry, routing and method rules
- **Goal:** The gate's in-memory state (sandbox bindings incl. staged generations, agents with their project name, the single **active** bundle and the probe-only `ProbeSlot {project, bundle, tap}` — R58, R60, R70 — and the stop view) behind lock-free swaps; the `GateRegistry` implementation used by the reconciler, API and interceptor shell to bind/unbind sandboxes and stage bundles, incl. `active()`, `load_bundle(hash, ir, ids)` building `LoadedBundle.agents`/`servers` from the `AgentIds` map and calling `ApprovalBook::rebase` right after the swap (R72, R80), `stage_deployment(&AgentRef, …)` creating the `AgentView` (project name included), `load_probe_bundle`/`unload_probe_bundle` calling `ApprovalBook::set_probe_project` (R84), and the gate's `CurrentAsk` returning `NotGoverned` for probe agents; target routing (relay paths → server, `/agents/<ulid>/mcp` → `arc_deny_a2a_not_enabled`); the non-`tools/call` method rules; and the reason-code constructors.
- **Read:** design/02 §4.1, §4.3, §8.1; design/03 §3.10.1 (rebase); design/13 §1.3 (A2A path seam); design/16 §3.2 (probe slot); design/06 §3.11 ("Gate registry calls"); RESOLUTIONS R9, R16, R33, R58, R60, R61 (uppercase ULID route pattern), R70, R72, R80, R84; CONTRACTS ENF-001, ENF-006, ENF-010, ENF-019.
- **Owns:** `crates/fort-warden-gate/src/{state,registry,route,methods,codes}.rs`, tests.
- **Interfaces it implements / must not change:** `GateRegistry` (core); `Gate::new(GateDeps)` (M01j).
- **Contracts:** ENF-001 (`enf_001_unknown_sandbox`, `enf_001_stale_generation`, `enf_001_staged_update_accepted`, `enf_001_request_before_create_returns`, `enf_001_staged_create_first_wins` at the state layer), ENF-006 (`enf_006_methods` default list incl. `notifications/cancelled`), ENF-010 (`enf_010_codes_property` over every constructor), ENF-019 (registry side: staged/live tuple lookup used by `ValidateConfig` — `enf_019_registry_lookup`), `gate_registry_active_returns_loaded_ir` (`active()` is `None` before the first `load_bundle`, then the loaded hash/IR, never the probe slot), `gate_registry_ids_map` (a new agent's first call after `load_bundle(…, ids)` + `stage_deployment(&AgentRef, …)` passes step 1; an IR agent missing from `ids` → `GateError::IdsMismatch`; R80). The `rebase` call inside `load_bundle` is exercised with the real book by M04c's `enf_023_tightening_supersedes_pending_and_run_grants`.
- **Acceptance:** `cargo nextest run -p fort-warden-gate -E 'test(enf_001) | test(enf_006) | test(enf_010) | test(enf_019) | test(gate_registry)'`.
- **Depends on:** M02d, M03b
- **Size:** M
- **Can run in parallel with:** M05e, M06g, M07e1, M08h
- **Notes / [live] dependencies:** L-C3 (entry config value types) decides how `generation` is read from the Struct.

#### M04b — Gate pipeline: admission to verdict

- **ID:** M04b
- **Title:** Gate pipeline: admission to verdict
- **Goal:** `evaluate()` from admission to the per-item verdict and combination: in-flight caps, ledger slot reservation (backpressure, unavailable, disk critical), the sandbox identity check, then one bundle snapshot — the probe slot for agents of project `fort-probe` (selected before an active bundle is needed, R60, R74), otherwise the active bundle — the entry's `bundle_hash` is identity only, rules always come from the active bundle (R58, ENF-023) — stop switch first, parse, signals (raise only), limiter seam, policy per item, transport and method verdicts, deadline, fault handling (every error → `arc_fail_*`), and log hygiene. No grants or approvals yet (ask returns a placeholder `Ask` without opening, completed in M04c).
- **Read:** design/02 §4.2 (steps 0–6, "The active bundle decides"), §6 (concurrency, timeouts, budget), §8, §13.3, §15; design/04 §2.7 (`DecisionSink::try_reserve`); RESOLUTIONS R17, R18, R35, R58, R60, R74; CONTRACTS ENF-003, ENF-004, ENF-011, ENF-013, ENF-015, ENF-021, ENF-022, LED-005, LED-019.
- **Owns:** `crates/fort-warden-gate/src/pipeline/{mod,admit,lookup,inspect,decide}.rs`, tests.
- **Interfaces it implements / must not change:** `ToolCallGate::evaluate` for `Gate`.
- **Contracts:** ENF-003 (`enf_003_stop_first`), ENF-004 (`enf_004_adversarial_signals` proptest), ENF-011 (`enf_011_fault_injection`), ENF-013 (`enf_013_log_scrub` at `RUST_LOG=trace`), ENF-015 (`enf_015_deadline` with TestClock and a slow fake store), ENF-021 (`enf_021_tools_call_extra_params_denied`; with it `enf_tools_call_without_arguments_evaluates_as_empty_object` — the gate always passes `Some` (absent `arguments` is `{}` and allowed; `"arguments": null` is denied `arc_deny_mcp_tool_call` at parse), design/02 §4.3, R91, R94), ENF-022 (`enf_022_inflight_caps` + `gate_overload` summary through `FakeLedger`), LED-005 (`led_005_backpressure` → `arc_fail_ledger_backpressure`), LED-019 (gate side: `led_019_disk_critical_denies` → `arc_fail_ledger_disk`), ENF-023 (`pol_rule_change_applies_without_redeploy` — apply a rules-only bundle adding a deny; the next call of a running agent whose entry still names the old bundle is denied with no `UpdateConfig`; `enf_023_removed_agent`), POL-006 (gate half: the entry hash is compared, never evaluated), `tru_probe_slot_isolated` (the probe slot is used only for agents of `fort-probe`, R60), `tru_probe_runs_without_active_bundle` (no active bundle: probe agents are evaluated against the slot; other agents get `arc_fail_policy_unloaded`, R74).
- **Acceptance:** `cargo nextest run -p fort-warden-gate -E 'test(enf_003) | test(enf_004) | test(enf_011) | test(enf_013) | test(enf_015) | test(enf_021) | test(enf_022) | test(enf_023) | test(pol_rule_change) | test(tru_probe) | test(led_005) | test(led_019)'`.
- **Depends on:** M04a, M03c
- **Size:** L
- **Can run in parallel with:** M10c1, M10c2, M10c3, M17c
- **Notes / [live] dependencies:** L-C8 (OpenShell timeout semantics) informs the default `gate.deadline` (400 ms within the 500 ms registration timeout). ENF-024: until M04c, `deny_unrecorded` returns a plain `Deny`; the LED-005/LED-019 admission tests use a `tools/call` body so they stay `DECISION_DENY` after M04c adds the handshake hook.

#### M04c — Gate pipeline: grants, approvals, batches, attestation and records

- **ID:** M04c
- **Title:** Gate pipeline: grants, approvals, batches and attestation
- **Goal:** Complete the pipeline: on ask consume a matching grant atomically (all-or-none for batches; a `run` grant only while the current ask still allows run grants, R72) or open/reuse an approval via the `ApprovalBook`; declined cooldown; batch rules; attestation on allow only (and the deny stamp of a handshake denial, ENF-024), stripping agent `x-fort-*` headers and writing one `x-fort-attest` with OVERWRITE; the `tool_call_decided`/`mcp_decided` record in design/04 §2.3's `McpDecision` form (R59): `items[]` with per-item call, hashes, verdict, rule ids, `approval_id`/`grant_id`; envelope `decision` with the active bundle hash, engine id, union of rule ids and `approval_ids`/`grant_ids`; `deployment_bundle_hash` from the entry; and `ProbeTap` delivery of allowed probe `report` calls (design/16 §3.2 step 5).
- **Read:** design/02 §4.2 steps 7–9, §4.4, §4.5, §7, §10, §13.3; design/04 §2.2–§2.3 (`DecisionRecord`, `McpDecision`, `McpItem`); design/03 §2.2, §3.2, §3.4, §3.10.1; RESOLUTIONS O8 (decided at M0: HTTP 403 for `tools/call`); design/02 §8.4 item 6, CONTRACTS ENF-024; RESOLUTIONS R59, R72; CONTRACTS ENF-005, ENF-007, ENF-008, ENF-012, ENF-016, ENF-017, ENF-018, LED-006, POL-010.
- **Owns:** `crates/fort-warden-gate/src/pipeline/{grant,finish}.rs`, `src/{attest,record}.rs`, tests; plus the one-line `arc_fail_ledger_*` hook in `pipeline/admit.rs` (`deny_unrecorded` → `finish::handshake_answer`, ENF-024; the file stays M04b's).
- **Interfaces it implements / must not change:** uses `ApprovalBook` (M05a) and `attest::sign` (M03d) unchanged.
- **Contracts:** ENF-005 (`enf_005_attest_on_allow_only`), ENF-024 (`enf_024_handshake_denials`), ENF-007 (`enf_007_once_grant_concurrency`, 64 concurrent retries), ENF-008 (`enf_008_reuse_pending`), ENF-012 (`enf_012_batch`), ENF-016 (`enf_016_strip_agent_headers`), ENF-017 (`enf_017_grant_never_overrides_deny` + batch proptest), ENF-023 (gate half: `enf_023_tightening_supersedes_pending_and_run_grants` with the real `ApprovalBook` and a fake store), ENF-018 (`enf_018_declined_cooldown`), LED-006 and POL-010 (`led_006_gate_record_fields` — every item and the envelope as design/04 §2.3; a 3-item batch records 3 items and 2 `approval_ids`).
- **Acceptance:** `cargo nextest run -p fort-warden-gate`; crate coverage ≥ 80 %; the attest interop vectors (`xtask/vectors/attest`) pass from the gate side.
- **Depends on:** M04b, M05a, M05b, M03d, M03c
- **Size:** L
- **Can run in parallel with:** M08i2
- **Notes / [live] dependencies:** O8 decided at M0 (owner, 2026-10-23): HTTP 403 for blocked `tools/call`, no `gate.deny_mode` key. Handshake denials go through `handshake_answer` (ENF-024, design/02 §8.4 item 6; vectors `enf_024_handshake_denials`).

#### M04d — Supervisor-middleware shell and mock supervisor

- **ID:** M04d
- **Title:** Supervisor-middleware shell and mock supervisor
- **Goal:** The tonic `SupervisorMiddleware` service on `127.0.0.1:7444` (TLS with the local CA leaf): `Describe` (protocol 1.0, contract capability, one `HTTP_REQUEST/PRE_CREDENTIALS` binding, `max_payload_bytes`, `expected_audience`), `ValidateConfig` (gateway-kind JWT, four-key config against the registry), `EvaluateHttpRequest` (extension JWT verification, sandbox-id cross-check, mapping to `EgressRequest` and from `GateDecision`, drain on shutdown); and `MockSupervisor` in testkit that drives it like OpenShell. Wires the gate into `fortd`.
- **Read:** design/02 §2.1–§2.4, §3 (mapping), §6.4, §9 (`[gate]` config), §14 (middleware modules); openshell-extension-points §2; RESOLUTIONS R5, R34, R37 (key paths); CONTRACTS ENF-001, ENF-002, ENF-014, ENF-019, ENF-020.
- **Owns:** `crates/fort-openshell/src/middleware/**`, `crates/fort-testkit/src/supervisor.rs`, `bins/fortd/src/wiring/gate.rs`, tests.
- **Interfaces it implements / must not change:** hosts any `Arc<dyn ToolCallGate>`; never depends on `fort-warden-gate` (architecture §B).
- **Contracts:** ENF-002 (`enf_002_jwt_sandbox_mismatch`), ENF-014 (`enf_014_jwt_matrix`: none / expired / wrong aud / wrong typ / HS256 / gateway kind on Evaluate / supervisor kind on ValidateConfig / bad sub), ENF-019 (`enf_019_validate_config` 4-key matrix), ENF-020 (`enf_020_describe` + manifest snapshot), ENF-001 (shell half: unknown sandbox mapped before gate — `enf_001_shell_maps_context`).
- **Acceptance:** `cargo nextest run -p fort-openshell -E 'test(enf_)'` using `MockSupervisor`; TLS handshake with the test CA; `gate.jwt.required = false` rejected unless `FORT_DEV=1`.
- **Depends on:** M1, M0 sign-off
- **Size:** L
- **Can run in parallel with:** M03a, M03d, M08a, M08c, M08d, M08g, M09a
- **Notes / [live] dependencies:** L-C1 (JWT claims and header), L-C2 (who calls ValidateConfig), L-C3 (config Struct types), L-B6 (JWKS cross-check kept or dropped). The shell's own denials (JWT-sandbox mismatch, entry config, misregistration, header abuse, timeout, draining) stay HTTP 403 even for handshake requests — they are ENF-024's listed residuals; only the core pipeline converts (design/02 §8.4 item 6).

#### M04e — Gate benchmark and fuzz jobs

- **ID:** M04e
- **Title:** Gate benchmark and fuzz CI jobs
- **Goal:** A reproducible gate benchmark (design/02 §13.3 `enf_009_bench`: 200 req/s per sandbox × 20 sandboxes, 30 % asks with grants) reporting p50/p99 through the mock supervisor, run as a non-blocking CI alert on PRs and a blocking job before release; weekly fuzz jobs for every inspect fuzz target (owner, 2026-11-04: Actions minutes).
- **Read:** design/02 §6.3, §13.3; engineering-standards §7; CONTRACTS ENF-009, MCP-005.
- **Owns:** `crates/fort-warden-gate/benches/**`, `.github/workflows/{bench,fuzz}.yml`.
- **Interfaces it implements / must not change:** none.
- **Contracts:** ENF-009 (`enf_009_bench` p99 < 20 ms on the reference runner), MCP-005 (weekly fuzz `json`, `parse_mcp`, 10 min each).
- **Acceptance:** `cargo bench -p fort-warden-gate --bench gate` prints p99; the `bench` workflow posts the number on PRs and fails the `release` workflow if p99 ≥ 20 ms.
- **Depends on:** M04c
- **Size:** S
- **Can run in parallel with:** M16a, M16b, M18a
- **Notes / [live] dependencies:** none.

### M5 — Approvals, grants, step-up orchestration, stop switch (design/03)

Crate: `fort-warden-approvals` (coverage 80 %), store repos, `ApprovalService`.

#### M05a — Approval model and the in-memory book

- **ID:** M05a
- **Title:** Approval state machine and in-memory book
- **Goal:** The approval state machine (every transition, terminal states final) and the `ApprovalBook` the gate uses on the hot path: pending index with open-or-reuse, per-agent and total caps, per-agent rate limit, sharded grant index with atomic consume (once and run grants, all-or-none), declined-cooldown index, startup rebuild from the store; index changes only after the store unit of work commits.
- **Read:** design/03 §2.1, §2.2, §3.1, §3.2, §3.4, §3.9, §3.11, §7.3; design/02 §4.4–§4.5; CONTRACTS APR-004, APR-007, APR-009, APR-010, APR-014, APR-015, ENF-007, ENF-008, ENF-018.
- **Owns:** `crates/fort-warden-approvals/src/{model.rs,book/*.rs}`, tests.
- **Interfaces it implements / must not change:** `ApprovalBook` facade (M01j); store unit-of-work traits (M01e) unchanged.
- **Contracts:** APR-004 (`apr_004_once_consumed_once`, `apr_004_run_grant_scope`), APR-007, APR-009 and APR-010 (`apr_007_009_010_caps`: 21st pending per agent, 501st total, 11th per minute), APR-014 (`apr_014_rebuild`), APR-015 (`apr_015_widen_only_if_rule_allows`), ENF-007 and ENF-008 (book side: `apr_state_machine_property`), ENF-018 (`apr_declined_index_cooldown`).
- **Acceptance:** `cargo nextest run -p fort-warden-approvals -E 'test(apr_004) | test(apr_007) | test(apr_014) | test(apr_015) | test(apr_state_machine)'`.
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M02a, M02d, M05c, M06a, M07a1
- **Notes / [live] dependencies:** L-E3 underpins grant matching (via `grant_hash`); this card uses `GrantHash` opaquely and does not wait for M0.

#### M05b — Deciding, eligibility, expiry, clock and safe rendering

- **ID:** M05b
- **Title:** Approval decisions, eligibility, expiry and rendering
- **Goal:** The common decision path (§3.3) building a `DecisionUnit` (decision + grant + outbox rows) for the store, RBAC and anti-self-approval eligibility (rule (a) via `agents.policy_apply_id`, R73), step-up binding checks (incl. mapping the store's `DecideRow::ChallengeMismatch` to `BookError::BindingMismatch`, R103), generation supersede, the policy rebase after an apply (§3.10.1, R72), the probe-only `decide_probe`/`take_probe_decider` path that updates the in-memory grant index ([decision] O10 mechanics, R71), the expiry sweeper with clock-regression detection, the ledger outbox drafts for every approval kind, and safe argument rendering shared by Slack, CLI and MCP.
- **Read:** design/03 §2.2, §3.3, §3.6 (binding fields), §3.8, §3.9, §3.10, §3.10.1, §3.12, §3.14, §3.16, §6.2, §7.3–§7.5; design/16 §3.2 step 4; RESOLUTIONS R4, R36, R71, R72, R73, R98, R103, O2, O10; CONTRACTS APR-001, APR-002, APR-003, APR-005, APR-006, APR-008, APR-011, APR-016, APR-017, APR-018, APR-019.
- **Owns:** `crates/fort-warden-approvals/src/{decide,eligibility,sweeper,render,notify,outbox,rebase,probe,refuse}.rs`, tests. By owner decision (see Notes) also: `opening_apply` on `fort-core::approval::Approval` and `OpenApproval`, `crates/fort-store/migrations/state/0002_approvals_opening_apply.sql`, its read/write and check in `crates/fort-store/src/sqlite/{approvals.rs,approvals/rows.rs}` and the testkit `FakeStore`, the `StepUpRepo::create` open-cap filter (SQLite `stepup.rs`, FakeStore, trait doc), their `.sqlx` entries, conformance cases and the schema snapshot.
- **Interfaces it implements / must not change:** `ApprovalBook::decide(DecisionInput)` and the core `StepUpProof` it consumes (design/03 §2.2, §2.4 — R86) and the core `ApprovalNotifier` unchanged; `GenerationListener` (core) implemented over `supersede`; `ApprovalBook::set_probe_project` and the tri-state `CurrentAsk` (R84); `render::approval_view(&Approval, RenderLimit) -> ApprovalView` (over the approval's stored canonical call) used by M05e (the server-rendered proto fields) and M14b; the CLI (M13c) and operator MCP (M11b) print those server-rendered fields and never link this crate (architecture §B).
- **Contracts:** APR-002 and APR-003 (`apr_rbac_self_approval_matrix`, §7.4; `apr_003_rules_only_change_blocks_author`, R73), APR-020 (`apr_020_rebase_tightening` incl. cases (vii) R83 and (viii) R84), APR-001 and TRU-003 (book side: `tru_003_probe_grant_scoped` — no public `ProbeDecider` constructor, decider taken once, non-probe approval refused, human decision on a probe approval refused, run grant visible in the index after `decide_probe`), APR-005 (`apr_005_expiry_clock`), APR-006 (unit-of-work content: `apr_006_decision_unit_contents`; crash half in M05c), APR-008 and APR-017 (`apr_008_render_snapshots`, §7.5 inputs), APR-011 (`apr_011_swap_attempts`, incl. a fake store returning `DecideRow::ChallengeMismatch` → `BindingMismatch` with no index change, R103), APR-016 (`apr_016_supersede`), APR-018 (`apr_018_clock_regression`), APR-019 (`apr_019_challenge_limits`).
- **Acceptance:** `cargo nextest run -p fort-warden-approvals`; crate coverage ≥ 80 %.
- **Depends on:** M05a
- **Size:** L
- **Can run in parallel with:** M05d, M06b, M07c
- **Notes / [live] dependencies:** O2 (strict anti-self-approval). R36 sets the challenge lifetime. O10: the probe path is implemented here as the recommendation, which the owner accepted. **Owner decisions, 2026-10-29 (reviews of PR #55):** APR-003 rule (b) checks the apply recorded on the approval at opening (`approvals.opening_apply`, migration 0002; option A, in this card); an open that entered during or waited across a `rebase` fails with `BookError::Internal` (the bundle-hash check is a follow-up with M04c); `StepUpRepo::create` counts only unexpired waiting challenges toward the cap (option B; `expire_due` is a follow-up); the card's size over L is accepted.

#### M05c — Store: approvals, grants, step-up challenges, stops, outbox (SQLite)

- **ID:** M05c
- **Title:** SQLite approval, grant, stop and outbox repositories
- **Goal:** SQLite implementations of `ApprovalRepo`, `GrantRepo`, `StepUpRepo`, `StopRepo` and `LedgerOutboxRepo` with compile-time-checked queries, passing the M01e conformance suite, and the crash-injection test proving decision + grant + outbox are atomic.
- **Read:** design/03 §2.3, §6; design/04 §6.2; design/15 §2.2 (approvals, approval_decisions, grants, step_up_challenges, stops, ledger_outbox), §2.5.3–§2.5.4 (`ApprovalRepo::{open, decide_and_grant, expire_due, refuse_for_agent, refuse_and_revoke}`, `GrantRepo::expire_due`, `StopRepo::{engage, release}`, `LedgerOutboxRepo`), §7; RESOLUTIONS R55, R57, R98, R103; engineering-standards §2–§3; CONTRACTS APR-006, APR-011, LED-017, STP-005, STP-007, ARC-010.
- **Owns:** `crates/fort-store/src/sqlite/{approvals,grants,stepup,stops,outbox}.rs`, `crates/fort-store/tests/{approvals,stops,outbox}.rs`, `.sqlx/` entries for these queries.
- **Interfaces it implements / must not change:** the M01e traits unchanged; schema unchanged.
- **Contracts:** APR-006 (`apr_006_crash_injection` — kill after each statement inside `decide_and_grant`), APR-011 (store side of check 4: the M01e conformance case `decide_rechecks_challenge_binding`, run by `conformance_approval_sqlite` — a 0-row challenge UPDATE rolls back the tx and returns `ChallengeMismatch`, R103), APR-020 (store side: `apr_020_refuse_and_revoke_conditional` — only still-pending/active rows change, outbox rows in the same tx), APR-001 (store side of R71: `apr_001_probe_decision_store_checks` — `via = probe` outside `fort-probe` → `NotProbe`, any other `via` inside it → `ProbeOnly`, nothing written; the schema CHECKs reject a probe row with a principal), LED-017 (`led_017_outbox_row_in_same_tx`, `outbox_ids_monotonic`), STP-005 (`stp_005_stop_revokes_grants_same_tx`), STP-002 (index half: `stp_one_active_stop`), ENF-008 (`enf_008_one_pending` through the repo), STP-007 (store side: `stp_007_persist_failure_surfaces_typed_error`), ARC-010 (only `query!`/`query_as!`), ARC-016 (store SQL passes `check-sql-portable`), conformance (`conformance_<repo>_sqlite`).
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(conformance_approval) | test(conformance_grant) | test(conformance_stepup) | test(conformance_stop) | test(conformance_outbox) | test(apr_006) | test(led_017) | test(stp_005) | test(apr_020) | test(apr_001)'`; `cargo sqlx prepare --check` clean.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M05a, M06c, M07e1, M08f1a, M08f1b, M08f2
- **Notes / [live] dependencies:** none.

#### M05d — Stop switch

- **ID:** M05d
- **Title:** Stop switch
- **Goal:** `StopSet` (agent and global stops, `covering(agent, ancestors)` with the reserved `arc_stop_tree`) and the stop/release orchestration: the stop takes effect in the gate's in-memory set before the call returns, persists (retrying if the store fails), refuses pending approvals, revokes grants and fails open challenges in the same transaction, signals the reconciler, and is recorded with principal, channel and reason; release never revives anything.
- **Read:** design/03 §3.13, §7.6; architecture §F6; design/06 §3.5 rows 19–22; design/13 §1.3 (`covering`, `arc_stop_tree`); RESOLUTIONS R8, R65 (release keeps the generation when the sandbox still exists); CONTRACTS STP-001, STP-002, STP-003, STP-005, STP-007, STP-008, STP-009, ENF-003.
- **Owns:** `crates/fort-warden-approvals/src/stop.rs`, tests.
- **Interfaces it implements / must not change:** `StopSet` (core data) consumed by the gate (M04b) and the core `StopSwitch` trait called by the API (M08h2), Slack (M14a) and the admin socket; step 6 enqueues covered agents through the injected core `ReconcileTrigger` (R78).
- **Contracts:** STP-001 (`stp_001_effect_before_return` with the real gate state from M04a once merged, else a fake gate view), STP-002 (`stp_002_restart` at book level: stops loaded before `ready()`), STP-003 (`stp_003_refuse_pending`), STP-005 (orchestration half), STP-007 (`stp_007_persist_failure`), STP-008 (`stp_008_release` — refused stays refused, revoked grants stay revoked; with `FakeRuntime`: sandbox kept → same generation, sandbox gone → generation + 1), STP-009 (`stp_009_ledger_entry_fields`), ENF-003 (the set the gate reads first).
- **Acceptance:** `cargo nextest run -p fort-warden-approvals -E 'test(stp_)'`.
- **Depends on:** M05a
- **Size:** M
- **Can run in parallel with:** M05b, M06b, M07c
- **Notes / [live] dependencies:** STP-004 (permissions) is enforced by the API layer (M08h2); STP-006 by the reconciler (M08e1a).

#### M05e — `ApprovalService` and daemon-side step-up orchestration

- **ID:** M05e
- **Title:** ApprovalService and daemon-side step-up
- **Goal:** The `ApprovalService` RPCs (`ListApprovals`, `GetApproval`, `WatchApprovals`, `BeginDecision`, `GetChallenge`, `CancelChallenge`) where `BeginDecision` checks eligibility up front, starts a step-up challenge through the OIDC step-up provider (M07c), and fortd itself polls the IdP (`OidcStepUp::await_proof`, core trait implemented in authn, design/03 §2.4) and commits the decision through `ApprovalBook::decide(DecisionInput{ proof, expected: challenge.binding_digest, … })` from this crate — authn never calls the book (R78); no client RPC completes a decision.
- **Read:** design/03 §2.2 (`DecisionInput`), §2.4 (the step-up interface and call sequence, R86), §2.6, §3.3, §3.5, §3.12, §7.2; design/06 §2.3 (approval rows), §2.4 (`approval_service.proto`, the only proto text — R63), §3.15; design/09 Issues 1, 4, 5; RESOLUTIONS "Step-up completion is daemon-side", R36, R45, O4; CONTRACTS APR-001, APR-011, APR-012, APR-019, API-004.
- **Owns:** `crates/fort-api/src/services/approval.rs`, `src/convert/approval.rs`, tests.
- **Interfaces it implements / must not change:** proto `ApprovalService` (M01h) unchanged.
- **Contracts:** APR-001 (`apr_001_bearer_alone_never_decides` — S13, S14), APR-011 (`apr_011_challenge_bound_to_decision`), APR-012 (S1–S11 through the fake IdP end to end), APR-019 (`apr_019_three_open_challenges`), API-004 (`api_004_list_approvals_filtered_by_scope`), APR-017 (`apr_017_get_approval_raw_bytes_hash_matches` — `GetApproval{raw: true}` returns `canonical_jcs` whose recomputed grant hash equals `grant_hash`, and every response carries `grant_hash_prefix`), APR-008 (`api_approval_arguments_rendered` — `arguments_json` is `render::approval_view` output: U+202E, U+009B, U+200B come back escaped while `canonical_jcs` stays raw; R87).
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(apr_) | test(api_004)'` with testkit fake IdP, fake repos and the real book.
- **Depends on:** M05b, M07c, M08g
- **Size:** M
- **Can run in parallel with:** M04a, M06g, M07e1, M08h
- **Notes / [live] dependencies:** L-K1 (per-IdP freshness) — the IdP setup guide notes go to design/11, not code. O4: deny also needs a step-up.

### M6 — Evidence ledger, OTLP/OCSF ingest, export and verify (design/04)

Crates: `fort-ledger` (coverage 80 %), `fort-openshell::otlp`, store ledger repo, `LedgerService`.

#### M06a — Hashing, canonical entries, sealing and keys

- **ID:** M06a
- **Title:** Ledger hashing, sealing and keys
- **Goal:** JCS wrapper with `is_canonical`, the domain-separated entry hash, genesis, `call_hash`, sealing a `LedgerRecord` into a `SealedEntry` against stream heads, and the signing-key loader with `key_id`; every golden vector of design/04 §7.1 reproduced byte for byte.
- **Read:** design/04 §2.1–§2.6, §3.1, §3.3, §7.1; RESOLUTIONS R51 (`payload_version` in `EntryCore`; golden vectors recomputed), R52, R59 (`items[]` form of `tool_call_decided`; `e2`, `e2_tampered`, `e3`, `cp1` recomputed), R54 (RFC 3339 ms timestamps in JCS); CONTRACTS LED-001, LED-008, LED-009.
- **Owns:** `crates/fort-ledger/src/{jcs,hash,keys,seal}.rs`, `tests/vectors/led_001.json`, `xtask/vectors/led_001.py` (the independent generator of design/04 §7.1, stdlib-only Python, committed so the vectors can be regenerated), tests.
- **Interfaces it implements / must not change:** ledger types in `fort-core::ledger` (M01d) unchanged.
- **Contracts:** LED-001 (`led_001_golden_vectors`, `led_001_chain_property`), LED-008 (genesis vectors), LED-009 (`led_009_non_canonical_rejected` at the seal/parse layer).
- **Acceptance:** `cargo nextest run -p fort-ledger -E 'test(led_001) | test(led_008) | test(led_009)'`; RFC 8032 key vector reproduced.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M02a, M02d, M05a, M06c, M07a1
- **Notes / [live] dependencies:** if design/04 §7.1 still shows hashes computed without `payload_version` (R51), regenerate them with an independent implementation committed as `crates/fort-ledger/tests/vectors/gen/led_001.mjs` (Node `crypto`, sorted-key JCS), update design/04 §7.1 in the same PR and mark it for owner review — the vectors are frozen at merge.

#### M06b — Single ledger writer, outbox drain and checkpoints

- **ID:** M06b
- **Title:** Ledger writer, outbox drain and checkpoints
- **Goal:** The single writer task: bounded decision queue with `try_reserve` slots (gate path), a separate lower-priority ingest queue, batching, heads that advance only after commit, the `state.db` outbox drainer (idempotent by outbox id), the free-disk thresholds, and the checkpointer (every 1,000 entries or 60 s per stream, Ed25519), plus `DurableSink::force_checkpoint` (seal a checkpoint at the stream head on demand, R70).
- **Read:** design/04 §2.7, §3.2, §3.4, §4, §5; design/02 §4.2 step 0; RESOLUTIONS R4, R35; CONTRACTS LED-003, LED-005, LED-006, LED-010, LED-013, LED-017, LED-019.
- **Owns:** `crates/fort-ledger/src/{lib.rs,writer/*.rs,checkpoint.rs,payload/*.rs}`, tests.
- **Interfaces it implements / must not change:** `DecisionSink`, `DurableSink` (core) for `LedgerWriter`; `LedgerRepo`/`LedgerOutboxRepo` (store) unchanged.
- **Contracts:** LED-003 (`led_003_checkpoint_cadence`), LED-005 (`led_005_backpressure` from the writer side), LED-006 (`led_006_decision_fields` validation on append), LED-010 (`led_010_heads_advance_only_on_commit`), LED-013 (`led_013_ingest_flood_does_not_block_decisions`), LED-017 (`led_017_outbox_idempotent`), LED-019 (`led_019_thresholds` with fake `free_bytes`), TRU-004 (writer side: `tru_004_force_checkpoint_covers_head` — returns a committed checkpoint whose `head_seq` ≥ every entry accepted before the call).
- **Acceptance:** `cargo nextest run -p fort-ledger -E 'test(led_003) | test(led_005) | test(led_006) | test(led_010) | test(led_013) | test(led_017) | test(led_019) | test(tru_004)'` with testkit fake repos and TestClock.
- **Depends on:** M06a
- **Size:** L
- **Can run in parallel with:** M05b, M05d, M06f, M07c
- **Notes / [live] dependencies:** L-H5 (event volume) sets default queue sizes.

#### M06c — Store: ledger repository (SQLite)

- **ID:** M06c
- **Title:** SQLite ledger repository
- **Goal:** `LedgerRepo` over `ledger.db` (batch append in one transaction, head reads, range and filter queries on the indexed columns, checkpoint storage, `ocsf_seen` dedupe with TTL prune, purge path that alone may delete), passing the conformance suite.
- **Read:** design/04 §2.8, §6.1, §3.8; design/15 §2.3 (ledger.db: `entries`, `checkpoints`, `ocsf_seen`, `ledger_meta`, `ledger_keys`, `streams`), §2.5.3 (`LedgerRepo::{append_batch, purge_prefix}`), §3.1 step 8, §7 (`led_002_triggers`, `led_017_redrain_idempotent`); RESOLUTIONS R22, R51; CONTRACTS LED-002, LED-010, LED-017.
- **Owns:** `crates/fort-store/src/sqlite/ledger.rs`, `crates/fort-store/tests/ledger.rs`, `.sqlx/` entries.
- **Interfaces it implements / must not change:** `LedgerRepo` (M01e).
- **Contracts:** LED-002 (`led_002_store_immutability` — UPDATE/DELETE outside `purge_prefix` aborts), LED-010 (store side: failed batch leaves no partial rows — `led_010_batch_atomic`), LED-017 (store side: `led_017_redrain_idempotent` via the `entries_source_ref` unique index), conformance (`conformance_ledger_sqlite`).
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(conformance_ledger) | test(led_002) | test(led_010)'`; `cargo sqlx prepare --check`.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M05c, M06a, M07e1, M08f1a, M08f1b, M08f2
- **Notes / [live] dependencies:** none.

#### M06d — OTLP receiver and OCSF ingest

- **ID:** M06d
- **Title:** OTLP receiver and OCSF ingest
- **Goal:** The OTLP logs `LogsService` on `127.0.0.1:7417` (cleartext h2, bearer check, limits) in `fort-openshell::otlp`, mapping OpenShell records to neutral `IngestBatch`es; and `EvidenceIngest` in the ledger: routing (sandbox → agent stream, unknown → `gateway`), dedupe on `metadata.uid`, gap → `loss` entries, OCSF summary extraction, and ack only after commit. Wires the receiver into `fortd`.
- **Read:** design/04 §2.4, §2.5, §3.5, §3.6, §7.3; architecture §F5; openshell-extension-points §7; RESOLUTIONS R22, R32; spike fixtures `spike/fixtures/{otlp,ocsf}/`; CONTRACTS LED-004, LED-007, LED-011, LED-012, LED-013.
- **Owns:** `crates/fort-openshell/src/otlp/**`, `crates/fort-ledger/src/ingest/*.rs`, `crates/fort-testkit/src/otlp.rs`, `bins/fortd/src/wiring/otlp.rs`, `crates/fort-openshell/tests/fixtures/otlp/**` (copied from the spike), tests.
- **Interfaces it implements / must not change:** `EvidenceIngest` (core); the receiver never names `fort-ledger` (it calls the core trait).
- **Contracts:** LED-004 (`led_004_dedupe_replay`, `led_004_gap_to_loss`, `otlp_fixture_from_openshell`), LED-007 (`led_007_rejects_missing_bearer`), LED-011 (`led_011_ack_after_commit`, `otlp_malformed_body`), LED-012 (`led_012_unknown_sandbox`), LED-013 (ingest queue priority, end-to-end through the receiver).
- **Acceptance:** `cargo nextest run -p fort-openshell -E 'test(led_)'` and `-p fort-ledger -E 'test(ingest)'`; the committed v0.1.5 fixtures map to the expected entries (snapshot).
- **Depends on:** M06b; M00 fixtures (L-H1…H4)
- **Size:** L
- **Can run in parallel with:** M06e, M08b, M08e, M09b
- **Notes / [live] dependencies:** L-H2 (gap as `event_name` vs attribute), L-H3 (gzip), L-C9 (`firewall_rule.type = "middleware"` for HTTP decisions; `"supervisor-middleware"` is the WebSocket event), L-G8 (`container.name` fallback).

#### M06e — Export, manifest, retention purge and startup checks

- **ID:** M06e
- **Title:** Ledger export, retention purge and startup checks
- **Goal:** Export to a directory or deterministic tar ending each stream on a fresh signed checkpoint with a signed manifest; retention purge of a checkpoint-aligned prefix with a signed `purge` entry (default keep forever, O6); and the startup checks that keep `fortd` from becoming ready on a corrupt ledger and flag a rolled-back one (SEC-007: a `ledger_rollback_suspected` entry and a failing `doctor` flag; owner decision D3 on PR #110), comparing against the checkpoint heads copied in `state.db` (passed in as data; the `state.db` table and store are SPA-332, owner decision D1).
- **Read:** design/04 §2.10, §3.7, §3.8, §3.9, §7.2 (`led_016_purge`); design/12 §3 threat on ledger rollback, §7 `sec_007`; RESOLUTIONS O6; CONTRACTS LED-002, LED-014, LED-016, LED-018, SEC-007.
- **Owns:** `crates/fort-ledger/src/{export/*.rs,retention.rs,startup.rs}`, the purge command in `crates/fort-ledger/src/writer/{queue,task,commit,mod}.rs` and the crate-private `sign_tagged` in `keys.rs` and module lines in `lib.rs` (owner decision D2 on PR #110), tests.
- **Interfaces it implements / must not change:** `export(…) -> ExportSummary`, `startup_check(…)` used by M08i2 (start-up). M08i1 checks a backup with the full `verify::verify_db`, not `startup_check`.
- **Contracts:** LED-014 (`led_014_export_manifest_signed`), LED-016 (`led_016_purge`), LED-002 (purge is the only delete path — `led_002_purge_only_delete`), LED-018 (`led_018_startup_refuses_corrupt` with corrupted fixtures: quick_check failure, broken chain tail, key mismatch), SEC-007 (`sec_007_ledger_rollback_flag`: restored older `ledger.db` ⇒ `ledger_rollback_suspected` entry and a failing health flag).
- **Acceptance:** `cargo nextest run -p fort-ledger -E 'test(led_014) | test(led_016) | test(led_018) | test(sec_007)'`; deterministic tar: two exports of the same data are byte-identical.
- **Depends on:** M06b
- **Size:** L
- **Can run in parallel with:** M06d, M06f
- **Notes / [live] dependencies:** none.

#### M06f — Offline verifier

- **ID:** M06f
- **Title:** Offline ledger verifier
- **Goal:** `fort_ledger::verify(export_dir_or_tar, public_key, baseline: Option<…>) -> VerifyReport` that runs fully offline (no store, no network), detects gaps, reordering, duplicates, tampering, truncation against the manifest and rollback or fork against a baseline with the fixed finding codes, and never panics on any input.
- **Read:** design/04 §2.10, §3.10, §7.2 (`verify_fuzz`, `verify_findings_snapshot`); CONTRACTS LED-003, LED-009, LED-015.
- **Owns:** `crates/fort-ledger/src/verify/*.rs`, `fuzz/fuzz_targets/verify.rs`, tests.
- **Interfaces it implements / must not change:** `verify` and `VerifyReport`/finding codes (design/04 §3.10) — the CLI (M13c) links only this module, no store.
- **Contracts:** LED-015 (`verify_findings_snapshot` + `verify_fuzz`), LED-009 (`led_009_verifier_rejects_unknown_field_and_kind`), LED-003 (offline half: `led_003_checkpoint_signature_verifies_with_pubkey_only`).
- **Acceptance:** `cargo nextest run -p fort-ledger -E 'test(verify) | test(led_003) | test(led_009) | test(led_015)'`; fuzz 60 s on PRs; `cargo tree -p fort-ledger -e normal --features verify-only` shows no `sqlx`, `tokio::net` or HTTP client (feature `verify-only` used by the CLI).
- **Depends on:** M06a
- **Size:** L
- **Can run in parallel with:** M06b, M06e
- **Notes / [live] dependencies:** none.

#### M06g — `LedgerService` and online queries

- **ID:** M06g
- **Title:** LedgerService: query, checkpoint, verify range, export
- **Goal:** The `LedgerService` RPCs (`QueryLedger`, `GetCheckpoint`, `VerifyRange`, `ListStreams`, streaming `ExportLedger`) with filter validation, page tokens bound to the filter, scope filtering of streams per caller, and export chunks ≤ 1 MiB.
- **Read:** design/04 §2.9, §3.11, §3.12; design/06 §2.3 (ledger rows), §2.4 (ledger proto); CONTRACTS API-004, LED-003 (online), LED-014.
- **Owns:** `crates/fort-ledger/src/query.rs`, `crates/fort-api/src/services/{ledger,ledger_export}.rs`, `src/convert/ledger.rs`, tests.
- **Interfaces it implements / must not change:** proto `LedgerService` (M01h).
- **Contracts:** API-004 (`api_004_ledger_streams_filtered`), LED-014 (online export manifest equals offline), `query_token_filter_bound` (design/04 §7.2).
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(ledger)'` and `-p fort-ledger -E 'test(query)'`.
- **Depends on:** M06b, M06f, M08g
- **Size:** M
- **Can run in parallel with:** M04a, M05e, M07e1, M08h
- **Notes / [live] dependencies:** none.

### M7 — Identity: authentication, step-up providers, authorisation (design/05)

Crates: `fort-authn`, `fort-authz` (coverage 80 %), `fort-warden-cedar::authz`, identity repos, `IdentityService`.

#### M07a1 — OIDC token validation, discovery and JWKS cache

- **ID:** M07a1
- **Title:** OIDC validation, discovery and JWKS cache
- **Goal:** Validate OIDC bearer tokens (ID token by default) per issuer: algorithm allowlist, `iss`/`aud`/`azp`/`exp`/`iat`/lifetime/skew, groups claim extraction keyed by issuer, required groups, disabled principals, first-login principal creation; discovery and JWKS caching with bounded refetch and staleness; and the testkit fake IdP's discovery, JWKS, token minting, key rotation and offline mode, used across the project.
- **Read:** design/05 §2.1, §2.2, §2.8, §3.1, §3.2, §3.6, §4, §7.1; CONTRACTS AUTH-001, AUTH-005, AUTH-006, AUTH-012.
- **Owns:** `crates/fort-authn/src/{config.rs,principal.rs,oidc/*.rs}`, `crates/fort-testkit/src/idp.rs`, tests.
- **Interfaces it implements / must not change:** `Authenticator` (M01k).
- **Contracts:** AUTH-001 (A-01, A-07, A-08, A-11, A-14), AUTH-005 (A-02…A-04, A-09, A-10), AUTH-006 (A-05, A-06, A-12), AUTH-012 (A-13).
- **Acceptance:** `cargo nextest run -p fort-authn -E 'test(auth_001) | test(auth_005) | test(auth_006) | test(auth_012)'`; fake IdP serves discovery and JWKS, mints tokens, rotates keys, goes offline (`cargo nextest run -p fort-testkit -E 'test(idp)'`).
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M07b, M07d, M02a, M05a, M06a
- **Notes / [live] dependencies:** L-K3 (group claims per IdP) — behaviour already specified; fixtures follow the spike. Split from M07a by the owner (2026-10-29, PR #58) to stay within L; the fake IdP's device and token endpoints are M07a2.

#### M07a2 — Fake IdP device-authorisation and token endpoints

- **ID:** M07a2
- **Title:** Fake IdP device and token endpoints
- **Goal:** The testkit fake IdP's device-authorisation and token endpoints that M07c and M07f test against: device code, user code and polling (`authorization_pending`, `access_denied`, `expired_token`), approve/deny controls, the device-code and refresh-token grants returning ID tokens signed by the fake's current key, and switches that leave out `nonce` or `auth_time`.
- **Read:** design/05 §2.3, §3.4, §7.3; RFC 8628 §3.4–§3.5; the M07a1 fake IdP (`crates/fort-testkit/src/idp.rs`).
- **Owns:** `crates/fort-testkit/src/idp/device.rs`, its `mod` line and route merge in `crates/fort-testkit/src/idp.rs`, its discovery fields (`device_authorization_endpoint`, `token_endpoint`), tests.
- **Interfaces it implements / must not change:** `FakeIdp`'s M07a1 surface (minting, keys, offline) unchanged; the endpoints honour `set_offline`.
- **Contracts:** none of its own; test infrastructure for AUTH-008/AUTH-010/APR-012 in M07c and M07f (self-tests `idp_device_*`).
- **Acceptance:** `cargo nextest run -p fort-testkit -E 'test(idp_device)'`; the fake IdP serves device and token endpoints, and omits `nonce`/`auth_time` on request.
- **Depends on:** M07a1
- **Size:** S
- **Can run in parallel with:** M07b, M07d
- **Notes / [live] dependencies:** none. Split from M07a (owner, 2026-10-29).

#### M07b — Local tokens, service accounts, bootstrap admin and admin socket

- **ID:** M07b
- **Title:** Local tokens, bootstrap admin and admin socket
- **Goal:** `arc_pat_` tokens for service accounts (argon2id + pepper, shown once, indistinguishable failures, revocation effective before `RevokeToken` returns, failure rate limiting), the bootstrap admin service account with a 24 h token delivered only to the invoking user's 0600 credential file, and admin-socket peer authentication with every connection and mutation ledgered.
- **Read:** design/05 §2.4–§2.7, §3.3, §7.2; RESOLUTIONS R38; CONTRACTS AUTH-002, AUTH-004, AUTH-007, AUTH-009, AUTH-013, OPS-013.
- **Owns:** `crates/fort-authn/src/{tokens/*.rs,peercred.rs,ratelimit.rs,bootstrap.rs}`, tests.
- **Interfaces it implements / must not change:** `Authenticator` for local tokens and peer credentials; bootstrap entry point used by `fort admin bootstrap` (M15b2).
- **Contracts:** AUTH-002 (T-01, T-02, T-06, T-08, T-09), AUTH-007 (T-03…T-07, T-10), AUTH-004 (`auth_004_admin_socket_peer` — integration test on a temp socket), AUTH-009 (BS-01: token never on stdout/stderr/journal; file 0600; expiry ≤ 24 h), AUTH-013 (AS-01), OPS-013 (issuing side: `ops_013_bootstrap_only_without_admin`).
- **Acceptance:** `cargo nextest run -p fort-authn -E 'test(auth_002) | test(auth_004) | test(auth_007) | test(auth_009) | test(auth_013) | test(ops_013)'`.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M07a1, M07a2, M07d
- **Notes / [live] dependencies:** L-L3 (tonic over UDS with peer creds).

#### M07c — Step-up providers: OIDC device flow (server side) and Slack linking

- **ID:** M07c
- **Title:** OIDC step-up device flow and Slack identity link
- **Goal:** `fort_authn::stepup::OidcDeviceFlow`, the implementation of the core `OidcStepUp` (design/03 §2.4, R86): fortd starts the device authorisation (nonce, `step_up_params`), holds the device code in memory only, polls the token endpoint, validates the ID token for the bound challenge (subject, `auth_time` freshness, nonce), and returns the core `StepUpProof`; `SlackVerifier::verify_slack` (design/05 §2.9) returning the same core `StepUpProof`; plus the two-sided Slack account link (user's OIDC session + a one-time code sent from their Slack account).
- **Read:** design/05 §2.9, §2.10, §3.4, §3.5, §7.3; design/03 §2.4, §3.5, §3.6; RESOLUTIONS R36, "LinkSlackUser requires proof from both sides"; CONTRACTS APR-001, APR-012, AUTH-010, AUTH-011, APR-019.
- **Owns:** `crates/fort-authn/src/{stepup/*.rs,slack_link.rs}`, tests; crate-internal additions to `crates/fort-authn/src/oidc/{mod,discovery}.rs` and `config.rs` (`OidcConfigError::StepUpParamConflict`, `StepUpClientSecret`), `step_up_freshness` and the `require_auth_time` check in `crates/fort-config/src/auth.rs`, and `step_up.oidc.client_secret_path` in `crates/fort-config/src/approvals.rs` (owner decisions on PR #90).
- **Interfaces it implements / must not change:** `OidcStepUp` (core, design/03 §2.4) unchanged; `SlackInteraction`/`SlackVerifier` per design/05 §2.9; never calls `fort-warden-approvals` (R78).
- **Contracts:** AUTH-010 (S-01…S-12), APR-012 (validation matrix design/03 §7.2 S1–S11 at provider level), APR-001 (OIDC half: device code never leaves fortd — `apr_001_device_code_never_returned`), APR-019 (`apr_019_challenge_ttl_min_of_three`), AUTH-011 (SL-01).
- **Acceptance:** `cargo nextest run -p fort-authn -E 'test(auth_010) | test(auth_011) | test(apr_)'` against the fake IdP.
- **Depends on:** M07a2
- **Size:** M
- **Can run in parallel with:** M05b, M05d, M06b, M07f
- **Notes / [live] dependencies:** L-K1 (per-IdP nonce/max_age/auth_time). If a major IdP cannot force fresh authentication, the owner's choice (design/05 I-6) is applied before this card merges.

#### M07d — Authorisation: catalogue, roles, Cedar model, apply-diff rules, guards

- **ID:** M07d
- **Title:** Authorisation: permissions, roles and Cedar evaluation
- **Goal:** The permission catalogue (with global-only permissions), built-in roles exactly per architecture §D, custom roles and bindings, the Cedar authorisation model for humans and service accounts in `fort-warden-cedar::authz`, the `Authorizer` (default deny, project scope never leaks), the `Apply` per-diff requirement table, last-admin and anti-escalation guards, and atomic policy-set rebuild.
- **Read:** design/05 §2.11–§2.13, §3.7–§3.9, §7.4 (matrix); architecture §D; RESOLUTIONS R8, R64, RBAC-003 special values; CONTRACTS RBAC-001, RBAC-002, RBAC-004, RBAC-005, RBAC-007…RBAC-012, STP-004.
- **Owns:** `crates/fort-authz/src/{catalogue,targets,authorizer,apply_diff,guards}.rs`, `crates/fort-warden-cedar/src/authz/*.rs`, tests.
- **Interfaces it implements / must not change:** `Authorizer` (M01k); `PolicyEngine::{load_authz, authorize}` bodies via `authz::*` (signature from M01j).
- **Contracts:** RBAC-001 (`rbac_001_builtin_roles_exact`), RBAC-002 (matrix), RBAC-004 (matrix), RBAC-005 (`rbac_005_requirement_table`), RBAC-007 (`rbac_007_last_admin`), RBAC-008 (R-07, and R-07b: the target-permission guard for `IssueToken`/`EnablePrincipal` in `guards.rs`, R64), RBAC-009 (matrix #12), RBAC-010 (matrix #20), RBAC-011 (R-08), RBAC-012 (R-09), STP-004 (`stp_004_rbac` matrix rows for StopAgent/StopAll/ReleaseAgent/ReleaseAll).
- **Acceptance:** `cargo nextest run -p fort-authz -p fort-warden-cedar -E 'test(rbac_) | test(stp_004)'`; `fort-authz` coverage ≥ 80 %.
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M07a1, M07a2, M07b, M02a, M02d
- **Notes / [live] dependencies:** L-L1 (per-request `Entities` merge, `principal is BreakGlass` validation).

#### M07e1 — SQLite identity repositories

- **ID:** M07e1
- **Title:** SQLite identity repositories
- **Goal:** the SQLite `IdentityRepo`: principals, principal groups, tokens, roles, bindings and Slack links, where every ✉ method writes its `system` record to the outbox in the same transaction (RBAC-006); `IdentityRepo::slack_link_of` (owner decision on #149, "M07e slack link (a)"), defaulting to `NotImplemented` and implemented for SQLite and the fake; the identity conformance suites, run against both. No behaviour changes until fortd wires the repository (M08i).
- **Read:** design/05 §6; design/15 §2.2 (principals, principal_groups, slack_links, tokens, roles, role_bindings), §2.5.3–§2.5.4 (`IdentityRepo`); design/04 §2.3 (`identity_changed`/`role_changed`); CONTRACTS RBAC-001, RBAC-006, RBAC-010.
- **Owns:** `crates/fort-store/src/sqlite/{principals,principal_groups,tokens,roles,bindings,slack_links}.rs`, `crates/fort-store/src/conformance/identity_{tokens,roles,bindings}.rs`, `crates/fort-store/tests/identity.rs`, `.sqlx/` entries.
- **Interfaces it implements / must not change:** repo traits (M01e), plus the one additive `slack_link_of` above.
- **Contracts:** RBAC-006 (`rbac_006_change_and_outbox_same_tx`, `rbac_006_outbox_failure_rolls_back`), RBAC-001 (`builtin_roles_sync_sqlite`: an outdated built-in row is rewritten with one `role_put` row), RBAC-010 (`rbac_010_binding_stored_as_issuer_and_name`), conformance for each repo (RBAC-007's admin holders, RBAC-011's role rules).
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(conformance_identity) | test(conformance_token) | test(conformance_role) | test(conformance_binding) | test(rbac_006) | test(builtin_roles_sync)'`, and the same suites against the fake in `fort-testkit`.
- **Depends on:** M07b, M07d, M08g
- **Size:** L
- **Can run in parallel with:** M04a, M05e, M06g, M08h
- **Notes / [live] dependencies:** split from M07e (coordinator decision on #149, comment 6630023552). PR #149.

#### M07e2 — `IdentityService` logic

- **ID:** M07e2
- **Title:** IdentityService logic
- **Goal:** the `IdentityService` logic in `fort-authz` (WhoAmI, principals, service accounts, tokens, roles, bindings, Slack link and unlink, disable and enable): one identity write lock; validate, guards, the outbox backlog check, one write with its record, cache evictions, then the authorisation rebuild (design/05 §3.10); start-up's built-in role sync; `EnabledOnly`, so a disabled principal holds nothing at once, open watches included; the record builders, including `bootstrap_admin_created` and `break_glass_admin_issued` with `peer_uid` (SPA-409).
- **Read:** design/05 §2.4, §2.5, §2.10, §2.12, §2.14, §2.15, §3.8–§3.10; design/04 §2.3; design/11 §3.11, §3.13.4; RESOLUTIONS R52, R54, R59, R64; CONTRACTS RBAC-001, RBAC-006, RBAC-007, RBAC-008, RBAC-011, RBAC-012, AUTH-007, AUTH-012.
- **Owns:** `crates/fort-authz/src/{service/*.rs,records.rs}`, its tests.
- **Interfaces it implements / must not change:** repo traits (M01e); M07d's guards; `fort-authn`'s `LocalTokens`, `SlackLinker`, `OidcAuthenticator`.
- **Contracts:** RBAC-006 (`service_rbac_006_change_and_outbox_same_tx`), RBAC-001 (`service_builtin_roles_sync`), RBAC-007 (`service_rbac_007_concurrent_unbinds_one_succeeds`), RBAC-012 (`service_rbac_012_rebuild_swaps_and_failure_keeps_set`), RBAC-008 (`service_records_carry_target_roles`), `service_break_glass_admin_issued_records_peer_uid`, `service_bind_repeat_at_capacity_returns_existing`, `service_refused_bind_to_new_oidc_subject_writes_nothing`.
- **Acceptance:** `cargo nextest run -p fort-authz -E 'test(service)'`.
- **Depends on:** M07e1
- **Size:** L
- **Can run in parallel with:** —
- **Notes / [live] dependencies:** its plan is carried in `docs/plans/M07e2/impl-plan.md`, from M07e's plan (gate 2 clean on #149 at 62452f9). The coordinator's decisions on #149 (comments 6629286239, 6630023552) carry over. An untested draft of the code is on branch `claude/happy-gauss-pfst8n` (commit 6ceaa42).

#### M07e3 — `IdentityService` RPCs

- **ID:** M07e3
- **Title:** IdentityService RPCs
- **Goal:** the 17 `IdentityService` RPCs in `fort-api` over M07e2's service: proto conversion, `ApiError::Identity` with each refusal's code and reason, paged lists, `ListRoleBindings` filtered by the layer's scope (API-004), `UnlinkSlackUser`'s self-or-`identities:manage` rule (API-010), every change run in a spawned task so cancellation can't stop it after its commit, scope-cache invalidation and agent and approval watch rescopes after each change; `ApiDeps.identity` (`None` until M08i2 wires it). The authz layer checks `BindRole`/`UnbindRole`'s `roles:manage` at System (design/05 §2.11, R-07).
- **Read:** design/05 §2.11, §2.14; design/06 §2.3 (identity rows), §2.4 (`identity_service.proto`: `Subject` oneof, R63), §2.5; RESOLUTIONS R7, R63; CONTRACTS AUTH-007, AUTH-013, API-002, API-004, API-010, RBAC-008, RBAC-010, RBAC-011.
- **Owns:** `crates/fort-api/src/services/{identity,identity_roles}.rs`, `src/convert/identity.rs`, tests; plus `src/authz/scope.rs`'s two scope sources, `services/{approval,approval_watch}.rs`'s rescope seam, `ApiError::Identity` in `error.rs` and `ApiDeps.identity` in `lib.rs` (coordinator decision on #149, comment 6629286239).
- **Interfaces it implements / must not change:** proto `IdentityService` (M01h).
- **Contracts:** AUTH-007 (`auth_007_revocation_before_return` through the API), API-002 (`api_002_tokens_never_listed`, T-01), RBAC-008 (`rbac_008_issue_token_escalation`, `rbac_008_enable_principal_escalation`, `rbac_008_bind_and_put_role_escalation`), RBAC-011 (`rbac_011_role_rules_api`), RBAC-010 (`rbac_010_binding_subject_carries_issuer`), `fort_up_bootstrap_sequence_over_admin_socket`, `identity_admin_recover_over_admin_socket`, `identity_project_binding_bind_and_unbind`, `identity_change_survives_cancellation`, `identity_disable_ends_open_watch`.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(identity)'`.
- **Depends on:** M07e2
- **Size:** L
- **Can run in parallel with:** —
- **Notes / [live] dependencies:** the plan is carried in `docs/plans/M07e3/impl-plan.md` (gate 2 clean on #149 at 62452f9). `fort up` runs end to end once M07e3 and M08i2's wiring land (SPA-360).

#### M07f — CLI credential client: device-flow login, credential cache, refresh

- **ID:** M07f
- **Title:** CLI device-flow login and credential cache
- **Goal:** The client side used by `fort login` and the operator MCP server: OIDC device flow from the CLI, named contexts in `$XDG_CONFIG_HOME/fort/config.toml`, credentials in `credentials/<context>.json` (0600 in a 0700 dir, refusing broader modes), refresh under an exclusive `flock`, and CA pinning helpers (TOFU, `--reset-trust`).
- **Read:** design/05 §2.3; RESOLUTIONS R40; design/09 §2.2; CONTRACTS AUTH-003, AUTH-008.
- **Owns:** `crates/fort-authn/src/client/{device,credstore,refresh,trust}.rs`, tests.
- **Interfaces it implements / must not change:** `CredentialStore`, `DeviceLogin`, `TrustStore` used by M11a and M13a.
- **Contracts:** AUTH-003 (`auth_003_ca_pin_tofu_and_reset`), AUTH-008 (CL-01).
- **Acceptance:** `cargo nextest run -p fort-authn -E 'test(auth_003) | test(auth_008) | test(client)'`.
- **Depends on:** M07a2
- **Size:** M
- **Can run in parallel with:** M07c, M05b, M06b
- **Notes / [live] dependencies:** L-K2 (refresh returns ID token) — session-length behaviour only.

### M8 — Runtime adapter, IR→SandboxPolicy, reconciler, API framework, daemon (design/06)

**Gate: M0 sign-off** (L-B*, L-G*, L-F4, L-D1, L-D3). Crates: `fort-openshell::{client,compile}`, `fort-reconciler`, `fort-api`, `bins/fortd`, store repos.

#### M08a — Fake OpenShell server and full `FakeRuntime`

- **ID:** M08a
- **Title:** Fake OpenShell server and full FakeRuntime
- **Goal:** `FakeOpenShellServer`: a tonic server implementing the subset of `openshell.v1.OpenShell` that `OpenShellRuntime` calls, with operator mTLS, `request_id` replay semantics, label selectors, policy revisions, watch streams, and a pluggable interceptor client so adapter tests run validate-before and post-commit-after like the gateway; plus `FakeRuntime` completed with scripted phases, latency and drift helpers.
- **Read:** design/06 §7.1, §3.12; openshell-extension-points §4; spike L-G1…G5 results; design/07 §7.1 (interceptor hook).
- **Owns:** `crates/fort-testkit/src/{openshell_server.rs,runtime.rs,runtime/*.rs}`, `crates/fort-openshell/src/fake_server/**` and its `fake-server` feature (owner decision A on PR #103: the server needs the crate-private OpenShell types, ARC-001; testkit re-exports it), tests.
- **Interfaces it implements / must not change:** `Runtime` for `FakeRuntime` (core); the fake server speaks only vendored protos.
- **Contracts:** RTM-006 (fake side: `fake_server_request_id_replay_returns_same_response`), RTM-001 (fake records labels for assertions).
- **Acceptance:** `cargo nextest run -p fort-testkit -E 'test(openshell_server) | test(runtime)'` and `cargo nextest run -p fort-openshell --features fake-server -E 'test(openshell_server) | test(fake_server)'`; behaviours match the spike evidence for L-G1–G5 (documented in test names).
- **Depends on:** M1, M0 sign-off
- **Size:** L
- **Can run in parallel with:** M03a, M04d, M08c, M08d, M08g, M09a
- **Notes / [live] dependencies:** L-G1 (revision 1 synchronous), L-G3 (replay), L-B3 (label selector across workspaces).

#### M08b — `OpenShellRuntime`: the gateway client

- **ID:** M08b
- **Title:** OpenShell runtime adapter client
- **Goal:** `OpenShellRuntime` implements `Runtime` over a hand-built tonic channel with the operator client certificate: workspaces, sandboxes (labels, annotations incl. op id and intent hash, sandbox names per R12), policy updates with `expected_resource_version`, provider registration streaming the secret straight through, watch with reconnect, adopt by label, `info()` from `GetGatewayInfo`; every write registers a write intent (ICP-004) and carries the op's `request_id`.
- **Read:** design/06 §2.7, §2.8, §3.12 (all), §4 (gateway rows); design/07 §3.5 (operator pinning); openshell-extension-points §4–§5; RESOLUTIONS R2, R6, R10, R12; CONTRACTS RTM-001, RTM-003, RTM-005, RTM-006.
- **Owns:** `crates/fort-openshell/src/client/**`, `crates/fort-openshell/src/render/gateway_messages.rs` (carved out of M15a's `render/**`), tests.
- **Interfaces it implements / must not change:** `Runtime` (core); `WriteIntents` registry (core) used, not changed.
- **Contracts:** RTM-001 (`rtm_001_labels` — V12), RTM-003 (adapter side: `rtm_003_adopt_by_label` against the fake server), RTM-005 (`rtm_005_secret_passthrough` — V28; no store row or log contains the marker), RTM-006 (`rtm_006_request_id_resume` — V18).
- **Acceptance:** `cargo nextest run -p fort-openshell -E 'test(rtm_)'` against `FakeOpenShellServer`.
- **Depends on:** M08a
- **Size:** L
- **Can run in parallel with:** M06d, M08e, M09b
- **Notes / [live] dependencies:** L-B1 (operator channel), L-B3, L-B5, L-G1, L-G3, L-G5 (delete wait), L-C7 (bind before first request). M0 finding 12: map `PERMISSION_DENIED` "… extension bearer token has expired" / "… is unavailable" to `Denied { reason: "gateway_extension_auth" }` (design/06 §4), with a fixture from `spike/evidence/L-I11/l7-rules/create.txt` (the full status text); also the `fort_runtime_write_denied_total{reason}` counter and the pattern constants in `render::gateway_messages` for D20.

#### M08c — Compile: runtime intent → OpenShell `SandboxPolicy`

- **ID:** M08c
- **Title:** Compile runtime intent to OpenShell SandboxPolicy
- **Goal:** `compile_runtime_policy(&RuntimeIntent, &DeployContext) -> Result<CompiledSandbox, CompileError>` (architecture §C, R62; `HostEnv` and the project's `ProviderRecord`s travel inside `DeployContext`): filesystem fixed to exactly OpenShell's baseline paths (`include_workdir = false`, no extra writable paths), `run_as` empty, Landlock compatibility from config, never `tls: skip`, egress rules (`arc_egress_*`), relay endpoints under `arc_tools` (`host.openshell.internal:7450`, `allowed_ips: [<docker0>/32]`, `mcp.versions`, 1 MiB body, strict tool names, exact-name tool lists), the single `network_middlewares["fort"]` entry of R34, `enforcement: enforce` everywhere, sandbox spec (image digest, command, resources, restart policy, labels).
- **Read:** design/06 §3.12.2 (copy of design/01 §2.8), §3.12.3 (normative mapping), §3.12.4, §7.2 V26–V27; design/01 §2.8, §3.3; design/02 §2.3; design/10 §3.9, §3.10; design/14 §2.6 (expected snapshot); RESOLUTIONS R9, R13, R14, R34, R58 (entry `bundle_hash` is identity only), R62; CONTRACTS POL-005, POL-006, POL-019, RTM-012, SEC-009, ICP-009.
- **Owns:** `crates/fort-openshell/src/compile/{mod,filesystem,network,relay,middleware,spec,labels,limits}.rs`, tests and snapshots (not `compile/providers.rs`; intent hashes come from `AgentDeployment.hashes`, computed by M02d's `intent_hashes`, R78).
- **Interfaces it implements / must not change:** `compile_runtime_policy` (M01i signature).
- **Contracts:** POL-005 (V27), POL-006 (`pol_006_single_gate_entry` snapshot), POL-019 (T-POL-019-a + `sec_003_no_fail_open_in_compiled_policy` proptest over generated bundles — SEC-003 → POL-019), RTM-012 (V26), SEC-009 (`sec_009_digests_in_compiled_policy`), ICP-009 (`icp_009_compiled_shape_matches_interceptor_rule` — the compiled policy passes the interceptor's shape check function, shared fixture).
- **Acceptance:** `cargo nextest run -p fort-openshell -E 'test(pol_) | test(rtm_012) | test(sec_) | test(icp_009)'`; `insta` snapshot of the SRE agent's compiled policy equals design/14 §2.6 modulo ids/hashes.
- **Depends on:** M02d, M0 sign-off
- **Size:** L
- **Can run in parallel with:** M03a, M04d, M08a, M08d, M08g, M09a
- **Notes / [live] dependencies:** L-D1 (docker0 rebinding), L-D3 (path selection fallback), L-D4 (body limits), L-F4 (baseline paths), L-G6 (resources keys), L-G9 (`version`), L-C3 (config value types).

#### M08d — Reconciler: desired/observed model, state machine, planner, queue

- **ID:** M08d
- **Title:** Reconciler model, state machine and planner
- **Goal:** The pure part of the reconciler: desired (bundle) and observed (runtime + toolhost) models, the per-agent state machine with every transition, the planner (static vs network intent hash, delete-then-create replacement, ordering of projects, tool servers, providers and sandboxes, generation semantics, crash-loop limit), the keyed de-dup queue and backoff.
- **Read:** design/06 §3.4–§3.8 (incl. §3.5.1 reserved project `fort-probe`), §3.11; RESOLUTIONS R10, R11, R55 (re-added name = new id, new stream), R74; CONTRACTS RTM-002, RTM-008, RTM-013, RTM-015.
- **Owns:** `crates/fort-reconciler/src/{lib.rs,config.rs,model/*.rs,state.rs,plan/*.rs,queue.rs,backoff.rs}`, tests.
- **Interfaces it implements / must not change:** `Reconciler::spawn(deps) -> Handle` (M01l).
- **Contracts:** RTM-002 (V13, V14), RTM-008 (`rtm_008_planner_property` — never two live sandboxes), RTM-013 (V15, V16), RTM-015 (V24 crash-loop limit 10), `probe_rows_ignored_by_planner` (design/06 §3.5.1, R74).
- **Acceptance:** `cargo nextest run -p fort-reconciler -E 'test(rtm_002) | test(rtm_008) | test(rtm_013) | test(rtm_015) | test(state) | test(probe_rows)'`; proptest over random desired/observed pairs.
- **Depends on:** M02d, M0 sign-off
- **Size:** L
- **Can run in parallel with:** M03a, M04d, M08a, M08c, M08g
- **Notes / [live] dependencies:** L-G2 (restart_count visibility), L-G4 (network-only hot reload). M0 sign-off decision 3 (finding 12): row 17b (hold `Error`/`ConfigurationPending` while degraded, Stop+Start after the exit, once per sandbox per outage), no `start` while degraded (rows 17a, 21, 28), stops win over the start rows (19, 24, 29 before 13, 17a, 17b, 21, 28), `ObservedAgent.extension_auth`; vectors V33–V35 (design/06 §3.5, §3.16, §7.2).

> **Split (owner, 2026-11-03, #156).** M08e was split into M08e1 and M08e2 because it was over the size limit. M08e1 is the executor that M08i and the demo need; M08e2 adds the watching parts and the probe flows on top of it. Where a design doc, RESOLUTIONS or a code comment says M08e, it means both cards.

> **Split (owner, 2026-11-04, #156, issuecomment-6628356173).** M08e1 was split into M08e1a and M08e1b because its code was over the size limit. M08e1a is the executor's normal path, the bundle fence and the stop dispatcher, which M08i and the demo need. M08e1b adds crash recovery and the handling of each runtime error class. Both follow the reviewed implementation plan `docs/plans/M08e1a/impl-plan.md`, which lands on `main` with M08e1a (PR #156, gate 2 clean), before M08e1b can start. Where a design doc, RESOLUTIONS, a plan or a code comment says M08e1, it means both cards.

#### M08e1a — Reconciler: executor, bundle fence and stop dispatcher

- **ID:** M08e1a
- **Title:** Reconciler executor, bundle fence and stop dispatcher
- **Goal:** Execute M08d's plans on the normal path, as `docs/plans/M08e1a/impl-plan.md` specifies.
  - **Op journal.** The intent ledger entry is durable before every runtime write, and the result is recorded after it (design/06 §3.11 steps 1–6, with the plan's order: status before the call, map change, result, then `finish`). Every write has its own durable intent: the row kind where design/04 §2.3 has one, else `runtime_write_requested` (owner decision on #156).
  - **Gate-registry calls** (design/06 §3.11 "Gate registry calls", R80):
    - `stage_deployment` before a create or an update;
    - `bind_sandbox` right after the link, with `SandboxIndex::insert` (design/04 §3.6);
    - `commit_deployment` when a create reaches Ready or an update's new revision is Loaded (never on Ready alone for an update);
    - `GenerationListener::superseded` on a new generation;
    - `end_sandbox` and `remove_agent`.
  - **Stops within 5 s, even when every worker is blocked on a slow runtime read or write** (STP-006; SPA-354). A stop dispatcher outside the `reconciler.workers` pool issues each stopped agent's Stop as its own task, with no runtime read first and without waiting for the key's lease. If the stopped agent's own key is in flight, the stop cancels that pass's runtime call (crash-equivalent: its `runtime_ops` row stays open). The executor re-checks the stop set before every create and start.
  - **The bundle fence** (ENF-023, reconciler half):
    - A worker reads the store's active bundle hash H before it loads the desired rows.
    - Before each runtime write that creates, updates or starts something, the executor requires `GateRegistry::active()` and a fresh `BundleRepo::active` both to equal H. Otherwise it requeues the key.
    - The fence runs before step (1) of design/06 §3.11 and before `stage_deployment`. So a fenced pass writes no `runtime_ops` row, no intent entry and no gate-registry call.
    - A read error counts as a mismatch (ENF-011). `None == None` passes.
    - A fenced requeue uses a fixed short delay, is not counted as a failure, and is logged once per episode.
    - Stops and deletes are never fenced, so stop enforcement keeps STP-006's 5 s while the bundles differ.
    - At start-up the gate loads before `Reconciler::spawn` (design/06 §3.2 steps 8–9), so the fence never holds start-up reconciliation.
    - A write that passed the fence just before a commit is allowed: it is the same as a write landing before the commit. This relies on an enqueue of an in-flight key marking it to run again after the current pass, which #106's `KeyedQueue` does (`state_queue_dedups_and_backs_off`).
  - **Until M08e1b:** an op interrupted by a crash or a runtime error stays `issued` and is retried with backoff (fail closed: never a second write with the same intent unannounced). Only a create that never reached the runtime (`attempts == 0`) is re-sent, after a resume intent.
- **Read:** `docs/plans/M08e1a/impl-plan.md`; design/06 §3.5, §3.11 (including "Gate registry calls"), §3.17, §4, §7.2 V17, V25; design/02 §4.1; design/03 §3.13–§3.14 (stop and generation hooks); design/04 §2.3, §3.6; RESOLUTIONS R80; CONTRACTS RTM-004, RTM-011, STP-006, STP-008, APR-016, ENF-023.
- **Owns:** `crates/fort-reconciler/src/{exec/*.rs,worker.rs,queue.rs,deps.rs,lib.rs}`, tests; the `runtime_write_requested` kind in `fort-core` (owner decision on #156); the `Deserialize` derive on `fort_toolhost::ToolServerSpec` (owner decision on #156).
- **Interfaces it implements / must not change:** uses `Runtime`, `ToolHost`, `GateRegistry` and `GenerationListener` (core/M01) unchanged. `ReconcilerDeps` gains `bundles: Arc<dyn BundleRepo>`, `sandbox_index: Arc<SandboxIndex>` and `stop_records: Arc<dyn StopRepo>` (owner decisions on #156); M08i's wiring fills them.
- **Contracts:**
  - RTM-004 (V17);
  - RTM-011 (V25: no write without a durable intent, on the normal path);
  - STP-006 (`stp_006_reconciler`: Stop within 5 s with every worker blocked on slow reads, then on slow writes, including the stopped agent's own key in flight; and StopAll over three agents with the first `Runtime.stop` blocked);
  - STP-008 (`stp_008_release_keeps_or_bumps_generation`, SPA-315): released with its sandbox kept, the agent restarts in place at the same generation; released after its sandbox was deleted, it is recreated at generation + 1; both through the real reconciler path with `FakeRuntime`;
  - APR-016, reconciler half: a generation change calls `superseded` (`apr_016_reconciler_notifies_book`);
  - `gate_registry_call_order`: stage before a create and before an update, bind after the link, commit on a create's Ready and on an update's Loaded revision (R80);
  - ENF-023, reconciler half:
    - `enf_023_executor_waits_for_gate_load`: a plan built under bundle A, then B commits and loads; the next create or start is requeued and replanned, not issued, and no `runtime_ops` row or intent entry is written while the key is fenced;
    - `enf_023_fence_lets_stops_through`: B commits, the load fails, stop-all, and every running sandbox is stopped within 5 s;
    - `enf_023_inflight_key_reruns_after_load`: an apply's `enqueue_all` during an in-flight pass of a key makes it run again after the gate load.
- **Acceptance:** `cargo nextest run -p fort-reconciler` with `FakeRuntime`, fake toolhost, `FakeLedger`, TestClock.
- **Depends on:** M08d, M08a
- **Size:** L
- **Can run in parallel with:** M06d, M08b, M09b
- **Notes / [live] dependencies:** `Handle::deploy_probe`/`remove_probe` and the probe cleanup stay `NotImplemented` until M08e2c. `sandbox_restart_after_gateway` has no kind until M08e2, so rows 17a/17b fail closed until then.

#### M08e1b — Reconciler: crash recovery and runtime error handling

- **ID:** M08e1b
- **Title:** Reconciler crash recovery and runtime error handling
- **Goal:** Finish the executor with what `docs/plans/M08e1a/impl-plan.md` specifies under "Settlement and recovery", the `classify` table and the result table, on top of M08e1a:
  - **Settlement.** Every pass settles the key's open ops before planning: a never-sent op (`attempts == 0`) is sent after a durable resume intent; a sent create, update, project or provider op is replayed with the same `request_id` only when the rebuilt request has the stored digest, the op is inside `op_resume_window`, the pre-write guard passes and the write is still wanted; sent stop, start and delete ops are always observed, never replayed; every kind has an outcome for every phase, and fresh-op retries (`stop_retry`, `start_retry`, `delete_retry`) are durable before the old op closes.
  - **Crash resume** (RTM-006): after a restart each key settles its own open ops before it is planned; no `(agent, generation)` ever gets two sandboxes, and a settled create links with its own deployment identity.
  - **Runtime error classes** (`classify`): `Unavailable`/`Timeout`/`NotGoverned`/`Protocol`, `Rejected`, `Denied` (owner decision, question 7 on #156: a denied update, start or delete stays open as its own retry and keeps the agent's status), `AlreadyExists`, `Conflict`, `NotFound`, each with its result entry.
  - **The plan after settlement:** the `open_op` handed to the planner, same-kind writes dropped while an op of that kind is open, an open Start holding the agent's other plans, `Accepted` deletes keeping their status, and bind failures handled like row 18.
- **Read:** `docs/plans/M08e1a/impl-plan.md`; design/06 §3.5, §3.11, §4, §7.2 V7, V18; CONTRACTS RTM-006, RTM-011.
- **Owns:** `crates/fort-reconciler/src/exec/{settle.rs,results.rs}`, and the integration edits these need in M08e1a's `exec/*.rs` and `worker.rs`; tests.
- **Interfaces it implements / must not change:** M08e1a's executor and `ReconcilerDeps` unchanged.
- **Contracts:**
  - RTM-006 (V18 through the executor, and the crash cases in the impl plan's Tests table);
  - RTM-011 (V7, ledger side; the recovery and result-entry cases in the impl plan's Tests table);
  - the failure classes (`exec_failures.rs` in the impl plan).
- **Acceptance:** `cargo nextest run -p fort-reconciler` with `FakeRuntime`, fake toolhost, `FakeLedger`, TestClock.
- **Depends on:** M08e1a
- **Size:** L
- **Can run in parallel with:** M06d, M08b, M09b (M08e2b/M08e2 now require this card)
- **Notes / [live] dependencies:** design/06 §3.11 and row 25 doc fixes listed in the impl plan land with this card.

> **Split (coordinator, 2026-11-12, SPA-509 / #316, [decision](https://github.com/spawningpool/fort/pull/316#issuecomment-6824856978)).** M08e2b (SPA-452) delivers the restrictive Stop foundation first; M08e2 (SPA-396) then delivers watchers, adoption, drift, runtime status and probes. Both are Tier A and merge into `main` after their declared prerequisites, never as unmerged stacked branches. PR #191 remains parked at `e9c7a56f456f05ca0b861e2c280db8f897329641` until the split is accepted; reused code needs fresh plans, all three gates and exact-head validation. The [evidence map](plans/FU-SPA-509/evidence.md) preserves all three exact round-7 findings, ten latest-sweep references and required SPA-457 retention; old review results do not transfer.

> **Split (coordinator, 2026-11-16, #323, [decision](https://github.com/spawningpool/fort/pull/323#issuecomment-6918183599); four-part layout, [decision](https://github.com/spawningpool/fort/pull/383#issuecomment-6918540403)).** #323 built M08e2b as one PR of about 24,350 lines, and every final round found new problems in it. It is split into cards **M08s1, M08s2, M08s3a, M08s3b, M08s4a and M08s4b**, each merged to `main` on its own, in order (M08s3 and M08s4 were split again, into a and b parts, to stay under 5,000 lines). The new enforcer's modules import each other in cycles (control and core, core and recovery), so they cannot merge as separate whole-file parts; the layout below follows those cycles. Until M08s4a merges, no part bootstraps the enforcer or changes the live stop path, so `main` builds and stops agents through today's path. Each part must build and pass its tests on `main` plus the parts before it. Each part's `plan.md` and `impl-plan.md` are its slice of #323's plans (which passed gates 1 and 2), get one combined plan-and-implementation round, then gate 3 on that part's diff only; parts already on `main` are not reviewed again. A finding outside the part under review becomes a Linear issue, not code on that PR. Each part has at most 5,000 counted lines, and its tests at most about 1.5 times the code they test (repeated evidence harnesses are cut, not carried over); a part that cannot fit is split again (for example M08s3a and M08s3b), never raised. #323 stays open as the source until M08s4b merges. Issues: M08s1 SPA-587, M08s2 SPA-588, M08s3a SPA-590, M08s3b SPA-593, M08s4a SPA-591, M08s4b SPA-595 (children of SPA-452). The cards were first named M08e2b1 to M08e2b4b and were renamed (coordinator, 2026-11-16, [decision](https://github.com/spawningpool/fort/pull/383#issuecomment-6925344636)) because the review tool and the merge gate recognise only card ids of the form `M[0-9]{2}[a-z]?([0-9][a-z]?)?`; each heading keeps its old id. Elsewhere in this plan, **M08e2b** means all four parts; a card that depends on M08e2b depends on M08s4b. The goal, interfaces, contracts and notes below apply to the four parts together; each part's card names its share. The file lists in the cards follow the decisions; each part's `impl-plan.md` fixes the exact list.

#### M08e2b — Reconciler: independent restrictive Stop enforcer (the four parts together)

- **Goal:** Replace the stop dispatcher with a restrictive actor that owns live and possibly late sandbox identities outside worker passes, adoption and probe flows. Stop-switch, known governance-loss and active-global-policy causes reach journalled Stops without unrelated reads, leases, deletes, scans or ordinary backoff holding dispatch. Supply the complete shared restriction, evidence and discovery foundation before the watcher delivery exists.
  - Bootstrap from live mappings, open creates, uncertain final writes, probe leftovers and current stop/runtime causes before permissive work. Publish each usable result immediately while other sources wait; unknown inventory stays held, never successfully empty.
  - Register creates before their calls and links before post-link awaits; supervise mapped, discovered, probe and late-create targets across deploy return, cancellation, retries and restart. Preserve current by-name verification and the accepted verified-target read-timeout Stop rule; readable replacements and unlabelled state-loss discoveries are never touched.
  - Own real governance/global-policy polling, readiness/collision holds, a retained discovery inbox and shared detection/issuance receipts. The richer status/adoption modules arrive later and consume this source; they are not deferred producers needed to make this card safe.
  - Subscribe before bootstrap reads; on event lag, conservatively redispatch current switch coverage independently of old backoff. A newly engaged stop needs no metadata read; old cleanup/responses cannot abandon or falsely cover a newer Stop epoch.
  - Keep detection and intent entries durable before their writes, retain required results until recorded, and attach workers/follow-up independently of dispatch. Preserve the existing daemon `AdoptGate` and `ReconcilerBeat`/`spawn_with` watchdog hooks.
- **Read:** design/03 §3.13–§3.14; design/04 §2.3, §2.7; design/06 §3.5.1, §3.8–§3.11, §3.16, §4, §7.2 V20/V22/V23/V25; the SPA-509 plan, implementation plan and evidence map; #191's derived-obligations, unsettled-writes and verified-timeout decisions cited there; #323's plans (`docs/plans/M08e2b/` on #323's branch) and its coordinator decisions. OpenShell remains v0.1.5, published surfaces only.
- **Interfaces it implements / must not change:** the previously accepted `Runtime::global_policy_active` and `RuntimeOpRepo::unsettled_writes`, including real adapter/SQLite/fake/conformance implementations; the current-Stop storage exception accepted on #323 (versioned target/owner context and settlement basis on `runtime_ops`, one forward-only state migration, atomic op+context insertion; a durable purpose is not permission to write, and unknown, foreign or ambiguous recovery never authorizes a name-only write or a claimed call success); `ReconcilerDeps.probes`; a non-optional shared control handle in `ReconcilerDeps` and daemon wiring, with the exact types and semantics accepted at #323's gate 2. Unknown state refuses permissive writes; no optional enforcer, healthy default or missing producer is permitted. Preserve existing `Runtime`, stop, journal and gate-registry guarantees.
- **Contracts (across the four parts):** ENF-011 (`enf_011_unknown_restrictions_refuse_dispatch`, with unreadable runtime/store/global state and failed-ledger variants); STP-006 (preserve existing `stp_006_*` dispatch cases; add `stp_006_fresh_stop_after_restart_needs_no_metadata_read`, `stp_006_stop_during_metadata_prefetch`, `stp_006_bootstrap_publishes_each_resolved_create`, `stp_006_discovery_published_while_refresh_held`, `stp_006_lagged_switch_bypasses_global_stop_backoff`); RTM-003 identity-safety half (`rtm_003_readable_replacement_never_stopped`, `rtm_003_unverified_lookup_never_stops_blind`; relinking/quarantine stays M08e2); RTM-007 (`rtm_007_negative_info_restricts_before_the_global_check`, `rtm_007_known_loss_plans_row_29_with_failing_reads`, restart reconstruction before permissive writes); RTM-009 (`rtm_009_restart_rederives_a_violation`, `rtm_009_old_stop_answer_cannot_cover_new_violation`); RTM-010 (`rtm_010_runtime_wide_global_restricts_at_once`, durable detection-before-Stop and restart reconstruction, with pending required evidence retained); RTM-011 (`rtm_011_stop_intent_failure_sends_no_stop`, `rtm_011_stop_result_failure_remains_settleable`, `rtm_011_old_stop_cleanup_cannot_abandon_new_stop`, fake/SQLite unsettled-write conformance); ARC-009/010/011 with RTM-011 for the Stop context storage. Every listed contract test carries its tag and fails without the change.
- **Acceptance (after M08s4b):** standalone on `main`, without importing future watcher/adoption/drift/status/probe-flow modules; `cargo nextest run -p fort-reconciler -p fort-store -p fort-openshell -p fort-testkit -p fortd`, the mapped held-I/O/restart/late-write regressions, `cargo xtask check`, workspace nextest and reconciler coverage ≥60%. Test seeded leftover probes before `Reconciler::spawn`; no ignored integration tests waiting for a later part.
- **Review tier:** A for M08s1 (the migration part). M08s2, M08s3a, M08s3b, M08s4a and M08s4b are B, by the owner's `Decision:` on #393 (2026-11-16): a clean Codex review at the head and green CI merge them.
- **Notes / [live] dependencies:** SPA-452 is this card; each part has its own issue. Preserve M0 sign-off and derived obligations. Only the two documented no-global-policy answers permit creates: NOT_FOUND (no global policy was ever set) and a latest revision SUPERSEDED with `active_version` 0 (a global policy that was set and then deleted; real v0.1.5, M18c run 28, owner `Decision: 1 yes` on #419); every other answer, including unknown, error, NotImplemented and a missing revision, refuses. M18c's real v0.1.5 absence/active/error verification stays mandatory before M20a. No protection exception is added.

#### M08s1 — Stop records in the store (was M08e2b1)

- **ID:** M08s1
- **Goal:** The store can hold a Stop's versioned target/owner context, its settlement basis and a legacy Stop's observed postcondition next to its `runtime_ops` row, and list the unsettled writes recovery must finish. Nothing calls the new methods yet.
- **Owns:** migration `crates/fort-store/migrations/state/0010_runtime_stop_context.sql`; `fort-store/src/types/runtime_stop.rs`; the new `RuntimeOpRepo` methods in `src/repos/agent.rs` (`issue_stop`, `stop_journal`, `finish_stop`, `abandon_unsent_stop`, `observe_legacy_stop`, `unsettled_writes`); `src/sqlite/runtime_stop*.rs` and the `runtime_ops.rs` changes; `src/conformance/{runtime_stop,runtime_ops}.rs`; the store tests, schema snapshot, `.sqlx` and query-metadata records; the `fort-testkit` repository fake (`src/repos/{runtime_stop,agents,mod}.rs`) and its conformance test; `schema_state = 10` in `fort-config/src/manifest.rs`; the design/15 data-model note.
- **Contracts:** ARC-009, ARC-010, ARC-011 and RTM-011: SQLite and fake pass the same `runtime_stop` conformance (atomic op+context insertion, expected-value settlement, identical retries, strict legacy CAS, malformed data never read as an empty legacy row); `unsettled_writes` conformance; the populated-schema forward migration test.
- **Depends on:** M08e1a, M08e1b, M08b, M08c, M08f2, M05d, M06b, M08i2, M08i3
- **Size:** M; about 2,900 counted lines.
- **Review tier:** A

#### M08s2 — Global-policy reads and the enforcer's leaf modules (was M08e2b2)

- **ID:** M08s2
- **Goal:** Fort can ask OpenShell whether a gateway-global policy is active, and the reconciler gains the enforcer modules nothing else depends on: a target's immutable verification identity and the registry of supervised targets. Nothing outside their unit tests calls them yet.
- **Owns:** `Runtime::global_policy_active` in `fort-core/src/runtime.rs`; `fort-openshell/src/client/{mod,policy}.rs`, its tests and fake-server support; the runtime fake support in `fort-testkit` (`src/runtime.rs`, `src/runtime/**`, `src/runtime_tests.rs`); `fort-reconciler/src/exec/enforcer/{identity,registry,verification,lifecycle,registry_tests}.rs`, a minimal `exec/enforcer/mod.rs` declaring them (with a `dead_code` allowance and its reason until M08s4a), and the `mod` line in `exec/mod.rs`; the architecture line for `global_policy_active`.
- **Contracts:** RTM-010 (`global_policy_active` reports absence only for the documented absent answer; errors, malformed answers and unsupported runtimes stay unknown); RTM-003, RTM-009 and STP-006 for the registry's identity and epoch proofs; ENF-011 (an unknown registry state holds).
- **Depends on:** M08s1
- **Size:** M; about 1,750 counted lines.
- **Review tier:** B (owner, 2026-11-16: a clean Codex review and green CI are enough for this split part; it touches no Tier A path)

#### M08s3a — The rest of the restriction control and the stop enforcer (was M08e2b3a)

- **ID:** M08s3a
- **Goal:** The shared restriction control and the rest of the new Stop enforcer, core and worker hand-off, built beside the old `exec/stop.rs`, which stays in use. The enforcer is never started in this part: nothing calls `RestrictionControl::bootstrap`, `wrap_runtime` or the enforcer, so `main` still stops agents through today's path.
- **Owns:** `fort-reconciler/src/control/**`; the rest of `src/exec/enforcer/**` (`mod`, `authority`, `bootstrap`, `dispatch`, `followup`, `journal`, `legacy`, `stopped`, `worker` with its `history` and `target` submodules) and `src/exec/evidence/**`; additive hooks that change no behaviour (new fields on `Exec` and `Run`, the `StopState` and `KeyedQueue` stop-pass helpers, the `pub mod control` line); the mandatory `ReconcilerDeps.control` and `ReconcilerDeps.probes` fields in `src/deps.rs`, and only the constructor edits where fortd and the test harness build `ReconcilerDeps` (an unbootstrapped `RestrictionControl::new` and the probe repository); the unit tests that need no reconciler harness (`control/state_tests`, the `legacy` tests and the queue stop-pass tests); the architecture and design/06 notes for the control interface. Exact list fixed in its `impl-plan.md`.
- **Contracts:** ENF-011, RTM-007, RTM-010, RTM-011, each named in its `impl-plan.md` against a unit test; the enforcer's harness-based unit tests are M08s3b.
- **Depends on:** M08s2
- **Size:** L; at most 5,000 counted lines (about 3,850).
- **Review tier:** B (owner, 2026-11-16: a clean Codex review and green CI are enough for this split part; it touches no Tier A path)

#### M08s3b — The stop enforcer's harness-based unit tests (was M08e2b3b)

- **ID:** M08s3b
- **Goal:** The enforcer's review unit tests from #323, which deploy agents through today's path and then start the control themselves, with the in-crate copy of the reconciler test harness they need (ARC-008 keeps `#[path]` inside the crate's `src/`, so unit tests cannot share `tests/support`). Tests only; no production behaviour changes.
- **Owns:** `fort-reconciler/src/exec/enforcer/review*_tests.rs` except the late-answer test; `src/test_support/**`; the `#[cfg(test)]` claim hook in `exec/enforcer/{mod,authority}.rs` and `control/stop_call.rs`; the test-support lines in `src/lib.rs`. Exact list fixed in its `impl-plan.md`.
- **Contracts:** RTM-003, RTM-011, STP-006, each named in its `impl-plan.md`.
- **Depends on:** M08s3a
- **Size:** L; at most 5,000 counted lines (about 3,050).
- **Review tier:** B (owner, 2026-11-16: a clean Codex review and green CI are enough for this split part; it touches no Tier A path)

#### M08s4a — Stop enforcer switch-over (was M08e2b4a)

- **ID:** M08s4a
- **Goal:** fortd bootstraps the restriction control and the new enforcer at start-up and the old `exec/stop.rs` is removed, so every Stop goes through the new path. The settle, worker-budget and queue changes land here, with the integration tests that prove the contracts end to end.
- **Owns:** daemon construction/bootstrap hooks in `bins/fortd/src/{startup/**,wiring/reconciler.rs}` (`bootstrap`, `wrap_runtime`) and their tests, preserving current adoption barriers and watchdog progress; removal of `fort-reconciler/src/exec/stop.rs`; the worker recovery submodules `src/exec/enforcer/{cleanup,replacement,restart}.rs`, which only these hooks call; the hooks in `src/exec/{agent,calls,classify,guard,mod,ops,results,settle,settle_observe,settle_recovery}.rs` and `src/{worker,queue,lib}.rs`, and the removal of M08s3a's temporary `dead_code` allowances; #323's edits to the existing `tests/exec_*` files that the new path needs; one integration test per contract (`tests/enforcer_{mapped,unknown,inventory}.rs`); the `tests/support/**` harness additions. Exact list fixed in its `impl-plan.md`.
- **Contracts:** every contract listed for M08e2b above, end to end through `Reconciler::spawn` (ENF-011, STP-006, RTM-003, RTM-007, RTM-009, RTM-010, RTM-011), plus RTM-006 and the card-level acceptance, including seeded leftover probes before worker attachment.
- **Depends on:** M08s3b
- **Size:** L; at most 5,000 counted lines (about 3,050).
- **Review tier:** B (owner, 2026-11-16: a clean Codex review and green CI are enough for this split part; it touches no Tier A path)
- **Can run in parallel with:** unrelated cards only; never M08e2 or another owner of its shared integration files.

#### M08s4b — Regression tests for #323's Astra P1 findings (was M08e2b4b)

- **ID:** M08s4b
- **Goal:** One integration test file per Astra P1 found on #323 and fixed there: interrupted in-place restart Stops recover before the transition; replacement Stops are retained for agents being recreated; crash-loop Stops recover before the status change; bind-cleanup Stops recover before the Delete; an older Stop journal cannot hide a later create at bootstrap. Tests only; no production behaviour changes.
- **Owns:** `fort-reconciler/tests/enforcer_{restart_pretransition,replacement_pretransition,worker_stop_recovery}*` and `tests/enforcer_inventory/bootstrap_journal.rs`. Exact list fixed in its `impl-plan.md`.
- **Contracts:** RTM-011 (with RTM-003, RTM-006, RTM-008 and RTM-015 where the tests carry them), each named in its `impl-plan.md`.
- **Depends on:** M08s4a
- **Size:** L; at most 5,000 counted lines (about 2,480).
- **Review tier:** B (owner, 2026-11-16: a clean Codex review and green CI are enough for this split part; it touches no Tier A path)

> **Split (coordinator, 2026-11-15, #191 §6, [decision](https://github.com/spawningpool/fort/pull/191#issuecomment-6895454208)).** M08e2 (SPA-396) was rebuilt on #323's real code and its honest count came to about 10,700 counted lines as one card, so the probe flows split out as **M08e2c** (SPA-576). M08e2 keeps watchers, adoption, drift and runtime status with a ceiling of 9,200; M08e2c delivers probe deployment, removal and start-up cleanup. The shared-code amendments the six answers on #323 assign to M08e2, the v2 orphan identity, the metric hook and the decision to keep `AdoptGate` are recorded below. M16b and M18c depend on M08e2c as well. Both cards are Tier A and merge into `main` after their declared prerequisites.

#### M08e2 — Reconciler: watchers, adoption, drift and runtime status

- **ID:** M08e2
- **Title:** Reconciler watchers, adoption, drift and runtime status
- **Goal:** Deliver watchers, sandbox adoption, drift remediation and runtime reporting/auth recovery on the merged M08e2b foundation. Preserve every original M08e2 requirement that is not a probe flow, and all required evidence through failed appends, cancellation, newer revisions and sandbox replacement.
  - Per-sandbox watchers and timers queue the agent ahead of ordinary backoff. A reconnect or a `Lagged`/`Ended` hint requests an adoption pass even while info polls stay healthy.
  - Adoption re-links valid labelled sandboxes after state loss and independently classifies and quarantines each orphan, one task per discovery over M08e2b's retained inbox. A slow lookup, another classification, Stop response, Delete or bookkeeping cannot hold another known orphan's Stop. Unlabelled discoveries remain untouched; Delete requires an active bundle. A managed sandbox whose labels cannot name an agent and generation is quarantined too, through a versioned (v2) managed-target identity (coordinator decision, #191 §6, option A).
  - Detect and record policy/provider/image/global drift before remediation; preserve configured hold/recreate precedence and require verified active policy ownership before every permissive write. Retain exact pending detections and correction/Stop receipts, bound to sandbox, generation and op, until durable, across restarts.
  - Runtime reporting and auth-degraded recovery use M08e2b's one ordered producer, extended here to all five system kinds (`runtime_connected`, `runtime_disconnected`, `runtime_not_governed`, `global_policy_detected`, `global_policy_cleared`); status appends none of them. Preserve V32–V35.
  - Probe deployment, removal and start-up cleanup are **M08e2c**.
- **Read:** design/06 §3.5.1, §3.9–§3.11, §3.16, §4, §7.2 V19–V23/V32–V35, §9.1; RESOLUTIONS R74/R102; the merged M08e2b interfaces and SPA-509 evidence/finding map; CONTRACTS ENF-011, STP-006, RTM-003/007/009/010/011/014; the M08e2 plan and implementation plan (`docs/plans/M08e2/`).
- **Owns:**
  - `crates/fort-reconciler/src/{watchers.rs,adopt.rs,adopt/**,drift.rs,drift/**,runtime_status.rs,runtime_status/**,status_runtime.rs}`, their tests/support, and only the watcher/adoption/drift/status hooks needed in `src/{worker,queue,deps,lib,model/**,plan/**,exec/**}`; do not replace M08e2b's restriction/evidence foundation;
  - the amendments to M08e2b's shared code that the six answers on #323 assign here (exact signatures fixed in this card's reviewed implementation plan and accepted by the coordinator before code): the non-worker Stop route (`NonWorkerStopPurpose`, `StopOwner::NonWorker`, the codec arm, `exec/enforcer/non_worker.rs`, `Target.up_reads`), the collision release on `ack_discovery`, the v2 managed-target identity for orphans whose labels cannot name an agent and generation, `WorkerStopPurpose::DriftHold` with its hook in `journal.rs::finish_once`, the five-kind producer in `control/{state,mod,poll}.rs` with its `gating` flag and the narrowed Stop wait in `enforcer/dispatch.rs`, and the metric hook in `dispatch.rs::detection_drift`;
  - `ReconcilerDeps.ledger_read: Arc<dyn LedgerRepo>` (query only) and `ReconcilerDeps.status`;
  - the fake runtime's `fort.io/probe` label in `fort-testkit/src/runtime/world.rs` (a few lines), which adoption's probe-ownership test needs; the real adapter's label is M08e2c's;
  - `SandboxMapRepo::link_expecting` in `fort-store/src/repos/agent.rs`, `src/sqlite/sandboxes.rs`, `src/conformance/sandboxes.rs` and corresponding testkit fake/tests;
  - the three planned core ledger kinds/payloads/checks/fixtures `runtime_degraded`, `runtime_recovered`, `sandbox_restart_after_gateway`, plus the public status types and wrapper;
  - the daemon status handover in `bins/fortd/src/{startup/**,wiring/reconciler.rs}` and related tests, removing `RuntimePoll` only with its replacement. The daemon's `AdoptGate` and tool-container adoption (`wiring/{toolhost,tool_adopt}.rs`) stay as on `main` (coordinator decision, #191 §6);
  - the smallest architecture/design/04/design/06/design/15 updates these accepted frozen interfaces need.
- **Interfaces it implements / must not change:** consume M08e2b's control/enforcer/inbox interfaces as merged, except for the amendments listed under Owns; use existing `Runtime`, `ToolHost`, `GateRegistry`, `GenerationListener` and executor/fence behavior. Accepted additions are `ReconcilerDeps.status`, public `RuntimeStatus`/`StatusRuntime`/`StatusSnapshot` (the observer holds a `Weak` to the status; a behaviour-equivalent write-result hook in `ControlledRuntime` may replace the `StatusRuntime` wrapper, amending decision 8), `SandboxMapRepo::link_expecting`, `ReconcilerDeps.ledger_read`, `LedgerOutboxRepo::enqueue` and `ReconcilerDeps.outbox` (`drift_detected` and `policy_updated` kept in `ledger_outbox` and delivered by the LED-017 drainer; coordinator decisions on #191, comments 6957924129 and 6966136889) and the three ledger kinds, with SQLite/fake/conformance validation. Other frozen changes require a recorded coordinator decision before code. The amendments land in this card's PR after M08e2b merges, as edits on top of it, and keep M08e2b's own tests green.
- **Contracts:**
  - RTM-003 (V19), RTM-007 (V20), RTM-009 (V23), RTM-010 (V21/V22), RTM-014 (V19), each with its existing tagged adoption/watcher/drift/status regressions;
  - ENF-011, STP-006 and RTM-011 integration: `enf_011_watcher_dispatch_refuses_unknown_control`; unknown/failed checks never permit a write; create/update/delete intent/result failure and cancellation tests for the drift update and the adoption re-link;
  - `probe_sandbox_not_orphaned_during_run`: labelled probes never adopted/drift-corrected or orphan-deleted while their run has rows; absent-run probes are recorded/stopped and deleted only with an active bundle (R74/R102);
  - the non-worker Stop route: `rtm_014_second_orphan_stopped_while_first_delete_held`, `rtm_014_orphan_quarantine_independent_per_sandbox` (classification, probe lookup, Stop and Delete variants), a lost-answer re-stop that attaches while the invoker is live and issues a new op only after a later fresh exact-target UP read (the old row stays debt), the agentless/malformed-label quarantine, and `rtm_014_failed_quarantine_journal_leaves_the_discovery_unacked`;
  - current S8–S10: `rtm_010_completed_correction_retained_across_new_revision`, `rtm_011_hold_stop_receipt_survives_failed_scan`, `rtm_010_global_status_edges_retry_in_order` (all five kinds, once each, in order, status appends none);
  - SPA-457 acceptance for drift: `rtm_010_correction_bound_to_generation_and_op`, `rtm_010_detection_retained_until_durable`, plus the `ledger_read` restart lookup (an unreadable, overflowed or ambiguous lookup keeps the op open; no candidate means not a correction and the op finishes normally). Carry every remaining non-probe assertion in the thirteen-item evidence map; named tests must fail without this delivery's change.
- **Acceptance:** `cargo nextest run -p fort-reconciler -p fort-store -p fort-testkit -p fortd`, runtime-status/core validation tests, all mapped regressions, `cargo xtask check`, workspace nextest and reconciler coverage ≥60%, on main after M08e2b merges. Retain daemon startup/watchdog assertions and the existing `AdoptGate` tests. No old #191 clean result is reused.
- **Depends on:** M08e1a, M08e1b, M08b, M08c, M08f2, M05d, M06b, M08i2, M08i3, M08s4b
- **Size:** L; estimate 8,000–9,200 changed lines including tests. Accepted ceiling **16,000** counted changed lines (coordinator decision on #191, comment 6995970535; raised from 9,200 through 10,500 and later decisions as the gate-3 review fixes and their tests landed; normal AGENTS.md exclusions). Past it, return to the coordinator.
- **Review tier:** A
- **Can run in parallel with:** unrelated cards only; never M08e2b, M08e2c or another owner of shared integration files.
- **Notes / [live] dependencies:** SPA-396 remains this card. SPA-457 tracks its required retention acceptance after M08e2b; SPA-459 may cover only work beyond existing contracts. L-G1 supplies drift provenance. The global-policy `[live]` e2e obligation remains M18c's release prerequisite. M16b and M18c require M08e2b, M08e2 and M08e2c. The three ledger kinds and gateway-extension-auth gauge/recovery behavior remain as originally scoped; no contract or product behavior changes. The v2 orphan identity keeps the design/06 §3.10 protection for managed sandboxes with unusable labels.

#### M08e2c — Reconciler: probe deployment, removal and start-up cleanup

- **ID:** M08e2c
- **Title:** Probe deployment, removal and start-up cleanup
- **Goal:** `Handle::deploy_probe`/`remove_probe` and start-up probe cleanup on the merged M08e2b and M08e2 foundation, with every real stop, governance and admission check, and the supervision fix that lets the enforcer see a real probe sandbox.
  - `deploy_probe`/`remove_probe` use the real executor journal/gate steps for exactly probe rows; no main-bundle fence for probe deployment, but all real stop/governance/admission checks remain. Creates are registered with the enforcer before their call and keep supervision after deploy returns.
  - Start-up cleanup runs removal steps over its snapshot under the shared `ProbeMutex`; deletes only matching run resources, removes rows last, and retries in the background after `probe_cleanup_failed` without failing start-up. Resolve late creates through settlement and retain successful delete results across retry, cancellation and restart (SPA-457).
  - The real adapter sets `fort.io/probe` on probe sandboxes and the enforcer registers the run (`register_probe`), because without them a real probe sandbox is never Stopped and holds its agent (a defect that the fake world hides).
- **Read:** design/06 §3.5.1, §3.16, §7.2 V19–V23; RESOLUTIONS R74/R79/R89/R97/R101/R102; CONTRACTS ENF-011, STP-006, RTM-011; the merged M08e2b and M08e2 interfaces; the M08e2c plan and implementation plan.
- **Owns:**
  - `crates/fort-reconciler/src/{probe.rs,probe/**}`, `Handle::deploy_probe`/`remove_probe` in `src/lib.rs`, their tests/support (`tests/probe*.rs`, `support/probe_world.rs`), and only the hooks needed in `src/exec/**`;
  - a small `register_probe` hook in `exec/enforcer/mod.rs` and the `pub(crate)` visibility flips in `exec/mod.rs` that the probe flows need (a recorded amendment to M08e2b's files);
  - the `fort.io/probe` label in `fort-openshell/src/client/sandbox.rs` with its test (the fake runtime's label in `fort-testkit` is M08e2's, so `probe_sandbox_not_orphaned_during_run` runs without this card);
  - `bins/fortd` start-up cleanup wiring and tests; existing `ToolHost::remove_probe` on main is reused, never replaced.
- **Interfaces it implements / must not change:** consume M08e2b's and M08e2's interfaces as merged; the label and `register_probe` are the only additions and need coordinator acceptance with the implementation plan.
- **Contracts:**
  - `enf_011_probe_dispatch_refuses_unknown_control`; `stp_006_probe_create_answer_held_still_stopped`, `stp_006_probe_stopped_after_deploy`, `stp_006_probe_cleanup_before_spawn_supervised`, `stp_006_probe_registered_before_create_call`; `rtm_011_probe_intent_failure_sends_no_write` and `rtm_011_probe_result_failure_keeps_rows`, plus probe create/delete intent/result failure and cancellation tests;
  - `probe_deploy_uses_executor` (R79); `probe_cleanup_runs_executor_steps` (R89): two leftover runs get op/intent/result records, gate `end_sandbox`/`remove_agent`, sandbox/container deletes and rows removed last; `probe_cleanup_failure_retries` (R97/R101);
  - SPA-457 acceptance: `rtm_011_probe_delete_result_retried_before_replacement`;
  - the five `probe_enforcer` tests, including start-up cleanup and probe-target rebuild, and the daemon's `probe_cleanup_before_reconciler`;
  - a real adapter probe sandbox is supervised: the adapter test for the label and an enforcer test that a registered probe run is Stopped.
- **Acceptance:** `cargo nextest run -p fort-reconciler -p fort-openshell -p fort-testkit -p fortd`, all mapped regressions, `cargo xtask check`, workspace nextest and reconciler coverage ≥60%, on main after M08e2 merges. Test seeded leftover probes before `Reconciler::spawn`.
- **Depends on:** M08e1a, M08e1b, M08b, M08c, M08f2, M05d, M06b, M08i2, M08i3, M08s4b, M08e2
- **Size:** L; estimate 2,300–2,500 changed lines including tests; the ceiling is set by the coordinator at this card's gate 2.
- **Review tier:** A
- **Can run in parallel with:** unrelated cards only; never M08e2b, M08e2 or another owner of shared integration files.
- **Notes / [live] dependencies:** SPA-576 is this card. `Handle::deploy_probe`/`remove_probe` and the probe cleanup stay `NotImplemented` until it merges. M16b and M18c require it. `probe_sandbox_not_orphaned_during_run` is M08e2's (adoption) and uses the fake runtime's label, which M08e2 owns; this card puts the label on the real adapter.

> **Split (owner, 2026-10-29).** M08f was split into M08f1 and M08f2 because it was over the L limit. Where a design doc, RESOLUTIONS or a code comment says M08f, it means both cards.

> **Split (owner, 2026-10-29).** M08f1 was split into M08f1a and M08f1b because it was over the L limit. Where a design doc, RESOLUTIONS or a code comment says M08f1, it means both cards.

#### M08f1a — Store: projects, labels, bundle reads and staging, agent reads (SQLite)

- **ID:** M08f1a
- **Title:** SQLite projects, labels, bundle staging, agent reads
- **Goal:** SQLite implementations of `ProjectRepo`, `LabelRepo`, the read side of `AgentRepo` (`list`, `get`, `desired_all` excluding `fort-probe`) and `ToolServerRepo::desired_all` excluding `fort-probe` via the same shared filter, and `BundleRepo` except `commit_apply` (`get`, `active`, `list`, `get_apply`, `find_apply_by_request`, `stage_apply` for idempotency and CAS, `abort_apply`, `staged_applies`). The shared `conformance::{projects,labels}` suites seed their fixtures through `commit_apply`, so they run on SQLite only in M08f1b; this card tests its repos with SQLite tests whose rows are seeded by test-only SQL in `tests/control_plane.rs`.
- **Read:** design/15 §2.2 (projects, bundles, active_bundle, applies, labels, agents), §2.5.3–§2.5.4; design/06 §2.9, §3.5.1; design/01 §6; RESOLUTIONS R74; CONTRACTS ARC-010.
- **Owns:** `crates/fort-store/src/sqlite/{projects,bundles,labels,agents}.rs` (`agents.rs`: the read side and the shared `fort-probe` filter), the stand-ins and `mod` lines of these repos in `crates/fort-store/src/sqlite/{shells.rs,mod.rs}`, `crates/fort-store/tests/control_plane.rs`, `.sqlx/` entries.
- **Interfaces it implements / must not change:** repo traits (M01e).
- **Contracts:** ARC-010 and the repo traits' documented behaviour, by SQLite tests over SQL-seeded rows: `sqlite_project_repo` (list paging by `(name, id)`, resolve by id or name, `set_state`), `sqlite_label_repo` (`for_entity`, `select` per kind), `sqlite_agent_reads` (list, get, `desired_all` and `ToolServerRepo::desired_all` excluding `fort-probe`), `conformance_apply_*` (stage lifecycle: retry key, CAS conflict, abort, `staged_applies`).
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(sqlite_project_repo) | test(sqlite_label_repo) | test(sqlite_agent_reads) | test(conformance_apply)'`.
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M05c, M06c, M07e1
- **Notes / [live] dependencies:** none. `shells.rs` and `sqlite/mod.rs` are shared with the other store cards: remove only this card's stand-ins, add only its `mod` lines, rebase in merge order. `commit_apply` stays a stand-in until M08f1b.

#### M08f1b — Store: commit_apply (SQLite)

- **ID:** M08f1b
- **Title:** SQLite commit_apply
- **Goal:** `BundleRepo::commit_apply`: in one transaction swaps the active bundle, upserts desired projects/agents/tool servers (soft delete and new ids on re-added names, R55), replaces bundle-sourced labels and writes the `bundle_applied` `ledger_outbox` row (R53); sets `agents.policy_apply_id` for every agent added or changed in any section incl. rules (R73); returns the bundle's `AgentIds` (R80); refuses `fort-probe` rows; passing the conformance suite.
- **Read:** design/15 §2.2 (bundles, active_bundle, applies, labels, agents), §2.1.1 S9 (soft delete), §2.5.3–§2.5.4, §7 (`soft_delete_name_reuse`); design/06 §2.9, §3.4 (`policy_apply_id`); RESOLUTIONS R53, R55, R73, R80; CONTRACTS API-006, RTM-004, APR-003, ARC-010.
- **Owns:** `crates/fort-store/src/sqlite/applies.rs` (may be split into `applies/*.rs`), the `commit_apply` method in `bundles.rs` and the bundle-label writer in `labels.rs`, `crates/fort-store/tests/control_plane_apply.rs`, `.sqlx/` entries.
- **Interfaces it implements / must not change:** repo traits (M01e); the M08f1a repos.
- **Contracts:** API-006 (store side: `api_006_commit_apply_writes_outbox_same_tx` with crash injection between staging and commit), RTM-004 (`soft_delete_name_reuse`), APR-003 (store side: `apr_003_policy_apply_id_moves_on_rules_only_change`), `conformance_bundle`, and the shared `conformance_project` and `conformance_label` suites on SQLite (their fixtures need `commit_apply`).
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(conformance_bundle) | test(conformance_project) | test(conformance_label) | test(api_006) | test(apr_003) | test(soft_delete_name_reuse)'`.
- **Depends on:** M08f1a
- **Size:** L
- **Can run in parallel with:** M05c, M06c, M07e1
- **Notes / [live] dependencies:** none. Same `shells.rs`/`sqlite/mod.rs` rule as M08f1a.

#### M08f2 — Store: agent lifecycle, sandboxes, runtime ops and probe rows (SQLite)

- **ID:** M08f2
- **Title:** SQLite agent lifecycle, sandboxes, runtime ops
- **Goal:** SQLite implementations of the rest of `AgentRepo` (`transition`, `begin_generation`, `refresh_intent_hashes`), `SandboxMapRepo` (`link`; unique live sandbox per agent), `RuntimeOpRepo` and `ProbeRepo` (`put_bundle` without an apply, `create_rows` returning the probe's `AgentIds`, `remove_rows`, `leftovers`; R79), and the `conformance_agent` and `conformance_probe` suites, all passing the conformance suite.
- **Read:** design/15 §2.2 (agents, sandboxes, runtime_ops), §2.5.3–§2.5.4; design/06 §2.9, §3.5.1, §3.13, §6; design/16 §3.2; RESOLUTIONS R79, R90, R101, R102; CONTRACTS RTM-008, TRU-003, ARC-010.
- **Owns:** `crates/fort-store/src/sqlite/{agents,sandboxes,runtime_ops,probe}.rs` (`agents.rs`: the lifecycle methods), the stand-ins and `mod` lines of these repos in `crates/fort-store/src/sqlite/{shells.rs,mod.rs}`, `crates/fort-store/src/conformance/{agents,probe}.rs` and their `mod` lines in `conformance/mod.rs`, `crates/fort-store/tests/control_plane_runtime.rs`, `.sqlx/` entries.
- **Interfaces it implements / must not change:** repo traits (M01e).
- **Contracts:** RTM-008 (`rtm_008_unique_live_sandbox_index`), TRU-003 (store side: `probe_repo_rows` — `create_rows` writes `apply_id = probe_id`, `applied_by = system`, `policy_apply_id` NULL and no `applies` row; `put_bundle` leaves `active_bundle` unchanged; `leftovers` finds rows after a simulated crash), conformance for each repo it implements incl. `conformance_agent` and `conformance_probe`.
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(conformance_agent) | test(conformance_sandbox) | test(conformance_runtime_op) | test(conformance_probe) | test(rtm_008) | test(probe_repo)'`.
- **Depends on:** M08f1b
- **Size:** L
- **Can run in parallel with:** M05c, M06c, M07e1
- **Notes / [live] dependencies:** none. Same `shells.rs`/`sqlite/mod.rs` rule as M08f1a.

#### M08g — API framework: TLS server, authz layer, errors, pagination, watch hub, health

- **ID:** M08g
- **Title:** API framework: TLS, authz layer, errors, watches
- **Goal:** The gRPC server on `api.listen` (default `127.0.0.1:7443`, TLS with the local CA leaf) and the admin socket using the same router; per-RPC handler deadlines (`api.request_timeout` with the `DEADLINE_OVERRIDES` table, `RunProbe` = `probe.run_timeout_secs`, R76); the single tower authorisation layer (authn → per-RPC rule from the generated table → scope resolution → deferred checks) with `prost-reflect` decoding; the rich error model; pagination tokens; the watch hub (snapshot, `snapshot_end`, deltas, heartbeat ≤ 15 s, slow consumers disconnected); request size limits; `/healthz` and `/readyz` on the API listener; `/metrics` on `127.0.0.1:7449`.
- **Read:** design/06 §2.2, §2.5, §2.6 (incl. handler deadlines), §3.15, §3.16; design/16 §5 (`probe.run_timeout_secs`); RESOLUTIONS R23, R24, R76, RBAC-003 special values; CONTRACTS API-001, API-004, API-005, API-008, API-009, API-010, RBAC-003, ARC-007.
- **Owns:** `crates/fort-api/src/{lib.rs,server.rs,error.rs,pagination.rs,authz/*.rs,watch/*.rs,services/http.rs,convert/common.rs}`, tests.
- **Interfaces it implements / must not change:** `router(deps)` and service registration from M01l; generated permission table and its `fort_proto::rules::{MethodRule, RulePermission, RuleScope}` types from M01h (re-exported by `authz::types`, never redeclared — R92).
- **Contracts:** API-001 (`api_001_tls_and_authn_required` — only `Health`, `GetAuthConfig` unauthenticated), API-004 (layer half: list filter before pagination), API-005 (`api_005_error_detail_snapshot` + response scan), API-008 (`api_008_slow_consumer`), API-009 (`api_009_size_limits` 4 MiB / 16 MiB), API-010 (V2, V3), RBAC-003 (`rbac_003_runtime_rule_lookup` — an RPC missing from the table is refused), ARC-007 (`arc_007_default_bind_addresses` unit test over config defaults), `api_deadline_overrides` (a unary handler is cut at 30 s, `RunProbe` only at `probe.run_timeout_secs`; TestClock).
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(api_) | test(rbac_003) | test(arc_007)'` with `FakeAuthn`/`FakeAuthz`.
- **Depends on:** M1, M0 sign-off
- **Size:** L
- **Can run in parallel with:** M03a, M04d, M08a, M08c, M08d, M09a
- **Notes / [live] dependencies:** none from OpenShell; gated with M8 per the plan.

#### M08h — API services: policy, apply, projects, agents, system

- **ID:** M08h
- **Title:** API services: policy, apply, projects, agents and system
- **Goal:**
  - `PolicyService`:
    - `ValidateBundle`, `DiffBundle`, `GetActiveBundle` and `GetRule`;
    - `ApplyBundle`, with per-diff authorisation, an expected-hash CAS, `stage_apply` → `commit_apply` (the commit writes the `bundle_applied` outbox row, R53; start-up recovery commits a staged apply whose bundle and diff are stored, otherwise aborts it) and an idempotent `request_id`.
  - `ProjectService`.
  - `AgentService`: list, get and watch.
  - `SystemService`: `Health`, `GetAuthConfig`, `GetRuntimeInfo` and `GetStats`.
  - Apply builds its compile env with `ForbiddenCache::for_compile()`. Right after `commit_apply` it calls `ForbiddenCache::rebuild(Some(&ir))`, then `GateRegistry::load_bundle`, before the reconciler is triggered (R58, R88).
  - `fort_api::services::apply::rehash_desired` in `src/services/apply.rs`: `pub async fn rehash_desired(agents: &dyn AgentRepo, active: &PolicyIr, cfg: &DaemonConfig) -> Result<u32, ApiError>`. It returns the number of agents re-hashed, is the start-up re-hash after a config change (design/06 §3.13, R90, R100), and is called by M08i.
  - Stop, release and restart are M08h2. O1's widening step-up is its own pair of cards, M08h3 and M08h4 (SPA-365).
- **Read:** design/06 §2.3, §2.4 (these protos), §3.4, §3.13, §7.2 V1–V11; design/10 §3.10 (`ForbiddenCache`, R88); design/02 §4.1 (active bundle swap, R58); design/01 §3.6; design/15 §2.5.3 (`BundleRepo`); RESOLUTIONS R7, R8, R45, R53, R55; CONTRACTS API-006, API-007, RBAC-005, API-004.
- **Owns:** `crates/fort-api/src/services/{policy,apply,project,agent,system}.rs`, `src/convert/{agent,diff}.rs`, tests.
- **Interfaces it implements / must not change:**
  - Unchanged: the protos (M01h), `StopSwitch` (core, impl M05d), `compile` (M02c) and `diff` (M02e).
  - `ApplyBundle` passes `commit_apply`'s `AgentIds` to `GateRegistry::load_bundle` (R80).
- **Contracts:**
  - **API-006:** V6, plus V7 and V8 rewritten for R53. A crash between `stage_apply` and `commit_apply` means recovery commits or aborts, never an active bundle without its outbox row.
  - **API-007:** V9, `ApplyBundle` replay.
  - **RBAC-005:** V5.
  - **API-004:** V4.
  - **ENF-023, the API half** (`enf_023_apply_swaps_active_before_reconcile`):
    - the gate's active bundle is the new one before any reconciler action;
    - the book's `rebase` has finished before `ApplyBundle` returns (R72);
    - a rules-only apply issues no runtime write.
  - **PRV-010/R88** (`forbidden_rebuilt_on_apply`): an apply that adds a governed backend changes `ForbiddenCache::current().set.tool_backends` before `load_bundle` and the reconciler trigger.
  - **R90** (`landlock_change_recreates`): `rehash_desired` with `landlock_compatibility` changed from `best_effort` to `hard_requirement` rewrites every desired agent's static hash, and the planner then plans a recreate.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(api_006) | test(api_007) | test(rbac_005) | test(api_004) | test(enf_023)'`.
- **Depends on:** M08g, M02c, M08f1b, M08f2, M12b1
- **Size:** L
- **Can run in parallel with:** M04a, M05e, M06g, M07e1, M12d
- **Notes / [live] dependencies:**
  - O1 (a widening apply needs a human step-up) moved to its own cards, M08h3 and M08h4 (SPA-365), by owner decision on #139.
  - Split from the original M08h on 2026-11-03: stop, release and restart moved to M08h2.

#### M08h2 — API services: stop, release and restart

- **ID:** M08h2
- **Title:** API stop, release and restart controls
- **Goal:**
  - `AgentService` `StopAgent`, `StopAll`, `ReleaseAgent` and `ReleaseAll`, through `StopSwitch` then the reconciler trigger, with STP permissions.
  - `RestartAgent`: store `{mode, request_id}` on the agent, consumed once by the planner. A stopped agent is `FAILED_PRECONDITION/AGENT_STOPPED`.
  - API-007 idempotency for these five, through the shared `api_requests` table that M12a2 adds (#143).
  - `ReleaseAgent` and `ReleaseAll` refuse while the gate's active bundle differs from the store's: M08h stops all agents when a committed bundle fails to load.
- **Read:** design/06 §2.3, §3.14, §7.2 V29, V31; design/03 §3.13; design/15 §2.2; CONTRACTS API-007, STP-001, STP-004, STP-007.
- **Owns:**
  - `crates/fort-api/src/services/agent_control.rs` and tests;
  - the writes of its own `api_requests` records, each in its write's transaction. The table (migration `0004_api_requests.sql`), `RequestKey`, and `ApiRequestRepo` (`get`, `purge_before`) with their SQLite and `FakeStore` versions come from M12a2 (#143, owner decision issuecomment-6609607741), so Fort has one idempotency table;
  - `AgentRepo::request_restart`, a column-only write, with its SQLite and `FakeStore` versions;
  - the `api_requests` text in design/06 §6 (design/15's is M12a2's).
- **Interfaces it implements / must not change:** `StopSwitch` (core, impl M05d) unchanged; the `ApiDeps` seams added by M08h.
- **Contracts:**
  - **API-007:** stop, release and restart with the same `request_id` within 24 h have effect at most once; a reused id with another payload is `ALREADY_EXISTS`.
  - **STP-001:** V29.
  - **STP-004:** V31.
  - **STP-007:** a stop that cannot be persisted still takes effect.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(api_007) | test(stp_001) | test(stp_004)'`, and `cargo nextest run -p fort-store -E 'test(conformance_api_request)'`.
- **Depends on:** M08h, M05d
- **Size:** M
- **Review tier:** A (migration path)
- **Can run in parallel with:** M04b, M10c1, M12b3c, M17c
- **Notes / [live] dependencies:** Linear SPA-371. Split from M08h on 2026-11-03 by the owner (#139, issuecomment-6605607547), after M08h's gate-1 rounds kept finding gaps in stop/release/restart idempotency. Carried over from #139:
  - the owner's decision to add the `api_requests` table (issuecomment-6603600006);
  - the owner's decision D, "add AgentRepo::request_restart" (issuecomment-6605602500), so a restart request never overwrites the reconciler's counters;
  - the open question of stops during a store outage, where STP-007 meets API-007. This card's plan raises it with the owner.

#### M08h3 — Apply step-up: challenges, pre-approvals and their RPCs (O1, part 1)

- **ID:** M08h3
- **Title:** Apply step-up: challenge, pre-approval and RPCs
- **Linear:** SPA-545 (feature SPA-365)
- **Goal:** The first half of owner decision O1 (RESOLUTIONS O1, accepted): the way a human proves a widening apply. Nothing is enforced here; M08h4 turns the check on.
  - **The binding.** An apply step-up is bound to `ApplyBinding { purpose, bundle_hash, base_hash, widening_digest, principal }` (`principal` is the human who confirms): `base_hash` is the active bundle's hash (`""` when there is none) and `widening_digest` is the sha256 of the stored confirmation snapshot (below): the new IR's `ir_hash`, the base IR's `ir_hash`, the sorted widening entries of the diff (D-code, scope, subject, detail) and the sorted per-diff permission requirements. The `ir_hash` is fixed by the bundle and the compile environment, so a changed environment, which can change the diff in ways the entries do not show (a D190 "not proven harmless" entry included), is a different binding.
  - **Three RPCs on `PolicyService`:**
    - `BeginApplyStepUp(bundle, expected_active_bundle_hash, purpose, approver)`: purpose `APPLY` (a human proves this apply) or `PREAPPROVE` (a human approves this bundle on this active bundle for a CI service account). It compiles the bundle, takes the diff, runs the per-diff authorisation of `ApplyBundle` step 5 (RBAC-005: a caller cannot pre-approve what they could not apply), refuses a diff with no widening (`FAILED_PRECONDITION`, `no_widening`), checks `expected_active_bundle_hash` against the active bundle (`ABORTED`), then starts the OIDC device flow as `BeginDecision` does (the same `OidcStepUp` and nonce source; at most 3 open challenges per principal, counted in `apply_step_ups` only and separate from the approvals' cap; the begin rate of 10 per minute is shared with `BeginDecision`) and answers with the code, the verification URI and the diff summary the human is asked to confirm. `approver` names the human who will confirm when the caller is not that human (M08h5's CLI route for local accounts); this card refuses any value with `FAILED_PRECONDITION/approver_unsupported`, and the challenger and the approver are the caller.
    - `GetApplyStepUp(challenge_id, wait_ms)` long-polls the status; `CancelApplyStepUp(challenge_id)` cancels a waiting one. Challenger only; neither can complete anything (a bearer is not proof, as APR-001).
    - **Who may begin, in this card:** only a human with an OIDC identity (`PrincipalKind::User`), with an empty `approver`. A service account (the bootstrap admin included) and break-glass get `FAILED_PRECONDITION/step_up_unavailable` here (M08h5 lets them begin when they name a local approver); a `LocalUser` never begins (it holds no CLI bearer); any other kind gets `step_up_unavailable`.
  - **Reuse, not a new flow.** The challenge is handed to the existing `OidcStepUp` as a `StepUpChallenge` whose `approval_id` is the apply challenge's own id, whose `grant_hash` is `ApplyBinding::hash()`, decision `Approve` and scope `Once`; `OidcStepUp::own`'s binding check therefore holds unchanged, and `fort-core::stepup`'s `OidcStepUp` and `StepUpChallenge` do not change. An approval proof cannot be used for an apply and the reverse, because the stores are separate and the two hashes live in different domains (test below). The daemon polls and completes; the proof lives only in the store.
  - **Storage (migration `0009_apply_step_ups.sql`, Tier A; the number is provisional: the next free one on main when this card is built, never renumbering a merged one, ARC-011):** table `apply_step_ups(id, org_id, purpose, challenger_id, principal_id, bundle_hash, base_hash, widening_digest, summary_json, binding_digest, nonce, method, issuer, state, failure, evidence_json, created_at, expires_at, completed_at, valid_until, consumed_at, consumed_by_apply)`.
    - **`summary_json` is a bounded confirmation snapshot stored at begin,** built from the server's own diff, never from the request: the widening list (D-code, scope, subject, detail), the per-diff permission requirements (`apply_diff::requirements`, as permission @ scope pairs) and the two `ir_hash`es. It is JCS bytes, at most 64 KiB, and a diff whose snapshot is larger is refused at begin (`FAILED_PRECONDITION/summary_too_large`), never truncated (POL-017: widenings are never truncated). `widening_digest` is the sha256 of exactly these bytes and the binding hashes it, so a tampered row is `BindingMismatch` at complete, at consume and when a page renders it. M08h5's confirmation page and its permission re-check read this snapshot, since hashes cannot reconstruct either.
    - **`evidence_json` is the verified evidence stored at `complete`,** from the `StepUpProof` (method, `idp_iss`, subject, `auth_time`, `id_token_sha256`, `nonce_echoed`, `acr`, the `step_up_ref`). `completed_at` is the daemon's clock, not the IdP's `auth_time`, so a completed `APPLY` proof used after a daemon restart, or a recovery commit, takes its evidence from the row and `bundle_applied.authorised_by` and `bundle_preapproved` carry it.
    - `challenger_id` is the caller who began it and `principal_id` the human who confirms (the same in this card). A completed `PREAPPROVE` row is the pre-approved-hash store; a completed `APPLY` row is a human's proof. `ApplyStepUpRepo`: `create` (enforces the open-challenge cap), `fail`, `cancel`, `abandon_waiting` (start-up), `expire_due`, `get`, `complete` (one tx: waiting → completed, `valid_until = completed_at + ttl`, and for `PREAPPROVE` the `bundle_preapproved` outbox row), `find_valid` and `consume` (a conditional update: unexpired, unconsumed, bound values equal; used by M08h4), `purge_finished_before`. SQLite and `FakeStore` versions, conformance tests.
  - **Ledger.** A new `system`-stream kind `bundle_preapproved {bundle_hash, base_hash, by, challenger, method, idp_iss, auth_time, step_up_ref, valid_until, widenings}` (`by` is the human who confirmed; `challenger` is the caller who began it, a principal id or `break-glass:<uid>`, so the ledger still shows who asked for a pre-approval after the store row is purged), and `bundle_applied` gains the optional `authorised_by {kind: "step_up" | "preapproval", principal, method, idp_iss, auth_time, step_up_ref}` (the evidence fields `approval_decided.step_up` records, design/04, so the ledger does not keep a dangling reference to a row the store may purge; additive; M08h4 fills it; `payload_version` bumps by one, and an existing `bundle_applied` at the old version still parses, as `tool_secret_set` does for its version). LED-009 keeps the kind list in `fort-core` and design/04 equal.
  - **The cap.** APR-019's cap of 3 open challenges per principal covers approvals and stays as written; apply challenges have their own cap of 3 per principal (AUTH-019), so the worst case is 3 + 3 (the approvals' repo is frozen, so one shared count would edit it). Both the cap and the begin rate (10 per minute, shared with `BeginDecision`) count the **challenger**, the caller who begins, never a named approver, so no caller can fill another person's slots.
  - **Config:** `[step_up.apply]` in `fortd.toml`: `proof_ttl` (default 5 min, 30 s to 15 min) and `preapproval_ttl` (default 24 h, 1 h to 7 d).
- **Read:** design/01 §3.6 (POL-017, the widening classes); design/06 §2.4 (`policy_service.proto`, `ApplyBundleRequest`), §3.13 (steps 5 and 6), §3.3 RBAC-005, the RBAC-003 build rule; design/03 §2.3 (`StepUpRepo`), §2.4, §3.5 (BeginDecision, GetChallenge, the poller), §6.1; design/05 §2.7 (break-glass); design/04 §2.3 (`bundle_applied`); design/15 §2.5; RESOLUTIONS O1; CONTRACTS RBAC-003, RBAC-005, AUTH-010, APR-001, LED-009, API-007.
- **Owns:**
  - `proto/fort/v1/policy_service.proto` (additions below), `proto/fort/v1/options.proto` (the "Apply only" comment on `DEFERRED`), `fort-proto/build.rs` (the DEFERRED allow-list: `ApplyBundle` and the three new RPCs), `console/src/gen/` (regenerated);
  - `crates/fort-core/src/{stepup,ledger_payload/system}.rs` (the additive types and the kind), `crates/fort-config` (`[step_up.apply]`);
  - `crates/fort-store`: `migrations/state/0009_apply_step_ups.sql`, `src/sqlite/apply_step_ups.rs`, the repo trait, the `FakeStore` version, `.sqlx/`, conformance;
  - `crates/fort-api/src/services/apply_stepup.rs` (new; Begin/Get/Cancel and the poller wiring), `apply_rbac.rs` (the shared per-diff check), `convert/`, tests; `crates/fort-ledger` and `fort-core` payload for the two ledger changes;
  - `bins/fortd/src/wiring/{api,approvals}.rs` (the repo and service wiring, the start-up abandon and the sweeper);
  - the text in design/06 (§2.4 proto, the RBAC-003 sentence; the O1 paragraph and step 6b are M08h4's), design/03 (a new §3.18 "Apply step-up"), design/04, design/15, `docs/CONTRACTS.md` (AUTH-019, below; API-013's text is M08h4's, so no contract describes behaviour that is not built) and RESOLUTIONS O1 ("as built", written by M08h4).
- **Interfaces it implements / must not change:**
  - **Adds (frozen-interface changes, decided on the docs PR for this card):**
    - `BeginApplyStepUpRequest.approver = 4` (a string: the principal id or login of the human who will confirm; "" means the caller; added here so the proto is frozen once, refused until M08h5), `ApplyBundleRequest.step_up_challenge_id = 6` (a completed APPLY challenge's id; not part of the request's identity for replay, API-007). M08h3 accepts and ignores it, so a client may send it before M08h4 lands.
    - `PolicyService.BeginApplyStepUp`, `GetApplyStepUp` and `CancelApplyStepUp`, each `policy:apply` with scope `DEFERRED` (the handler checks per-diff permissions, or for Get and Cancel that the caller is the challenger and holds `policy:apply` somewhere). `fort-proto/build.rs` allows `DEFERRED` on these three and on `ApplyBundle`, four RPCs in all; `step_up` stays unused (O1's proof is conditional on the diff, so it cannot be a static RPC property; RBAC-003's text says so).
    - `fort-core::stepup::ApplyBinding` (with `digest()`, domain `fort/step-up/apply/v1`, and `hash()`), the ledger kind and the optional `authorised_by` field, `ApplyStepUpRepo`.
  - **Unchanged:** `OidcStepUp`, `StepUpChallenge`, `StepUpBinding`, `ApprovalRepo`, `StepUpRepo`, the approval flow and its tables, `compile`, `diff`.
- **Contracts:**
  - **AUTH-019 (new with this card):** an apply step-up is valid only for the `{purpose, bundle_hash, base_hash, widening_digest, principal}` its challenge was created for, is single-use, expires, and only a human can confirm one, an OIDC user in this card (M08h5 adds a local user through the bound password confirmation). Tests: `auth_019_apply_binding_swap_matrix` (each field changed in turn is `BindingMismatch`), `auth_019_apply_proof_single_use`, `auth_019_approval_proof_cannot_apply_and_back`, `auth_019_begin_caller_gate_with_empty_approver` (an OIDC user may begin; a service account, break-glass, a `LocalUser` and any other kind cannot; this is what M08h3 ships, and M08h5 narrows only the service-account and break-glass rows to "with an empty approver"), `auth_019_no_rpc_completes_a_challenge` (Get and Cancel never decide; a bearer without the IdP leaves it `WAITING`), `auth_019_non_empty_approver_refused_until_m08h5`, `auth_019_changed_diff_is_a_new_binding`, `auth_019_snapshot_comes_from_the_servers_diff_not_the_request`, `auth_019_oversized_snapshot_refused_not_truncated`, `auth_019_tampered_snapshot_is_binding_mismatch`, `auth_019_completed_row_keeps_the_verified_evidence` and `auth_019_completed_proof_survives_a_daemon_restart` (the repository reopened: the row, its snapshot and its evidence read back; `abandon_waiting` touches only waiting rows) (the digest changes when the environment changes the widenings), `auth_019_waiting_abandoned_at_start`.
  - **RBAC-003:** `rbac_003_apply_step_up_rpcs_deferred_scope` (the build check accepts `DEFERRED` on exactly the four RPCs, `ApplyBundle` and the three new ones, and still rejects it elsewhere; `step_up` is declared by none).
  - **RBAC-005:** `rbac_005_pre_approver_needs_every_per_diff_permission`, `rbac_005_apply_step_up_get_cancel_challenger_only`.
  - **LED-009:** the kind list, `bundle_preapproved` payload JCS round trip, the `bundle_applied` `payload_version` bump and `led_009_bundle_applied_old_version_still_parses`.
  - **ARC-011 / store conformance:** `conformance_apply_step_up` (create cap, complete, expire, consume is conditional and once, purge) over SQLite and `FakeStore`.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(auth_019) | test(rbac_003) | test(rbac_005)'`, `cargo nextest run -p fort-store -E 'test(conformance_apply_step_up)'`, `cargo nextest run -p fort-core -p fort-ledger -p fort-proto -p fort-config`, and `buf lint`, `buf breaking` against the previous protos (additive only).
- **Depends on:** M08h, M02e, M05e, M07c, M08i2
- **Size:** L; **estimate:** about 2,300 changed lines, tests included (above L's 1,500: the migration with its store and conformance, the protos with their regeneration, and the step-up service each ship with their tests; under the 3,000 limit).
- **Review tier:** A (migration path, `docs/CONTRACTS.md`, frozen `fort-core` and proto additions)
- **Can run in parallel with:** nothing that edits `bins/fortd/src/wiring/api.rs`, `fort-config` or `fort-console`: not M25b or M25c, which edit them for the local-accounts wiring (rebase in merge order)
- **Notes / [live] dependencies:**
  - Linear SPA-365 is the feature; this card and M08h4 are its two halves, split so each is one PR under the size limit and each merges on its own: this one adds the machinery and enforces nothing, so no apply changes behaviour until M08h4.
  - **Owner decision on O1's open points,** `Decision: O1 1 yes, 2 yes, 3 no exemption, 4 CLI only, 5 yes` (owner, #346, issuecomment-6875870970): a pre-approval works once, only for the bundle on the active bundle it was approved on, and for 24 h; break-glass needs a pre-approval like a CI service account; the first apply is not exempt; the console does not apply a widening bundle in v0; a local account's bound password confirmation counts as the fresh human sign-in for applies (M08h5).
  - This card is OIDC-only. The local-account method (M25c's confirmation, bound to an apply) is M08h5, after M25c; the table `apply_step_ups` and `ApplyBinding` are built so M08h5 adds a column and a method, not a second flow.
  - [live]: the same per-IdP freshness caveats as design/03 §3.5 (L-K1) apply; the IdP setup guide notes cover applies too.

#### M08h4 — Apply step-up enforcement in `ApplyBundle` and the `fort apply` flow (O1, part 2)

- **ID:** M08h4
- **Title:** Apply step-up enforcement and the `fort apply` flow
- **Linear:** SPA-546 (feature SPA-365)
- **Goal:** The second half of O1: `ApplyBundle` enforces the proof, and the CLI gets the flow. After this card a widening apply needs a human (O1 is in the code).
  - **Step 6b in `ApplyBundle`** (design/06 §3.13, after the per-diff authorisation at step 5 and the CAS check at step 6, so a stale `expected_active_bundle_hash` is `BUNDLE_CONFLICT` before any proof is looked at; skipped for a dry run and a no-change apply): if `diff.widenings > 0`, the caller's kind decides the path, and a kind not listed fails closed:
    - **`User`** (an OIDC human) needs `step_up_challenge_id` naming a completed, unconsumed, unexpired `APPLY` challenge of this caller bound to this bundle hash, this active bundle hash and this diff's widening digest;
    - **`LocalUser`** (`is_human()`, M25a) is a human that needs the same proof and is never exempt: it holds no CLI bearer and OIDC cannot be completed by a local account, so it gets `STEP_UP_REQUIRED` with `step_up_unavailable`. A local person's password confirmation counts through a pre-approval that a CLI caller began and named them as approver (M08h5), which then serves the caller's apply, so this path does not change in M08h5;
    - **`ServiceAccount`** (the bootstrap admin and CI) and **break-glass** need a live (completed, unconsumed, unexpired) `PREAPPROVE` row for this bundle hash, this active bundle hash and this widening digest, found by those values (the request may also name it in `step_up_challenge_id`; naming an `APPLY` row is `wrong_purpose`);
    - **No proof** is `FAILED_PRECONDITION/STEP_UP_REQUIRED` (with `step_up_unavailable` when the caller can never step up). **A proof that does not fit** is `PERMISSION_DENIED/STEP_UP_INVALID`, with the reason `unknown_challenge`, `challenge_not_complete` (waiting, failed or cancelled), `challenge_expired`, `challenge_consumed`, `wrong_purpose` (a `PREAPPROVE` id from a human, an `APPLY` id from a service account), `binding_mismatch` (another bundle, base, digest or principal) or `approver_revoked`. Nothing is staged either way. A replay of a finished request returns its stored result and consumes nothing.
    - **A pre-approval is checked against its approver at use time:** immediately before the stage, the approver must still be enabled and still hold every permission `apply_diff::requirements` asks for at its scopes (RBAC-005, through the Authorizer), else `approver_revoked`, so disabling or unbinding an approver kills their outstanding pre-approvals within the check's window, not after 24 h. For a local approver M08h5 adds the credential epoch.
  - **Atomic use.** The proof is consumed in the same `state.db` transaction as `stage_apply` (`StageApply` gains `step_up_use: Option<StepUpUse>`; a conditional update that fails the stage if the row was consumed or expired meanwhile), so two applies cannot spend one proof, and a staged apply that start-up recovery finishes keeps its consumed proof. `bundle_applied.authorised_by` records which kind of proof and who.
  - **`fort apply`:** on `STEP_UP_REQUIRED` for a human it begins an `APPLY` step-up, prints the binding summary (the widening list), the code and the URL, waits on `GetApplyStepUp`, and retries `ApplyBundle` with the same `request_id` and the challenge id; `--yes` never skips it and `--dry-run` never starts one. For a service account it prints the refusal and the command a human runs: `fort apply --pre-approve <dir>`, which begins a `PREAPPROVE` step-up and prints "Pre-approved bundle <hash> on <base> until <time>"; M08h5 adds the second form, `fort apply <dir> --pre-approve --approver <local-user>`, and owns the hint text in `bundle.rs` and `bundle/step_up.rs` once it lands. Exit codes follow design/06 §2.11 (`STEP_UP_REQUIRED` → 6, `STEP_UP_INVALID` → 4).
  - **The first apply.** `fort up` makes no apply (design/11 S24 lists `fort login` and `fort init` as the next steps). The first `fort apply` adds agents to an empty bundle, which is a widening by D101, and is **not exempt**: the operator signs in as a human (OIDC), or a human pre-approves it for the bootstrap admin or CI. The quickstart and design/11 §3 say so, and say that an install with local accounts and no IdP waits for M08h5 (a CLI caller begins a pre-approval naming a local approver, who confirms in the browser).
  - **Everything that applies a bundle in tests.** The e2e harness (`tests/e2e/harness`) and the fortd start-up tests apply through a helper that inserts a completed `PREAPPROVE` row through the fake repository (the harness: through the fake IdP and the real flow). There is no flag, environment variable or build feature that skips the check (no feature gates, AGENTS non-negotiables), and a test asserts none exists (`api_013_no_bypass_in_production_code`).
  - **Console:** the Apply button shows `STEP_UP_REQUIRED` as "This apply widens what agents may do and needs a sign-in step-up. Run `fort apply <dir>`" (the `bundle_not_canonical` pattern in design/17's failure table); the console's own step-up flow is after v0.
  - **Methods.** The proof comes from an OIDC step-up in this card. A local account's password confirmation (owner Q5: yes) is M08h5, which needs M25c; until M08h5 merges a caller with no OIDC identity gets `step_up_unavailable`, so an install without an IdP cannot yet apply a widening policy. M08h4 does not depend on M25c, so the optional local-accounts track does not hold O1 back.
- **Read:** the M08h3 card and its design text; design/06 §3.13, §2.11, §3.3 RBAC-005; design/01 §3.6; design/15 `BundleRepo` (`stage_apply`); design/11 §3 (S21, S24), design/17 §3.6 and its failure table; RESOLUTIONS O1; CONTRACTS API-006, API-007, API-012, RBAC-005.
- **Owns:** `crates/fort-api/src/services/apply.rs`, `apply_commit.rs` and a new `apply_proof.rs` (step 6b, the approver check and the consume; `apply_replay.rs` is 489 lines, so nothing grows there beyond the `authorised_by` read for a recovery commit), `crates/fort-testkit` (the `FakeStore` `stage_apply` consume), `step_up_use: None` in the existing `StageApply` struct literals (mechanical, one line each; `StageApply` has no `Default`): `crates/fort-store` tests, `fort-api/src/services/{project,tool,policy}_tests.rs`, `approval_tests/seed.rs`, `apply_removal_tests.rs`, `apply_replay.rs`, `fort-warden-approvals/src/test_world.rs`, `fort-warden-gate/src/pipeline/tests/book.rs` and `benches/support/seed.rs`, `fort-toolhost/tests/support/host.rs`, `fort-reconciler/tests/support/harness.rs`, `bins/fortd/src/wiring/providers_tests.rs`, `crates/fort-store` (`StageApply.step_up_use` and the conditional update in `stage_apply`, `.sqlx/`, conformance), `crates/fort-cli/src/cmd/bundle.rs` and `bundle/step_up.rs` (the flow, `--pre-approve`), `console/src/` (the one error text), the apply helpers of `tests/e2e/harness` and `bins/fortd/src/startup/tests`, the O1 sentences in design/06 (the O1 paragraph and step 6b), design/11, design/17 and the quickstart, `docs/CONTRACTS.md` (API-013's text), `docs/design/RESOLUTIONS.md` (O1 "as built"), tests.
- **Interfaces it implements / must not change:** the protos and `ApplyStepUpRepo` of M08h3 unchanged; adds `StageApply.step_up_use` (a frozen store type, additive; decided on the docs PR for this card) and `ApiError` variants for the two refusals if none map (`ERROR_CODE_STEP_UP_REQUIRED` and `_INVALID` exist since M01h).
- **Contracts:**
  - **API-013 (new with this card):** an apply whose diff has a widening commits only with a proof that fits it: a human's completed apply step-up, or for a service account or break-glass a human's live pre-approval; otherwise nothing is staged. A proof is spent by the apply that uses it, atomically. Tests: `api_013_widening_human_without_proof_is_step_up_required`, `api_013_proof_for_another_bundle_base_digest_or_principal_is_invalid`, `api_013_unknown_waiting_failed_cancelled_or_expired_challenge_is_invalid` (a table, one named reason per row), `api_013_consumed_proof_is_invalid`, `api_013_wrong_purpose_for_the_caller_kind_is_invalid` (a `PREAPPROVE` id from a human, an `APPLY` id from a service account), `api_013_local_user_needs_a_proof_and_is_never_exempt`, `api_013_step_6b_matches_every_caller_kind_without_a_wildcard` (a compile-time guard: a `match` on `PrincipalKind` and `CallerPrincipal` with no wildcard arm, and a source check that none was added), `api_013_preapproval_dies_with_its_approver` (disabled), `api_013_preapproval_dies_when_the_approver_loses_a_permission`, `api_013_stale_expected_hash_is_bundle_conflict_before_the_proof`, `api_013_human_with_proof_commits_and_consumes`, `api_013_service_account_needs_preapproval`, `api_013_break_glass_needs_preapproval`, `api_013_no_widening_and_dry_run_need_no_proof`, `api_013_replay_consumes_nothing`, `api_013_two_applies_cannot_spend_one_proof` (concurrent), `api_013_staged_apply_recovery_keeps_the_consumed_proof`, `api_013_first_apply_is_not_exempt`, `api_013_no_bypass_in_production_code` (a source scan of the apply enforcement modules, `services/apply*.rs` (not M08h3's challenge-creation `apply_stepup*.rs`, which must not stage, consume or commit) and `apply_proof.rs`, that fails on any environment variable, `cfg(feature` or config key read there other than the reads the test lists: `api.max_bundle_bytes`, `api.request_timeout`, `openshell.landlock_compatibility`, `auth.slack_group_max_age` and the DNS policy settings; the `[step_up.apply]` TTLs are not read on this path).
  - **API-006:** `api_006_proof_consumed_in_the_stage_transaction` (crash injection between stage and commit leaves the proof spent and the apply recoverable).
  - **API-007:** `api_007_retry_with_proof_uses_the_same_request_id`.
  - **LED-009 / ledger:** `led_009_bundle_applied_records_authorised_by` (proof kind, principal and the evidence fields) and `api_013_recovered_apply_records_authorised_by` (a start-up recovery commit and a replay finish read it from the stored apply envelope, as `allow_removals` is read) and `api_013_completed_proof_applied_after_a_restart_carries_its_original_evidence` (the daemon is restarted between the completion and the apply: `bundle_applied.authorised_by` holds the IdP's `auth_time`, `idp_iss` and method from the stored `evidence_json`).
  - **RBAC-005:** `rbac_005_approver_permission_rechecked_at_use` (the two approver tests above run it).
  - **CLI:** `cli_apply_runs_the_step_up_and_retries`, `cli_apply_service_account_prints_the_pre_approve_command`, `cli_pre_approve_prints_hash_base_and_expiry`, `cli_yes_never_skips_the_step_up`, `cli_dry_run_never_starts_one`.
  - **e2e (harness):** `e2e_widening_apply_needs_step_up` through the fake IdP: refused, step-up, applied; a CI service account refused, a human pre-approves, applied once, and refused again with the same proof.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(api_013) | test(api_006) | test(api_007) | test(rbac_005)'`, `cargo nextest run -p fort-store -E 'test(conformance_bundle)'`, `cargo nextest run -p fort-cli -E 'test(cli_apply) | test(cli_pre_approve) | test(cli_yes) | test(cli_dry_run)'`, `cargo nextest run -p fortd`, and the e2e harness's `e2e_widening_apply_needs_step_up`.
- **Depends on:** M08h3, M13b
- **Size:** L; **estimate:** about 1,800 changed lines, tests included (under the 3,000 limit).
- **Review tier:** A (it enforces an owner decision on the apply path)
- **Can run in parallel with:** nothing that touches `crates/fort-api/src/services/apply*.rs` or `crates/fort-cli/src/cmd/bundle*`
- **Notes / [live] dependencies:**
  - Linear SPA-546 (feature SPA-365). When it lands it updates the e2e apply helpers already on `main` (M18b, M18c and M18d are not held for it); the release card M20a waits for it.
  - M17d's `demo.sh --ci` (post-v0) applies as the `ci-apply` service account (R82) and needs a pre-approval step after this card; M17d's and M17e's notes say so when they run.
  - **Owner decision on O1's open points,** `Decision: O1 1 yes, 2 yes, 3 no exemption, 4 CLI only, 5 yes` (owner, #346, issuecomment-6875870970): see M08h3's notes for the five answers; this card enforces them (pre-approval once, 24 h, on the active bundle; break-glass needs one; the first apply is not exempt; the console shows the CLI command).
  - The CI flow: CI's `fort apply` is refused with the pre-approve command; a human runs it once (a sign-in); CI retries. A pre-approval is for one bundle on one active bundle: if the active bundle moved, it needs a new one. It expires after `preapproval_ttl` (24 h) and works once.

#### M08h5 — Apply step-up with a local account's password (O1 for installs without an IdP)

- **ID:** M08h5
- **Title:** Apply pre-approval confirmed by a local account's password
- **Linear:** SPA-547 (feature SPA-365; local-accounts track SPA-526)
- **Goal:** Owner decision O1 question 5 ("yes", #346, issuecomment-6875870970): a local account's bound password confirmation (M25c) counts as O1's fresh human sign-in for applies, so an install without an external IdP can apply a widening policy, its first included. Local people use the browser only and hold no CLI bearer (design/18), so a local person never begins a step-up. The route (coordinator decision on #346): **a CLI caller begins a PREAPPROVE challenge that names a local approver; the local person confirms it in the browser; the CLI caller then applies with that pre-approval.**
  - **`fort apply <dir> --pre-approve --approver <local-user>`**, run with a service-account token, the bootstrap admin token or the break-glass admin socket, calls `BeginApplyStepUp` with purpose `PREAPPROVE` and `approver` set (the proto field of M08h3, refused as `approver_unsupported` until this card). The challenge binds `{PREAPPROVE, bundle_hash, base_hash, widening_digest}` and the **approver** as the binding's principal; the caller is recorded as the challenger.
  - **Who may begin** (this card widens M08h3's gate, only for service accounts and break-glass, and only with an approver named):

    | Caller | `approver` empty | `approver` named |
    |---|---|---|
    | `User` (OIDC) | its own OIDC step-up (M08h3) | `FAILED_PRECONDITION/approver_unsupported` |
    | `ServiceAccount` (bootstrap admin, CI) | `step_up_unavailable` | proceeds to the checks below |
    | break-glass | `step_up_unavailable` | proceeds to the checks below |
    | `LocalUser` | `step_up_unavailable` (it never begins) | `step_up_unavailable` |
    | any other kind | `step_up_unavailable` | `step_up_unavailable` |

  - **Checks at begin.** The approver must be an enabled `LocalUser` (a service account, an OIDC user, a disabled or unknown principal is `FAILED_PRECONDITION/approver_invalid`); the approver must hold every per-diff permission `apply_diff::requirements` asks for (RBAC-005, checked against the approver), and the caller must hold `policy:apply` at the same scopes. The caller can read and cancel the challenge (`GetApplyStepUp`, `CancelApplyStepUp` are challenger-only); the approver cannot begin, cancel or read it by RPC (the confirmation page does show the approver the summary). The cap and the begin rate count the caller (the challenger), never the named approver.
  - **The confirmation page** (a variant of M25c's dedicated fresh-password page in `fort-console`; it only confirms, never begins and never applies, as owner Q4) shows the binding summary read from the stored snapshot (`summary_json`: the widening list, the permission requirements, the bundle and active hashes), never from request parameters, and completes the challenge only when the signed-in local session **is the named approver**, with the fresh correct password, the matching session, principal and credential epoch, **and the approver still holds every per-diff permission `apply_diff::requirements` asks for (the API service checks the stored requirements against the Authorizer just before `complete`)**. Anyone else is refused and the challenge stays `WAITING`. The page's GET shows no widening list, hash or diff to a request with no session, another principal, a revoked epoch or a removed permission. The browser callback invokes the apply-step-up completion; no reusable proof leaves the server and no RPC, cookie or bearer can complete it (as M25c's `apr_001_local_cookie_bearer_and_rpc_cannot_decide`). The challenge expires after 10 minutes (`challenge_max_ttl`, 600 s, as OIDC challenges in design/03 §3.5), not APR-019's 120 s: the clock starts when a CLI caller begins it and a different person has to be told the URL. A wording decision for the coordinator on #346.
  - **Epoch guard.** Migration `0011_apply_step_ups_local.sql` (the number is provisional: the next free one on main when this card is built; a merged migration is never renumbered, ARC-011) adds `local_credential_epoch` to `apply_step_ups`; `complete` and `consume` re-check that the approver is enabled and at the same epoch in their own transaction, and `apply_proof.rs` re-checks it with the permissions at use, so a reset, disable or revoke voids an unused pre-approval, and a stale one never commits an apply.
  - **CLI output.** The command prints the confirmation URL and the approver's name ("Ask <login> to open <URL> and confirm with their password"), waits on `GetApplyStepUp`, and prints the same "Pre-approved ..." line as M08h4; the apply that follows is M08h4's.
  - **Not changed.** `ApplyBundle` step 6b's caller paths (a `LocalUser` still cannot obtain an `APPLY` proof, since it cannot call the API: it never begins); the console never applies (Q4).
- **Read:** the M08h3 and M08h4 cards; the M25c card (Work package 1) and design/18 §§4–5; design/03 §3.18 (apply step-up, from M08h3) and the local-evidence paragraphs of §2.4; design/05 §2.9 (`StepUpError`); design/17 §3.4 (the console's approval confirmation).
- **Owns:** `fort-authn` local challenge provider (the apply variant; the file is M25c's: this card edits it after M25c merges, in merge order), `fort-console` (the apply confirmation route and page), `crates/fort-api/src/services/apply_stepup.rs` (the approver branch of Begin) and `apply_proof.rs` (the epoch re-check at use; the file is M08h4's), `crates/fort-store` (migration `0011_apply_step_ups_local.sql`, the epoch condition in `ApplyStepUpRepo::complete` and `consume`, conformance), `bins/fortd/src/wiring/` (the provider wiring), `crates/fort-cli/src/cmd/bundle.rs` and `bundle/step_up.rs` (`--approver`, the URL output, M08h4's service-account hint text), `docs/CONTRACTS.md` (AUTH-019's wording, below), design/18 and design/03 §3.18 text, tests.
- **Interfaces it implements / must not change:** the protos of M08h3 (no new field: `approver` is M08h3's), `OidcStepUp`, `StepUpChallenge`, M25c's local provider interface and its approval behaviour unchanged. Adds the `local_password` method value for apply challenges, the epoch conditions of `ApplyStepUpRepo`, and the ledger evidence for a local approver (`method = local_password`; `idp_iss` and `auth_time` empty); all approved by the coordinator on #346.
- **Contracts:**
  - **AUTH-019 (wording and local half).** This card widens M08h3's wording "only a human can confirm one, an OIDC user in this card" to "an OIDC user, or a local user through the bound password confirmation (M08h5)". M08h3's `auth_019_begin_caller_gate_with_empty_approver` stays true as written (it asserts the empty-approver rows); the named-approver rows are this card's `auth_019_begin_caller_table_with_approver`. Tests: `auth_019_local_apply_binding_swap_matrix`, `auth_019_local_cookie_bearer_and_rpc_cannot_complete_an_apply`, `auth_019_local_confirmation_from_stored_snapshot`, `auth_019_local_proof_void_after_reset_or_disable`, `auth_019_local_proof_single_use`, `auth_019_pre_approve_naming_a_non_local_approver_refuses` (a service account, an OIDC user, a disabled and an unknown principal), `auth_019_local_confirmation_by_someone_other_than_the_named_approver_refuses` (the challenge stays `WAITING`), `auth_019_approver_cannot_begin_read_or_cancel` (read: by RPC), `auth_019_begin_caller_table_with_approver` (every cell of the table above), `auth_019_apply_confirmation_get_shows_nothing_without_authority` (no session, another principal, revoked epoch, removed permission: no widening list or hash), `auth_019_cap_and_rate_count_the_challenger`.
  - **RBAC-005:** `rbac_005_local_approver_must_hold_the_per_diff_permissions_at_begin_confirm_and_use`.
  - **CON-003:** `con_003_local_apply_confirmation_cross_origin_denied`.
  - **API-013:** `api_013_local_approver_preapproval_lets_a_service_account_apply`, `api_013_break_glass_applies_with_a_local_approvers_preapproval`, `api_013_local_approver_disabled_before_use_refuses`.
  - **e2e (harness):** `e2e_local_approver_preapproves_first_widening_policy` is **written and run in M25d**, not here (coordinator decision on #372, 2026-11-17): the harness runs a real `fortd`, and the only way to create a local account there is `fort up --local-auth` and `fort admin local create`, which M25d owns and which waits for this card. This card keeps its API, store, console and CLI contract tests (above). The test is on an install with no IdP: the bootstrap token begins a pre-approval naming a local user, the user confirms in the browser, the bootstrap token applies the first policy. The v0 checklist line still needs it green.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(auth_019) | test(api_013) | test(rbac_005)'`, `cargo nextest run -p fort-authn`, `cargo nextest run -p fort-console`, `cargo nextest run -p fort-cli -E 'test(cli_pre_approve)'`, `cargo nextest run -p fort-store -E 'test(conformance_apply_step_up)'`. The e2e test is M25d's acceptance (above).
- **Depends on:** M08h4, M25c
- **Size:** L; **estimate:** about 1,500 changed lines, tests included (under the 3,000 limit).
- **Review tier:** A (migration path, a local proof in `fort-authn`, `docs/CONTRACTS.md`)
- **Can run in parallel with:** nothing in the local-accounts track: M25d depends on it (graph edge `M08h5 → M25d`), and it edits M25c's local provider file after M25c merges
- **Notes / [live] dependencies:** Linear SPA-547. It is a **v0 card** (owner, #346: question 5 is v0) that sits in the local-accounts track (§6b). The track stays optional, and v0 without local accounts is complete at M08h4; but **if the M25 cards ship in v0, M08h5 ships with them**, so an install cannot have local accounts and no way to widen a policy. The v0 checklist (§9) has the line that ties them. The guide sentence (on a local-accounts install a widening apply is a pre-approval a CLI caller begins naming a local approver, who confirms in the browser) is owned by **M25d and M25e**, in their operator guide and runbook, because neither has merged; if either has merged before this card, **this card** owns the sentence in the guide it already shipped and in design/18. M25d's acceptance names the step (below).

> **Split (coordinator, 2026-11-07, #198, `M08i 1a 2a 3a 4a 5a`).** M08i was measured at about 5,000–5,500 changed lines, so it is split into three cards, each able to merge on its own:
> - **M08i1:** the store start-up and backups;
> - **M08i2:** the composition, start-up and shutdown;
> - **M08i3:** the watchdog and systemd timeouts.
>
> Where a design doc, RESOLUTIONS or a code comment says M08i, it means these three cards. The ones they name are:
> - start-up wiring, listeners, `READY=1` and shutdown: **M08i2**;
> - `migrate`, `backup` and the store steps: **M08i1**;
> - `WATCHDOG=1` and `EXTEND_TIMEOUT_USEC`: **M08i3**.
>
> The decision's conditions are carried in the cards below.

#### M08i1 — Store start-up: migrations and verified backups

- **ID:** M08i1
- **Title:** fortd store start-up, migrations and backups
- **Goal:**
  - The bodies of `fort_store::sqlite::{migrate, backup}` and fortd's `wiring/store.rs`, steps 1–6 of design/15 §3.1:
    - open both databases with the runtime pragmas;
    - a newer schema is `SchemaTooNew` (exit 78);
    - with migrations pending: the free-space check (size × 1.1 + 64 MiB);
    - a `VACUUM INTO` backup, named per design/06 §3.2 step 5c, fsynced, checked, and pruned to the newest `store.backups_keep`;
    - one transaction per migration, then `ANALYZE`, then `schema_migrated`;
    - `MetaRepo::init` on first start, then `record_opened`.
  - The backup check: state.db gets `PRAGMA integrity_check`. ledger.db gets `quick_check` plus a **full** re-verification of the backup, opened read-only (M0 finding 14): every retained entry of every stream is re-hashed in order, and every checkpoint and `purge` entry is verified, with the verifier's own rules. `startup_check` alone is not enough, because it walks only the last `verify_entries` entries and the last checkpoint. This is the finding-14 interface follow-up: `fort_ledger::verify::verify_db(repo: &dyn LedgerRepo, progress: &(dyn Fn(u64) + Send + Sync)) -> Result<VerifyReport, VerifyError>`, a store-backed source for the existing verify logic (coordinator decision `M08i1 1a 2a` on #198). It checks the database against the keys in its own `ledger_keys` and does not authenticate it against an outside key; that is the export verifier's job, where a signed manifest exists.
  - `migrate` gains a hooks parameter: a backup check and a progress callback, both supplied by fortd, because fort-store cannot depend on fort-ledger. Progress is reported through all three stages:
    - the copy: the growing size of the `VACUUM INTO` file, sampled every second;
    - the verification: every 10,000 entries and every stream;
    - the migrations: each migration, plus `ANALYZE`.

    M08i3 sends `EXTEND_TIMEOUT_USEC` from this callback.
  - The free space comes from `statvfs` through a new workspace dependency, `rustix`, with only the `fs` feature, allowed for fort-store. `LedgerRepo::free_bytes` gets its real body from the same call (SPA-298).
  - **Rollback detection is not active yet.** `startup_check` is given no saved checkpoint heads, because state.db has nowhere to keep them (SPA-332, which blocks M20a). The card claims no rollback test.
  - Until M08i2 lands, `fortd` runs these steps and then still exits 1 with "not composed".
- **Read:** design/15 §2.1.3, §3.1; design/06 §3.2 step 5; design/11 §3.10; design/04 (`schema_migrated`); RESOLUTIONS R26, R56; CONTRACTS OPS-004, OPS-009, OPS-018; the #198 decision (issuecomment on `M08i 1a 2a 3a 4a 5a`).
- **Owns:**
  - `crates/fort-store/src/sqlite/{migrate,backup}.rs` (bodies and the hooks parameter), `sqlite/ledger.rs` (`free_bytes`) and `sqlite/ledger/read.rs` (the inherent `entry_inventory`, which fortd compares with what `verify_db` walked; decision `M08i1-g2`), a new `sqlite/disk.rs` (statvfs), `crates/fort-store/Cargo.toml` and `crates/fort-store/tests/migrate*.rs`;
  - `crates/fort-ledger/src/verify/` (the new store-backed `verify_db` and its tests; the export verifier's behaviour is unchanged), and in `crates/fort-ledger/src/query/verify.rs`, `query/verify_tests.rs` and a new `query/verify_db_tests.rs` (`query`'s modules are private) only the new `Limits` fields `findings` and `full` (the purged prefix's checkpoints) and the crate-private `LedgerQuery::verify_full`, plus one line in `query/history.rs` that frees `walked_key_events`' discarded findings per page (decision `M08i1-g2b 1a`), whose `Default` keeps `verify_range` as it is (coordinator decision `M08i1-g2 1a 2a` on #198);
  - the root `Cargo.toml` (`rustix = { version, default-features = false, features = ["fs"] }` in `[workspace.dependencies]`) and `Cargo.lock`;
  - `bins/fortd/src/wiring/store.rs` and the store call in `bins/fortd/src/main.rs`;
  - `bins/fortd/tests/store_startup.rs`;
  - in M08i2's files, only the `pub(crate) mod store;` line of `bins/fortd/src/wiring/mod.rs` and a temp `daemon.data_dir` in `bins/fortd/tests/skeleton.rs`, since fortd now opens its databases.
- **Interfaces it implements / must not change:** `migrate(db, policy, now, hooks)` adds the hooks parameter (its body was `NotImplemented`, and no caller exists). `fort_ledger::verify::verify_db(repo, progress)` and `SqliteLedger::entry_inventory()` are additive. The crate-private `Limits` gains `findings` and `full`; `verify_with`'s signature is unchanged. `verify`, `verify_tar_bytes`, `backup`, `BackupPolicy`, `MigrationOutcome`, `Maintenance`, `MetaRepo` and `LedgerRepo` are unchanged in shape.
- **Contracts:**
  - **OPS-004:**
    - `ops_004_backup_then_migrate` (the backup exists, is checked and is named per step 5c before the first migration runs);
    - `ops_004_newer_schema_refuses` (`SchemaTooNew`, nothing written);
    - `ops_004_ledger_backup_chain_verified`: a backup with a bad entry far older than the start-up window, or a bad checkpoint before the last one, fails the check, and no migration runs. A clean backup passes;
    - `ops_004_progress_through_all_stages`: the hooks see progress during the copy, the verification and the migrations, and none after a stage stalls.
  - **OPS-009:** `ops_009_backup_retention_5` and `ops_009_backup_failure_exit_78` (fortd exits 78 and the database is unchanged).
  - **OPS-018:** `ops_018_exit_78_schema` (fortd, schema half).
  - **Disk:** `ledger_free_bytes_statvfs` (a real value, so SPA-298 closes).
- **Acceptance:**
  - `cargo nextest run -p fort-store -p fortd -E 'test(ops_004) | test(ops_009) | test(ops_018) | test(free_bytes)'`;
  - `cargo deny check` passes with `rustix`;
  - an L-L8-style timing of the ledger backup check on a 30 GB fixture, recorded in the PR and flagged to the owner if it takes over 15 min.
- **Depends on:** M08j, M06e
- **Size:** L
- **Review tier:** A (the root `Cargo.toml`, a new dependency)
- **Can run in parallel with:** M08e1b (M08e2b/M08e2 now require daemon/store startup)
- **Notes / [live] dependencies:**
  - L-L8 informs the timeout defaults (R56).
  - The #3 notes apply: warn when an existing database has `auto_vacuum = NONE`, and use `TimestampMs` rather than `i64` in the new code.
  - The cross-check of the ledger path against state.db and `install.json` is M08i2's.
  - Measured (#198, release, a Mac): a 10 GB ledger's backup took 226 s and its full check 340 s, so about 28 min at 30 GB, over the 15 min line. The owner accepted the wait (relayed by the coordinator, 2026-11-08). Post-v0 follow-up: take and verify the pre-migration backup while the old fortd still serves, so the downtime is only the migration itself.

#### M08i2 — Daemon composition: start-up and shutdown

- **ID:** M08i2
- **Title:** fortd composition, start-up and shutdown
- **Goal:** `fortd` starts in the exact order of design/06 §3.2 and shuts down in the order of §3.3.
  - **Start-up:**
    - config, tracing, the instance lock;
    - the key files' owner and mode (SEC-005), including the `attest.key` loader and the operator certificate fingerprint;
    - M08i1's store steps;
    - the ledger head and chain check (LED-018) and the clock check;
    - staged-apply recovery (R53);
    - the active bundle loaded into the gate, then stops, grants, identities, `rehash_desired`, `rehash_tool_servers` and `ProbeRepo::leftovers`;
    - building every service and binding every listener (ARC-007);
    - `daemon_start`, then `READY=1` (OPS-003);
    - the start-up runtime task: `wiring::probe::cleanup`, then `Reconciler::spawn` in every case (TRU-003, R97).
  - **Cancellation and signals.** Tasks run on one `TaskTracker` with the cancellation groups of §3.1. Signals: SIGTERM and SIGINT shut down; SIGHUP reloads keys (SPA-340).
  - **An older stored IR** (#198 decision 4). When the active bundle's IR version is older than the engine's, start-up first checks that the stored source hashes to the active bundle hash, then recompiles it with the current compiler and loads it, writing one info line with the bundle hash and the old and new IR versions. A hash mismatch or a failed compile leaves fortd running but not ready, with `/readyz` reason `reapply_needed`, and the gate denying. There is no new ledger kind.
  - **Rollback detection stays off** until SPA-332, as in M08i1, and the brief says so.
  - **Every wiring obligation other PRs left for M08i**, listed in the plan. Among them:
    - historical #191 status obligation: the merged interim `RuntimePoll`/`AdoptGate` composition remains until M08e2b supplies restriction bootstrap and M08e2 completes status/adoption/probe handover (design/06 §9.1);
    - the book's `group_max_age` from `auth.slack_group_max_age`, and the start-up rebase before the gate serves (#189);
    - `Deps.console`, with no console port when it is `None` (#190);
    - `RequestBacklog::spawn_writer`, with the shared `Arc` passed to `ToolSecretApi` (#166);
    - one shared `SlackNotifier`, or a no-op when Slack is off (#151);
    - `record_pending` before READY (#163);
    - `Gate::drain_late` and `flush_overload` (#133, #136);
    - the deferred `ReconcileTrigger` that lets `Stops` exist before the reconciler is spawned;
    - the relay, OTLP, provider and maintenance `Option<…Wiring>` fills.
- **Read:** design/06 §3.1–§3.3, §3.13; design/15 §3.1 steps 7–8, §4; design/11 §3.10; design/12 §6 (SEC-005); engineering-standards §3; architecture §F7; RESOLUTIONS R53, R79, R89, R97, R100, R101; design/04 (`daemon_start`, `daemon_stop`, `install_override`); CONTRACTS OPS-003, OPS-005, OPS-018, ARC-004, ARC-007, STP-002, TRU-003, LED-018, SEC-005; M08i's obligations list (#198).
- **Owns:**
  - `bins/fortd/src/{main.rs,startup.rs,shutdown.rs,tasks.rs,notify.rs,keys.rs}`;
  - `bins/fortd/src/wiring/{api,reconciler,ledger,approvals,console,mod}.rs` (`console.rs` only to fill `Deps.console` once M22b lands);
  - `bins/fortd/tests/**` except M08i1's `store_startup.rs`, including the rewritten `skeleton.rs`.
- **Interfaces it implements / must not change:** composition only (ARC-004). Every component's constructor is used unchanged. `notify.rs` sends `READY=1` and `STOPPING=1` over `UnixDatagram`, with no unsafe code.
- **Contracts:**
  - **OPS-003:** `ops_003_ready_after_listeners` (with a fake `NOTIFY_SOCKET`).
  - **OPS-018:** `ops_018_exit_78` for config and key errors.
  - **ARC-007:** `arc_007_listeners_bound_exactly`.
  - **STP-002:** `stp_002_restart` (the stop is persisted, the process restarts, and the first gate request is denied).
  - **TRU-003, start-up half:** `probe_cleanup_before_reconciler` (R97).
  - **LED-018:** `led_018_not_ready_on_corrupt_ledger`.
  - **OPS-005, ledger half:** `ops_005_override_ledgered` (D18, SPA-342).
  - **SEC-005:** `sec_005_startup_key_modes`.
  - **Decision 4:** `startup_recompiles_older_ir` (recompiled and serving) and `startup_reapply_needed_when_recompile_fails` (not ready, and the gate denies).
- **Acceptance:** `cargo nextest run -p fortd`. The integration tests run the binary with temp directories, the fake OpenShell server and a fake `NOTIFY_SOCKET`. The JSON log has one line per start-up step.
- **Depends on:** M08i1, M08g, M08e1a, M08e1b, M08h, M08h2, M08j, M04b, M05d, M06b, M07a1, M07b, M15b1 (the `InstallRecord` type, for OPS-005's ledger half)
- **Size:** L
- **Review tier:** A
- **Can run in parallel with:** M04c
- **Notes / [live] dependencies:**
  - This card already merged (#206). SPA-509 removes its obsolete prospective M08e2 prerequisite; the new cards depend on this tested interim composition instead. No already merged card is made to wait retroactively, and every unfinished consumer still waits for its real interfaces.
  - L-A6 and L-F5 (start order and reconnect) are already reflected in design/06 §3.2.
  - The relay binds `docker0`, which macOS doesn't have. The integration tests run the relay only on Linux and say so.
  - When `startup.rs` builds `Deps`, fill `Deps.console` (the console's `spawn` waits for its durable start, so it needs the multi-threaded runtime). Then check the console live: `curl -i http://127.0.0.1:7451/` with `console.enabled = true` shows the page with design/17 §3.8's headers (M22b, coordinator decision 1 on #190).
  - The doc fix to design/06 §3.2 step 5b (a newer schema exits 78, not 1) lands with M08i1 or this card, whichever is first.

#### M08i3 — Watchdog and systemd timeouts

- **ID:** M08i3
- **Title:** fortd watchdog and systemd start timeouts
- **Goal:**
  - Step 15 of design/06 §3.2: `WATCHDOG=1` every `WatchdogSec/2`, sent only while these have all made progress within 15 s (OPS-012):
    - the gate executor;
    - the ledger writer;
    - the OTLP receiver;
    - the interceptor server;
    - the approval-expiry loop.

    Plus a state.db write probe under 1 s, and the reconciler's heartbeat under 60 s unless it, or the start-up runtime task, is waiting for the runtime.
  - `EXTEND_TIMEOUT_USEC` throughout M08i1's backup copy, backup verification and migrations, sent from `migrate`'s progress callback. It goes only while progress continues in whichever stage is running, so it stops when progress stops (design/11 §3.7.1, §3.10). This card makes the hard-cap decision #132 left to M08i.
- **Read:** design/06 §3.2 steps 5c, 13, 15; §3.1 (the `watchdog` task); design/11 §3.7.1; CONTRACTS OPS-004, OPS-012; #74, #132 (M0 finding 14).
- **Owns:**
  - `bins/fortd/src/watchdog.rs` and its tests;
  - the progress callback's use in `wiring/store.rs`, and the expiry loop's tick in `wiring/approvals.rs`;
  - **the progress signals of every loop the watchdog watches.** None records progress today, so for each one this card adds a `heartbeat()` accessor (the last-progress time) and the tick that feeds it. A loop ticks on every unit of work, and an idle loop ticks on a short idle timer inside the same loop, so an idle loop still counts as progressing while a stalled one does not:
    - the ledger writer (`crates/fort-ledger/src/writer/{mod,task}.rs`);
    - the reconciler (`crates/fort-reconciler/src/{lib,worker}.rs`, and the runtime-wait path in `probe.rs`, which reports "waiting for the runtime" instead of stalled);
    - the gate executor (`crates/fort-warden-gate/src/state.rs` and its `pipeline/`);
    - the OTLP receiver (`crates/fort-openshell/src/otlp/`);
    - the interceptor server (`crates/fort-openshell/src/interceptor/{listener,service}.rs`);
  - the shared types and hooks those signals need, decided at plan time (coordinator, M08i3 plan, 2026-11-09): `Heartbeat` in `crates/fort-core/src/heartbeat.rs`; the served parts' beats and the accept-stream tick in `crates/fort-openshell/src/beats.rs`, with `middleware/{mod,server}.rs` for the gate shell; `OpenShellRuntime::with_page_progress` in `crates/fort-openshell/src/client/{mod,adopt}.rs` (one additive function, called after each completed `adopt` page); `ReconcilerBeat` in `crates/fort-reconciler/src/beat.rs`; the `/readyz` allowance header in `crates/fort-api`;
  - the tests of each.
- **Interfaces it implements / must not change:** each `heartbeat()` accessor is additive, and the ticks change no behaviour. Every other interface of the writer, the reconciler, the gate, the OTLP receiver and the interceptor stays as it is.
- **Contracts:**
  - **OPS-012:** `ops_012_watchdog_stall` (a stalled loop stops the keep-alives; it resumes when the loop does);
  - **OPS-004:** `ops_004_extend_timeout_during_backup`, with the fake `NOTIFY_SOCKET`: extensions continue through the copy, the verification and the migrations while each makes progress, and stop when any of them stalls.
- **Acceptance:** `cargo nextest run -p fortd -p fort-ledger -p fort-reconciler -p fort-warden-gate -p fort-openshell -E 'test(ops_012) | test(ops_004_extend) | test(heartbeat)'`. Each loop has a `heartbeat_*` test: the signal advances while the loop works or idles, and stops when the loop is blocked.
- **Depends on:** M08i2
- **Size:** M
- **Review tier:** A
- **Can run in parallel with:** M16b, M18a
- **Notes / [live] dependencies:** none.

#### M08j — Store maintenance and install-scoped repositories

- **ID:** M08j
- **Title:** Store maintenance and install-scoped repositories
- **Goal:** SQLite implementation of `MetaRepo` (install id, schema versions, last-opened version) — `settings`, `plugins` and `integration_outbox` get no repository in v0 (R66) — the `Maintenance` functions (`optimize`, `incremental_vacuum`, `backup_into`, `integrity_check`), and the daemon's maintenance task with every job of design/15 §3.2 (optimize, incremental vacuum, `ocsf_seen` prune, ledger retention trigger, `runtime_ops`/challenge/approval purges, WAL truncate), all driven by the injected `Clock`.
- **Read:** design/15 §2.5.1, §2.5.3 (`MetaRepo`), §3.1, §3.2, §5 (`[store]` config), §6; design/04 §3.8 (retention entry point); RESOLUTIONS R66; CONTRACTS ARC-010, ARC-016, LED-016 (trigger only), OPS-004.
- **Owns:** `crates/fort-store/src/sqlite/meta.rs`, `crates/fort-store/src/maintenance.rs` (bodies), `bins/fortd/src/wiring/maintenance.rs`, `crates/fort-store/tests/maintenance.rs`, `.sqlx/` entries.
- **Interfaces it implements / must not change:** `MetaRepo` and `Maintenance` from M01e.
- **Contracts:** OPS-004 (`backup_into` + the check used by start-up — `integrity_check` for `state.db`, `quick_check` for `ledger.db`, run on the backup file (the frozen `Maintenance` has only `integrity_check`, so this needs the interface follow-up in the Linear follow-ups doc, "Finding 14"); the hash-chain and checkpoint re-verification of the backup is the ledger crate's full store verification `fort_ledger::verify::verify_db` (every retained entry and every checkpoint, not `startup_check`'s window), run on the backup by M08i1: `ops_004_vacuum_into_backup_verifies`), LED-016 (maintenance invokes retention only when `max_age_days > 0` — `led_016_retention_scheduled_only_when_configured`), ARC-016 (store SQL passes `check-sql-portable`), conformance (`conformance_meta_sqlite`), `maintenance_jobs_clock_driven`.
- **Acceptance:** `cargo nextest run -p fort-store -E 'test(conformance_meta) | test(maintenance) | test(ops_004)'`.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M05c, M06c, M07e1, M08f1a, M08f1b, M08f2
- **Notes / [live] dependencies:** L-L8 (`VACUUM INTO` throughput on a large ledger) informs the free-space and timeout defaults (R56).

### M9 — Gateway interceptor (design/07)

**Gate: M0 sign-off** (L-B2, L-F1…F10). Crates: `fort-warden-gate::control_plane`, `fort-openshell::interceptor`.

#### M09a — Control-plane guard and write intents

- **ID:** M09a
- **Title:** Control-plane guard and write intents
- **Goal:** `ControlPlaneGuard` for the validate role: only fortd's pinned operator certificate with a matching, unexpired, single-use write intent may write; the always-deny list (proposals, draft chunks, auto-approval, global `UpdateConfig`, settings and merge operations, sandbox-principal policy writes, provider attach/detach, `ExposeService`); `CreateSandbox`/`UpdateConfig` shape checks; post-commit recording with attribution and `runtime_unattributed_commit`; denial records rate-limited; refusal of `require_bundle_signature = true`.
- **Read:** design/07 §2.1, §2.2, §3.4–§3.9, §3.11, §4, §7.2 (I1–I25, I30–I35); design/06 §2.8; RESOLUTIONS R27; CONTRACTS ICP-001, ICP-002, ICP-004, ICP-006, ICP-008, ICP-009, ICP-010.
- **Owns:** `crates/fort-warden-gate/src/control_plane/**`, `crates/fort-core/src/write_intent.rs` (bodies of the `WriteIntents` registry only; types frozen in M01d), tests.
- **Interfaces it implements / must not change:** `ControlPlaneGuard` (core); `WriteIntents` API (core).
- **Contracts:** ICP-001 (I1, I3–I5, I17, I23), ICP-002 (I9, I12–I14, I16, I18–I22), ICP-004 (I1, I2, I6, I7), ICP-006 (I24, I25 at guard level), ICP-008 (I33, I34), ICP-009 (I8–I11), ICP-010 (I35).
- **Acceptance:** `cargo nextest run -p fort-warden-gate -E 'test(icp_)'` with typed neutral inputs (no OpenShell types — ARC-001).
- **Depends on:** M1, M0 sign-off
- **Size:** L
- **Can run in parallel with:** M03a, M04d, M08a, M08c, M08d, M08g
- **Notes / [live] dependencies:** L-B2 (fingerprint field), L-F4 (supervisor sync), L-F9 (no secrets in ProtoJSON).

#### M09b — Interceptor shell, two sockets and the mock gateway

- **ID:** M09b
- **Title:** Interceptor shell, two sockets and mock gateway
- **Goal:** The tonic gateway-interceptor services on `/run/fort/icp/validate.sock` (`fort`, validate, fail_closed, 25 bindings) and `/run/fort/icp/audit.sock` (`fort-audit`, post_commit, 12 bindings): `Describe` manifests, `SO_PEERCRED` check, extension-JWT verification with per-socket audience, ProtoJSON → neutral op translation (secret fields absent), timeouts; and `MockGateway` in testkit. Wires both sockets into `fortd`.
- **Read:** design/07 §2.3–§2.5, §3.1–§3.3, §3.10, §3.11, §5, §7.1–§7.2 (I24–I29); RESOLUTIONS R1, R39; spike fixtures `spike/fixtures/interceptor/`; CONTRACTS ICP-003, ICP-005, ICP-006, ICP-007.
- **Owns:** `crates/fort-openshell/src/interceptor/**` (except `interceptor/profiles.rs`), `crates/fort-testkit/src/gateway.rs`, `bins/fortd/src/wiring/interceptor.rs`, tests.
- **Interfaces it implements / must not change:** hosts any `Arc<dyn ControlPlaneGuard>`; `interceptor::routes::INTERCEPTABLE` checked against the vendored descriptor set.
- **Contracts:** ICP-003 (I30–I32), ICP-005 (I26, I27), ICP-006 (shell half: malformed/unknown binding → deny), ICP-007 (I29 manifest snapshot: validate 25, audit 12, stable ids).
- **Acceptance:** `cargo nextest run -p fort-openshell -E 'test(icp_)'` with `MockGateway` over temp Unix sockets.
- **Depends on:** M09a
- **Size:** L
- **Can run in parallel with:** M06d, M08b, M08e
- **Notes / [live] dependencies:** L-F1 (bearer on unix sockets; fallback `interceptor.require_jwt = false` only if the owner accepted it), L-F2, L-F3 (shapes; this card captures the `RotateProviderCredential` and `ConfigureProviderRefresh` `committed_response` shapes M0 could not, owner 2026-10-30; `DeleteProviderProfile` is always denied, so it has none), L-F6 (peer uid).

### M10 — Model providers (design/08)

Crates: `fort-openshell::{profiles, compile/providers, interceptor/profiles}`, `fort-warden-policy::checks::providers`, `ProviderService`. M10a and M10d may start at M1; M10b and M10c1–M10c3 need the spike's L-I results.

#### M10a — Provider profile templates, rendering and lint

- **ID:** M10a
- **Title:** Provider profile templates, rendering and lint
- **Goal:** Pinned templates for the six provider kinds (anthropic, openai, openai-compatible, bedrock, vertex, azure-openai) with telemetry hosts removed, rendered deterministically per registered provider (`arc-<project>-<name>`, `binaries: []`, stable placeholders for static keys, no injectable Vertex key), host validation for operator-supplied endpoints, and a lint that every rendered profile passes.
- **Read:** design/08 §2.1, §2.6, §3.2, §7.1; openshell-extension-points §8; RESOLUTIONS R19, R20; CONTRACTS PRV-001, PRV-003, PRV-005, PRV-008.
- **Owns:** `crates/fort-openshell/src/profiles/**` (the templates are constants in `profiles/templates.rs`: ARC-008 allows `include_str!` only for listed files), the `[profiles]` lines of `fort_config::manifest::EMBEDDED` and their manifest tests, tests and snapshots.
- **Interfaces it implements / must not change:** core `ProviderProfiles` (`render`, `endpoints`, `shipped_hosts`, `shipped_env_names`; M01d) implemented by `profiles::Templates` (R78); provider types in core unchanged.
- **Contracts:** PRV-001 (`prv_001_templates_snapshot`, `prv_001_profile_lint`), PRV-003 (`prv_001_profile_lint` binaries clause), PRV-005 (`prv_compat_validation`, `prv_azure_validation`), PRV-008 (lint clause: no `GOOGLE_SERVICE_ACCOUNT_KEY`).
- **Acceptance:** `cargo nextest run -p fort-openshell -E 'test(prv_)'`.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M10d, M12a1, M12b1, M12b2a, M12b2b, M12b3a, M12b3b, M12b3c, M15a, M15c
- **Notes / [live] dependencies:** L-I3 (profile id limits), L-I11 (trimmed Claude Code profile). Template contents may be adjusted by M10b once L-I1/L-I2 results are applied. Adds each template's `sha256:<hex>` to `[profiles]` in the release manifest, `fort_config::manifest::EMBEDDED` (optional until then, M15a).

#### M10b — Compiling providers into agent policy

- **ID:** M10b
- **Title:** Compile providers into agent policy
- **Goal:** For each agent, compile its declared providers into `arc_llm_<name>` rules listing the agent's binaries for the provider hosts (R41: by name, every binary reaches every declared provider), the compiled env (placeholders, CA bundle vars, Vertex project env), Bedrock `credential_signing` endpoints; compiler and adapter checks for env-name collisions and for provider endpoints overlapping governed backends or the implicit forbidden set (PRV-010, R81); the toolhost's `DeployInputs` implementation that hands the adapter the project's providers (async, read from `ProviderRepo` per call, R88) and `ForbiddenCache::current().set` (R78, R88).
- **Read:** design/08 §2.7, §3.5–§3.8 (`compile_providers(&RuntimeIntent, &DeployContext, &mut CompiledSandbox)`, R62, R81); design/10 §3.10; design/06 §3.12.2 (`DeployContext.forbidden`, `DeployInputs`); design/01 §2.4 (`providers`), §3.4; RESOLUTIONS R19, R41, R62; CONTRACTS POL-004, PRV-002, PRV-006, PRV-010, POL-007, POL-013.
- **Owns:** `crates/fort-openshell/src/compile/providers.rs`, `crates/fort-warden-policy/src/checks/providers.rs`, `crates/fort-toolhost/src/deploy_inputs.rs`, tests.
- **Interfaces it implements / must not change:** `CompileEnv` provider fields and `RuntimeIntent.providers` (M01j) unchanged.
- **Contracts:** PRV-001 (`prv_001_anthropic_env_and_rules`: opt-out env and L7 path rules), POL-004 (`pol_004_provider_attach` — T-POL-004-a), PRV-002 (compile half: `prv_binaries_subset`, `prv_vertex_hosts`), PRV-006 (`prv_006_env_collision`), PRV-010 (`prv_010_backend_overlap`, `prv_010_forbidden_implicit` adapter half), POL-007 (T-POL-007-h and T-POL-007-i provider half), POL-013 (server side: registered provider hosts in `CompileEnv`).
- **Acceptance:** `cargo nextest run -p fort-openshell -p fort-warden-policy -E 'test(prv_) | test(pol_004) | test(pol_007_h) | test(pol_007_i) | test(pol_013)'`.
- **Depends on:** M10a, M02c, M08c, M12b1
- **Size:** M
- **Can run in parallel with:** M11b, M12d, M13b
- **Notes / [live] dependencies:** L-I1 (binary-less profile + base rule resolves), L-I2 (Bedrock signing), L-I8 (binary matching, CA bundle path).

#### M10c1 — Provider store and served profile catalogue

Split from M10c on #168 because the card grew past 5,500 lines (`COORDINATOR DECISION`, option 1: three cards). The owner's decisions on #168 (E1–E6, all (a)) and the coordinator's decisions there apply to M10c1, M10c2 and M10c3, each for the part it builds.

- **ID:** M10c1
- **Title:** Provider store and served profile catalogue
- **Goal:** the `providers` repo, each write with its ledger row in one transaction, including `settle`, a provider write's last transaction together with the completion of its `api_requests` record, with SQLite and `FakeStore` versions and conformance cases; the credential-less sentinel profile; the typed conversion of a rendered profile to OpenShell's type; the gateway profile-lint client (`LintProviderProfiles`, fail closed on any unaccounted diagnostic); the in-memory `Catalog`, a `ProfileCatalogSource` over every row (`deleting` ones too) and the sentinel, whose revision is the hex SHA-256 of the JCS of the sorted list, and whose build refuses a stored hash the template no longer renders (§6.2); `SnapshotProviderProfiles` on the interceptor serving exactly that catalogue (never `ImportProviderProfiles`); fortd building the catalogue at start, with the local lint before READY.
- **Read:** design/08 §2.4, §2.5, §6; design/07 §2.3 (provider profile manifest flag); RESOLUTIONS R7, R20; CONTRACTS PRV-007; `docs/plans/M10c1/`.
- **Owns:** `crates/fort-store/src/{sqlite,types,conformance}/providers.rs`, `crates/fort-store/src/conformance/provider_settle.rs`, `crates/fort-testkit/src/repos/providers.rs`, `crates/fort-openshell/src/profiles/{sentinel,to_proto}.rs`, `crates/fort-openshell/src/client/profile_lint.rs`, `crates/fort-openshell/src/interceptor/profiles.rs`, `crates/fort-api/src/services/provider_catalog.rs`, `bins/fortd/src/wiring/providers.rs` (the catalogue), the design/08 §2.5 and §6.2 doc fixes (the sentinel's id; the catalogue keeps `deleting` rows), tests, `.sqlx/` entries.
- **Interfaces it implements / must not change:** `ProviderRepo` gains `get_by_name`, `rows`, `register`, `set_op`, `begin_rotation` and `settle` (owner decision E1 on #168); `InterceptorDeps.profiles` (E5); `Runtime::{register_provider, rotate_provider, delete_provider, provider_status}` (core) unchanged.
- **Contracts:** PRV-007 (unit half: `prv_007_snapshot_equals_rendered_set`; e2e half in M18b), `prv_sentinel_passes_local_lint`, `prv_catalog_sentinel_id_reserved`.
- **Acceptance:** `cargo nextest run -p fort-store -p fort-openshell -p fort-api -p fortd -E 'test(prv_) | test(provider)'`.
- **Depends on:** M10a, M08b, M09b, M08h2 (`api_requests` for `settle`)
- **Size:** L
- **Can run in parallel with:** M04b, M17c
- **Notes / [live] dependencies:** L-F10 (served catalogue). The served catalogue always includes a credential-less sentinel profile so it is never empty; verify `LintProviderProfiles` accepts it (owner, 2026-10-30; design/08 §9 #11). Until M10c2 lands, the catalogue holds the rows already stored and the sentinel.

#### M10c2 — Register, list and get providers

Split from M10c (as M10c1).

- **ID:** M10c2
- **Title:** ProviderService register, list and get
- **Goal:** `ProviderService` `ListProviders`, `GetProvider` and client-streaming `RegisterProvider`, with secrets held in zeroizing buffers and streamed to OpenShell only. Registration is refused with `provider_endpoint_forbidden` when an endpoint overlaps the forbidden set (`ForbiddenCache::current().set.matches_any`, PRV-010, R81, R88), with `provider_name_reserved` when it would render the sentinel's id, and, for `openai-compatible`, when the host resolves to an RFC 1918/ULA address no `allowed_ips` entry covers (owner decision 1(a) on PR #118; `render` is pure). Writes take a per-provider lock and run in an owned task that outlives the request deadline; refresh-managed kinds register as two saved operations (owner decision "refresh op (b)" on #148); a failure after create is compensated; every write is idempotent through `api_requests` (API-007). The lint state comes from the gateway lint after READY, and an API-key kind needs stable placeholders. Apply env counts only `ready` and `degraded` registered providers, and `commit_rows` refuses a commit whose providers are no longer `ready` or `degraded` (coordinator decision on #168). fortd hands the service to the API. `RotateProvider` and `DeleteProvider` answer `UNIMPLEMENTED` until M10c3.
- **Read:** design/08 §2.3, §2.6, §3.1, §3.2, §7.2; RESOLUTIONS R81, R88; CONTRACTS PRV-004, PRV-010, RTM-005, API-002, API-007; `docs/plans/M10c2/`.
- **Owns:** `crates/fort-api/src/services/provider.rs` and its `provider_{register,job,checks,collect,lint}.rs` parts, `src/convert/provider.rs`, `src/error_from.rs` and the provider variants of `ApiError` in `src/error.rs`, the provider changes to `services/apply_env.rs` and `services/apply_commit.rs` (coordinator decision on #168), `bins/fortd/src/wiring/providers.rs` (the service and the lint), the design/08 §3.1 doc fix (two saved operations), tests.
- **Interfaces it implements / must not change:** proto `ProviderService` (M01h) unchanged; adds `ApiDeps.providers`, the `ProfileLinter` trait and the `ApiError` variants `ProviderBusy`, `Refused`, `Unavailable` and `AlreadyExists`.
- **Contracts:** PRV-004 (API half: secret only in the stream, zeroized — `prv_004_stream_only`), PRV-010 (registration half: `prv_010_forbidden_implicit`), RTM-005 (`rtm_005_store_scan`), API-002 (`api_002_provider_responses`), `prv_register_compensation`.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(prv_) | test(rtm_005) | test(api_002)'`.
- **Depends on:** M10c1, M08g, M08h, M12b1
- **Size:** L
- **Can run in parallel with:** M04b, M17c
- **Notes / [live] dependencies:** a row a crash leaves `registering` stays out of every compile (apply env counts only `ready` and `degraded` rows) until M10c3's start-up recovery compensates it.

#### M10c3 — Rotate, delete and provider upkeep

Split from M10c (as M10c1).

- **ID:** M10c3
- **Title:** Provider rotate, delete and upkeep
- **Goal:** client-streaming `RotateProvider` by kind (§3.3): a static update waiting on target receipts, refresh-rotate, and refresh-reconfigure, after which every agent in the active bundle using the provider gets a durable restart request (`AgentRepo::request_restart`, keyed by the op); a reconfigure whose outcome is unknown leaves the provider `degraded` until a reconfigure succeeds. `DeleteProvider` is refused while referenced (PRV-009), checked under the apply lock; OpenShell's refusal while a sandbox still uses the provider is retried once, and an unfinished delete completes in the background. Provider upkeep in `fort-api`, spawned by fortd: start-up recovery of open provider ops and transitional rows (RTM-006), the cleanup of `deleting` and `orphaned` rows, and the status poll writing `provider_status_changed` (§4).
- **Read:** design/08 §3.1, §3.3, §3.4, §4, §7.2; CONTRACTS PRV-009, RTM-006; `docs/plans/M10c3/`.
- **Owns:** `crates/fort-api/src/services/{provider_rotate,provider_delete,provider_upkeep}.rs`, `bins/fortd/src/wiring/providers.rs` (the upkeep tasks), the design/08 §3.3 and §7.2 doc fix (`provider_rotated.restarted_agents` in place of a `restarted` entry), tests.
- **Interfaces it implements / must not change:** `AgentRepo::request_restart` (M08h2) unchanged.
- **Contracts:** PRV-009 (`prv_009_delete_referenced`), `prv_rotation_reconfigure_restarts`, `prv_reconfigure_crash_recovery`.
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(prv_)'`.
- **Depends on:** M10c2, M08h2
- **Size:** L
- **Can run in parallel with:** M04b, M17c
- **Notes / [live] dependencies:** L-I4 (stable-placeholder rotation).

#### M10d — Fake model server (testkit)

- **ID:** M10d
- **Title:** Fake model server for provider e2e tests
- **Goal:** `FakeModelServer` (axum + TLS from a test CA) answering Anthropic `/v1/messages` (checks `x-api-key`), OpenAI-style `/v1/chat/completions` (bearer), Azure deployments (`api-key`), Bedrock invoke (verifies SigV4 against fake-STS-minted credentials) and Vertex `rawPredict` (bearer from a fake Google token endpoint), plus the fake STS and Google token endpoint that the product's endpoint overrides point at. Those overrides live behind the `testkit-endpoints` cargo feature in the product crates (design/08 §7.3). `fort-testkit` itself is only ever a dev-dependency (ARC-017), so its fakes are not feature-gated.
- **Read:** design/08 §7.3; design/14 §3.5 (fake LLM vs fake model server); CONTRACTS PRV-002.
- **Owns:** `crates/fort-testkit/src/model_server.rs`, `crates/fort-testkit/src/fake_sts.rs`, tests.
- **Interfaces it implements / must not change:** none (test-only); the `testkit-endpoints` cargo feature is refused in release builds by M20a.
- **Contracts:** PRV-002 (test infrastructure for `prv_002_*` e2e in M18b; self-test `model_server_checks_marker_key`).
- **Acceptance:** `cargo nextest run -p fort-testkit -E 'test(model_server)'`.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M10a, M12a1, M12b1, M12b2a, M12b2b, M12b3a, M12b3b, M12b3c
- **Notes / [live] dependencies:** L-I9 (`AWS_ENDPOINT_URL_STS` override) — accepted as blocked by the owner 2026-10-28: verify before shipping the Bedrock or Vertex provider.

### M11 — Operator MCP server (design/09)

Crate: `fort-operator-mcp` (stdio, rmcp 3.6).

#### M11a — Server core: auth, daemon client, quoting, limits, errors

- **ID:** M11a
- **Title:** Operator MCP core: auth, client, quoting and limits
- **Goal:** The rmcp stdio server with fixed `instructions`, read-only mode, credential sources (CLI cache or a 0600 token file only, never the admin socket), single-flight refresh, the `DaemonClient` restricted to the RPCs of design/09 §2.5, `Untrusted` quoting with size caps and truncation flags, error mapping; plus the testkit fake Fort API and rmcp test client.
- **Read:** design/09 §2.1–§2.4, §3.1, §3.2, §3.5, §3.6, §4, §5, §7; RESOLUTIONS R40; CONTRACTS OPM-002, OPM-004, OPM-005, OPM-008, OPM-009.
- **Owns:** `crates/fort-operator-mcp/src/{lib,server,auth,client,quote,limits,errors,tls}.rs`, the reserved stubs `src/{tools/mod,elicit,confirm}.rs` (M11b fills them), `crates/fort-operator-mcp/Cargo.toml`, `crates/fort-testkit/src/{api.rs,mcp_client.rs}` and the testkit `Cargo.toml` lines, `fort_proto::ERROR_DETAIL_TYPE_URL`, tests (owner decisions O1, O2 on #121).
- **Interfaces it implements / must not change:** `serve(McpConfig)`, `DaemonClient` (M01l) — no method may be added that completes a decision, releases a stop, applies policy or changes providers/identities.
- **Contracts:** OPM-002 (`opm_002_auth_propagation`, `opm_002_refresh`, `opm_002_token_file_perms`), OPM-004 (`opm_004_quoting_snapshot`), OPM-005 (`opm_005_no_secrets`), OPM-008 (`opm_008_paths`), OPM-009 (`opm_009_limits`), `opm_error_mapping`.
- **Acceptance:** `cargo nextest run -p fort-operator-mcp`; `cargo xtask check-deps` (OPM-003 symbol rule) green.
- **Depends on:** M07f, M1
- **Size:** L
- **Can run in parallel with:** M13a, M14a, M14b, M12c
- **Notes / [live] dependencies:** L-L2 (rmcp API details).

#### M11b — Operator MCP tools

- **ID:** M11b
- **Title:** Operator MCP tools
- **Goal:** Tools 1–13 of design/09 §2.5 (9 in read-only mode; tool 14 `explain_agent` is added by M16a, after which the counts are 14 and 10 in read-only mode): agents, approvals (`approve`/`deny` only begin a step-up and deliver URL and code through elicitation when supported), `stop_agent`, `stop_all` with confirmation, ledger query and verify, `policy_diff`, `explain_denial` with the reason catalogue, `stats`; and `fort mcp` in the CLI.
- **Read:** design/09 §2.5, §3.3, §3.4, §7; design/02 §8.1 (catalogue), design/03 §3.17 (retry codes); RESOLUTIONS O4; CONTRACTS OPM-001, OPM-003, OPM-006, OPM-007, APR-008.
- **Owns:** `crates/fort-operator-mcp/src/{elicit,confirm}.rs`, `src/tools/*.rs`, `crates/fort-cli/src/cmd/mcp.rs`, tests.
- **Interfaces it implements / must not change:** `DaemonClient` (M11a) unchanged.
- **Contracts:** OPM-001 (`opm_001_tool_list_snapshot`, `opm_001_approve_only_begins`), OPM-003 (`opm_001_tool_list_snapshot`, `opm_001_no_completion_rpc`), OPM-006 (`opm_006_url_mode_hides_url`, `opm_006_form_mode`, `opm_fallback_*`), OPM-007 (`opm_007_stop_all_confirmation`), APR-008 (MCP rendering via `render::approval_view` — `opm_004_quoting_snapshot` includes the approval card), `opm_explain_catalogue`.
- **Acceptance:** `cargo nextest run -p fort-operator-mcp`; tool-list snapshot reviewed by the owner.
- **Depends on:** M11a, M05b
- **Size:** L
- **Can run in parallel with:** M10b, M12d, M13b, M13c
- **Notes / [live] dependencies:** L-L5 (client elicitation support) sets the default fallback.

### M12 — Tool-server host and relay (design/10)

Crate: `fort-toolhost`.

> **Split (owner, 2026-10-29).** M12a was split into M12a1 and M12a2: the RPCs need M08f1 (projects, the active bundle) and M08g (the signed-in caller), which M12a did not depend on, and the store's SQLite conformance run needs a committed bundle and `ToolServerRepo::list` (M12d's, which depended on M12a). Where a design doc, RESOLUTIONS or a code comment says M12a, it means both cards. The same decision gives `ToolSecrets::reveal` a `&RevealKey` argument that only `fort-toolhost` can create, so TLH-014's compile-fail test can exist.

#### M12a1 — Tool secret sealing and store

- **ID:** M12a1
- **Title:** Tool secret sealing and store
- **Goal:** AES-256-GCM sealing of tool credentials under the KEK file (`FileKek`) with AAD bound to project, name, version and kind; the `ToolSecrets` implementation over `ToolSecretRepo` (limits, registry-value check; `reveal` takes a `&RevealKey` that only `fort-toolhost` can create); the `ToolSecretRepo` SQLite implementation.
- **Read:** design/10 §2.3, §6; design/15 §2.2 (`tool_secrets` seal columns), §2.5.3–§2.5.4 (`ToolSecretRepo::{put_sealed, delete, reseal_all}`), §7 (`tool_secret_aad_binding`, `rtm_005_store_scan`); design/11 §3.5 (`toolsecrets.kek`); RESOLUTIONS R52 (`tool_secret_set`/`tool_secret_deleted`); CONTRACTS TLH-005, TLH-014, SEC-002.
- **Owns:** `crates/fort-toolhost/src/secrets/*.rs`, `crates/fort-store/src/sqlite/tool_secrets.rs` and its stand-ins and `mod` line in `crates/fort-store/src/sqlite/{shells.rs,mod.rs}`, `crates/fort-store/tests/tool_secrets.rs` and `crates/fort-store/tests/tool_secrets/**`, the `fort-toolhost` dev-dependency in `crates/fort-store/Cargo.toml`, tests, `.sqlx/` entries.
- **Interfaces it implements / must not change:** `ToolSecrets` (M01l; `reveal` gains `key: &RevealKey`, owner 2026-10-29), `ToolSecretRepo` (M01e).
- **Contracts:** TLH-005 (`tool_secret_aad_binding`; `tlh_005_store_scan`: tool-secret markers in no column of `state.db`, its WAL or a backup), TLH-014 (`tlh_014_reveal_compile_fail` `compile_fail` doctest + the check-deps rule), SEC-002 (`secret_value_debug_redacted`).
- **Acceptance:** `cargo nextest run -p fort-toolhost -p fort-store -E 'test(tlh_005) | test(tool_secret) | test(secret_value_debug_redacted)'`; `cargo test --doc -p fort-toolhost` (TLH-014).
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M10a, M10d, M12b1, M12b2a, M12b2b, M12b3a, M12b3b, M15a
- **Notes / [live] dependencies:** none. The SQLite tests seed `projects` and `tool_servers` rows with plain SQL (M08f1a and M12d own those repositories); the SQLite run of `conformance_tool_secret` is M12d's. Same `shells.rs`/`sqlite/mod.rs` rule as M08f1a.

#### M12a2 — Tool secret RPCs

- **ID:** M12a2
- **Title:** Tool secret RPCs
- **Goal:** `ToolService.{PutToolSecret, ListToolSecrets, DeleteToolSecret}` over `ToolSecrets`, which never return plaintext; `DeleteToolSecret` fails `FAILED_PRECONDITION` while a tool server of the active bundle references the secret.
- **Read:** design/10 §2.4, §6; design/06 §2.6 (client-stream scope check); CONTRACTS API-002, TLH-005.
- **Owns:** `crates/fort-api/src/services/tool_secrets.rs`, `crates/fort-api/src/convert/tool_secrets.rs`, tests.
- **Interfaces it implements / must not change:** proto `ToolService` (M01h), `ToolSecrets` (M12a1).
- **Contracts:** API-002 (`api_002_tool_secrets_never_returned`), TLH-005 (the API response scan).
- **Acceptance:** `cargo nextest run -p fort-api -E 'test(api_002) | test(tool_secret)'`.
- **Depends on:** M12a1, M08f1b, M08g
- **Size:** S
- **Can run in parallel with:** M10b, M12b3a, M13a
- **Notes / [live] dependencies:** none.

> **Split (owner, 2026-10-29).** M12b was split into M12b1, M12b2 and M12b3 because it was over the L limit. Where a design doc, RESOLUTIONS or a code comment says M12b, it means all three cards; for the forbidden set (design/10 §3.10, R88, R96, R99, R104) it means M12b1.

#### M12b1 — Forbidden destinations and host interfaces

- **ID:** M12b1
- **Title:** Forbidden destinations and host interfaces
- **Goal:** The forbidden-set builder `forbidden::{build_forbidden, ForbiddenCache}` (design/10 §3.10, R88 — the only producer of `ForbiddenDestinations`; `refresh_interfaces` for the probe, serialised with `rebuild` by the cache's writer mutex, R96) and the real `forbidden::SystemInterfaces` (`nix::ifaddrs::getifaddrs`, crate `nix` feature `net` pinned in `[workspace.dependencies]`, no `unsafe`; up, non-loopback, R99, R104). `wiring::toolhost` constructs `SystemInterfaces` and the `ForbiddenCache` and calls `rebuild` with the active bundle's IR at start-up, before the reconciler is spawned (ARC-004).
- **Read:** design/10 §3.10 (the builder, R75, R88), §7 (forbidden rows); architecture §A and CONTRACTS ARC-007 (listener list); RESOLUTIONS R75, R88, R96, R99, R104; CONTRACTS PRV-010, TRU-003.
- **Owns:** `crates/fort-toolhost/src/forbidden.rs`, the forbidden-cache part of `bins/fortd/src/wiring/toolhost.rs`, tests.
- **Interfaces it implements / must not change:** `forbidden::{build_forbidden, ForbiddenBuild, ForbiddenCache, HostInterfaces, SystemInterfaces}` (M01l skeleton, design/10 §3.10); `ForbiddenDestinations` (core, M01d).
- **Contracts:** PRV-010 and TRU-003 inputs (`forbidden_includes_every_listener` — the ARC-007 table plus the `0.0.0.0` override case; `forbidden_rebuilt_on_apply`; `forbidden_matches_e0607`; `forbidden_probe_does_not_regress_apply`, R96; `system_interfaces_non_loopback`, R99).
- **Acceptance:** `cargo nextest run -p fort-toolhost -E 'test(forbidden_) | test(system_interfaces_)'`.
- **Depends on:** M1
- **Size:** S
- **Can run in parallel with:** M10a, M10d, M12a1, M12b2a, M12b2b, M15a
- **Notes / [live] dependencies:** none.

> **Split (owner, 2026-10-29).** M12b2 was split into M12b2a and M12b2b because it was over the L limit. Where a design doc, RESOLUTIONS or a code comment says M12b2, it means both cards.

#### M12b2a — Docker interface, bollard adapter and FakeDocker

- **ID:** M12b2a
- **Title:** Docker interface, bollard adapter, FakeDocker
- **Goal:** The `container::Docker` trait and its types and errors (ping; networks; images; create/start/stop/remove/inspect/list containers; events; logs), the container label constants and parser, the bollard implementation with its timeouts (`docker_timeout_secs`, `pull_timeout_secs`) and error mapping, and `FakeDocker` in testkit.
- **Read:** design/10 §2.2 (`ToolHostErrorKind`), §3.3, §3.4 (Docker events), §3.6 (labels), §3.12, §4 (Docker rows), §5 (`docker_socket`, timeouts), §7 (`FakeDocker`); architecture §B (toolhost external crates).
- **Owns:** `crates/fort-toolhost/src/container/{mod.rs,labels.rs,bollard.rs}`, their `mod` lines in `crates/fort-toolhost/src/lib.rs`, the `fort-testkit` dev-dependency and the `futures-core`/`serde_json` dependencies in `crates/fort-toolhost/Cargo.toml`, `crates/fort-testkit/src/docker.rs`, the `fort-toolhost` and `bollard` dependencies in `crates/fort-testkit/Cargo.toml`, tests.
- **Interfaces it implements / must not change:** `ToolHost` (M01l), `ToolServerSpec` (M01l).
- **Contracts:** `bollard_error_mapping` (every bollard error class incl. timeout maps to its `DockerError`), a `FakeDocker` conformance smoke test.
- **Acceptance:** `cargo nextest run -p fort-toolhost -p fort-testkit`.
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M10a, M10d, M12a1, M12b1, M15a
- **Notes / [live] dependencies:** none. M12b2b, M12b3a, M12b3b and M12b3c must not change this interface.

#### M12b2b — Tool-server network, container spec, images and credentials

- **ID:** M12b2b
- **Title:** Tool-server network, container spec, images
- **Goal:** The `fort-tools` network (no published ports, ICC off; create if missing, verify options), the hardened container spec, image pull and `RepoDigests` digest check, and credential injection by env only into tool containers, over the M12b2a Docker interface.
- **Read:** design/10 §3.1–§3.3, §3.5, §4, §5, §7 (spec, digest and credential rows); RESOLUTIONS O5; CONTRACTS TLH-002, TLH-003, TLH-004, TLH-011, TLH-014.
- **Owns:** `crates/fort-toolhost/src/{container/builder.rs,container/image.rs,network.rs}`, their `mod` lines in `container/mod.rs` and `crates/fort-toolhost/src/lib.rs`, the `insta` dev-dependency in `crates/fort-toolhost/Cargo.toml`, `crates/fort-toolhost/tests/{container,image,network}.rs` and `tests/support/`.
- **Interfaces it implements / must not change:** `ToolHost` (M01l), `ToolServerSpec` (M01l), `ToolSecrets::reveal` called only from `container/builder.rs` (TLH-014); the M12b2a Docker interface.
- **Contracts:** TLH-002 (`tlh_002_container_spec_snapshot`), TLH-003 (`tlh_003_credentials_only_in_tool_env`), TLH-004 (`tlh_004_digest_mismatch`), TLH-011 (`tlh_011_container_hardening_snapshot`: non-root, cap_drop ALL, no-new-privileges, read-only rootfs, no binds, limits; an image whose USER is a name, with no `run_as`, is refused with `RootImage` — fail closed, owner 2026-10-29).
- **Acceptance:** `cargo nextest run -p fort-toolhost -E 'test(tlh_002) | test(tlh_003) | test(tlh_004) | test(tlh_011)'` with `FakeDocker`.
- **Depends on:** M12b2a
- **Size:** L
- **Can run in parallel with:** M10a, M10d, M12a1, M12b1, M15a
- **Notes / [live] dependencies:** L-J1, L-J2 (firewall coexistence and isolation — e2e only). O5: tool-container egress is unrestricted in v0 (documented limit).

> **Split (owner, 2026-10-29).** M12b3 was split into M12b3a, M12b3b and M12b3c because it was over the L limit (decision on PR #81, which also accepted the M12b3 plan's design choices 2–9; the cards below carry them). Where a design doc, RESOLUTIONS or a code comment says M12b3, it means all three cards; for the endpoint table and the relay token it means M12b3a, and for `fortd` wiring it means M12b3c.

#### M12b3a — Tool-server endpoint table, relay token, health and single-rev lifecycle

- **ID:** M12b3a
- **Title:** Endpoint table, relay token, health, lifecycle
- **Goal:** The `ToolHost` implementation over the M12b2a Docker interface and the M12b2b builder, for one rev per tool server. The endpoint table (`std::sync::RwLock<Arc<HashMap>>` keyed by `(project, name)`: serving address, rev, relay token and an in-flight counter); `ToolHost::endpoint` answers from it, and a crate-internal `serving()` lookup gives M12c the rev, token and an in-flight guard. The relay token: 32 random bytes per container (aes-gcm's generator, no new dependency), sealed with `Kek::seal` under AAD `"fort/relaytoken/v1" 0x00 <tool_server_id>`, plaintext `u32_be(rev) ‖ token`, base64url on the wire. Health checks behind a `HealthProbe` trait: a minimal HTTP/1.1 `GET` over a tokio `TcpStream` with `x-fort-relay-token` (status line only, at most 1 KiB, `Connection: close`, 2xx within 2 s, every 10 s), a TCP connect when there is no `health.path`. The single-rev lifecycle: deploy (Pulling → Starting → Healthy), Failed, Unhealthy after 3 failures and back, remove (Stopping → Stopped); a changed spec hash keeps the old rev serving and reports `UpdateFailed` (rolling replace is M12b3b); `adopt` returns `NotImplemented` (M12b3c). Ledger entries `tool_server_{deployed,failed,unhealthy,restarted,stopped}`. Persistence through the injected `ToolServerRepo`: the relay-token write at the switch must succeed, or there is no switch, the new container is removed and the state is `Store` (fail closed); `set_rev` and `set_status` are best effort (`warn` on failure; container labels are the source of truth for rev). The project name and bundle hash come from `ProjectRepo::resolve` and `BundleRepo::active` with the row's org; a failed lookup is `Store` and no container is created. A `fort-probe` spec is refused (fail closed) until the probe card decides how the probe id arrives.
- **Read:** design/10 §2.2, §3.2 (relay token), §3.4, §3.11, §4, §5, §6 (`relay_token_ct`, `set_status`/`set_rev`/`set_relay_token`), §7 (lifecycle rows); design/15 §2.5.3 (`ToolServerRepo`).
- **Owns:** `crates/fort-toolhost/src/{lifecycle.rs,health.rs,endpoints.rs,token.rs,actor.rs}`, their `mod` lines in `crates/fort-toolhost/src/lib.rs`, the `base64` dependency and the `proptest` and tokio `test-util` dev-dependencies in `crates/fort-toolhost/Cargo.toml` (all workspace-pinned; no root `Cargo.toml` change), tests.
- **Interfaces it implements / must not change:** `ToolHost` (M01l), `EndpointLookup` (M01l, unchanged); the M12b2a Docker interface and the M12b2b container builder; `ToolServerRepo`, `ProjectRepo`, `BundleRepo` (M01e).
- **Contracts:** no registered contract ID (the tests carry plain comments, ARC-018): the single-rev lifecycle (deploy, Failed, Unhealthy and back, remove), the endpoint switches only when the rev is Healthy, `rolling_replace_failure_keeps_old` in its `UpdateFailed` form (a changed hash keeps the old rev as the endpoint), relay-token fail-closed (a failed `set_relay_token` means no switch and state `Store`).
- **Acceptance:** `cargo nextest run -p fort-toolhost` with `FakeDocker` and paused time.
- **Depends on:** M12b1, M12b2b
- **Size:** L
- **Can run in parallel with:** M10a, M10d, M12a1, M15a
- **Notes / [live] dependencies:** none. The SQLite writers `set_status`, `set_rev` and `set_relay_token` are M12d's, so on real SQLite every `ensure` fails `Store` until M12d lands; nothing is lost, because `fortd` is not wired until M08i. Tests use the testkit fake repos.

#### M12b3b — Tool-server rolling replace, restarts and Docker events

- **ID:** M12b3b
- **Title:** Rolling replace, restarts and Docker events
- **Goal:** Complete the M12b3a lifecycle: rolling replace on a spec or secret change (rev N+1 starts beside N; the endpoint switches only when N+1 is Healthy; N is drained, then stopped; `UpdateFailed` when N+1 fails, and N keeps serving), restart with backoff on `die`, the restart of an Unhealthy container, CrashLoop after 5 restarts in 10 min, and one Docker events stream for all actors, routed to each actor and reopened with backoff.
- **Read:** design/10 §3.4 (rolling replace, Docker events, CrashLoop), §3.11, §4, §5, §7 (lifecycle rows).
- **Owns:** `crates/fort-toolhost/src/{replace.rs,restart.rs,events.rs,deploy.rs,checks.rs}` and their `mod` lines in `crates/fort-toolhost/src/lib.rs`; the actor rework in `crates/fort-toolhost/src/{actor.rs,lifecycle.rs,endpoints.rs}`; the `FakeDocker` helpers in `crates/fort-testkit/src/docker.rs`; the `proptest` dev-dependency in `crates/fort-toolhost/Cargo.toml` (workspace-pinned); tests.
- **Interfaces it implements / must not change:** `ToolHost` (M01l), `EndpointLookup` (M01l); the M12b3a endpoint table and `serving()` lookup; the M12b2a Docker interface and the M12b2b container builder.
- **Contracts:** no registered contract ID (plain comments, ARC-018): `lifecycle_property` (proptest over ensure, die, health fail and remove with paused time: at most one rev serving; the serving rev always Healthy or none; never two containers with the same rev), `rolling_replace_failure_keeps_old` (new rev fails health → old rev stays the endpoint, state `UpdateFailed`), `crash_loop_after_five`.
- **Acceptance:** `cargo nextest run -p fort-toolhost` with `FakeDocker` and paused time.
- **Depends on:** M12b3a
- **Size:** M
- **Can run in parallel with:** M10a, M10d, M12a1, M12c, M15a
- **Notes / [live] dependencies:** none.

#### M12b3c — Tool-server adoption, logs and fortd wiring

- **ID:** M12b3c
- **Title:** Tool-server adoption, logs and fortd wiring
- **Goal:** Adoption (§3.6): re-link labelled containers without restarting them (only when the sealed token's rev matches the container's), replace on a hash mismatch, remove orphans, skip `fort.io/probe` containers, never touch unlabelled ones. Container logs (§3.12) through `Docker::logs`. `wiring::toolhost::build(...)` returns the `Arc<dyn ToolHost>` that `ReconcilerDeps` holds; a missing KEK or an unreachable Docker gives a host that refuses every `ensure` (§3.6 step 1) instead of failing start-up. The `docker-it` cargo feature and the real-Docker integration tests.
- **Read:** design/10 §3.6, §3.12, §4, §5, §7 (adoption and integration rows); CONTRACTS TLH-002, TLH-011.
- **Owns:** `crates/fort-toolhost/src/{adopt.rs,logs.rs}` and their `mod` lines in `crates/fort-toolhost/src/lib.rs`, the tool-host part of `bins/fortd/src/wiring/toolhost.rs`, the `docker-it` feature in `crates/fort-toolhost/Cargo.toml`, integration tests under `crates/fort-toolhost/tests/` (`--features docker-it`), tests; the adoption hooks in `actor.rs`, `deploy.rs` (`remove`), `lifecycle.rs` (`adopt`) and `token.rs` (`RelayToken::open`), and `command`/`args` in `spec.rs` and `container/builder.rs` (owner decision 1(a) on PR #111).
- **Interfaces it implements / must not change:** `ToolHost` (M01l, incl. `adopt`; it has no `logs` method and gains none: container logs are a `logs` module function over the M12b2a `Docker::logs`, which M12d's `GetToolLogs` calls); the M12b3a/M12b3b lifecycle; the tool secret store and KEK (M12a1; its sealing part if M12a1 is split); `startup.rs` stays untouched (M08i).
- **Contracts:** no registered contract ID (plain comments, ARC-018): `adopt_without_restart`, `adopt_removes_orphan`, `adopt_skips_probe`. `docker-it` tests (busybox pinned by its multi-arch digest, running `httpd` as uid 65534): start and health check; restart after a kill; adopt after the host is dropped, without a container restart; secret rotation replaces the container; `inspect` hardening (TLH-002, TLH-011).
- **Acceptance:** `cargo nextest run -p fort-toolhost` with `FakeDocker`; on Linux with Docker, `cargo nextest run -p fort-toolhost --features docker-it`.
- **Depends on:** M12b3b, M12a1 (secret sealing)
- **Size:** M
- **Can run in parallel with:** M10a, M10d, M12c, M15a
- **Notes / [live] dependencies:** L-J1, L-J2 (e2e only). Decoding the desired `ToolServerSpec`s from `spec_json` and calling `adopt` at start-up belong to M08d or M08i2, not this card. Running `docker-it` in CI (`cargo nextest run -p fort-toolhost --features docker-it --locked` on the x86_64 `rust` job) is a `.github` change the owner pushes in a separate small PR (owner decision on PR #81).

#### M12c — The relay

- **ID:** M12c
- **Title:** Relay: attestation check and forwarding
- **Goal:** The axum relay on `<docker0>:7450` (HTTP/1.1 only): the normative request algorithm — peer check, single attestation verification via `fort-core::attest`, single-use decision ids, sandbox/agent/stop/grant checks, whole-body buffering and limit, header allowlist and added `x-fort-*` headers incl. the relay token, `Mcp-Session-Id` binding, streaming/SSE passthrough with timeouts, `tool_call_result` and rate-limited `relay_rejected` records, 503 on ledger backpressure. Wires the relay into `fortd`. ENF-024: deny stamps also take replay-cache slots, so cap each sandbox's share of the cache (or keep deny stamps in a small per-sandbox cache) so a stopped or unknown sandbox cannot push others into `relay_busy`.
- **Read:** design/10 §2.5, §3.7, §3.8, §4, §7 (relay rows); design/02 §7.2; RESOLUTIONS R3, R14, R61 (`/agents/{agent_id}/mcp` uses the uppercase Crockford pattern, identical to the gate), O8; CONTRACTS TLH-001, TLH-006, TLH-007, TLH-008, TLH-009, TLH-010, TLH-012, TLH-013, TLH-015, ENF-005, ENF-024; design/02 §8.4 item 6.
- **Owns:** `crates/fort-toolhost/src/relay/*.rs`, `bins/fortd/src/wiring/relay.rs`, `fuzz/fuzz_targets/relay_headers.rs`, tests.
- **Interfaces it implements / must not change:** `ToolHost::endpoint` lookup (M01l), `attest::verify` (M03d) and its `Verified` result (SPA-328).
- **Contracts:** TLH-001 (`tlh_001_*` incl. the shared attest vectors), TLH-006 (`tlh_006_replay`, `tlh_006_identical_notifications`), TLH-007 (`tlh_007_unknown_sandbox` / `stopped_agent` / `not_granted`), TLH-008 (`tlh_008_header_hygiene`), TLH-009 (`tlh_009_body_limit`), TLH-010 (`tlh_010_session_binding`), TLH-012 (`tlh_012_rejection_ledger`), TLH-013 (`tlh_013_routes_all_require_attestation`), TLH-015 (`tlh_015_ledger_backpressure`), ENF-005 (consumer side: deny-claim attestations never forwarded), ENF-024 (step 7a: JSON-RPC error / 202 answers built from the stamp's `ids` — `enf_024_relay_answers`).
- **Acceptance:** `cargo nextest run -p fort-toolhost -E 'test(tlh_)'`; SSE passthrough timing test; fuzz `relay_headers` 60 s.
- **Depends on:** M03d, M1, M12b3a (the endpoint table's `serving()` lookup)
- **Size:** L
- **Can run in parallel with:** M11a, M12b3b, M12b3c, M13a, M14a, M14b
- **Notes / [live] dependencies:** L-C5, L-C6 (header and byte identity), L-D2 (peer address), L-D9 (timeouts), O8 (decided: 403 for `tools/call`; handshake answers per ENF-024 — step 7a answers from the stamp's claims, no body parsing in the relay).

#### M12d — `ToolService` and tool-server repository

- **ID:** M12d
- **Title:** ToolService and tool-server repository
- **Goal:** `ToolServerRepo` SQLite implementation (`desired_all` excludes project `fort-probe`, R79) and the remaining `ToolService` RPCs (`ListToolServers`, `GetToolServer`, `GetToolLogs` with safe truncation, `RestartTool`), status mapping without leaking Docker free text.
- **Read:** design/10 §2.4, §3.4, §3.12, §6; design/06 §2.3 (tool rows), R7; CONTRACTS API-002, API-004, TLH-007 (status source).
- **Owns:** `crates/fort-store/src/sqlite/tool_servers.rs`, `crates/fort-api/src/services/tool.rs`, `src/convert/tool.rs`, tests, `.sqlx/` entries.
- **Interfaces it implements / must not change:** proto `ToolService` (M01h), `ToolServerRepo` (M01e).
- **Contracts:** API-004 (`api_004_list_tool_servers_scoped`), API-002 (`api_002_tool_logs_have_no_secrets`), conformance (`conformance_tool_server_sqlite`, and the SQLite run of `conformance_tool_secret`, moved here from M12a: the suite commits a bundle and lists tool servers, owner 2026-10-29).
- **Acceptance:** `cargo nextest run -p fort-store -p fort-api -E 'test(tool) | test(conformance_tool_secret)'`.
- **Depends on:** M12a1, M12b3c, M08g, M08f1b
- **Size:** M
- **Can run in parallel with:** M08h, M10b, M11b, M13b
- **Notes / [live] dependencies:** none.

### M13 — CLI (design/06 §2.11, RESOLUTIONS R44)

Crate: `fort-cli` (with `bins/fort` composition only). Domain logic stays in the domain crates; the CLI parses, calls the API, renders.

#### M13a — CLI foundation: contexts, client, trust, output, login

- **ID:** M13a
- **Title:** CLI foundation, login and output
- **Goal:** Global flags, exit codes, output formats (table/json/yaml, NDJSON for streams), named contexts (`--context`), the TLS client with CA pinning on first `fort login` (`--reset-trust`), `login` (OIDC device flow or `--token-stdin`), `logout`, `whoami`, `status`.
- **Read:** design/06 §2.11 (global flags, exit codes, login rows); design/05 §2.3; RESOLUTIONS R40, R44; CONTRACTS AUTH-003, AUTH-008.
- **Owns:** `crates/fort-cli/src/{lib.rs,args.rs,output.rs,client.rs,trust.rs,cmd/login.rs,cmd/status.rs}`, `bins/fort/src/main.rs`, tests.
- **Interfaces it implements / must not change:** the clap tree from M01l (names unchanged); `CredentialStore`/`TrustStore` (M07f).
- **Contracts:** AUTH-003 (CLI test `auth_003_cli_refuses_changed_ca`), AUTH-008 (`auth_008_cli_refuses_broad_modes`).
- **Acceptance:** `cargo nextest run -p fort-cli -E 'test(auth_) | test(output) | test(login)'` against the testkit fake API; exit-code table test.
- **Depends on:** M07f, M1
- **Size:** M
- **Can run in parallel with:** M11a, M12c, M14a, M14b
- **Notes / [live] dependencies:** none.

#### M13b — CLI: policy, apply, projects, agents, tools

- **ID:** M13b
- **Title:** CLI: policy, apply, agents and tools
- **Goal:** `fort init [--example sre]`, `fort policy validate|diff|compile|hash|show` (local compile with the same compiler; `validate --server`, `diff --offline`, design/01 §2.12 exit codes), `fort apply` (`--dry-run`, `--expected-hash`, `--wait`), `fort project …`, `fort agent list|get|watch|restart|stop|release` (`--all`), `fort tool list|get|logs|restart|secret set|list|rm` (secret from file/env/stdin only). Exit codes per design/06 §2.11 with the R68 exceptions.
- **Read:** design/06 §2.11; design/01 §2.12 (policy CLI); RESOLUTIONS R68; design/10 §2.4; design/14 §3.4 (demo commands); RESOLUTIONS R44; CONTRACTS API-007, STP-004, PRV-004.
- **Owns:** `crates/fort-cli/src/cmd/{bundle,policy,project,agent,tool}.rs`, `crates/fort-cli/assets/init/` (embedded copy step that reads `examples/sre/policy` at build time via `include_dir!`), tests.
- **Interfaces it implements / must not change:** API protos; `compile`, `diff` (M02c, M02e).
- **Contracts:** API-007 (`cli_generates_request_id_per_mutation`), PRV-004 (tool-secret half: `cli_tool_secret_never_argv` introspection test), STP-004 (CLI surfaces `PERMISSION_DENIED` with exit 4 — `cli_stop_permission_exit_code`).
- **Acceptance:** `cargo nextest run -p fort-cli -E 'test(policy) | test(apply) | test(agent) | test(tool)'`; `fort policy hash examples/sre/policy` equals the compiler's hash.
- **Depends on:** M13a, M02c, M02e
- **Size:** L
- **Can run in parallel with:** M10b, M11b, M12d, M13c
- **Notes / [live] dependencies:** `init --example sre` embeds whatever `examples/sre/policy` contains at build time; it becomes the real SRE policy when M17c merges.

#### M13c — CLI: approvals, ledger, providers, identity, roles, system

- **ID:** M13c
- **Title:** CLI: approvals, ledger, providers and identity
- **Goal:** `fort approval list|get|watch|approve|deny` (prints binding summary, rendered arguments with no control bytes, grant-hash prefix, then the URL and code, polling `GetChallenge`), `fort ledger query|checkpoint|export|verify PATH [--online <stream>]` (`query`/`export --agent <project>/<name>` resolve to `--stream agent:<id>`; offline verify links only `fort-ledger` `verify-only`), `approval get --raw` prints `canonical_jcs` (R63), `fort provider list|add|rotate|delete` (secrets from file, env or stdin, streamed), `fort identity …`, `fort role …`, `fort system info|stats`.
- **Read:** design/06 §2.11 (incl. `role bind --group <issuer-name>/<group>`), §2.4 (approval and identity protos, R63); design/03 §2.7, §3.12; design/04 §2.11; design/08 §2.2; design/05 §2.14; RESOLUTIONS R44, R45, R63, R68; CONTRACTS PRV-004, APR-008, APR-017, LED-003.
- **Owns:** `crates/fort-cli/src/cmd/{approval,ledger,provider,identity,role,system}.rs`, tests.
- **Interfaces it implements / must not change:** API protos (`fort-proto`); the server-rendered approval fields (APR-008; the CLI does not link `fort-warden-approvals`); `fort_ledger::verify` (M06f, `verify-only` feature).
- **Contracts:** PRV-004 (`prv_secret_never_argv`), APR-008 and APR-017 (`cli_approval_render_no_escape_bytes` + hash prefix shown), LED-003 (offline half: `cli_ledger_verify_offline_no_network` — runs with network namespaces disabled in the test).
- **Acceptance:** `cargo nextest run -p fort-cli -E 'test(approval) | test(ledger) | test(provider) | test(identity) | test(role)'`.
- **Depends on:** M13a, M06f, M05b
- **Size:** L
- **Can run in parallel with:** M11b, M13b
- **Notes / [live] dependencies:** none.

### M14 — Slack notifier (design/03 §3.7)

Crate: `fort-notify-slack`.

#### M14a — Socket Mode client, action MAC and decisions

- **ID:** M14a
- **Title:** Slack Socket Mode, action MAC and decisions
- **Goal:** Socket Mode connection with the app-level token, envelope validation (app id, team id, 3 s ack, retries), the Fort action MAC on every button value (claims bound to approval, decision, scope, expiry, nonce and card), mapping the pressing user to a linked, active, non-bot, non-guest principal, and applying the decision through the approvals decide path (a linked press is the step-up, O3; deny also, O4); Slack link DM code flow; and the fake Socket Mode server in testkit. Wires Slack into `fortd`.
- **Read:** design/03 §2.4, §3.7, §7.1; design/05 §2.10, §3.5; RESOLUTIONS R25 (`slack-action.key`), O3, O4; CONTRACTS APR-001, APR-013, AUTH-011, SEC-010.
- **Owns:** `crates/fort-notify-slack/src/{socket,actions,mac,link}.rs`, `crates/fort-testkit/src/slack.rs`, `bins/fortd/src/wiring/slack.rs`, `fuzz/fuzz_targets/slack_payload.rs`, tests.
- **Interfaces it implements / must not change:** none of core's traits (the `ApprovalNotifier` impl is M14b's); the decision path is authn `SlackVerifier::verify_slack` → `ApprovalBook::decide(DecisionInput)` (design/03 §2.4, R86) — it implements no step-up trait; `SlackActionClaims` stays in this crate's `mac` module.
- **Contracts:** APR-013 (§7.1 vector + negatives: changed `d`, past `e`, card swap, scope mismatch), APR-001 (Slack half: `apr_001_slack_press_requires_linked_user_and_mac`), AUTH-011 (Slack side of SL-01), SEC-010 (Slack action key used for nothing else — `slack_action_key_single_purpose`).
- **Acceptance:** `cargo nextest run -p fort-notify-slack` against the fake Socket Mode server; fuzz `slack_payload` 60 s.
- **Depends on:** M05b, M07c
- **Size:** L
- **Can run in parallel with:** M11a, M12c, M13a, M14b
- **Notes / [live] dependencies:** L-K5 (ack timing, `users.info` fields).

#### M14b — Approval cards and rate limiting

- **ID:** M14b
- **Title:** Slack approval cards and rate limiting
- **Goal:** Approval cards built from `render::approval_view` (arguments only inside `rich_text_preformatted`, no live mrkdwn, truncation notice, grant-hash prefix), card updates on decision/expiry/stop, the OIDC-step-up echo DM, channel routing, and Slack API rate limiting with back-off.
- **Read:** design/03 §3.7, §3.12, §7.5; design/12 Issue 2 (fingerprint shown); CONTRACTS APR-008, APR-017.
- **Owns:** `crates/fort-notify-slack/src/{cards,rate}.rs`, tests and snapshots.
- **Interfaces it implements / must not change:** `ApprovalNotifier` (core, design/03 §2.5).
- **Contracts:** APR-008 (`apr_008_slack_blocks_snapshot`), APR-017 (`apr_017_card_from_stored_bytes`).
- **Acceptance:** `cargo nextest run -p fort-notify-slack -E 'test(apr_008) | test(apr_017) | test(rate)'`.
- **Depends on:** M05b
- **Size:** M
- **Can run in parallel with:** M11a, M12c, M13a, M14a
- **Notes / [live] dependencies:** L-K5 (`rich_text_preformatted` renders escaped content literally). M0 sign-off: test that `<!channel>`, `@here` and `<url|text>` stay literal in the unescaped rich-text card (deferred L-K5 check).

### M15 — Install and operations (design/11)

Code lives in `fort-cli::ops` (commands) and `fort-openshell::render` (gateway files). Root-requiring behaviour is unit-tested with a fake system layer (`ops::sys` trait: users, files, systemd, Docker, nft) and proven end to end in M18c.

#### M15a — Release manifest and rendering of every managed file

- **ID:** M15a
- **Title:** Release manifest and rendered configuration
- **Goal:** The embedded release manifest (Fort/OpenShell pair, tarball SHA-256s, image digests per arch), and deterministic renderers for `/etc/openshell/gateway.toml` (two interceptor registrations with design/07's bindings, middleware, OTLP, Docker driver with digests and `host_gateway_ip`, forced security values), `/etc/fort/openshell-gateway.env`, `/etc/fort/fortd.toml` (from `fort-config`'s schema), the three systemd units and `firewall.nft`.
- **Read:** design/11 §2.2, §3.7, §3.8, §3.9; design/07 §2.3, §2.4; design/02 §2.2; design/12 §5; design/16 §2.4 (`[fort.images] probe` in the manifest); RESOLUTIONS R1, R2, R5, R21, R23, R24, R37, R39, R67; CONTRACTS SEC-008, OPS-002, OPS-006, ICP-007, ENF-020, SEC-009.
- **Owns:** `crates/fort-openshell/src/render/**`, `crates/fort-config/src/manifest.rs` (with the manifest's TOML text as `EMBEDDED`; the manifest lives in `fort-config` so `fortd`, the API's probe precondition and the CLI all read it — R78), `crates/fort-cli/src/ops/{mod.rs,render_files.rs}` and their `mod` line, tests and snapshots (except `render/gateway_messages.rs`, M08b's).
- **Interfaces it implements / must not change:** `gateway_toml(&GatewayInputs) -> Result<String, RenderError>` and `gateway_env` (M01i signatures); `fort-config` schema unchanged.
- **Contracts:** SEC-008 (`sec_008_gateway_toml_forced_values` render snapshot + mutation test), OPS-002 (`ops_002_env_sets_telemetry_off`), OPS-006 (`ops_006_gateway_toml_images_by_digest`), ICP-007 (`icp_007_rendered_bindings_match_manifest`), ENF-020 (`enf_020_rendered_middleware_registration`), SEC-009 (`sec_009_rendered_images_by_digest`), OPS-003 (`ops_003_shutdown_fits_timeout` — `TimeoutStopSec` rendered as `daemon.shutdown_timeout + 5 s`, R67).
- **Acceptance:** `cargo nextest run -p fort-openshell -p fort-cli -E 'test(render) | test(sec_008) | test(ops_002) | test(ops_003) | test(ops_006) | test(icp_007)'`; `openshell-gateway config preflight` on the rendered file passes on the e2e runner (recorded in the PR from a CI run).
- **Depends on:** M1
- **Size:** L
- **Can run in parallel with:** M10a, M10d, M12a1, M12b1, M12b2a, M12b2b, M12b3a, M12b3b, M12b3c, M15c
- **Notes / [live] dependencies:** L-A1 (digests and hashes), L-A2 (hardening), L-A3 (credential storage key), L-A5 (AppArmor), L-H1 (header encoding), L-J1 (nft rules).

> **Split (owner, 2026-11-01).** M15b was split into M15b1 and M15b2 because it was over the 3,000-line PR limit (decision on PR #123, which also accepted the M15b plan's design choices D2, D3, D6–D11, D13, D16, D20 and D21 with the recommended option, and D18 (a); the cards below carry them). Where a design doc, RESOLUTIONS or a code comment says M15b, it means both cards; for the prerequisite checks, the system layer, the path table and `install.json` it means M15b1.

#### M15b1 — `fort up` foundation: prerequisites, users, directories, install record

- **ID:** M15b1
- **Title:** fort up foundation: prerequisites, paths and install record
- **Goal:** The `ops::sys` system layer (commands, files, owners and modes, users and groups) and its fake; `fort up` steps S01–S04 of design/11 §3.2: prerequisite checks with `--override-check` (Docker facts through the `docker` CLI over `Sys`, D6; the Landlock check reads `/sys/kernel/security/lsm` with kernel ≥ 6.2 for ABI ≥ 3, D7), install parameters, users and groups, and directories with the exact owners and modes of design/11 §3.3 and design/12 §6; the `InstallRecord` type and its writer, including the install inputs that later runs reuse (D10); and `fort up --dry-run` for S01–S04. Without `--dry-run`, `fort up` returns `NotImplemented` until M15b2.
- **Read:** design/11 §2.1, §2.3, §3.1–§3.3; design/12 §6; RESOLUTIONS R38; CONTRACTS OPS-005, SEC-001, SEC-005.
- **Owns:** `crates/fort-cli/src/ops/{up,prereq,sys,fsops}.rs` (`up.rs`: the step plan, S01–S04 and `--dry-run`) and the `up.rs` child modules it creates (`crates/fort-cli/src/ops/up/{params,host,record,report}.rs`), `crates/fort-config/src/install_record.rs` (the `install.json` type; in config so the reconciler's drift watcher can read it — R78) and its `mod` line, the `ops` `mod` lines, `crates/fort-cli/src/cmd/ops.rs` (the `up` block), the `up` dispatch and an exit-code variant in `crates/fort-cli/src/lib.rs`, `serde_json` (workspace-pinned) as a `fort-cli` dependency and `fort-testkit` as a dev-dependency, tests.
- **Interfaces it implements / must not change:** `ops::sys` trait (new in this task, internal to `fort-cli`); `InstallRecord` (new, read by M15d's drift watcher).
- **Contracts:** OPS-005 (`install.json` half: `ops_005_prereq_block`; the ledger half is M08i2's `ops_005_override_ledgered`, D18), SEC-001 and SEC-005 (`sec_005_planned_modes_match_table` — the plan's owner/mode for every path equals design/11 §3.3 and design/12 §6).
- **Acceptance:** `cargo nextest run -p fort-cli -p fort-config -E 'test(ops_005) | test(sec_005)'`; `fort up --dry-run` snapshot of S01–S04 on a fixture system.
- **Depends on:** M15a, M15c
- **Size:** L (about 2,700 changed lines, within the PR limit of AGENTS.md step 8)
- **Can run in parallel with:** M05b, M06b, M07c (wave 5)
- **Notes / [live] dependencies:** none (the S01–S04 checks need no OpenShell behaviour). Doc fixes for D7 (design/11 §3.1) and D10 (§2.3 `inputs`) land with this card.

#### M15b2 — `fort up` install, services and bootstrap

- **ID:** M15b2
- **Title:** fort up: install, services, rotation and bootstrap
- **Goal:** The rest of `fort up` on M15b1's system layer: steps S05–S24 of design/11 §3.2 — binary install (each copy verified against its source's SHA-256), OpenShell tarball download and verification with `curl` and `tar` through `Sys`, the hash checked in-process before extraction (D8), image pre-pull by digest and the tools network through `fort-toolhost`, keys/CA/PKI via M15c, rendering via M15a, the firewall (`--firewall none` still installs the unit over a table-delete-only `firewall.nft`, D9), units, ordered service start (S20 polls `GetRuntimeInfo` until connected, governed and no missing extensions, D3), bootstrap admin, the summary and the final `install.json`; idempotent, backing up any file it changes; the full `--dry-run`; `--rotate` with the KEK re-seal (a new `fort-toolhost` function `secrets::reseal_stored`, D16) and a prompt only before `--rotate` (`--yes` without a TTY, D20); `--reissue-bootstrap-token` (D13); `down`; and `admin bootstrap` as the client-side sequence of design/05 §2.6 (D21), delivering the token as `$SUDO_UID` so root never opens a path in the user's home (D2, reusing M07b's helper). Slack stays off with a hint until a follow-up adds its id flags (D11).
- **Read:** design/11 §2.1, §3.2–§3.4, §3.11; design/05 §2.6–§2.7; RESOLUTIONS R38; CONTRACTS OPS-001, OPS-006, OPS-013, AUTH-009.
- **Owns:** `crates/fort-cli/src/ops/up.rs` (S05–S24 and the rest of the plan) and `crates/fort-cli/src/ops/up/*.rs` (new child modules, and M15b1's where a later step needs them), `crates/fort-cli/src/cmd/ops.rs` (the `up` flags `--rotate` and `--reissue-bootstrap-token`, and the `down` and `admin` blocks), the `down` and `admin` dispatch and their error handling in `crates/fort-cli/src/lib.rs`, `secrets::reseal_stored` in `crates/fort-toolhost/src/secrets/` (about 40 lines; the AAD stays private to `fort-toolhost`), tests.
- **Interfaces it implements / must not change:** M15b1's `ops::sys` trait and `InstallRecord`; M15c's `ensure_keys`, `ensure_pki`, `rotate` and the KEK rotation steps; M15a's rendering; `secrets::reseal_stored` (new, `fort-toolhost`).
- **Contracts:** OPS-001 (`ops_001_up_twice` against the fake system layer; e2e in M18c), OPS-006 (`ops_006_hash_mismatch`), OPS-013 (`ops_013_bootstrap_once`), AUTH-009 (`auth_009_up_never_prints_token`).
- **Acceptance:** `cargo nextest run -p fort-cli -p fort-toolhost -E 'test(ops_) | test(auth_009) | test(reseal)'`; the full `fort up --dry-run` snapshot on a fixture system.
- **Depends on:** M15b1, M07b
- **Size:** L (about 2,800 changed lines, within the PR limit of AGENTS.md step 8). If it grows past the limit, the rotation orchestration (about 420 lines) moves to a third card at gate 2.
- **Can run in parallel with:** M08f2, M11a, M13a (wave 6)
- **Notes / [live] dependencies:** L-A1, L-A2, L-J1. Step S20 follows R20 (profiles served by the interceptor; no `ImportProviderProfiles`). Not covered by M0: whether `docker load` from `--images-dir` keeps RepoDigests on Docker 28; `up` refuses when they are absent (fail closed), and M18c's e2e checks it. S23 prints "run `fort doctor`" until M15d wires the call in. Doc fixes for D3, D5, D9, D12–D15 and D19 land with this card.

#### M15c — Keys, CA, OpenShell PKI and the key registry

- **ID:** M15c
- **Title:** Keys, CA, OpenShell PKI and key registry
- **Goal:** In-process generation (no `openssl`) of every key in design/11 §3.5 and R25 with exact owners and modes, the Fort CA and leaves, the ephemeral OpenShell client CA (key never written) issuing exactly one `OU=operator` cert, the gateway JWT key pair and `kid`, never overwriting existing keys, `--rotate` per key; and a key registry mapping each purpose to exactly one file.
- **Read:** design/11 §3.5; design/12 §6; architecture §G; RESOLUTIONS R2, R25, R37; CONTRACTS OPS-008, SEC-001, SEC-005, SEC-010.
- **Owns:** `crates/fort-cli/src/ops/{keys,pki,rotate}.rs`, `crates/fort-config/src/keys.rs` (key registry; module declared in M01k), the KEK-rotation barrier in `crates/fort-toolhost/src/secrets/kek.rs` (`FileKek::load` refuses while `toolsecrets.kek.next` exists; owner decision D3 on PR #113), tests.
- **Interfaces it implements / must not change:** `KeyPurpose` registry consumed by `fortd` start-up checks (M08i2) — read-only use.
- **Contracts:** OPS-008 (`ops_008_one_operator_cert_ca_key_never_written`), SEC-010 (`sec_010_key_purpose_registry`), SEC-001 and SEC-005 (`sec_005_generated_key_modes`).
- **Acceptance:** `cargo nextest run -p fort-cli -p fort-config -E 'test(ops_008) | test(sec_)'`.
- **Depends on:** M1
- **Size:** M
- **Can run in parallel with:** M10a, M12a1, M12b1, M12b2a, M12b2b, M12b3a, M12b3b, M12b3c, M15a
- **Notes / [live] dependencies:** L-B1 (operator cert accepted), L-A10 (PKI rotation behaviour).

#### M15d — `fort doctor` and drift detection

- **ID:** M15d
- **Title:** fort doctor and config drift detection
- **Goal:** `fort doctor [--json] [--deep]` with checks D01–D21 (incl. D20 gateway extension auth, D21 held Docker packages with pending upgrades; schema versions always printed, listeners, extensions negotiated, drift, telemetry, file modes, certificates, docker0, relay and tool servers, firewall, disk, ledger, stops, identity, time, deep canary sandbox), non-zero exit on any failure; and in `fortd` the 60 s drift watcher recording `config_drift` and the disk-warning metric.
- **Read:** design/11 §3.6, §3.14; design/15 §6.1 (growth projection); RESOLUTIONS R35, R56 (`--probe` is M16b); CONTRACTS OPS-007, OPS-011, OPS-017; design/06 §3.16.
- **Owns:** `crates/fort-cli/src/ops/doctor/*.rs`, `crates/fort-cli/src/cmd/ops.rs` (`doctor` block), `crates/fort-reconciler/src/config_drift.rs` (drift watcher task, spawned by M08i2's `wiring/reconciler.rs` — interface `ConfigDriftWatcher::spawn` declared in M01l), tests.
- **Interfaces it implements / must not change:** doctor JSON output schema (new, documented in design/11 §3.6).
- **Contracts:** OPS-007 (`ops_007_drift_detected` with a fake file system and TestClock), OPS-011 (`ops_011_doctor_exit_and_schema_versions`), OPS-017 (`ops_017_disk_warn_metric`).
- **Acceptance:** `cargo nextest run -p fort-cli -p fort-reconciler -E 'test(ops_007) | test(ops_011) | test(ops_017) | test(doctor)'`.
- **Depends on:** M15b2
- **Size:** L
- **Can run in parallel with:** M15e1
- **Notes / [live] dependencies:** L-A5 (D19 canary), L-A6. D20 (gateway → fortd extension auth, M0 finding 12) reads `fort_degraded` from the metrics listener and greps the gateway journal with the `fort-openshell::render::gateway_messages` constants and checks `public.pem`/`kid` against `signing.pem` (design/11 §3.6); the drift watcher sets and clears `fort_degraded{reason="config_drift"}` (design/06 §3.16); runbook §3.13.7 is M20b's.

#### M15e1 — Backup, restore and the pending ledger file

Split from M15e on #163 because the card grew past 5,500 lines (`COORDINATOR DECISION`, split (a)). The owner's six decisions on #163 (`Decision: M15e 1a 2a 3a 4a 5a 6a`) apply here for D1 (the pending-entries file and its fortd recorder) and D2 (the `fort-store` file helpers).

- **ID:** M15e1
- **Title:** Backup, restore and the pending ledger file
- **Goal:** `backup create|verify|restore` (SHA-256 manifest, verify before replace, `restored_from_backup` entry, a journalled revert of a failed restore); the pending system-entries file through which the CLI hands `upgraded`, `rolled_back` and `restored_from_backup` to fortd (claim-and-acknowledge, recorded durably on `system`, D1); `fort-store` file helpers for snapshots and checks of a database by path (D2); the lifecycle lock and signal deferral shared with M15e2.
- **Read:** design/11 §3.15.4; design/15 §3.3; CONTRACTS OPS-015; `docs/plans/M15e1/`.
- **Owns:** `crates/fort-cli/src/ops/{backup,archive,pending,lifecycle}.rs`, `crates/fort-cli/src/ops/backup/*`, `crates/fort-cli/src/cmd/ops.rs` (the `backup` block), `bins/fortd/src/wiring/pending.rs`, `crates/fort-store/src/sqlite/maintenance/files.rs`, tests.
- **Interfaces it implements / must not change:** none frozen; adds `fort_store::sqlite::files` (D2) and the pending file format (D1).
- **Contracts:** OPS-015 (`ops_015_backup_manifest_verify`, `ops_015_pending_recorded`).
- **Acceptance:** `cargo nextest run -p fort-cli -E 'test(ops_015) | test(backup) | test(restore)'`, `-p fortd -E 'test(pending)'`, `-p fort-store --test files`.
- **Depends on:** M15b2
- **Size:** L
- **Can run in parallel with:** M15d
- **Notes / [live] dependencies:** M08i2's `startup.rs` calls `wiring::pending::record_pending` before READY and starts `pending::spawn` (D1).

#### M15e2 — Upgrade, rollback, uninstall, logs and admin recover

> **Post-v0** (owner, 2026-11-08: "Move past v0"): this card moves past v0 and starts once v0 runs completely, after M15e1 has merged (§6.1). No v0 card depends on it. Draft PR #178 stays a draft.

Split from M15e (as M15e1). The owner's decisions on #163 apply here for D3 (legacy minisign over `SHA256SUMS`), D13 (back up after the stop), D14 (stopped agents skipped in recreation) and D15 (`fort-authn` `prepare_local` / `deliver_local`).

- **ID:** M15e2
- **Title:** Upgrade, rollback, uninstall, logs and admin recover
- **Goal:** `fort upgrade --to` (manifest-pinned pairs only, signed release, full backup first, automatic rollback on failed verification, sandbox recreation after an OpenShell change), `upgrade --rollback` and `--resume`, `uninstall` (never deletes data or keys without `--purge --confirm-purge=<hostname>`), `logs`, `admin recover` over the admin socket.
- **Read:** design/11 §3.13, §3.15.1–§3.15.3, §3.15.5; design/15 §6.1; RESOLUTIONS R56; CONTRACTS OPS-010, OPS-014; `docs/plans/M15e2/`.
- **Owns:** `crates/fort-cli/src/ops/{upgrade,uninstall,logs,recover}.rs`, `crates/fort-cli/src/ops/upgrade/*`, `crates/fort-cli/src/cmd/ops.rs` (those blocks), tests.
- **Interfaces it implements / must not change:** none frozen; adds `fort_authn::bootstrap::{prepare_local, deliver_local}` (D15).
- **Contracts:** OPS-010 (`ops_010_failed_upgrade_rolls_back` against the fake system layer), OPS-014 (`ops_014_uninstall_keeps`).
- **Acceptance:** `cargo nextest run -p fort-cli -E 'test(ops_010) | test(ops_014) | test(upgrade) | test(rollback)'`.
- **Depends on:** M15e1
- **Size:** L
- **Can run in parallel with:** M15d
- **Notes / [live] dependencies:** none. `break_glass_admin_issued` is written by M07e2's records (SPA-409).

#### M15f — AWS and GCP customer Terraform launch templates

Owner requested Terraform variables instead of a setup UI, starting with AWS and GCP
(2026-11-12). This is a separately reviewable onboarding track; it adds no prerequisite
to v0 and does not change the sequencing of other post-v0 work.

- **ID:** M15f
- **Title:** AWS and GCP customer Terraform launch templates
- **Goal:** Separate customer modules for one Ubuntu 24.04 x86_64 VM in an existing AWS subnet or a new dedicated GCP VPC/subnet, plus a shared bootstrap, examples and guide. Configure the existing console, TLS and OIDC from variables; bind an explicitly named initial admin group or OIDC subject through the existing CLI. Return the console URL, callback URI and readiness instructions. Permit console and optional SSH ingress only from explicit CIDRs, keep internal ports closed, protect the VM from accidental replacement/destruction and retain its encrypted disk. Fetch TLS and optional OIDC client secrets at boot using a VM identity restricted to the configured secret; neither Terraform nor VM metadata receives secret values. Require operator-hosted `fort` and console-built `fortd` Linux binaries with independent SHA-256 pins, because M20a's published releases are not yet available; verify before execution and use `fort up` for OpenShell installation. Do not change authentication, runtime enforcement, Rust APIs, spike/demo infrastructure or configure an LLM provider.
- **Read:** SPEC §4; architecture §A, §G; design/11 §2.1, §3.1–§3.3, §3.6; design/17 §1–§3, §5; design/05 §2.6, §2.14; CONTRACTS ARC-006, ARC-007, AUTH-009, SEC-001, SEC-002, CON-006, RBAC-010; existing `deploy/terraform/gcp-vm` and `deploy/demo` as references only.
- **Owns:** `deploy/terraform/customer/**`, `docs/plans/M15f/**`, and this card's registration in the build plan.
- **Interfaces it implements / must not change:** existing `fort up`, `fort role bind`, `fort role bindings`, `fort doctor`, console listener and OIDC configuration. New Terraform variables/outputs are documented module interfaces. No new Fort provider, RPC, token-login path, reverse proxy or first-run HTTP endpoint.
- **Contracts:** ARC-006 (`arc_006_operator_configured_downloads`, no telemetry or update checks); ARC-007 (`arc_007_only_console_and_optional_ssh_ingress`); AUTH-009 (`auth_009_bootstrap_token_not_in_logs`); SEC-001 (`sec_001_secret_files_private`); SEC-002 (`sec_002_no_secret_values_in_metadata_state_or_logs`); CON-006 (`con_006_remote_console_requires_tls`); RBAC-010 (`rbac_010_bootstrap_binding_issuer_qualified`). These are deployment-layer tests; existing Rust enforcement tests remain authoritative for the underlying behaviours.
- **Acceptance:** Terraform fmt/init/validate and mocked plan tests for both modules; execute rendered bootstrap against fakes to prove hash mismatch, secret/TLS failure, failed admin binding, safe retry and correct completion; named security tests above; `cargo xtask check` and `cargo nextest run`. Document fresh-VM and real browser sign-in acceptance, reporting it unrun without owner cloud/DNS/IdP fixtures. No live apply from an agent in this card.
- **Depends on:** M15b2, M22b, M13c; SPA-395 (console installer flags, merged).
- **Size:** L
- **Review tier:** A
- **Can run in parallel with:** other cards; no existing module or Rust file is owned here.
- **Notes / [live] dependencies:** none. Binary URLs and hashes are explicit customer inputs, not a claim that a release has shipped. DNS may be managed by the module in a supplied Route 53/Cloud DNS zone or manually; TLS is operator supplied and renewal is documented. Guest bootstrap readiness is distinct from Terraform infrastructure completion.

#### M15g — Oracle Cloud (OCI) customer Terraform launch template

Owner requested an Oracle Cloud template on 2026-11-15 (chat: "yes we need oracle cloud", then
"Start now, parallel"). Like M15f this is a separately reviewable onboarding track: it adds no
prerequisite to v0 and does not change the sequencing of other work. Where it sits relative to
v0 is the owner's to decide later; nothing waits for it.

- **ID:** M15g
- **Title:** Oracle Cloud (OCI) customer Terraform launch template
- **Linear:** SPA-559
- **Goal:** A third customer module, `oci`, next to M15f's `aws` and `gcp`: one Ubuntu 24.04 x86_64 VM, either in an existing OCI subnet or in a new dedicated VCN and subnet, started with the same shared bootstrap. OCI admits traffic that either a security list or a network security group allows, so the module's own rules cannot narrow what an existing subnet's security lists already allow: an existing subnet is accepted only if none of its security lists has an ingress rule that could admit TCP 22 or 7451, or any-protocol traffic, from any source (checked at plan time from the subnet's security lists, refused with the rule named, the dedicated network offered instead). The new dedicated network uses its own security list with no ingress. Configure the existing console, TLS and OIDC from variables; bind an explicitly named initial admin group or OIDC subject through the existing CLI. Return the console URL, callback URI and readiness instructions. Permit console and optional SSH ingress only from explicit CIDRs (a dedicated network security group), keep internal ports closed, protect the VM from accidental replacement or destruction and keep its boot volume when the instance goes. Fetch the TLS and optional OIDC client secrets at boot from one OCI Vault secret, through an instance principal (a dynamic group naming this instance and a policy limited to that secret), with the fetch itself in OCI-only files that use only the standard library and the image's `openssl` (the documented instance-principal sign-in, TLS verified, keys never on disk or in arguments), loaded by an OCI-only entry point so that `shared/bootstrap.py` stays byte-for-byte unchanged; neither Terraform, instance metadata nor logs receive secret values. Require the same operator-hosted `fort` and console-built `fortd` Linux binaries with independent SHA-256 pins as M15f, verified before execution, and `fort up` for OpenShell installation. Pin the OCI provider to its current stable version, in `versions.tf` and the lock file. Do not change the AWS or GCP modules, authentication, runtime enforcement, Rust APIs or the spike and demo infrastructure, and configure no LLM provider.
- **Read:** M15f's card and `docs/plans/M15f/`; SPEC §4; architecture §A, §G; design/11 §2.1, §3.1–§3.3, §3.6; design/17 §1–§3, §5; design/05 §2.6, §2.14; CONTRACTS ARC-006, ARC-007, AUTH-009, SEC-001, SEC-002, CON-006, RBAC-010; `deploy/terraform/customer/{aws,gcp,shared,tests}` as the pattern (the shared bootstrap is reused as it is).
- **Owns:** `deploy/terraform/customer/oci/**`, `docs/plans/M15g/**`, this card's registration in the build plan, one row for `oci` in the shared tests (`deploy/terraform/customer/tests/`) and in the customer README's module table, and the OCI-only additions to the shared directory: new `deploy/terraform/customer/shared/oci_secret.py` (the secret fetch) and `shared/oci_bootstrap.py` (an entry point that imports the unchanged `bootstrap.py`, replaces its secret fetch for `oci` and runs it), written to the VM and run only for `oci`; and small conditional additions to `shared/bootstrap.sh.tftpl`, `shared/main.tf` and `shared/variables.tf` (optional extra files and entry point) that render byte-for-byte as before when unused, so no existing AWS or GCP user data changes and no replacement is requested for an existing deployment. `shared/bootstrap.py` and the AWS and GCP modules are not edited.
- **Interfaces it implements / must not change:** existing `fort up`, `fort role bind`, `fort role bindings`, `fort doctor`, the console listener and OIDC configuration; M15f's shared bootstrap and its variables (the OCI-only files and the optional template inputs are the only additions; the AWS and GCP rendered scripts stay byte-identical). New Terraform variables and outputs of the `oci` module are documented module interfaces. The AWS and GCP modules are not changed beyond the shared test row. No new Fort provider, RPC, token-login path, reverse proxy or first-run HTTP endpoint.
- **Contracts:** the M15f set, run over the `oci` module through the shared tests: ARC-006 (`arc_006_operator_configured_downloads`, no telemetry or update checks); ARC-007 (`arc_007_only_console_and_optional_ssh_ingress`); AUTH-009 (`auth_009_bootstrap_token_not_in_logs`); SEC-001 (`sec_001_secret_files_private`); SEC-002 (`sec_002_no_secret_values_in_metadata_state_or_logs`); CON-006 (`con_006_remote_console_requires_tls`); RBAC-010 (`rbac_010_bootstrap_binding_issuer_qualified`). These are deployment-layer tests; existing Rust enforcement tests remain authoritative for the underlying behaviours.
- **Acceptance:** Terraform fmt, init, validate and mocked plan tests for the `oci` module (no live provider, no credentials); the shared bootstrap tests still pass unchanged, the named security tests above run over `oci`, a committed golden hash proves the rendered AWS and GCP scripts are unchanged by this card, and a mocked plan refuses an existing subnet whose security list admits 22 or 7451; `cargo xtask check` and `cargo nextest run`. Document fresh-VM and real browser sign-in acceptance for an OCI tenancy, reporting it unrun without the owner's own OCI account, DNS, certificate and IdP fixtures. No live apply from an agent in this card.
- **Depends on:** M15f
- **Size:** M; **estimate:** about 1,500 changed lines, tests and docs included (the module is about 500 lines like `aws/` and `gcp/`; the secret fetch and its tests add about 400)
- **Review tier:** A (cloud identity, secret handling and ingress, as M15f)
- **Can run in parallel with:** other cards. M25e (paused) also touches `deploy/terraform/customer/`: rebase in merge order if it restarts.
- **Notes / [live] dependencies:** none for the code. Binary URLs and hashes are explicit customer inputs, not a claim that a release has shipped. TLS is operator supplied and renewal is documented; DNS may be managed by the module in a supplied OCI DNS zone or manually. Real-tenancy acceptance waits for the owner's own OCI account.

### M16 — Trust you can check (SPEC §3.13, TRU-001…004)

Both cards implement [design/16](design/16-trust-features.md). Every interface they use is frozen in M1 and implemented by earlier cards, so neither card changes a frozen interface (R70):

- protos: `PolicyService.ExplainAgent`, `SystemService.RunProbe` (M01h; handlers `UNIMPLEMENTED` until these cards); `RunProbe`'s deadline override (M08g, R76);
- core: `GateRegistry::{load_probe_bundle(project, hash, ir, ids, tap), unload_probe_bundle, active}` and `ProbeTap` (M01c; implemented by M04a–M04c), `DurableSink::force_checkpoint` (M01d; implemented by M06b), `probe_run` in the ledger catalogue (M01d), the IR types (M01c, R69);
- approvals: `ApprovalBook::{take_probe_decider, decide_probe}` and `ProbeDecider` (M01j; implemented by M05b), `ApprovalRepo::decide_and_grant`'s probe checks (M01e; M05c), the `approval_decisions` probe columns (M01f) — the **[decision] O10** mechanics (R71);
- compiler and reconciler: `CompileEnv.allow_reserved_projects` (M01j; M02c), the reconciler's skip of `fort-probe` (M08d, M08e, M08f1a), `reconciler::Handle::{deploy_probe, remove_probe}` (M01l; M08e, R79) and the `GateRegistry` call points of design/06 §3.11 (R80);
- store: `ProbeRepo::{put_bundle, create_rows, remove_rows, leftovers}` (M01e; M08f2, R79), `ToolServerRepo::desired_all` excluding `fort-probe` (M01e; M08f1a, M12d);
- composition: `wiring::probe::cleanup()` declared by M01l and called by M08i2's `startup.rs` before `Reconciler::spawn` (R79); it only calls `fort_reconciler::probe::startup_probe_cleanup`, which wraps `cleanup_probe_leftovers` (M01l signatures, M08e bodies, R89, R97);
- toolhost and providers: `ToolHost::status` (M01l; M12b3a), the core `ForbiddenDestinations` (M01d) and `ProviderProfiles` (M01d; M10a).

M16b implements the O10 recommendation (accepted by the owner).

#### M16a — Plain-English agent cards

- **ID:** M16a
- **Title:** Plain-English agent cards
- **Goal:** Implement design/16 §2.1–§2.2 and §3.1: the pure `agent_card(&PolicyIr, &AgentKey) -> Option<AgentCard>` and `render_text` in `fort-warden-policy::card` (outcome lines in POL-008 precedence per declared tool, conditions rendered only through the fixed phrase table, ask details, REST egress and TCP egress listed separately per O9, default posture, fixed closing lines); `PolicyService.ExplainAgent` serving the card of the gate's loaded active IR (`GateRegistry::active()`); JSON output = the proto3 JSON mapping of `AgentCard` via `convert/card.rs` (R77); `fort explain agent <agent> [--from DIR] [-o table|json]`; operator MCP tool 14 `explain_agent`.
- **Read:** design/16 §1, §2.1, §2.2, §3.1, §4, §7; SPEC §3.13; CONTRACTS TRU-001, TRU-002, ENF-023, OPM-001, OPM-003; design/01 §2.4.6–§2.4.7, §2.7, §3.2 (predicate semantics); design/02 §4.1 (`GateRegistry::active`); design/06 §2.3, §2.4 (`ExplainAgent`, `AgentCard` messages); design/09 §2.5 tool 14, §3.1, §7; design/14 §2.5 (example policy); RESOLUTIONS R58, R69, R77, O9.
- **Owns:** `crates/fort-warden-policy/src/card/*.rs` (module stub from M01j), `crates/fort-api/src/services/policy_explain.rs`, `src/convert/card.rs`, `crates/fort-operator-mcp/src/tools/explain_agent.rs`, `crates/fort-cli/src/cmd/explain.rs`, tests and snapshots.
- **Interfaces it implements / must not change:** `PolicyService.ExplainAgent` and the `AgentCard` messages exactly as frozen in M01h; adds operator MCP tool 14 (design/09 §2.5 already lists it, so `opm_001_tool_list_snapshot` becomes 14 tools, 10 in read-only mode, in this PR); no other interface changes.
- **Contracts:** TRU-001 (`tru_001_card_sre_agent` — the design/16 §3.1 text and JSON, `tru_001_card_per_fixture`, `tru_001_rule_change_changes_card`, `tru_001_no_tool_specific_literals`), TRU-002 (`tru_002_card_covers_ir` proptest), ENF-023 (`tru_explain_agent_rpc` — the card follows a rules-only apply with no redeploy), OPM-001 and OPM-003 (`opm_001_tool_list_snapshot` with 14 tools, 10 in read-only mode).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(tru_)'`, `-p fort-api -E 'test(tru_)'`, `-p fort-operator-mcp -E 'test(opm_001) | test(explain_agent)'`, `-p fort-cli -E 'test(explain)'`; `fort explain agent --from examples/sre/policy sre/sre-agent` prints the design/16 §3.1 text (snapshot).
- **Depends on:** M02d, M04a, M08h, M11b, M13b
- **Size:** L
- **Can run in parallel with:** M04e, M16b, M18a
- **Notes / [live] dependencies:** none. The card text is generated; never add prose about a specific tool or agent to the module (TRU-001).

#### M16b — `fort doctor --probe` escape test

- **ID:** M16b
- **Title:** doctor --probe escape test
- **Goal:** Implement design/16 §2.3–§2.4, §3.2–§3.3: `ProbeRunner` in `fort-api::probe` (R70; plan from `ForbiddenCache::refresh_interfaces()` — its `tool_backends` and `listener_addrs`, R88, R96 — and healthy tool containers; generated probe bundle compiled by the normal compiler with `allow_reserved_projects` and loaded into the gate's probe slot after the probe rows exist; project `fort-probe` with the `probe` tool server and agents `probe-a`/`probe-b` created through `ProbeRepo::create_rows` and deployed/removed through `reconciler::Handle::{deploy_probe, remove_probe}` (the executor's own steps, R79) with `apply_id = probe_id`, `applied_by = system` (the start-up cleanup is the reconciler's `cleanup_probe_leftovers`, M08e, R89 — not this card; `RunProbe` holds the shared `ProbeMutex` and returns `FAILED_PRECONDITION probe_cleanup_pending` while `ProbeRepo::leftovers()` is non-empty, R101); the O10 probe-only system approval for P12 through `ApprovalBook::decide_probe` with the `ProbeDecider` handed over by wiring; host-side attempts P09–P11 against the relay; report collection through `ProbeTap`; outcome classification; `probe_run` recorded durably on `system` followed by a forced checkpoint; cleanup always); `SystemService.RunProbe`; `fort doctor --probe [--json] [--keep-on-failure]` with design/16 §2.3 exit codes; the probe image source (`probe agent` attempts P01–P08 and P12a/b, `probe serve`, classifier).
- **Read:** design/16 (all); SPEC §3.13; CONTRACTS TRU-003, TRU-004, SEC-004, APR-001, MCP-004, TLH-006, TLH-008, ENF-016; design/02 §4.1 (`ProbeSlot`, `ProbeTap`); design/03 §2.2, §3.3 (`decide_probe`); design/04 §2.3 (`probe_run`, `approval_decided.step_up.method = probe`), §2.7 (`force_checkpoint`), §3.4; design/06 §2.6 (deadline overrides), §3.5.1 (reserved project, `deploy_probe`/`remove_probe`, start-up cleanup); design/15 §2.5.3 (`ProbeRepo`); design/10 §3.7, §3.10; design/12 §7 (`sec_004_bypass_probe`); design/11 §2.2 (`[fort.images] probe`), §3.6; spike L-J3, L-J4; RESOLUTIONS R60, R61, R69–R76, R78–R80, R96, R97, R101, O10.
- **Owns:** `crates/fort-api/src/probe/*.rs`, `crates/fort-api/src/services/system_probe.rs`, `bins/fortd/src/wiring/probe.rs` (takes the `ProbeDecider` once and hands it to `ProbeRunner`), `crates/fort-cli/src/ops/probe.rs`, `examples/probe/{Dockerfile,probe.py,classify.py,serve.py}` and their tests, tests.
- **Interfaces it implements / must not change:** `SystemService.RunProbe` as frozen in M01h; `GateRegistry::{load_probe_bundle, unload_probe_bundle}` and `ProbeTap` (M01c, implemented in M04a–M04c); `DurableSink::force_checkpoint` (M01d, M06b); `ApprovalBook::{take_probe_decider, decide_probe}` (M01j, M05b) and the store's probe checks (M01e, M05c); `ProbeRepo` (M01e, M08f2); `Handle::{deploy_probe, remove_probe}` (M01l, M08e) — all used unchanged (O10 mechanics, R71). If the owner rejects O10, P12 is removed instead, `decide_probe`/`take_probe_decider` and the probe columns are deleted in an interface-change PR, and TRU-003 is amended.
- **Contracts:** TRU-003 (`tru_003_probe_attempt_list_complete`, `tru_003_classifier_vectors`, `tru_003_probe_p05_returns_no_values`, `tru_003_probe_cleanup_pending` (R101), `tru_003_probe_grant_end_to_end` — with `FakeRuntime` the decided grant lets P12a through and P12b stays `arc_ask_*`; e2e `tru_003_probe_all_blocked` and `tru_003_probe_detects_escape` in M18d), TRU-004 (`tru_004_probe_run_ledgered_and_checkpointed`), SEC-004 → TRU-003 (named in the e2e).
- **Acceptance:** unit tests with `FakeRuntime`, fake toolhost and `FakeLedger`: `cargo nextest run -p fort-api -p fort-cli -E 'test(tru_)'`; `python3 -m unittest discover examples/probe`; on the e2e runner `sudo fort doctor --probe` prints the attempt table, exits 0, and `fort ledger query --stream system --kind probe_run` shows the run.
- **Depends on:** M15d, M12c, M08i2, M08f2, M04c, M05b, M05c, M12b1, M12b3c, M08s4b, M08e2, M08e2c
- **Size:** L
- **Can run in parallel with:** M04e, M16a, M18a
- **Notes / [live] dependencies:** L-J3 (the response each attempt returns; fixes the classifier table); L-J4 (fortd can bind its outbound socket to the docker0 address for P09–P11). The CLI uses 910 s (the 900 s validation maximum of `probe.run_timeout_secs` + 10 s) as its client deadline, because a non-root CLI cannot read `fortd.toml` (R76 as amended by R85). The probe port list includes the console port when the console is enabled (design/16 §3.2): M16b adds that line and `tru_003_probe_plan_includes_console_port` (the enabled console's configured port is in the probe plan), since M22b merges first (coordinator decision 2 on #190).

### M17 — SRE reference agent and demo (design/14)

Path: `examples/sre`. Python images. M17a–M17c are merged and stay in v0; the demo script (M17d), its CI run (M19a) and the payments example (M17e) are post-v0 (§6.1).

#### M17a — `ops-tools` tool server

- **ID:** M17a
- **Title:** ops-tools tool server and fake cluster
- **Goal:** The ops MCP tool server (official Python MCP SDK, stateless JSON-response mode on `:8080/mcp`) exposing exactly six tools, rejecting namespaces outside `OPS_ALLOWED_NAMESPACES` and requests without a valid `x-fort-relay-token`; the real Kubernetes/Prometheus/Loki backend and the in-process fake backend with the `checkout-crashloop` scenario; the Kubernetes Role without delete/create/update/scale verbs; Dockerfile (non-root).
- **Read:** design/14 §2.1, §2.3, §2.4, §3.5 (fake cluster), §7; RESOLUTIONS R15; CONTRACTS SRE-003, SRE-004.
- **Owns:** `examples/sre/ops-tools/**`.
- **Interfaces it implements / must not change:** the tool schemas of design/14 §2.3.
- **Contracts:** SRE-003 (`sre_003_tool_surface` — `tools/list` snapshot + RBAC lint), SRE-004 (`sre_004_server_namespace_guard`, relay-token 401 test), fake scenario tests.
- **Acceptance:** `cd examples/sre/ops-tools && uv run pytest`; `docker build` succeeds; image runs as non-root.
- **Depends on:** M01a
- **Size:** M
- **Can run in parallel with:** everything (Python only)
- **Notes / [live] dependencies:** L-D8 (stateless JSON mode accepted by OpenShell).

#### M17b — `sre-agent`

- **ID:** M17b
- **Title:** SRE agent loop and MCP client
- **Goal:** The SRE agent: a plain Python loop with the `anthropic` SDK (default model `claude-opus-5-5`, O7), a minimal MCP Streamable-HTTP client (JSON responses), parsing of OpenShell 403 bodies and Fort reason codes, the approval wait and byte-identical retry, stop handling; Dockerfile running as uid 10001 with exactly one binary and no `kubectl`/cloud CLIs/`curl`/`wget`; image lint.
- **Read:** design/14 §2.2, §3.1–§3.3, §4, §7; design/02 §8.3–§8.4; design/03 §3.17 (retry codes); RESOLUTIONS O7, O8; CONTRACTS SRE-002, SRE-006.
- **Owns:** `examples/sre/agent/**`, `examples/sre/fake-llm/**` (scripted Anthropic Messages server for CI), `.github/workflows/sre-agent.yml` (the CI job the acceptance needs).
- **Interfaces it implements / must not change:** none.
- **Contracts:** SRE-002 (`sre_002_image_lint`), SRE-006 (`sre_006_identical_retry` with the fake LLM: retry bodies have identical `params.arguments` bytes).
- **Acceptance:** `cd examples/sre/agent && uv run pytest`; image lint script `examples/sre/agent/lint_image.sh` passes in CI.
- **Depends on:** M01a
- **Size:** M
- **Can run in parallel with:** everything (Python only)
- **Notes / [live] dependencies:** L-C4, L-E4 (403 body through `httpx`), L-I12 (placeholder substitution with the Python SDK), O8.

#### M17c — SRE policy repo and compile snapshot

- **ID:** M17c
- **Title:** SRE example policy and compile snapshot
- **Goal:** `examples/sre/policy` exactly as design/14 §2.5 reconciled with design/01's schema (read tools allow, restart/rollback ask, protected namespaces denied by argument rule, no delete tools), the CI overlay files under `examples/sre/ci/policy/` (fake provider, fake backend; outside the bundle root, whole-file replacement — design/14 §3.4, R82), and snapshot tests proving it validates with zero diagnostics, matches the decision vectors, and compiles to the policy of design/14 §2.6.
- **Read:** design/14 §2.5, §2.6, §3.5; design/01 §2.5 (worked example A), §7.3, §7.4 (T-POL-SRE); RESOLUTIONS R15, R41; CONTRACTS SRE-001, SRE-007, POL-007.
- **Owns:** `examples/sre/policy/**`, `examples/sre/ci/policy/**`, `crates/fort-warden-policy/tests/sre_example.rs`, `crates/fort-openshell/tests/sre_compile.rs`.
- **Interfaces it implements / must not change:** none.
- **Contracts:** SRE-001 (policy half: T-POL-SRE decision vectors), SRE-007 (`sre_007_compile_snapshot`), POL-007 (`sre_007_negative` — backend egress rejected).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -E 'test(sre)'` and `-p fort-openshell -E 'test(sre)'`; `fort policy validate examples/sre/policy` exits 0 with no warnings, and so does the overlaid copy (`policy/` with `ci/policy/` files replacing same-path files).
- **Depends on:** M02c, M08c, M10b
- **Size:** M
- **Can run in parallel with:** M04b, M10c1, M10c2, M10c3
- **Notes / [live] dependencies:** L-I10 (IP-literal fake provider profile) for the CI overlay.

#### M17d — `demo.sh` — the demo and the e2e acceptance test

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **ID:** M17d
- **Title:** SRE demo script (demo and e2e in one)
- **Goal:** `examples/sre/demo.sh [--ci]` running steps 1–16 of design/14 §3.4 with the R44 CLI spelling; `--ci` turns every expectation into an assertion and replaces humans with automation (fake IdP device confirmation for `approver@ci`, applier CI service account `ci-apply` ≠ approver), the `--ci` overlay copy (design/14 §3.4, R82), and step 16's `sudo fort doctor --probe` with the SRE bundle active (SRE-008 as amended by R82); README for a customer demo.
- **Read:** design/14 §3.4, §3.5, §7; design/16 §3.2 step 1; RESOLUTIONS R44, R42, R82 (SRE-008 is `doctor --probe` with the SRE bundle active); CONTRACTS SRE-001, SRE-005, SRE-008.
- **Owns:** `examples/sre/demo.sh`, `examples/sre/README.md` (the overlay files under `examples/sre/ci/policy/` belong to M17c).
- **Interfaces it implements / must not change:** CLI commands as shipped by M13.
- **Contracts:** SRE-005 (the same script is the demo and the test; M19a runs it on every merge), SRE-001 (end-to-end assertions in steps 5–12), SRE-008 (step 16).
- **Acceptance:** `shellcheck examples/sre/demo.sh`; `demo.sh --ci --dry-run` prints the 16 steps; the first real run happens in M19a.
- **Depends on:** M13b, M13c, M17a, M17b, M17c
- **Size:** M
- **Can run in parallel with:** M04e, M16a, M16b, M18a
- **Notes / [live] dependencies:** depends on every L-item the SRE flow touches; failures found in M19a are fixed in the owning feature card's follow-up, not in the script.

---

#### M17e — Payments example policy and fake payments tool server

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **ID:** M17e
- **Title:** Payments example policy and fake tool server
- **Goal:** A second worked example for fintech customers, the lead demo (owner, 2026-11-04: the SRE demo stays). It is modelled on M17c and M17a: `examples/payments/policy`, written by `fort init --example payments`, plus a fake payments MCP tool server for demos and CI. The policy has two projects:
  - `treasury/payout-agent`: read tools allowed; `create_bank_transfer` and `release_payout_batch` ask for 1 approval below ¥10,000,000, and for 2 approvals at ¥10,000,000 or more or when any beneficiary is new; `change_beneficiary_bank_details` is always denied.
  - `payments/refund-agent`: `issue_refund` is allowed up to ¥100,000 and asks for 1 approval above that.

  Snapshot tests prove the policy validates with zero diagnostics, matches the decision table below, and compiles.
- **Read:** design/01 §2.4.6–§2.4.7 (rules, `ask.quorum`, predicates), §2.5 (worked example A), §3.2, §7.3; design/03 §3.15; design/14 §2.3–§2.5 and §3.5 (the SRE example and its fake backend, the models for this card); cards M17a and M17c; CONTRACTS POL-007, POL-008, POL-012, POL-016.
- **Owns:** `examples/payments/policy/**`, `examples/payments/payments-tools/**` (Python, official MCP SDK, stateless JSON responses on `:8080/mcp`, in-memory fake ledger of accounts and beneficiaries, the same relay-token check as `ops-tools`), `examples/payments/README.md`; in `fort-cli` the `PAYMENTS` file list in `src/cmd/bundle/example.rs` and the `--example payments` value of `fort init`; `crates/fort-cli/tests/payments_init.rs`, `crates/fort-warden-policy/tests/payments_example.rs`, `crates/fort-openshell/tests/payments_compile.rs`.
- **Interfaces it implements / must not change:** none. `fort init --example` gains one value; `sre` stays the default example and unchanged.
- **Policy shape (normative for this card):**
  - Tools on the `payments` tool server: `get_balance`, `list_payouts`, `get_transfer`, `list_beneficiaries` (reads); `create_bank_transfer {amount_jpy, beneficiary_id, reference}`; `release_payout_batch {batch_id, total_jpy, payouts[]: {beneficiary_id, amount_jpy}}`; `change_beneficiary_bank_details {beneficiary_id, bank_code, account_number}`; `issue_refund {payment_id, amount_jpy}`.
  - **New beneficiary** means "not in the policy's known-beneficiary list" (an `in`/`not_in` predicate on `beneficiary_id`, or on `payouts[*].beneficiary_id` with `each: any`). The gate sees only arguments, so the policy holds the list; the README says so. An unrepresentable amount or id makes the ask predicates true (POL-016), so it falls to 2 approvals or to deny, never to fewer.
  - **Payout rules:** one ask rule with `quorum: 1` covering both money tools, plus ask rules with `quorum: 2` for `amount_jpy`/`total_jpy` `gte: 10000000` and for an unknown beneficiary. Several matching asks merge to the largest quorum (design/01 §2.10). The money rules use `expiry: 2h`; `release_payout_batch` also asks for `step_up: oidc`.
- **Contracts and decision vectors** (`pay_vectors` runs each against both engines; every row is its own named case):

  | Vector | Call | Expected |
  |---|---|---|
  | V-PAY-01 | payout-agent `get_balance {}` | allow |
  | V-PAY-02 | `create_bank_transfer {amount_jpy: 9999999, beneficiary_id: known}` | ask, `required_approvals` 1 |
  | V-PAY-03 | `create_bank_transfer {amount_jpy: 10000000, known}` | ask, 2 |
  | V-PAY-04 | `create_bank_transfer {amount_jpy: 12500000, known}` (the demo transfer) | ask, 2 |
  | V-PAY-05 | `create_bank_transfer {amount_jpy: 50000, beneficiary_id: unknown}` | ask, 2 |
  | V-PAY-06 | `create_bank_transfer {amount_jpy: "12500000"}` (string) | ask, 2 (POL-016) |
  | V-PAY-07 | `release_payout_batch {total_jpy: 3000000, all payouts known}` | ask, 1, OIDC |
  | V-PAY-08 | `release_payout_batch {total_jpy: 38200000, all known}` | ask, 2, OIDC |
  | V-PAY-09 | `release_payout_batch {total_jpy: 900000, one payout unknown}` | ask, 2, OIDC |
  | V-PAY-10 | `change_beneficiary_bank_details {…}` | deny `beneficiary_changes_are_human_only` |
  | V-PAY-11 | refund-agent `issue_refund {amount_jpy: 100000}` | allow |
  | V-PAY-12 | `issue_refund {amount_jpy: 100001}` | ask, 1 |
  | V-PAY-13 | refund-agent `create_bank_transfer {…}` | deny `no_matching_rule` (not in its tool access) |

  - POL-008 and POL-012: `pay_vectors` (V-PAY-01…13);
  - POL-016: V-PAY-06;
  - POL-007: `pay_007_negative` (payout-agent egress to the fake bank backend is rejected);
  - the compile snapshot `pay_compile_snapshot`;
  - `pay_init_writes_example` (`fort init --example payments` writes every policy file, and the list matches the directory);
  - the fake server's `tools/list` snapshot and relay-token 401 test (`pay_tools_surface`, `pay_tools_relay_token`).
- **Acceptance:**
  - `cargo nextest run -p fort-warden-policy -E 'test(pay_)'`, the same filter for `-p fort-openshell` and `-p fort-cli`;
  - `fort policy validate examples/payments/policy` exits 0 with no warnings;
  - `cd examples/payments/payments-tools && uv run pytest`.
- **Depends on:** M17c, M17a (the patterns it copies), M23c (`ask.quorum` above 1 compiles only once M23c enforces it)
- **Size:** M
- **Review tier:** B
- **Can run in parallel with:** M23d, M22k
- **Notes / [live] dependencies:**
  - Owner, 2026-11-04 (via the coordinator): "keep the SRE demo because it already exists but we must go towards fintech because thats the first customers and leads we have."
  - Company, account and beneficiary names are fictional; no real bank or firm is named.
  - A payments agent loop and `demo.sh` (the M17b/M17d equivalents) are not in this card; they are a follow-up if the owner wants a recorded end-to-end payments demo.

### M23 — Two-person approvals (design/03 §3.15; moved into v0, owner 2026-11-04)

The owner moved two-person (four-eyes) approvals from v1 into v0 on 2026-11-04, so that a payment agent's large transfer can need two different people (RESOLUTIONS R110–R115). Two-person policy changes stay v1. Much of the core is already merged: the store counts approves against `required_approvals` and returns `Recorded` below quorum (M05c), `approval_decisions_one_each` keeps approvers distinct, the book keeps a below-quorum approval pending (M05b) and Slack answers it (M14a). These cards add the policy key, the missing rules (one scope, own ledger kind, probe, floor, tightening) and the displays.

**What merged code assumes one approver** (grep of `crates/` on 2026-11-04 for `required_approvals` and `Recorded`). Each item is owned by the card named:
- `fort-config/src/approvals.rs`: `approvals.required_approvals` must be 1 → a floor, 1..=5 (M23c).
- `fort-warden-approvals/src/book/open.rs`: `Approval.required_approvals` is taken from config, not from the rule (M23c).
- `fort-warden-approvals/src/model.rs`, `decide.rs`: `ApprovalStep::Approve { quorum_met }` is always `true` on `Approved`; `DecideOutcome::Recorded` carries no counts; the outbox writes `approval_decided` for an approve below quorum (M23c).
- `fort-warden-approvals/src/book/mod.rs` (`GrantRef`), `rebase.rs`; `fort-warden-gate/src/pipeline/{grant,decide}.rs`: no quorum in the grant check, the rebase or `OpenApproval` (M23c).
- `fort-store/src/sqlite/approvals/decide.rs`, `fort-store/src/types/approval.rs`, `fort-testkit/src/repos/decide.rs`: approves are counted per scope with no refusal; `Recorded` carries no counts; the probe path does not check `required_approvals`; below quorum the outbox keeps `approval_decided` (M23b).
- `fort-core/src/ledger_payload/approvals.rs`, `ledger/check.rs`, `ledger/entry.rs`; `fort-ledger` verifier kind list: no below-quorum kind (M23b).
- `fort-core/src/policy_ir/ir.rs`: `AskOptions` has no quorum (M23a); the gate's `STRICTEST` options and test initializers must add the field (M23a).
- `fort-warden-approvals/src/decide.rs`: exhaustive matches on `DecideRow` (mechanical update in M23b, real mapping in M23c); `fort-notify-slack/src/actions.rs` and `fort-api/src/convert/approval.rs`: exhaustive matches on `DecideOutcome` and `Ineligibility` (M23c).
- Each card makes the mechanical updates its own type changes force on other crates, so every PR passes `cargo xtask check` and the workspace tests on its own.
- `fort-warden-policy/src/schema/reserved.rs` and `tests/vectors/schema/{pol-012,shape}/`: `quorum` is reserved everywhere (M23a).
- `fort-notify-slack/src/actions.rs`: `Recorded` answers "Your decision is recorded." with no progress (M23d).
- `fort-api/src/convert/approval.rs`: `decided_by` is `decisions[0]`, even while pending (M23d). `proto/fort/v1/approval_service.proto` comments say "0..1 in v0" and "1 in v0" (M23d).
- Test fixtures that build an `Approval` with `required_approvals: 1` (`fort-core`, `fort-store`, `fort-testkit`, `fort-api`, `fort-notify-slack`, `fort-warden-approvals`) stay valid.

#### M23a — Two-person approvals: the `ask.quorum` policy key

- **ID:** M23a
- **Title:** Policy key ask.quorum and its compile
- **Goal:** A rule can say `ask: { quorum: N }` (N in 1..=5, default 1), and the compiler puts it in the IR as `AskOptions.required_approvals`. `quorum` anywhere else is rejected with a diagnostic that names `ask.quorum`. Both engines merge several matching ask rules to the largest quorum, `fort policy diff` reports a lower quorum as a widening, and `IR_VERSION` becomes 2. **Fail closed until M23c:** the approvals book does not enforce a quorum before M23c, so in this card the compiler refuses any `ask.quorum` above 1 with E0701 "`ask.quorum` above 1 is not enforced yet". A bundle that asks for two approvers therefore never compiles into one that one person can approve. M23c lifts the refusal in the same PR that enforces it.
- **Read:** design/01 §2.4.6, §2.4.8, §2.7 (`AskOptions`, `IR_VERSION`), §2.10 "Outcomes, precedence and rule ids", §3.2, §3.6 (D155), §3.7, §7.2 (T-POL-012-a, T-POL-012-b), §7.4 (T-POL-008-d); design/03 §3.15; RESOLUTIONS R28, R110, R115; CONTRACTS POL-008, POL-012, POL-017, POL-022.
- **Owns:** in `crates/fort-core/src/policy_ir/ir.rs` only the new `AskOptions.required_approvals` field and `IR_VERSION` (frozen-type change approved by R115), plus `ir_fixture.rs`; the mechanical `required_approvals: 1` in every other `AskOptions { … }` initializer the new field breaks, including the gate's `STRICTEST` in `crates/fort-warden-gate/src/pipeline/decide.rs` (an ask raised by a signal or limiter needs one approver, raised to the floor by the book, design/03 §3.15) and test initializers in `fort-warden-gate`, `fort-warden-approvals` and `fort-warden-cedar`; `crates/fort-warden-policy/src/schema/{reserved,rule}.rs`, `src/eval/reference.rs` (the ask-option merge), `src/diff/rules.rs` (D155); `crates/fort-warden-cedar/src/tools/verdict.rs` (the ask-option merge); `crates/fort-warden-policy/tests/vectors/schema/{pol-012,shape}/` and their snapshots; tests in both crates.
- **Interfaces it implements / must not change:** `AskOptions` gains one field (serde name `required_approvals`); `PolicyEngine` and every other IR type unchanged. The gate and approvals use the field in M23c, not here.
- **Contracts:**
  - POL-012: `pol_012_quorum_only_in_ask` (T-POL-012-a and T-POL-012-b: `quorum` at root, project, agent and rule level → E0701 naming `ask.quorum`; `ask: { quorum: 1 }` → `required_approvals = 1`; 0, 6 and `"2"` → E0506; on a deny rule → E0506) and `pol_012_quorum_above_one_refused_until_enforced` (`ask: { quorum: 2 }` → E0701 "not enforced yet"; M23c turns this case into "`required_approvals = 2`");
  - POL-008 and POL-022: `pol_008_quorum_merge_max` (T-POL-008-d in both engines) and `pol_022_differential` extended with random quorums;
  - POL-017: `pol_017_quorum_decrease_widens` (D155 both ways).
- **Acceptance:** `cargo nextest run -p fort-warden-policy -p fort-warden-cedar -p fort-core -E 'test(pol_012) | test(pol_008) | test(pol_017) | test(pol_022) | test(ir_)'`; `examples/sre/policy` still compiles with 0 errors and 0 warnings.
- **Depends on:** M02b, M02d, M02e, M02f (all merged)
- **Size:** M
- **Review tier:** A
- **Can run in parallel with:** M23b (both make small mechanical edits in `fort-warden-approvals` and `fort-warden-gate` tests; rebase in merge order)
- **Notes / [live] dependencies:** none. `IR_VERSION` 2 changes every `ir_hash`; start-up recompiles a stored v1 IR and records `bundle_recompiled` (design/01 §3.7, already built), so no migration. Snapshot and golden IR fixtures are regenerated in this PR (excluded from the size).

#### M23b — Two-person approvals: store and ledger

- **ID:** M23b
- **Title:** Store quorum rules and the below-quorum ledger kind
- **Goal:** The store keeps one scope per approval (a later approve with another scope is refused `ScopeMismatch` and writes nothing), returns `Recorded { have, need }` below quorum, refuses a probe decision on an approval that needs more than one, and writes the right ledger kind: `approval_decision_recorded` below quorum, `approval_decided` with `grant_created` at quorum. When an approve would reach quorum, it voids, in the same transaction, the approves the book found ineligible (`DecisionUnit.void`) and every approve whose stored `policy_apply_id` (the one its own transaction verified, a new column) differs from the agent's current one; it compares apply identities, never timestamps. Void approves stop counting and are recorded as `approval_decision_voided`. A new forward migration adds `approval_decisions.policy_apply_id`, `voided_at` and `void_reason` (design/03 §3.15, design/15). `ApprovalRepo::get` returns each decision's void state (`ApprovalDecisionRecord.voided: Option<(TimestampMs, VoidReason)>` in `fort-core`). Both new kinds are in `fort-core`'s catalogue, `core::ledger::check` and the offline verifier.
- **Read:** design/03 §2.3 (notes 3, 6, 7), §3.15, §6.2; design/04 §2.3 (`approval_decision_recorded`, `approval_decision_voided`, the check rules); design/15 §2.2 (`approval_decisions`), §2.5.3 (`decide_and_grant`), §3.3 (b); RESOLUTIONS R71, R111, R112, R113, R115, R116; CONTRACTS APR-001, APR-006, APR-021, APR-023, APR-024, LED-006, LED-009, LED-017.
- **Owns:** the forward migration `crates/fort-store/migrations/state/<next>_approval_decisions_void.sql` (next free number at rebase) with the schema snapshot and migration vectors; `crates/fort-store/src/sqlite/approvals/decide.rs`, the decision reader in `crates/fort-store/src/sqlite/approvals.rs` and `src/sqlite/approvals/rows.rs` (the `approval_decisions` SELECT and row conversion read `policy_apply_id`, `voided_at` and `void_reason`), `crates/fort-store/src/types/approval.rs` (`DecideRow`, `DecisionUnit.void`), `crates/fort-store/src/repos/approval.rs` (trait doc), `crates/fort-store/src/conformance/decisions.rs`, `crates/fort-store/tests/approvals/decide.rs`, their `.sqlx/` entries; `crates/fort-testkit/src/repos/decide.rs`; the mechanical updates in `crates/fort-warden-approvals/src/decide.rs` that the changed `DecideRow` forces (`Recorded { .. }` → the existing `DecideOutcome::Recorded`; `ScopeMismatch` → `BookError::Internal`, unreachable while every approval needs one approver; M23c maps both properly) and in `fort-warden-gate`'s tests and benches; the two planned kinds of design/04 §2.3 (`approval_decision_recorded`, `approval_decision_voided`), moved into that section's table in this PR (LED-009: `led_009_catalogue_exhaustive` compares the table with `EntryKind`), with their actor rule; in `fort-core` only `ApprovalDecisionRecord.voided` and `VoidReason` in `approval.rs`, `ledger_payload/approvals.rs` (the new payloads), `ledger_payload.rs` and `ledger/entry.rs` (the new `EntryKind`), `ledger/check.rs` (its rule) and `ledger_payload/fixtures.json` (frozen-type change approved by R115); the kind list of the `fort-ledger` verifier (`crates/fort-ledger/src/verify/`); tests.
- **Interfaces it implements / must not change:** `DecideRow::Recorded` gains `{ have: u8, need: u8 }`, `DecideRow::ScopeMismatch` is new, and `DecisionUnit` gains `void: Vec<(PrincipalId, VoidReason)>` (R115, R116). `ApprovalRepo` method signatures and every existing ledger payload stay unchanged (no `payload_version` moves). The schema gains two nullable columns, and nothing else changes.
- **Contracts:**
  - APR-021: conformance `decide_quorum_distinct_principals` (run by `conformance_approval_sqlite` and against `FakeStore`);
  - APR-023: conformance `decide_quorum_scope_mismatch` (another scope → `ScopeMismatch`, nothing written, challenge not consumed) and `decide_quorum_recorded_counts` (`Recorded { 1, 2 }`, no grant);
  - APR-024: conformance `decide_quorum_deny_ends` (one approve, then a deny → `Denied`, no grant);
  - APR-006 and LED-017: `apr_006_quorum_outbox_kinds` (below quorum only `approval_decision_recorded`; at quorum `approval_decided` and `grant_created`; same transaction);
  - APR-022 (store side): conformance `decide_quorum_voids_before_policy_change` (Alice approves; a rules-only apply moves `policy_apply_id`; Bob's approve → Alice's row void `policy_changed`, `Recorded { 1, 2 }`, no grant, `approval_decision_voided` in the same transaction) and `decide_quorum_voids_listed` (a principal in `u.void` is voided with its reason; a voided principal deciding again → `AlreadyDecided`) and `decide_quorum_void_by_apply_identity` (an approve whose transaction verified apply A, recorded while apply B was still retrying its commit, is voided once B commits, whatever the timestamps), and `get_returns_voided_decision` (a voided approve round-trips through `ApprovalRepo::get` with its `voided` time and reason, in SQLite and `FakeStore`);
  - LED-006: `apr_006_no_allow_record_below_quorum` (an approve below quorum never writes `approval_decided` with verdict allow, even when the unit's outbox carries that draft; today's merged store does, coordinator decision B on PR #179);
  - APR-001: `apr_001_probe_requires_single_quorum` (`via = probe` on an approval with `required_approvals = 2` → `NotProbe`, nothing written);
  - LED-006 and LED-009: `led_009_decision_recorded_kind` (the kind round-trips, `check` refuses it with a decision record or a non-principal actor, the verifier accepts a chain containing it).
- **Acceptance:** `cargo nextest run -p fort-store -p fort-testkit -p fort-core -p fort-ledger -E 'test(conformance_approval) | test(apr_006) | test(apr_001) | test(led_009) | test(decide)'`; `cargo sqlx prepare --check` clean.
- **Depends on:** M05c, M06a, M06f (all merged)
- **Size:** M
- **Review tier:** A
- **Can run in parallel with:** M23a
- **Notes / [live] dependencies:** The migration is a Tier A path (`crates/fort-store/migrations/**`) and is forward-only (ARC-011). Coordinator decisions A and B on PR #179: test the one-scope refusal in the store transaction (M23c tests the book's precheck). The book still builds the drafts (M23c); until M23c merges, the book passes no `approval_decision_recorded` draft and the store writes no ledger entry for a below-quorum approve, which no v0 path produces before M23a/M23c land (every approval needs 1).

#### M23c — Two-person approvals: book, gate and floor

- **ID:** M23c
- **Title:** Approvals book and gate quorum path
- **Goal:** Approvals open with the rule's quorum, raised to the `approvals.required_approvals` floor (1 for `fort-probe`). Each decision is checked on its own: `precheck` and `decide` read the recorded decisions and refuse a principal who already decided and an approve with another scope. An approve that would reach the quorum first re-runs checks 7–9 for every earlier approver, as of now, and passes the ones that fail to the store as `DecisionUnit.void` (APR-022, R116). A below-quorum approve keeps the approval pending with no grant and writes `approval_decision_recorded`; one deny ends it. A raised quorum is a tightening: the rebase refuses and revokes, and the gate ignores a grant whose approval needed fewer approvers than the current ask.
- **Read:** design/03 §2.2, §2.3, §3.1, §3.3 (checks 10–11), §3.10.1, §3.15, §5 (`approvals.required_approvals`), §7.3; design/02 §4.2 step 7; design/04 §2.3; RESOLUTIONS R71, R72, R83, R110–R115; CONTRACTS APR-001, APR-002, APR-003, APR-020, APR-021, APR-022, APR-023, APR-024, ENF-023, TRU-003.
- **Owns:** `crates/fort-warden-approvals/src/{decide,eligibility,rebase,probe,outbox,model}.rs`, `src/book/{mod,open,grants}.rs`; the removal of M23a's "not enforced yet" refusal in `crates/fort-warden-policy/src/schema/rule.rs` and its test case; the mechanical updates the changed types force on their consumers: `DecideOutcome::Recorded { .. }` in `crates/fort-notify-slack/src/actions.rs` (same message; M23d changes the text) and its test support, and `Ineligibility::ScopeMismatch` → a new `Refusal::ScopeMismatch` (`scope_mismatch`, `INVALID_ARGUMENT`, `INVALID_REQUEST`) in `crates/fort-api/src/{convert/approval,error}.rs`; `crates/fort-warden-gate/src/pipeline/{grant,decide}.rs` (the grant filter and `OpenApproval.required_approvals` only); `crates/fort-config/src/approvals.rs` (the floor) and its defaults snapshot; tests.
- **Interfaces it implements / must not change:** `OpenApproval` and `GrantRef` gain `required_approvals`; `DecideOutcome::Recorded` gains `{ have, need }`; `Ineligibility` gains `ScopeMismatch` (R115). `ApprovalBook` method signatures, `DecisionInput` and the step-up types unchanged.
- **Contracts:**
  - APR-021: `apr_021_distinct_approvers`;
  - APR-022, APR-002, APR-003 and APR-011: `apr_022_each_decider_checked` and `apr_022_stale_approver_revalidated` (Alice approves, then (i) is disabled, (ii) loses `approvals:decide`, (iii) makes the agent's last rules change, which the rebase keeps; Bob's approve → Alice voided with `disabled`, `no_permission` or `applied_bundle`, the approval stays pending at 1 of 2, and Carol's approve then reaches quorum);
  - APR-023 and APR-005: `apr_023_no_grant_below_quorum` (incl. the scope refusal and expiry at the original `expires_at`);
  - APR-024 and ENF-018: `apr_024_one_deny_ends_quorum`;
  - APR-020: `apr_020_rebase_quorum_raised`;
  - ENF-023: `enf_023_grant_ignored_when_quorum_raised` (gate, between swap and rebase);
  - APR-001 and TRU-003: `tru_003_probe_single_approver` (a `fort-probe` approval opens with 1 under floor 2; `decide_probe` on `required_approvals = 2` → `Ineligible(NotProbe)`);
  - POL-012: `pol_012_quorum_only_in_ask` now accepts `ask: { quorum: 2 }` (`required_approvals = 2`), in the same PR as the enforcement;
  - R114: `apr_quorum_floor_raises` (rule quorum 1, floor 2 → 2; rule 3, floor 2 → 3) and `config_required_approvals_range` (0 and 6 refused).
- **Acceptance:** `cargo nextest run -p fort-warden-approvals -p fort-warden-gate -p fort-config`; `fort-warden-approvals` and `fort-warden-gate` coverage ≥ 80 %.
- **Depends on:** M23a, M23b, M05b, M04c
- **Size:** L
- **Review tier:** A
- **Can run in parallel with:** the console cards M22f–M22i
- **Notes / [live] dependencies:** Between M23c and M23d, Slack still shows the first approve of two as final and removes the buttons (M23d fixes the worker). That fails closed: nothing runs early, and the second approver uses the CLI or the console. v0 is not released in between (coordinator decision on PR #179). The reads of recorded decisions are on the control path (`precheck`, `decide`), never in the gate's hot path (APR-014). R111 and R114 are settled on PR #179, which added this card.

#### M23d — Two-person approvals: what people see

- **ID:** M23d
- **Title:** Two-person approval progress in API, CLI, Slack, MCP
- **Goal:** Everyone sees "1 of 2". `ExplainAgent` shows the larger of the rule's quorum and the install minimum (design/16 §3.1 step 4). The API fills `decided_by`, `decision`, `grant_scope` and `decided_via` from the ending decision only and refuses `scope_mismatch`. The CLI prints `Approval recorded: 1 of 2. It needs 1 more approver.` and shows `approvals 1/2` in `list` and `get`. The Slack card shows "needs 2 approvers", then who approved and "1 of 2". The operator MCP `ApprovalSummary.approvals` and `explain_denial` show progress, and the agent card says "needs approval from 2 different people".
- **Read:** design/03 §2.7, §3.7, §3.15; design/06 §2.4 (`Approval` fields 16–20 and 24, `GetChallengeResponse.approval`, the BeginDecision refusals, `CardAsk`), §2.11; design/09 `ApprovalSummary`, `explain_denial`; design/16 §3.1 step 4; RESOLUTIONS R110, R115; CONTRACTS APR-008, APR-017, APR-025, TRU-001, OPM-001.
- **Owns:** `crates/fort-api/src/convert/{approval,card}.rs`, `crates/fort-api/src/services/policy_explain.rs` (`ExplainAgent` passes the install minimum `approvals.required_approvals` to the card and its text, so both response forms show the larger number); `crates/fort-cli/src/cmd/approval.rs`, `src/cmd/approval/`, `src/cmd/explain.rs` and its byte-identical converter copy `src/cmd/explain/convert.rs` (the offline `--from DIR` note and the `CardAsk` field); `crates/fort-notify-slack/src/{actions,cards}.rs` and `src/cards/{notifier,jobs,worker,progress}.rs` (today every `Decided` event becomes `Job::Final` and the worker removes the buttons; a below-quorum `Decided`, approval still pending, becomes a progress update that keeps the remaining buttons); `crates/fort-operator-mcp/src/tools/{approvals,explain,views,schema,progress}.rs` and the `opm_001` snapshot; the ask line of `crates/fort-warden-policy/src/card/` (`mod.rs` and `build.rs` carry `AskCard.required_approvals`; `phrase.rs` the line);
  the recording order of decisions (coordinator decision (a) on #196): `crates/fort-store/migrations/state/0006_approval_decisions_seq.sql`, `src/sqlite/approvals.rs` and `src/sqlite/approvals/{decide,rows}.rs` with their `.sqlx/` cache, `src/repos/approval.rs` (doc), `src/conformance/{approvals,decisions}.rs`, `crates/fort-testkit/src/repos/mod.rs` (doc), and the schema snapshot; `proto/fort/v1/approval_service.proto` (`Approval.approvals_counted = 29`, `DecisionView.voided = 7`, `void_reason = 8`, and comments) and `policy_service.proto` (`CardAsk.required_approvals = 5`), with the regenerated `console/src/gen/`; tests and snapshots.
- **Interfaces it implements / must not change:** `CardAsk` gains field 5, `Approval` gains field 29, `DecisionView` gains fields 7–8 (all additive), and `ApprovalSummary` gains `approvals` (R115, R116); every other RPC, message and MCP tool unchanged. The `opm_001_tool_list_snapshot` changes only where it shows the `ApprovalSummary` output schema; the tool names and count stay as they are (OPM-001, OPM-003).
- **Contracts:**
  - APR-025: `apr_025_progress_shown` (CLI output, Slack card and ephemeral, MCP `get_approval`/`list_approvals`/`explain_denial` snapshots for 0, 1 and 2 of 2, each naming the recorded approvers) and `apr_025_slack_worker_keeps_buttons_below_quorum` (worker level: the first approve of two updates the card's progress line and keeps the deny button and the approve button of the recorded scope; the second removes them);
  - APR-025: `apr_025_voided_approve_not_counted` (Alice voided when Bob approves: API `approvals_counted = 1` with Alice's `DecisionView.voided`, and the CLI, Slack card and MCP show "1 of 2" with Alice as "no longer counts: <reason>");
  - `api_approval_ending_decision_fields` (proto fields 16–19 are unset while pending, even with an approve recorded, and describe the decision that ended the approval: the last approve at quorum, or the deny; coordinator decision C on PR #179);
  - APR-008 and APR-017: the existing render snapshots stay green with the progress line added;
  - TRU-001: `tru_001_card_two_person_line` and `tru_001_card_count_uses_floor` (rule quorum 1 with an install minimum of 2 → `ExplainAgent` says "needs approval from 2 different people" and `CardAsk.required_approvals = 2`; the offline `--from DIR` card shows the rule's number with the "an install may require more" note);
  - OPM-001 and OPM-003: `opm_001_tool_list_snapshot` (same tool names and count; only `ApprovalSummary` gains `approvals`).
- **Acceptance:** `cargo nextest run -p fort-api -p fort-cli -p fort-notify-slack -p fort-operator-mcp -p fort-store -E 'test(apr_025) | test(apr_008) | test(apr_017) | test(tru_001) | test(opm_001) | test(api_approval_ending) | test(migration_0006) | test(conformance_approval)'`; `buf lint` and `buf breaking` green.
- **Depends on:** M23c, M05e, M11b, M13c, M14a, M14b, M16a
- **Size:** M
- **Review tier:** A
- **Can run in parallel with:** —
- **Notes / [live] dependencies:** none. The console's view is M22k.

### M24 — Project bootstrap and the apply removal guard (follow-up from #192)

**Owner decision, 2026-11-07, on PR #192:** `Decision: bootstrap 1a 2a`. A new project is made with `fort project create` before its first apply (1a), and an apply that would remove a project needs explicit confirmation (2a).

M17d (#192) found two gaps in how projects come and go:
- **No first apply.** Only `ApplyBundle` creates a project. But the first apply of a project with an agent or a tool server is refused: an unregistered provider is E0404 and a tool secret that isn't stored is E0407 (`fort-warden-policy/src/resolve/refs.rs`). Neither can be registered first, because `RegisterProvider`, `PutToolSecret` and a `project:<name>` role binding all need the project to exist (the authz layer answers NotFound or PERMISSION_DENIED, API-010).
- **Silent removal.** An apply replaces the whole active bundle, so a repo that leaves out a project removes it and its agents without asking.

M17d works around both in `examples/sre/demo.sh`: step 0 applies a bundle that holds only the project, and steps 0 and 3b refuse when another project exists. M17d is post-v0 (§6.1); when it resumes, its step 0 adopts M24a's `fort project create`.

#### M24a — `fort project create`: a project before its first apply

- **ID:** M24a
- **Title:** Create a project before its first apply
- **Goal:**
  - `ProjectService.CreateProject{name, request_id}` → `CreateProjectResponse{project}`, with permission `projects:create` at global scope (the permission already exists in design/05's catalogue; apply already requires it for an added project).
  - It creates an empty project row (`desired = present`, state `pending`) that the reconciler ensures like any other: `ensure_project`, then `ready` and `project_ready`.
  - It writes one `project_created {project_id, name}` entry on the `system` stream, with the principal as actor, in the same transaction.
  - The name follows the `ProjectName` rules. `fort-probe` and the `fort-` prefix are refused (`INVALID_ARGUMENT`). A live project of that name is `ALREADY_EXISTS`. `request_id` replays within 24 h through the shared `api_requests` table (API-007).
  - **Adoption:** the first apply whose candidate declares the project keeps its row and id. `commit_apply`'s project upsert already updates a live row; the plan must confirm this, and that the apply's server compile env then sees the project's stored providers and secrets, so E0404 and E0407 pass once they exist.
  - An apply that does not declare a created project leaves it alone, since it was never in the active bundle's IR. E0404 and E0407 stay hard errors: nothing about apply gets weaker.
  - CLI: `fort project create NAME [--wait]`. `--wait` returns when the project is `READY`, with exit 7 on timeout.
- **Read:** design/06 §2.4 (`ProjectService`), §3.8 (project plans), §3.13 (apply); design/05 §2.x RBAC catalogue (`projects:create`), the method table; design/04 §2.3 (system kinds, `project_ready`); design/15 §2.5.3 (`ProjectRepo`); design/01 §3.4 (E0404, E0407); design/14 §3.4 step 0; the M17d follow-up note on PR #192 (issuecomment-6707455243); CONTRACTS API-007, API-010, RBAC-005.
- **Owns:**
  - `proto/fort/v1/project_service.proto`: `CreateProject` with `(permission) = "projects:create"` and a System scope, and `CreateProjectRequest`/`CreateProjectResponse`; plus the regenerated `crates/fort-proto/src/permissions.rs` (`FORT_PROTO_BLESS=1`, RBAC-003) and `console/src/gen/`;
  - `crates/fort-store`: `ProjectRepo::create`, with its SQLite and `FakeStore` versions, its conformance test and `.sqlx/` entries;
  - `crates/fort-core`: the `project_created` ledger kind (payload, `EntryKind`, `check` rule) and the `fort-ledger` verifier's kind list;
  - `crates/fort-api/src/services/project.rs`, `convert/project.rs`, and their tests, including the RBAC matrix row for `CreateProject`;
  - `crates/fort-cli/src/cmd/project.rs`;
  - the doc text in design/06 §2.4 and §3.13, design/05's method table, design/04 §2.3, design/15 §2.5.3 and design/14 §3.4 step 0;
  - `docs/CONTRACTS.md` (API-011, below);
  - a RESOLUTIONS entry recording the owner's decision.
- **Interfaces it implements / must not change:**
  - `ProjectService` gains one RPC; the messages are additive.
  - `ProjectRepo` gains `create`, which `FakeStore` implements too.
  - `fort-core` gains one ledger kind, an exception to the §2.3 freeze in the same way as M23b's.
  - `ApplyBundle`, `compile` and the E0404/E0407 checks are unchanged.
- **Contracts:**
  - **API-011** (new; its text is added to CONTRACTS.md by this card): a project can be created before its first apply. `CreateProject` needs `projects:create` at global scope. The first apply that declares the project adopts it with the same id. An apply that does not declare an empty created project leaves it unchanged. Tests:
    - `api_011_create_then_register_then_apply`: create, register a provider and a tool secret, then apply the SRE example. The apply passes, with no E0404 or E0407, and the agent's project id is the created one.
    - `api_011_undeclared_created_project_kept`: an apply that doesn't mention the created project leaves its row, state and providers unchanged.
    - `api_011_name_rules`: `fort-probe` and `fort-x` are refused; a live name is `ALREADY_EXISTS`.
  - **API-007:** `api_007_create_project_replay` (the same `request_id` creates once; a different name with that id is `ALREADY_EXISTS`).
  - **API-010 / RBAC:** `rbac_create_project_needs_global` (a project-scoped `projects:create` binding is refused, and the RBAC matrix gains the row).
  - **Ledger:** `led_project_created_entry` (one `project_created` per create, in the create's transaction; the verifier accepts the kind) and `conformance_project_create`.
- **Acceptance:** `cargo nextest run -p fort-api -p fort-store -p fort-cli -p fort-ledger -E 'test(api_011) | test(api_007_create_project) | test(rbac_create_project) | test(project_created) | test(conformance_project_create)'`; `buf lint` and `buf breaking` green.
- **Depends on:** M08h, M12a2, M13b
- **Size:** L
- **Review tier:** A (a frozen proto, a `fort-core` ledger kind, CONTRACTS.md and RESOLUTIONS)
- **Can run in parallel with:** M24b, which edits different protos and services; both touch `docs/CONTRACTS.md` and RESOLUTIONS, so rebase in merge order.
- **Notes / [live] dependencies:**
  - The plan must check whether `RegisterProvider` on a project still in `pending` (workspace not yet ensured) fails closed or waits. `--wait` exists so the CLI order "create, then register" never races the workspace.
  - The console's Projects page (M22h) may add a create button later; that is not in this card.
  - M17d is post-v0 (§6.1), so this card does not touch the SRE demo (coordinator decision `M24 1a` on #195). When M17d resumes, its step 0 adopts `fort project create sre --wait`, and its project-only apply and step 0's "another project exists" refusal go.

#### M24b — An apply that would remove a project needs confirmation

- **ID:** M24b
- **Title:** Confirm before an apply removes a project
- **Goal:**
  - `ApplyBundleRequest` gains `bool allow_removals = 5`. An apply whose diff removes at least one project (`projects_removed` non-empty) is refused unless `allow_removals` is set. The refusal is `FAILED_PRECONDITION`, with `ErrorDetail` reason `project_removal_not_confirmed` and the project names.
  - `dry_run` still returns the diff, with the removal visible, and is never refused for it. A replay of a `request_id` with a different `allow_removals` is a payload mismatch, `ALREADY_EXISTS` (API-007).
  - The record of a confirmed removal is the existing `bundle_applied` entry: its `diff.projects_removed` and principal actor are written only when the apply committed with `allow_removals`. No new ledger kind.
  - CLI: `fort apply DIR --allow-removals`. Without the flag, a removal prints the projects it would remove, their agent counts and the flag to add, then exits 6. `--yes` never implies `--allow-removals`.
  - Console: the Policy page's apply flow (M22f) shows a separate confirm step when the diff removes a project. The user types the project's name, then the page sends `allow_removals`.
  - Removing agents or tool servers inside a project that stays is unchanged; it needs no confirmation.
- **Read:** design/06 §2.4 (`ApplyBundleRequest`, `ErrorDetail`), §3.13; design/04 §2.3 (`bundle_applied`); design/17 §3.6; design/01 §2.12; the M17d follow-up note on PR #192; CONTRACTS API-006, API-007, RBAC-005.
- **Owns:**
  - `proto/fort/v1/policy_service.proto` (field 5) and the regenerated `console/src/gen/`;
  - `crates/fort-api/src/services/apply.rs`, `apply_commit.rs` (the check, in `commit_rows`, which every commit path calls, so it comes before staging and also guards a staged row's finish and start-up recovery) and the new `apply_removal.rs`, `src/error.rs` (the reason);
  - `crates/fort-api/src/services/apply_replay.rs` and its tests (`allow_removals` joins the stored request envelope, so a replay with a different value is a payload mismatch, checked before a completed replay returns);
  - `crates/fort-cli/src/cmd/policy.rs` (the `--allow-removals` field of `ApplyArgs`), `src/cmd/bundle.rs` (sending it) and `src/client.rs` (rendering the refusal's violations, nothing else; coordinator decision 5a on #207);
  - `console/src/pages/policy/**`, the apply confirm step;
  - the doc text in design/06 §2.4 and §3.13, design/01 §2.12 and design/17 §3.6;
  - `docs/CONTRACTS.md` (API-012, below);
  - a RESOLUTIONS entry recording the owner's decision.
- **Interfaces it implements / must not change:** `ApplyBundleRequest` gains field 5 (additive; an older client that never sets it cannot remove a project). `BundleDiff`, `bundle_applied` and the per-diff authorisation (RBAC-005) are unchanged. The removal check runs after authorisation and before `stage_apply`.
- **Contracts:**
  - **API-012** (new; its text is added to CONTRACTS.md by this card): an apply that removes a project commits only with `allow_removals`, and its `bundle_applied` lists the removed projects. Tests:
    - `api_012_removal_refused_without_confirm`: no stage, no outbox row, the active bundle is unchanged, and the reason lists the names;
    - `api_012_removal_with_allow_removals` (it commits, and `bundle_applied.diff.projects_removed` names them);
    - `api_012_dry_run_shows_removal`;
    - `api_012_agent_removal_needs_no_confirm`;
    - `api_012_unauthorised_sees_no_removal`, `api_012_staged_removal_unconfirmed_not_finished` and `api_012_staged_removal_confirmed_recovers` (added at gate 2).
  - **API-007:** `api_007_apply_replay_allow_removals_mismatch`.
  - **API-006:** the existing apply crash and recovery tests stay green. A refused removal stages nothing to recover.
  - **CLI:** `cli_apply_removal_needs_flag` (exit 6 and the names printed; `--yes` alone is still refused; `--allow-removals` applies).
  - **Console:** `api_012_console_confirm_removal` (with no typed name, apply is disabled; with the name typed, the request carries `allow_removals`).
- **Acceptance:** `cargo nextest run -p fort-api -p fort-cli -E 'test(api_012) | test(api_007_apply_replay) | test(cli_apply_removal)'`; `pnpm --dir console test -- policy`; `buf lint` and `buf breaking` green.
- **Depends on:** M08h, M13b, M22f
- **Size:** M
- **Review tier:** A (a frozen proto, an apply path, CONTRACTS.md and RESOLUTIONS)
- **Can run in parallel with:** M24a (see its note about CONTRACTS.md and RESOLUTIONS)
- **Notes / [live] dependencies:**
  - The probe's `fort-probe` rows are not in any bundle, so they are never "removed" by an apply.
  - Once M24b lands, the SRE demo's own "another project exists" guard in step 3b can go; the card that touches `demo.sh` next removes it.

## 6. Post-v0 track

### 6.1 Cards moved past v0 (owner, 2026-11-07)

Owner, 2026-11-07: "The SRE AND the PAYMENTS DEMO TOOLS are after v0 is running completely", and "perfect all you can push past v0 is good". Owner, 2026-11-08, asked "Move upgrade, rollback and uninstall (M15e2) past v0 too?": "Move past v0". These cards keep their text where they are (§4, §5, §6a and §8), each marked **Post-v0**. They start once v0 runs completely, and **no v0 card depends on them**. The merged SRE code (M17a, M17b, M17c) stays in the repository.

| Card | What | Waits for | Draft PR |
|---|---|---|---|
| M01m | Contract-coverage and PR-size checks | M01b, M01c, M01n | none |
| M01n | Code hygiene checks | M01o, M01c | none |
| M15e2 | Upgrade, rollback, uninstall, logs and admin recover | M15e1 | #178 |
| M17d | SRE `demo.sh` and the e2e acceptance test | M13b, M13c, M17a–M17c | #192 |
| M17e | Payments example policy and fake payments tool server | M17a, M17c, M23c | #197 |
| M19a | SRE demo in CI on every merge | M17d, M18a | none |
| M19b | Weekly conformance against OpenShell stable | M18a | none |
| M22j | Console end-to-end tests (Playwright) | every other M22 card, M18a | none |
| M22l | Payments scenario in the console demo seed | M22d, M22e, M22f, M22k | none |

One follow-up draft waits with them: PR #165 (a self-hosted CI runner). The `/fort stop` Slack slash command is also after v0 (owner, 2026-11-10); it had no card, and its plan-only draft, PR #221, is closed. PR #194 (DockerToolHost probe support) did not move: it blocked M16b, the `doctor --probe` escape test, which stays in v0, and it has merged.

What changes in v0 because of the move:
- **M20a** no longer depends on M19a, and its release gates are the M18b–M18d e2e suites. `cargo xtask contracts` leaves out SRE-005 and SRE-008 with A2A-* and CON-*, and ARC-018, whose only card (M01m) is post-v0. Until M01m lands, gate 3 checks ARC-018 by hand (AGENTS.md "Review model").
- **M20b** no longer depends on M17d, and the "deploy a governed SRE agent" tutorial moves past v0.
- **The "v0 done" checklist (§9)** proves each SPEC §5 item with the M18b–M18d suites and the unit suites, and has no SRE row.
- **Example images:** M20a does not publish the example images (`ops-tools`, `sre-agent`, the fake LLM, the payments images). Publishing them and pinning their digests moves with M17d and M17e, and the SRE policy keeps its placeholder digests. If M18c needs the images, its harness builds them locally (coordinator decision on #201).
- **M15e2 (owner, 2026-11-08):**
  - **M18c** no longer depends on M15e2: its upgrade, rollback and uninstall cases move past v0, and install, restart and backup stay (it waits on M15e1 for the backup cases).
  - **M20b** no longer depends on M15e2: the upgrade guide moves past v0, and the install and backup docs stay.
  - **Contracts:** OPS-010 (`ops_010_failed_upgrade_rolls_back`) and OPS-014 (`ops_014_uninstall_keeps`) are proven only by M15e2 and its e2e cases, so they are post-v0 contracts: `cargo xtask contracts` leaves them out, as it does SRE-005 and SRE-008.
  - **What v0 has instead:** `fort up` and `fort backup`; a new version is a reinstall. `fort logs` and `fort admin recover` are part of the M15e2 card and move with it (owner, 2026-11-09: `Decision: M15e2 admin recover 1a`; the journal is read with `journalctl`, and the admin socket from M07b stays). **A v0 operator who is locked out of the admin account reinstalls**; there is no recovery command in v0.
  - PR #178 stays a draft, and the merged M15e1 backup and restore code stays.
- `fort init --example sre` stays as merged. SPEC §5 counts it with the example, after v0.

### 6.2 M21 agent-to-agent (design/13)

Built after v0 and the Japan pack ship (SPEC §5, owner 2026-11-04); **no cards yet** — they are written from design/13 once v0 is done, using the same card format. Scope, so that nothing in v0 blocks it:

- **Seams that ship in v0** (already assigned to v0 cards): relay path `/agents/<ulid>/mcp` routed to `arc_deny_a2a_not_enabled` (M04a); empty `caller_chain`/`ancestors`/`chain` (M01c, M04b); `StopSet::covering` and `arc_stop_tree` (M05d); attestation claim `x` reserved (M03d); `approvals.caller_chain_json` and `agents.parent_id` columns (M01f); reserved bundle keys `exposes`, `calls`, `parent` rejected (M02b); `ExposeService` always denied (M09a, ICP-002); `a2a.key` reserved (M15c).
- **Work items** (future cards M21a…): policy schema and IR additions (`exposes`, `calls`, sub-agent `parent`, compiler one-sided-declaration and fewer-powers checks); Cedar model additions; gate pipeline for agent targets (strictest-of verdict, depth, cycle and fan-out limits via an in-flight registry); relay routing to the callee through OpenShell service routing with a per-callee, per-generation bearer; interceptor exception for fortd-only `ExposeService`/`DeleteService`; ledger cross-stream linking; approvals and grants per edge; stop of a tree; `doctor --probe` extensions (gateway service listener, another agent's route); acceptance tests design/13 §7.3.
- **Contracts:** A2A-001 … A2A-014 (design/13 §6); TRU-003's probe list gains the two A2A attempts (design/13 I-9).
- **Live items:** L-M1 … L-M6 from the M0 spike (cheap to run then; not a v0 gate).

---

## 6a. Parallel track — M22 operator console (design/17)

The owner decided on 2026-11-03 to build a full browser console in parallel with v0. v0 does not wait for it (SPEC §5). Design: [`design/17`](design/17-operator-console.md). The reference screens of the picked direction A, "Field Station", are in [`design/mocks/console/`](design/mocks/console/).

Notes for this track:
- **Lanes.** Console cards use the same lanes, gates and lane cap as every other card (AGENTS.md "How cards run"). They compete with v0 cards for lanes; the coordinating session keeps the v0 critical path (§2.3) staffed first.
- **Toolchain.** The TypeScript cards (M22c–M22j) need node and pnpm at the versions pinned in `console/package.json`. `cargo xtask console check` runs every check, and `cargo xtask check` calls it when `console/` changed. Rust-only cards never need node.
- **Page cards and the scaffold.** M22c registers every route, pointing at a placeholder page per screen. Each page card then owns only its own `console/src/pages/<screen>/` folder, so the page cards don't touch each other's files and run in parallel.
- **Demo order (owner, 2026-11-03: a demo-able console soon).** The sequence is:
  1. **M22c** first: TypeScript only, no dependency.
  2. **M22a**: Rust, sign-in.
  3. **M22d** (overview, agents, stop), **M22e** (approvals with step-up) and **M22f** (policy), in parallel.
  4. **M22b**: Rust and fortd, serving the console; needs M08i2.

  The admin pages M22g, M22h and M22i come after, and M22j comes last.
- **Where cards run.** M22a and M22b are Rust (`fort-console`, `bins/fortd`). M22c–M22i are TypeScript in `console/` and need node and pnpm; they suit a cloud lane. M22j needs the e2e runners (§8.1).
- **Page cards and the v0 services.** The protos are frozen, so a page card builds and tests against a fake transport generated from them. It does not wait for the v0 card that implements the service; M22j checks the pages against the real services.
- **Visual consistency.** Page cards use only the components and tokens in `console/src/design/`. A component that's missing is added there by the page card that needs it, as a planned change in its plan, with a vitest snapshot.

#### M22a — Console crate: sign-in, sessions and the request guard

- **ID:** M22a
- **Title:** Console crate: sign-in, sessions, request guard
- **Goal:** Create the crate `fort-console` (order 3, design/17 §2.3) with the `login`, `session`, `guard`, `grpcweb` and `config` modules. Together they implement:
  - sign-in by authorization code + PKCE (§3.1);
  - in-memory sessions with refresh and every end reason (§3.2);
  - the API request path: content type, origin, session, CSRF, removal of client credentials, bearer injection, tonic-web (§3.3).

  It also adds `ConsoleConfig` with its validation (§5), the three `console_*` ledger payloads (§6), and a fake-IdP authorization-code endpoint. `ConsoleDeps` takes `fort-config`'s `AuthConfig` for each issuer's `bearer`, `scopes` and `default`, which `OidcSettings` doesn't carry (§2.3). The test fixture wiring builds it from the same config fortd loads. The crate is tested in-process against `fort_api::api_routes` built on fakes.
- **Read:** design/17 §1–§3, §5–§8; design/05 §2.2–§2.3, §3.1–§3.3 (issuers, bearer setting, verification); design/06 §2.6, §3.1–§3.2; design/04 §2.3; architecture §B; CONTRACTS CON-*, AUTH-012, SEC-002, RBAC-003.
- **Owns:**
  - `crates/fort-console/**`, except `src/{assets,headers,serve}.rs`;
  - `crates/fort-config/src/console.rs`, plus the one `console` field and `mod` line in `fort-config`'s root config type;
  - the three `console_*` variants in `crates/fort-core/src/ledger_payload.rs` (additive) and design/04 §2.3's catalogue rows;
  - `crates/fort-testkit/src/idp/code.rs` (authorization endpoint and the code grant of the fake IdP);
  - if `fort-authn` has no public ID-token check with `audience = client_id` (the step-up's is crate-private), one additive public function for it in `crates/fort-authn/src/oidc/` (named in the plan);
  - the additive `IssuerSettings.console_client_id` in `crates/fort-authn/src/config.rs` and its acceptance in `crates/fort-authn/src/oidc/validate.rs::check_audience` (design/17 §3.1, design/05 §3.1), with tests;
  - the root `Cargo.toml` (workspace member; `tonic-web`, `rust-embed` and any new transitive pin);
  - the `fort-console` row of `xtask/src/rules.rs`;
  - `deny.toml` only if a new licence or advisory exception is needed (named in the plan).
- **Interfaces it implements / must not change:**
  - It implements `fort_console::{ConsoleDeps, console_service, ConsoleError}` (design/17 §2.3).
  - It adds the `console_*` ledger payloads to `fort-core`, an additive change to a frozen crate that design/17 §10 announces.
  - It must not change `fort-authn`'s `Authenticator`, `RequestCredentials` or `OidcAuthenticator` beyond the two additive changes in Owns (the console client as an accepted audience; a public ID-token check), or `fort-api`'s router, `AuthzLayer` or `Transport`.
- **Contracts:**
  - CON-002: `con_002_session_cookie_flags`, `con_002_no_token_in_responses`, `con_002_safari_plain_http_refused` (C-01, C-24);
  - CON-003: `con_003_csrf_required`, `con_003_origin_exact` (C-06, C-07);
  - CON-004: `con_004_client_bearer_ignored` (C-08);
  - CON-007: `con_007_state_mismatch`, `con_007_single_use`, `con_007_expiry`, `con_007_nonce`, `con_007_id_token_audience_is_client`, `con_007_separate_web_client` (C-02…C-05, C-25, C-27);
  - CON-008: `con_008_idle`, `con_008_disabled_principal`, `con_008_refresh_failure` (C-16, C-17), `con_008_no_session_if_login_unrecorded` (design/17 §6);
  - CON-009: `con_009_same_authz_as_api` (C-10);
  - SEC-002: `sec_002_console_log_scrub` (C-19);
  - AUTH-001: `auth_001_console_client_audience` (C-27: the console client with a single `aud` is accepted, a third client is not);
  - AUTH-005: `auth_005_console_client_multi_audience_rejected` (C-27: `aud = [web-client, account]`, `azp = web-client` is rejected; AUTH-005 is unchanged).
- **Acceptance:**
  - `cargo nextest run -p fort-console -p fort-config -E 'test(con_) | test(sec_002_console)'`;
  - `cargo xtask check` (with the new `check-deps` row);
  - `cargo deny check` green with `tonic-web` and `rust-embed`.
- **Depends on:** M07a1, M08g, M08f1a (the order of `api_routes` and the fakes it uses)
- **Size:** L
- **Review tier:** A
- **Can run in parallel with:** M22c, and any v0 card that doesn't own `fort-config`'s root type or `ledger_payload.rs`
- **Notes / [live] dependencies:** No `[live]` items. The IdP-side setup (a redirect URI on the public client) is documented in M22b's doctor row and in design/11 by M20b. Owner decision D1 (PR #146): standard browser sign-in, tokens kept by fortd.

#### M22b — Console listener, TLS, embedded assets and security headers

- **ID:** M22b
- **Title:** Console listener, TLS, assets, security headers
- **Goal:** Add the `assets`, `headers` and `serve` modules (design/17 §2.2, §3.8, §3.9):
  - the content-hashed embedded `console/dist`, with the "console not built" fallback;
  - the exact security-header set on every response;
  - the TLS acceptor from the operator's certificate, and plain HTTP only on loopback;
  - the `console_server` task in the `ingress` group, started after the API is bound, with the `console_listener` ledger entries.

  `bins/fortd/src/wiring/console.rs` composes `fort-console` with `fort_api::api_routes` inside fort-api's existing `DeadlineLayer`, so console calls get the same deadlines as `api.listen` (design/17 §2.1). When enabled, `console.listen` joins the forbidden destinations (design/17 §3.9). A `fortd` integration test checks that `api.listen` ignores console cookies.
- **Read:** design/17 §2.1–§2.3, §3.8–§3.9, §4, §5; design/06 §2.6 (deadlines), §3.1–§3.2 (task table, start-up order, exit 78); design/10 §2.2 and R88, R96 (forbidden destinations); CONTRACTS PRV-010, TRU-003; design/11 §3.6 (`doctor` rows); architecture §A.
- **Owns:**
  - `crates/fort-console/src/{assets,headers,serve}.rs`;
  - `bins/fortd/src/wiring/console.rs`, plus its one line in `wiring/mod.rs` and the spawn in the start-up sequence;
  - `bins/fortd/tests/console_*.rs`;
  - in `crates/fort-toolhost/src/forbidden.rs`, the `console.listen` entry in `listener_addrs` (when enabled) and its tests;
  - in M16b's probe plan (`crates/fort-api/src/probe/`), the console port in the probe port list (design/16 §3.2) and `tru_003_probe_plan_includes_console_port`. Whichever of M16b and M22b merges second adds them;
  - the `console` check in `fort doctor`: one new file under `crates/fort-cli/src/ops/` and its registration line, or a follow-up if M15d's check list has no slot.
- **Interfaces it implements / must not change:** `fort_console::serve` (design/17 §2.3). It must not change `fort_api::{api_routes, serve_api, serve_admin}`.
- **Contracts:**
  - CON-001: `con_001_route_table` (C-11);
  - CON-004: `con_004_api_listener_ignores_cookie` (C-09);
  - CON-005: `con_005_headers_every_response` (C-13);
  - CON-006: `con_006_plain_not_loopback_refused` (C-15);
  - API-009: `api_009_console_request_size` (C-28: over-limit normal and bundle requests get `RESOURCE_EXHAUSTED` before any handler) and `api_009_console_same_deadlines` (C-22);
  - API-001: `api_001_console_plain_http_loopback_only` (plain HTTP accepted only on a loopback `console.listen`, per owner decision D10);
  - PRV-010: `prv_010_console_listener_forbidden` (C-23);
  - TRU-003: `tru_003_probe_plan_includes_console_port` (the enabled console's configured port is in the probe plan): moved to M16b (coordinator decision 2 on #190).
- **Acceptance:**
  - `cargo nextest run -p fort-console -p fortd -E 'test(con_)'`;
  - with `console.enabled = true` on loopback and no `console/dist`, `curl -i http://127.0.0.1:7451/` shows the "console not built" page with the §3.8 headers;
  - `fortd` exits 78 with `listen = "0.0.0.0:7451"` and no TLS.
- **Depends on:** M22a, M08i2
- **Size:** M
- **Review tier:** A
- **Can run in parallel with:** M22c, M22d–M22i
- **Notes / [live] dependencies:** None.

#### M22c — Console web app: scaffold, design system and toolchain

- **ID:** M22c
- **Title:** Console web app scaffold and toolchain
- **Goal:** Create `console/` per design/17 §2.5:
  - pnpm, Vite, React 19 and TypeScript strict, with clients generated by buf from `proto/fort/v1`;
  - the transport: gRPC-web, the CSRF header from `/auth/session`, 401 → sign-in, and errors mapped from `ErrorDetail`;
  - direction A's tokens and components, in light and dark themes, matching `docs/design/mocks/console/`;
  - the app shell: sidebar, top bar with the runtime pill and the stop button (dialog wired by M22d), session-expiry banner, and every route of §2.4 with a placeholder page;
  - `cargo xtask console {check,build}`: tsc, eslint (with the ban on `dangerouslySetInnerHTML`), knip, vitest, the licence allowlist, `pnpm audit --prod` and the `dist` URL scan;
  - a CI workflow that runs them when `console/**` or `proto/**` changes.
- **Read:** design/17 §2.4–§2.6, §3.8; `docs/design/mocks/console/*.png` and the mock HTML in the owner's artifacts (only the PNGs are in the repo); engineering-standards; build-plan M01k (where `knip` was deferred).
- **Owns:**
  - `console/**`, except `console/src/pages/<screen>/` contents beyond the placeholders, `console/src/policy/**` and `console/tests/e2e/**`;
  - `xtask/src/console.rs`, plus its subcommand line in `xtask/src/main.rs` and the call from `cargo xtask check`;
  - `.github/workflows/console.yml`;
  - the `.gitignore` lines for `console/node_modules` and `console/dist`.
- **Interfaces it implements / must not change:** the design components and the `api/` transport that every page card uses (their props are this card's to define). It must not change `proto/**`.
- **Contracts:**
  - CON-005: `con_005_dist_no_external_origin` (C-14);
  - CON-010: `con_010_text_only_components` (vitest: every shared component that shows API text renders `<b>x</b>` literally, C-18 unit half).
- **Acceptance:**
  - `cargo xtask console check`;
  - `cargo xtask console build` writes `console/dist`;
  - `pnpm --dir console test`;
  - a screenshot of the shell at 1440×900 compared by eye with `overview.png` in the PR description.
- **Depends on:** — (only the frozen protos; can start as soon as this plan is on `main`)
- **Size:** L
- **Review tier:** A (it changes `xtask/**` and `.github/**`)
- **Can run in parallel with:** M22a, M22b, every v0 card
- **Notes / [live] dependencies:** Exact versions of node, pnpm and every package are chosen in the card's plan and checked by `cargo xtask console check`.

#### M22d — Overview, agents and agent detail; stop, release and restart

- **ID:** M22d
- **Title:** Console overview, agents, stop switch
- **Goal:** Build the Overview, Agents and Agent detail pages and the stop-switch dialog of design/17 §2.4 and §3.5:
  - `WatchAgents` with reconnect from the resume token;
  - stats, runtime and bundle tiles;
  - pending approvals with countdowns;
  - the agent card from `ExplainAgent`;
  - the agent's recent ledger entries;
  - stop, stop all and release with a reason field, and restart (recreate or in place) with a confirmation only (`RestartAgentRequest` has no reason); `stop all` typing for stop-all, and one `request_id` per dialog.

  The hourly chart is left out (design/17 O-1).
- **Read:** design/17 §2.4, §2.6, §3.5, §4; design/06 §2 (`AgentService`, `SystemService`, `PolicyService.ExplainAgent`); design/03 §3.13–§3.14 (stop semantics); design/16 §2.1 (card fields).
- **Owns:** `console/src/pages/{overview,agents,agent}/**`, `console/src/shell/stop/**`.
- **Interfaces it implements / must not change:** uses M22c's components and transport unchanged.
- **Contracts:**
  - API-007: `api_007_console_stop_double_submit` (C-21);
  - STP-004: `stp_004_console_release_hidden_without_admin`, with the server error shown when it is forced;
  - CON-010: `con_010_agent_pages_text_only`.
- **Acceptance:** `pnpm --dir console test -- overview agents agent stop`; screenshots of the three pages at 1440×900 in the PR.
- **Depends on:** M22c
- **Size:** L
- **Review tier:** B
- **Can run in parallel with:** M22e–M22i
- **Notes / [live] dependencies:** None.

#### M22e — Approvals and step-up in the console

- **ID:** M22e
- **Title:** Console approvals and step-up
- **Goal:** Build the Approvals page of design/17 §3.4:
  - the `WatchApprovals` queue;
  - the detail view showing every field APR-008/APR-017 require, the fixed notice and "you can't approve a request you caused";
  - decision, scope and comment, then `BeginDecision`, the `binding_summary`, opening `verification_uri_complete` (or `verification_uri` when an IdP omits it, M0 L-K4) only when it is an `https:` URL, and showing the `user_code`;
  - long-polling `GetChallenge`, `CancelChallenge`, and the outcome with design/03's failure guidance;
  - decisions made in Slack, shown live.
- **Read:** design/17 §3.4, §3.8; design/03 §2.7, §3.5–§3.7, §3.12, §3.17; design/09 §3.3 (the MCP equivalent and its safety argument); CONTRACTS APR-001, APR-003, APR-008, APR-017, OPM-001.
- **Owns:** `console/src/pages/approvals/**`.
- **Interfaces it implements / must not change:** uses `ApprovalService` unchanged.
- **Contracts:**
  - CON-001: `con_001_console_cannot_complete` (vitest with a fake transport: no code path calls anything but `BeginDecision`, `GetChallenge` and `CancelChallenge` for a decision), `con_001_step_up_without_complete_uri` (C-26);
  - CON-010: `con_010_approval_arguments_text_only` (C-18);
  - APR-008 and APR-017: `apr_017_console_shows_hash_prefix_and_notice`.
- **Acceptance:** `pnpm --dir console test -- approvals`; screenshots of the queue, the detail and the waiting step-up in the PR.
- **Depends on:** M22c
- **Size:** M
- **Review tier:** A (step-up)
- **Can run in parallel with:** M22d, M22f–M22i
- **Notes / [live] dependencies:** Owner decision D2 (PR #146): console step-up reuses the device-code confirmation. Two-person approval progress ("1 of 2") is the follow-up card M22k, so this card's reviewed plan (PR #177) does not change.

#### M22f — Policy validate, diff and apply in the console

- **ID:** M22f
- **Title:** Console policy validate, diff, apply
- **Goal:** Build `console/src/policy/canonical.ts`, which packs a picked folder exactly as design/01 §2.3 does and is tested against `crates/fort-warden-policy/tests/vectors/`. Also build the Policy page (design/17 §3.6):
  - the active bundle;
  - the candidate from a folder or a `.tar`;
  - validate diagnostics;
  - the diff table with runtime-effect pills;
  - the file-level rule diff against `GetActiveBundle(include_source)`;
  - apply with `expected_active_bundle_hash` and a `request_id`, plus the `BUNDLE_CONFLICT` and `bundle_not_canonical` messages.
- **Read:** design/17 §3.6, §4; design/01 §2.1, §2.3, §2.12; design/06 §2.4 (`PolicyService`), §3.13 (apply); CONTRACTS POL-001, RBAC-005, API-007.
- **Owns:** `console/src/pages/policy/**`, `console/src/policy/**`.
- **Interfaces it implements / must not change:** uses `PolicyService` unchanged; reads the policy vectors without changing them.
- **Contracts:**
  - POL-001: `pol_001_console_canonical_vectors` (C-20);
  - API-007: `api_007_console_apply_request_id`;
  - RBAC-005: `rbac_005_console_shows_missing_permissions` (renders `ErrorDetail.missing_permissions`).
- **Acceptance:** `pnpm --dir console test -- policy canonical`; a policy screenshot in the PR.
- **Depends on:** M22c
- **Size:** M
- **Review tier:** B
- **Can run in parallel with:** M22d, M22e, M22g–M22i
- **Notes / [live] dependencies:** None.

#### M22g — Ledger and system pages

- **ID:** M22g
- **Title:** Console ledger and system pages
- **Goal:** Build two pages (design/17 §2.4, §3.7):
  - **Ledger:** streams, filtered `QueryLedger` (no bodies), checkpoints, `VerifyRange` for one or all readable streams with the report, and the export CLI command.
  - **System:** health, runtime info with extensions and drift, stats, and `RunProbe` with its attempt table.
- **Read:** design/17 §2.4, §3.7; design/04 §2.9–§2.11, §3.11; design/06 §2 (`SystemService`); design/16 §2.3.
- **Owns:** `console/src/pages/{ledger,system}/**`.
- **Interfaces it implements / must not change:** uses `LedgerService` and `SystemService` unchanged.
- **Contracts:** CON-010: `con_010_ledger_text_only`.
- **Acceptance:** `pnpm --dir console test -- ledger system`; screenshots in the PR.
- **Depends on:** M22c
- **Size:** M
- **Review tier:** B
- **Can run in parallel with:** M22d–M22f, M22h, M22i
- **Notes / [live] dependencies:** None.

#### M22h — Projects, tool servers, secrets and providers

- **ID:** M22h
- **Title:** Console projects, tools, providers
- **Goal:** Build three pages (design/17 §2.4):
  - **Projects:** list and detail.
  - **Tool servers:** list and detail, status, restart, and live logs (`GetToolLogs`, for `tools:manage` only).
  - **Tool secrets and providers:** metadata only, with the exact CLI command to set or rotate a value (owner decision D4), and provider delete.
- **Read:** design/17 §1.2, §2.4; design/10 §2.4 (tool secrets); design/08 §2.2 (providers); design/06 §2 (`ProjectService`, `ToolService`, `ProviderService`).
- **Owns:** `console/src/pages/{projects,tools,providers}/**`.
- **Interfaces it implements / must not change:** uses the three services unchanged; never calls `PutToolSecret`, `RegisterProvider` or `RotateProvider`.
- **Contracts:**
  - API-002: `api_002_console_never_shows_secret_values`;
  - CON-010: `con_010_tool_logs_text_only`.
- **Acceptance:** `pnpm --dir console test -- projects tools providers`; screenshots in the PR.
- **Depends on:** M22c
- **Size:** M
- **Review tier:** B
- **Can run in parallel with:** M22d–M22g, M22i
- **Notes / [live] dependencies:** Owner decision D4 (PR #146): no secret upload in the console.

#### M22i — Access: principals, roles, bindings and tokens

- **ID:** M22i
- **Title:** Console access: roles, bindings, tokens
- **Goal:** Build the Access page (design/17 §2.4):
  - `WhoAmI`, principals (with disable and enable), roles (put and delete), bindings (bind and unbind, global or per project), service accounts (create and delete) and tokens (list, issue and revoke);
  - an issued token shown once in a dialog and then dropped from memory;
  - Slack linking left to the CLI, with a pointer to it.
- **Read:** design/17 §2.4; design/05 §2.4–§2.7, §3.7–§3.8; design/06 §2 (`IdentityService`); CONTRACTS AUTH-002, API-002, RBAC-006, RBAC-007.
- **Owns:** `console/src/pages/access/**`.
- **Interfaces it implements / must not change:** uses `IdentityService` unchanged.
- **Contracts:**
  - API-002: `api_002_console_token_shown_once`;
  - CON-010: `con_010_access_text_only`.
- **Acceptance:** `pnpm --dir console test -- access`; screenshots in the PR.
- **Depends on:** M22c
- **Size:** M
- **Review tier:** B
- **Can run in parallel with:** M22d–M22h
- **Notes / [live] dependencies:** None.

#### M22j — Console end-to-end tests

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **ID:** M22j
- **Title:** Console end-to-end tests
- **Goal:** Playwright tests against a real `fortd` with the console enabled, built with `console/dist`, run on the e2e runners (§8.1) with the M18a harness and the fake IdP. They cover:
  - sign-in, sign-out and idle expiry;
  - approve and deny with the device-code step-up completed through the fake IdP;
  - CSRF and origin refusals from a second origin;
  - the header set on live responses;
  - XSS vectors in approval arguments;
  - stop all and release;
  - policy apply of a folder.
- **Read:** design/17 §3, §7; §8.1 (e2e runners); design/12 (threats 19 and 21).
- **Owns:** `console/tests/e2e/**`, `console/playwright.config.ts`, `xtask/src/e2e/console.rs` (the e2e subcommand case).
- **Interfaces it implements / must not change:** none.
- **Contracts:**
  - CON-001: `con_001_e2e_step_up_only_via_idp` (C-12);
  - CON-003: `con_003_e2e_cross_origin_refused`;
  - CON-005: `con_005_e2e_headers`;
  - CON-008: `con_008_e2e_idle_logout`;
  - CON-010: `con_010_e2e_xss_vectors` (C-18).
- **Acceptance:** `cargo xtask e2e --suite console` green on the e2e runner; the run is linked in the PR. Every CON-* ID has at least one test citing it, checked by a step in `xtask/src/e2e/console.rs`.
- **Depends on:** M22b, M22d, M22e, M22f, M22g, M22h, M22i, M18a, and the v0 services the pages call: M05e, M06g, M07e3, M08h, M08h2, M10c3, M12a2, M12d, M16a, M16b
- **Size:** M
- **Review tier:** A
- **Can run in parallel with:** M18b–M18d
- **Notes / [live] dependencies:** None.

#### M22k — Two-person approval progress in the console

- **ID:** M22k
- **Title:** Console two-person approval progress
- **Goal:** The console's Approvals page shows a two-person approval's progress (design/17 §3.4): a "1 of 2" badge in the queue; in the detail, each recorded approver with name, channel and time and "needs 1 more approver"; once an approve is recorded, only that approve's scope is offered; a person who already decided sees "You already decided this approval" instead of the decision buttons. The demo mode gains a two-person approval with one approve recorded (owner's demo: a ¥12,500,000 bank transfer, Treasury approved, Finance pending).
- **Read:** design/17 §3.4; design/03 §3.15; design/06 §2.4 (`Approval.decisions`, `required_approvals`, the `scope_mismatch` and `already_decided` refusals); CONTRACTS APR-021, APR-023, APR-025, CON-001.
- **Owns:** `console/src/pages/approvals/**` (after M22e merges), the demo-mode fixtures M22e added.
- **Interfaces it implements / must not change:** uses `ApprovalService` unchanged; the server enforces every rule, the page only shows them.
- **Contracts:**
  - APR-025: `apr_025_console_progress` (vitest with a fake transport: 0, 1 and 2 of 2 from `approvals_counted`; a voided approve shown as "no longer counts" and not counted; the already-decided state; the scope picker after one approve);
  - CON-001: `con_001_console_cannot_complete` stays green.
- **Acceptance:** `pnpm --dir console test -- approvals`; screenshots of the queue badge and the detail at 1 of 2 in the PR.
- **Depends on:** M22e, M23d (the proto's `approvals_counted` and `DecisionView.voided`, regenerated into `console/src/gen/`)
- **Size:** S
- **Review tier:** B
- **Can run in parallel with:** M22f–M22i
- **Notes / [live] dependencies:** a follow-up to M22e, so M22e's reviewed plan does not change (PR #177). It waits for M23d only for the two additive proto fields.

#### M22l — Payments scenario in the console demo mode

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **ID:** M22l
- **Title:** Console demo: payments scenario
- **Goal:** `cargo xtask console dev` (the console on seed data, with no fortd) gains a payments scenario, chosen with `?demo=payments`. The seed is a fictional Japanese fintech with JPY amounts. It has M17e's agents (`treasury/payout-agent`, `payments/refund-agent`), and the payout agent's ¥12,500,000 `create_bank_transfer` waits at "1 of 2 approvals": Treasury has approved, Finance is pending. The approvals queue, the agents pages and the policy page all show it. The SRE seed stays the default and unchanged.
- **Read:** design/17 §3.4, §5 (demo mode); design/03 §3.15; card M17e (its agents, tools and decision table, which the seed copies by name and amount); CONTRACTS CON-001, CON-010, APR-025.
- **Owns:** `console/src/demo/**` only.
- **Interfaces it implements / must not change:** none. Every page renders the payments seed through the same fake transport; no page file changes.
- **Contracts:**
  - APR-025: `apr_025_demo_payments_progress` (the ¥12.5M transfer shows "1 of 2", Treasury's approver and "needs 1 more approver");
  - CON-010: `con_010_demo_payments_arguments_text_only` (JPY amounts and Japanese beneficiary names render as text);
  - CON-001: `con_001_console_cannot_complete` stays green on the payments seed;
  - `demo_default_is_sre` (no query, or an unknown value, gives the SRE seed byte-for-byte as before).
- **Acceptance:** `pnpm --dir console test -- demo`; screenshots of the payments overview, the approval at 1 of 2 and the agent page in the PR.
- **Depends on:** M22d, M22e, M22f, M22k (the "1 of 2" display)
- **Size:** S
- **Review tier:** B
- **Can run in parallel with:** M22g–M22i
- **Notes / [live] dependencies:**
  - Owner, 2026-11-04: payments is the lead demo for fintech customers; the SRE demo stays.
  - The in-flight cards M22d, M22e and M22f are not changed for this.
  - The fictional company name is chosen in the plan and must not be a real firm.

---

## 6b. Separate owner-requested track — M25 optional local accounts

Feature **SPA-526** stays active until M25e acceptance; merging the planning and
adoption PR [#332](https://github.com/spawningpool/fort/pull/332) closes only
**SPA-529**, not the feature. These five implementation cards are registered here
by that PR. This track adds no prerequisite to unrelated v0 cards and does not
change their ordering. Design: [18](design/18-local-accounts.md).

**Adoption prerequisite met:** SPA-529 merged as
`cf57b3c8fa4555b6588ec3a9e131027b12997d3d`; the
[owner's recorded decision](https://github.com/spawningpool/fort/pull/332#issuecomment-6848682451)
adopted design/18 §7. M25a applies that exact text to CONTRACTS.md and records
R119; this is foundations work, not completion of login or cloud onboarding.
Every card still needs all three gates, its own
branch from merged main and gate-2 approval of exact frozen-interface signatures
and a re-estimated size ceiling. The coordinator accepts the larger consolidated
estimates in principle, not as an unconditional implementation-size waiver.

| Card | Linear | Blocked by |
|---|---|---|
| M25a | SPA-530 | SPA-529, owner decision; M07c, M07e3, M22a, M23c |
| M25b | SPA-531 | M25a (SPA-530) |
| M25c | SPA-532 | M25b (SPA-531) |
| M25d | SPA-533 | M25c (SPA-532) |
| M25e | SPA-534 | M25d (SPA-533), M15f |

Common Read: AGENTS read-first sequence; design/18 (entire); the owning design
sections named below. All cards are **Review tier A**, **Size L**, with estimates
including tests below. All require `cargo xtask check` and workspace nextest;
browser cards additionally run `cargo xtask console check`. New public methods
are limited to the approved design; exact signatures and per-file sizes belong
to each gate-2 plan and need the coordinator's recorded interface decision.
Tests carry the listed contract IDs. M25a adopts AUTH-014…018 and OPS-019 under
R119; future-card obligations retain their test allocation below. The coordinator
accepts the consolidated
3,000–5,500-line card sizing in principle; gate 2 must re-estimate and record the
actual accepted ceiling before code. No card exceeds 5,500 planned lines.

#### M25a — Local authentication rules, shared vocabulary and persistence

- **ID:** M25a
- **Title:** Local authentication rules, shared vocabulary and persistence
- **Linear:** SPA-530 (feature SPA-526; planning/adoption SPA-529)
- **Review tier:** A
- **Size:** L; **estimate:** 5,200 changed lines, tests included.
- **Depends on:** SPA-529 planning/adoption merge and recorded owner amendment decision; M07c, M07e3, M22a, M23c foundations on main.
- **Delivery:** One complete independently mergeable card and one PR. The work
  packages below share this ownership and gate; they are not separate cards or
  stacked PRs. All listed contract tests are required.

##### Work package 1: Local authentication rules and shared vocabulary

- **Goal:** Adopt the reviewed contract/design decision and add compiling domain,
  proto/config vocabulary with no working local login. This is the only card
  amending existing contract/decision wording; it records the real owner reply.
- **Read:** designs 03 §2/§3, 05 §2, 06 API/permission definitions, 15 identity and
  challenge schemas, 17 §2–3; design/18 §6–7.
- **Owns:** CONTRACTS, SPEC, architecture, AGENTS glossary only, designs
  03/04/05/06/11/12/15/17/RESOLUTIONS; build-plan indexes; fort-core identity,
  stepup/approval/ledger local vocabulary; proto identity/challenge additions;
  fort-config auth.local; exhaustive parsing/match arms and test fixtures across
  authn/authz/api/store/testkit/warden/console only as required to compile while
  refusing unsupported local operations. The shared-vocabulary package itself adds no runtime local provider;
  the persistence package below supplies the migration and store.
- **Interfaces:** LocalUser/LocalUsername, local method/via/evidence/epoch,
  opaque verified caller/provider trait declarations, additive principal and
  challenge wire variants. Do not change OidcStepUp or policy selector grammar.
- **Contracts/tests:** AUTH-014 `auth_014_local_kind_distinct` and
  `auth_014_disabled_by_default`; AUTH-017 `auth_017_binding_digest_unchanged`;
  RBAC-010 `rbac_010_local_cannot_assert_groups`; API-002
  `api_002_local_wire_has_no_secret_fields`.
- **Acceptance:** Existing callers compile; unknown/disabled local provider is
  refused; OIDC/Slack regression tests stay green; reviewed exact amendments and
  test allocation align across docs. No runtime enablement claim.
##### Work package 2: Local-account persistence and credential epochs

- **Goal:** Provide real/fake storage and atomic credential/decision guards,
  unused by default. State remains coherent across concurrent setup, reset and
  decision transactions; old human votes cannot count after epoch revocation.
- **Read:** design/15 identity/challenges/approval_decisions/outbox repositories;
  design/18 §§2–4; design/03 quorum transaction rules.
- **Owns:** fort-store repos/types/sqlite/conformance local-account modules;
  next-number additive state migrations, .sqlx; fort-testkit repository fake;
  credential epoch guard integration in store decision/quorum transactions.
- **Interfaces:** LocalAccountRepo atomically provisions principal+binding+outbox,
  exchanges temporary password by epoch CAS, activates/changes/resets/revokes
  credentials with outbox, and checks epoch/state in the decision unit of work.
  No store transaction handle escapes; SQL remains in fort-store.
- **Contracts/tests:** AUTH-015 `auth_015_temporary_exchange_once`;
  AUTH-016 `auth_016_reset_epoch_cas`, `auth_016_old_vote_voided_at_quorum`;
  AUTH-017 `auth_017_decision_reset_serializes`; APR-006/LED-017
  `apr_006_local_decision_outbox_atomic`; ARC-011/013
  `arc_013_local_additive_upgrade`; RBAC-007 `rbac_007_local_admin_counts`.
- **Acceptance:** Same conformance suite passes SQLite and fake; race tests force
  both transaction orders; migration upgrades prior fixture without rebuilding
  principals or rewriting ledger; no session/cleartext credential stored.
#### M25b — Password lifecycle, browser sessions and trusted API callers

- **ID:** M25b
- **Title:** Password lifecycle, browser sessions and trusted API callers
- **Linear:** SPA-531 (feature SPA-526; planning/adoption SPA-529)
- **Review tier:** A
- **Size:** L; **estimate:** 5,500 changed lines, tests included.
- **Depends on:** M25a.
- **Delivery:** One complete independently mergeable card and one PR. The work
  packages below share this ownership and gate; they are not separate cards or
  stacked PRs. All listed contract tests are required.

##### Work package 1: Password verification, setup and credential lifecycle

- **Goal:** Implement bounded local authentication and setup services behind
  approved core traits, including revocation notifications and redacted secrets.
- **Read:** design/05 token hashing/rate limits, 11 keys, 12 trust zones;
  design/18 §§2–3.
- **Owns:** fort-authn local modules/tests; fort-config local limits; local-password
  pepper purpose registration in install key registry and related key tests;
  versioned offline blocklist asset with provenance/licence. No browser routes.
- **Interfaces:** local verifier/setup/change/reset orchestration and opaque
  validated caller production; never accept user-supplied Caller or mint a PAT.
- **Contracts/tests:** AUTH-015 `auth_015_hash_and_temporary_lifecycle`;
  AUTH-016 `auth_016_revoke_before_return`; AUTH-018
  `auth_018_uniform_failures`, `auth_018_bounded_hash_workers`,
  `auth_018_password_policy_and_blocklist`; SEC-002
  `sec_002_local_secrets_redacted`; SEC-010 `sec_010_local_pepper_separate`;
  AUTH-012 `auth_012_local_disabled_before_verify`.
- **Acceptance:** No normal authority before setup; stale epochs cannot verify;
  unknown user exercises dummy hash and shared budgets; no unbounded state;
  TestClock covers expiry without sleeps; external deps pass deny.
##### Work package 2: Local browser sessions and trusted API callers

- **Goal:** Provide opt-in local login/setup/password-change routes and normal
  console sessions, authorised as the local human through the existing API rules.
- **Read:** design/17 §2–3, design/06 AuthzLayer; design/18 §§2–3.
- **Owns:** fort-console auth_routes/login/session/guard/local modules and tests;
  fort-api authz console-entry bridge and tests; fort-authz local direct-human
  binding/permission/principal view handling; fortd console/auth startup wiring.
- **Interfaces:** ConsoleDeps local provider; unforgeable verified caller bridge;
  local session discriminant; listed local login/setup/change routes, all absent
  when disabled. No wire authentication header or authn bypass.
- **Contracts/tests:** AUTH-014 `auth_014_local_session_is_human`;
  AUTH-015 `auth_015_setup_session_cannot_call_api`; AUTH-016/CON-008
  `auth_016_all_sessions_end_on_change`; CON-002
  `con_002_local_cookie_rotated_and_private`; CON-003
  `con_003_local_origin_csrf_before_body`; CON-004
  `con_004_local_cookie_and_extensions_refused_on_tcp_uds`; CON-009
  `con_009_local_same_authz`; AUTH-012 `auth_012_local_disable_race`;
  RBAC-008 `rbac_008_local_binding_cannot_escalate`; SEC-002
  `sec_002_local_password_not_in_response_or_log`.
- **Acceptance:** Served routers demonstrate local user permissions with no
  OIDC configured, denied forged headers/extensions and rejected setup-only API
  calls. Existing OIDC guard/session tests pass unchanged in behaviour.
#### M25c — Bound local-password approval confirmation

- **ID:** M25c
- **Title:** Bound local-password approval confirmation
- **Linear:** SPA-532 (feature SPA-526; planning/adoption SPA-529)
- **Review tier:** A
- **Size:** L; **estimate:** 2,900 changed lines, tests included.
- **Depends on:** M25b.
- **Delivery:** One complete independently mergeable card and one PR. The work
  packages below share this ownership and gate; they are not separate cards or
  stacked PRs. All listed contract tests are required.

##### Work package 1: Bound local-password approval confirmation

- **Goal:** Complete approve/deny only through the dedicated fresh-password page,
  retaining all book/store eligibility and quorum checks and OIDC-only refusal.
- **Read:** design/03 precheck/decision/challenge/rebase/quorum; design/18 §§4–5.
- **Owns:** fort-authn local challenge provider; fort-api BeginDecision/GetChallenge
  integration; fort-console dedicated local confirmation routes/page; necessary
  fort-warden-approvals proof/method/quorum checks; fortd provider wiring; tests
  and smallest design/04 local evidence catalogue details.
- **Interfaces:** approved LocalPassword proof and local challenge response;
  browser callback provider invokes the book, never exports reusable proof.
  Store decision epoch guard from M25a stays authoritative.
- **Contracts/tests:** AUTH-017/APR-001/CON-001
  `apr_001_local_cookie_bearer_and_rpc_cannot_decide`;
  AUTH-010/APR-011 `auth_010_local_binding_swap_matrix`;
  AUTH-014/APR-020 `apr_020_local_refused_when_oidc_required`;
  APR-019 `apr_019_local_expiry_cap_restart_cancel`;
  APR-002 `apr_002_local_permission_removed`;
  APR-003 `apr_003_local_self_approval_matrix`;
  APR-006 `apr_006_local_atomic_decision`;
  APR-021/022 `apr_022_local_quorum_epoch_and_identity`;
  APR-024 `apr_024_local_deny_needs_fresh_password`;
  CON-003 `con_003_local_confirmation_cross_origin_denied`;
  APR-017 `apr_017_local_confirmation_from_stored_call`;
  AUTH-017/CON-009 `auth_017_confirmation_get_no_details_without_authority`
  (served GET handler: no session, another principal, revoked epoch/session,
  removed project approvals:read each returns no tool/args/hash/decision).
- **Acceptance:** Real served handler reaches grant only with fresh correct
  password, matching session/principal/epoch and bound challenge; replay/reset,
  concurrent cancellation, stopped/superseded agent and policy tightening deny.
  OIDC/Slack integration suites and separate-human quorum remain green.
#### M25d — Protected first-account installation, screens and acceptance

- **ID:** M25d
- **Title:** Protected first-account installation, screens and acceptance
- **Linear:** SPA-533 (feature SPA-526; planning/adoption SPA-529)
- **Review tier:** A
- **Size:** L; **estimate:** 5,200 changed lines, tests included.
- **Depends on:** M25c, M08h5 (added by the docs PR for O1, SPA-365: a first apply widens, so the no-SSO acceptance below needs M08h5's pre-approval).
- **Delivery:** One complete independently mergeable card and one PR. The work
  packages below share this ownership and gate; they are not separate cards or
  stacked PRs. All listed contract tests are required.

##### Work package 1: Protected first-account provisioning and recovery

- **Goal:** `fort up` local mode delivers initial admin credentials privately;
  audited root create/reset recovers credentials without granting ordinary admins
  another person's password. No automatic second admin on existing installs.
- **Read:** design/11 bootstrap/key/delivery/admin socket; design/18 §2.
- **Owns:** fort-cli install/admin local modules and file writer; fort-api uid-0
  local provisioning handlers; fortd wiring; fort-config install rendering;
  install/key-registry tests. Existing PAT bootstrap unchanged for OIDC mode.
- **Interfaces:** approved root-only local create/reset protocol/CLI requests;
  explicit local install mode; local-password pepper provisioned before auth.
  Local-mode bootstrap replaces S21 rather than following its service-account
  creation; both modes retain the common existing-global-admin guard.
- **Contracts/tests:** OPS-019 `ops_019_local_bootstrap_once_and_concurrent`,
  `ops_019_existing_global_admin_no_rebootstrap`,
  `ops_019_group_peer_cannot_create_reset_human`;
  AUTH-015 `auth_015_private_delivery_failures_and_reissue`;
  AUTH-016 `auth_016_root_reset_revokes_old_authority`;
  AUTH-013 `auth_013_local_root_mutation_audited`;
  SEC-001/002 `sec_002_local_password_absent_from_outputs`;
  OPS-001 `ops_001_local_up_twice`; AUTH-009/OPS-013
  `auth_009_oidc_service_bootstrap_unchanged`;
  OPS-019 `ops_019_local_mode_skips_legacy_bootstrap_first`;
  AUTH-002/008 `auth_008_local_install_operational_sa_credentials_private`;
  APR-003 `apr_003_local_operational_sa_keeps_self_approval_rules`.
- **Acceptance:** Fake-system install captures all outputs without secrets;
  symlink/permission/fsync-failure/crash cases leave no undelivered usable admin;
  no SMTP/IdP download; non-root and remote transports cannot mint human secrets.
##### Work package 2: First-run screens and no-SSO acceptance

- **Goal:** Ship browser login/setup/change-password and approval navigation that
  explain forced setup and OIDC-only refusals, plus the complete no-SSO scenario.
- **Read:** design/17 frontend/screen rules; design/18 entire.
- **Owns:** console local-auth/shell/access/approval pages and tests; local
  onboarding operator guide/runbook in existing user-doc tree, including the sentence that a widening apply on a local-accounts install is a pre-approval confirmed in the browser (owned here, with M25e's cloud handoff text, while neither card has merged; M08h5 owns it if one has); console e2e and
  existing e2e fixture configuration, no new infrastructure service.
- **Interfaces:** uses merged local routes/additive API fields only; dedicated
  confirmation remains server-owned; SPA never gains completion RPC or proof.
- **Contracts/tests:** AUTH-015 `auth_015_e2e_first_login_forces_setup`;
  AUTH-016 `auth_016_e2e_change_and_reset_invalidate_sessions`;
  AUTH-017/APR-001 `apr_001_e2e_local_fresh_confirmation`;
  AUTH-014 `auth_014_e2e_oidc_only_rule_stays_blocked` (**moved to SPA-602**, coordinator decision on #373, 2026-11-17: an OIDC-only rule is a rule of an agent's `ask` approval, which this suite cannot create; M25a/M25c tests prove it below the e2e);
  CON-001 `con_001_spa_no_completion_operation`;
  CON-005 `con_005_local_assets_no_external_origin`;
  APR-003/021 `apr_021_e2e_distinct_local_people_not_applier` (**moved to SPA-602**, same decision: a two-person approval needs an agent's `ask`; `apr_021_distinct_approvers` and `apr_024_local_deny_needs_fresh_password_and_ends_a_quorum` prove it below the e2e);
  M08h5 `e2e_local_approver_preapproves_first_widening_policy` (no IdP: the bootstrap token begins a pre-approval naming a local user, the user confirms in the browser, the bootstrap token applies the first policy; moved here from M08h5 by the coordinator decision on #372, 2026-11-17);
  CON-010/APR-017 `con_010_local_confirmation_safe_render`.
- **Acceptance:** Fresh install with zero issuers/Slack/SMTP: retrieve private
  bootstrap file, force setup, view console, explicitly provision a scoped
  operational service account through audited root admin-socket operations and
  existing protected token credential storage, configure a provider and a tool
  secret through existing CLI stdin flows without any external SSO or unexpired
  temporary bootstrap PAT, apply through that separate service
  account (a widening apply, its first included, goes through `fort apply <dir> --pre-approve --approver <local-user>`: the service account begins the pre-approval, the named local admin confirms it in the browser with their password, then the service account applies; owner O1 question 5, M08h5), confirm exact ask and retry once (**the agent `ask` confirm-and-retry step is deferred to SPA-602**, coordinator decision on #373, 2026-11-17: it needs the enforcement suite's driver agent, tool server and images, which this suite does not stage; the console and API tests of M25c cover the confirmation below the e2e). Repeat with two local approvers (**the two-person approval of APR-021 and the OIDC-only refusal of AUTH-014, both rules of an agent's `ask` approval, are also in SPA-602's e2e**; here the two local administrators each pre-approve a widening apply);
  deny stale/session-only/cross-site proofs; existing OIDC login still works.
  Run once on supported Linux e2e runner and link evidence before completion.
#### M25e — AWS/GCP local launch and protected secret-store delivery

- **ID:** M25e
- **Title:** AWS/GCP local launch and protected secret-store delivery
- **Linear:** SPA-534 (feature SPA-526; planning/adoption SPA-529)
- **Goal:** Extend both existing customer Terraform modules with explicit local
  authentication mode, requiring no issuer/client/admin-group/subject inputs.
  Deliver the initial local administrator credential into a dedicated cloud
  secret store and let operators sign in and approve daily work without VM access.
- **Read:** design/18 §§1–4/§6–7; design/11 installation/TLS; M15f customer
  templates; design/17 remote-console TLS; AUTH-015, OPS-019, SEC-001/002.
- **Owns:** `deploy/terraform/customer/{aws,gcp,shared,tests}/**`, customer root
  README, AWS/GCP example inputs and operator retrieval/runbook documentation;
  root installer adapter tests and, only as necessary, approved CLI staged-delivery
  finalisation in fort-cli install/admin modules. No demo/legacy deployment edits.
- **Interfaces:** Terraform auth mode plus non-secret output-secret reference and
  explicit operator retrieval principal; AWS exact-ARN PutSecretValue IAM or GCP
  exact-secret versions.add IAM for the VM, separately scoped existing TLS-input
  access; protected root-file CLI handoff/finalisation. Terraform creates empty
  secret metadata only; no value data source, random_password or secret-version
  Terraform resource. Existing OIDC variables/behaviour remain valid in OIDC mode.
- **Contracts/tests:** AUTH-015 `auth_015_cloud_secret_publication_private`;
  OPS-019 `ops_019_cloud_retry_same_epoch_no_second_admin`,
  `ops_019_existing_install_never_rebootstrap`;
  SEC-001 `sec_001_cloud_handoff_owner_mode`;
  SEC-002 `sec_002_no_cloud_password_in_state_metadata_logs_outputs`;
  ARC-006 `arc_006_cloud_adapter_no_phone_home`;
  ARC-007 `arc_007_local_launch_preserves_ingress`;
  CON-006 `con_006_local_remote_console_requires_tls`;
  RBAC-010 `rbac_010_oidc_template_binding_unchanged`.
- **Acceptance:** Terraform fmt/init/validate and mocked AWS/GCP plans cover local
  mode without OIDC inputs, unchanged OIDC mode, exact write-only output-secret
  permissions and separate human read permission. Rendered-bootstrap fake-cloud
  tests capture bodies securely and prove no value in metadata/state/logs/outputs,
  denied/wrong-resource publication leaves the epoch pending, failure/restart
  retries reuse one credential, AWS token deduplicates and GCP uncertain retries
  only duplicate the same single-use credential version. No output-secret read
  permission or API call is granted to the VM. TLS/public-origin and internal
  firewall protections are unchanged. On explicit root reset a new epoch is used;
  install retry never performs reset. Document operator retrieval through existing
  cloud IAM tools and the browser forced-change flow. Run the repository deployment
  guide's explicit root/admin-socket service-account setup for CLI provider and
  tool-secret provisioning; explain secure token delivery/rotation without cloud
  publication of a second long-lived credential. Run the deployment
  test script plus required Rust checks. Live apply/browser cloud acceptance needs
  authorised fixtures; report it unrun when unavailable and do not claim delivery
  verified from mocked plans alone.
- **Depends on:** M25d, M15f.
- **Size:** L; **estimate:** 2,500 changed lines, tests included.
- **Review tier:** A.
- **Can run in parallel with:** none required; final integration follows M25d.

The dispatch order is M25a→M25b→M25c→M25d→M25e. There is no required
parallel work within this track. All required providers must be wired before local
enablement succeeds; the default remains disabled. Direct-file readiness is M25d;
AWS/GCP no-SSO onboarding is complete only after M25e acceptance, with live
validation status reported explicitly. Planned aggregate: 21,300 changed lines
across five PRs, each at most 5,500. Rescope before code if gate-2 estimates exceed
the accepted ceiling; never silently stack PRs.

---

## 6c. Post-v0 — M26 OpenShell upgrade

Owner, 2026-11-23: Fort moves from OpenShell v0.1.5 to v0.1.9 **right after v0**, as the first card after it and before any customer pilot. Nothing in v0 waits for it. Its lane may run the plan gates before v0.0.0 is tagged; it writes no code, merges nothing and is marked ready only after the tag. Every e2e run is on throwaway GCP VMs (`deploy/terraform/gcp-vm`), never GitHub-hosted runners.

#### M26a — Upgrade OpenShell from v0.1.5 to v0.1.9

- **ID:** M26a
- **Title:** Upgrade OpenShell from v0.1.5 to v0.1.9
- **Linear:** SPA-665 (the coordinator's 2026-11-23 impact review is in its notes)
- **Goal:**
  - The pin is v0.1.9 everywhere: `third_party/openshell` (protos, `NOTICE`, `SHA256SUMS`, at commit `ce58cf8e9b95`), the release manifest (gateway hashes, image digests), `expected_gateway_version`, AGENTS.md's pin line (covered by the owner's 2026-11-23 decision), and every "v0.1.5" in code, messages and docs that describes the pinned version.
  - Fort binds `validate` on every RPC v0.1.9 makes interceptable (ICP-007): the 25 of v0.1.5 plus `StopSandbox`, `StartSandbox`, `SuspendSandbox`, `ResumeSandbox` and `openshell.v1.SandboxUpdates/UpdateSandbox`. Suspend, Resume and UpdateSandbox are always denied (ICP-002). Fort's own Start needs a write intent. Whether `StopSandbox` is bound at all is the plan's owner question: leaving it unbound keeps the stop switch working while the interceptor or the gateway's extension credential is down (M0 L-A12, design/06 §4), with a written ICP-007 exception. Warden decides from a neutral sandbox-lifecycle variant of `ControlPlaneOp`, not the adapter.
  - OCSF ingest follows OCSF 1.8.0 and the moved sandbox attribution (`device.container.*`), so records keep routing to their agent's stream (LED-012).
  - An install made by v0.0.0 upgrades in place with this build's `fort up`: the reconciler recreates every agent sandbox under a new generation on v0.1.9's supervisor, as design/11 §3.15.2 decides (mixed versions stay unsupported); databases, ledger and agent records are kept, and in-sandbox files are not.
  - Provider credentials keep resolving under v0.1.8's strict placement: an Anthropic provider can place its key as `Authorization: Bearer` for clients that send it there (M0 L-I12), as the plan's owner decision settles, without changing the profile of any provider registered before.
  - Every M0 `[live]`/L-* finding the upgrade touches is re-confirmed on GCP (x86 and arm) and recorded in openshell-extension-points and the M0 report, including whether v0.1.9 fixes the sticky `driver_operation_pending` claim (SPA-692/SPA-693), the 60 s refresh sweep (SPA-625), the OCSF export timeout (L-H2) and the relay dial before the middleware (SPA-661/SPA-683).
- **Read:** docs/plans/M26a/research.md; openshell-extension-points (all); docs/spike/M0-report.md; design/07 §2–§4 (interceptor, write intents); design/06 §2.8, §3.5 (adapter, reconciler rows), §7.1 (fake server); design/04 §3.6, §9 (OCSF routing, OTLP timeout); design/11 §2.2, §3.15 (release manifest, pinned pairs); CONTRACTS ICP-*, LED-011–013, MCP-008/009, RTM-007/012, STP-006.
- **Owns:**
  - `third_party/openshell/**`;
  - `crates/fort-openshell` (build, generated-type uses, `client/observe.rs`, `client/sandbox.rs`, `interceptor/routes.rs`, `render/bindings.rs`, middleware registration render, `otlp/map.rs`, `profiles/templates.rs` and `render.rs` and their snapshots, `fake_server/`, tests and fixtures);
  - `crates/fort-warden-gate/src/control_plane/`; `crates/fort-core/src/write_intent.rs` (new kinds only) and `crates/fort-core/src/control_plane.rs` (the lifecycle variant only);
  - `crates/fort-reconciler` (the rule that no sandbox keeps running on the old OpenShell, for every agent status, and its tests);
  - `crates/fort-core/src/provider.rs` (the Anthropic `auth` field only), `crates/fort-api/src/convert/provider.rs`, `crates/fort-cli/src/cmd/provider/params.rs`;
  - `crates/fort-config` (`manifest.rs` including the `[profiles]` hashes, `openshell.rs`, `providers.rs` wording, snapshots);
  - version wording in `bins/fortd`, `crates/fort-api`, `crates/fort-cli`, `crates/fort-ledger` tests, `tests/e2e/**` and `xtask/src/e2e` where v0.1.9 behaves differently, and the v0.0.0 → this-build upgrade check there;
  - `spike/fixtures/**` re-captures and `spike/evidence/v019/`;
  - AGENTS.md (pin line), CONTRACTS (ICP-002, the v0.1.5 wording of MCP-008, MCP-009, RTM-012), RESOLUTIONS (one entry), openshell-extension-points, the M0 report, design/07 §2 (`ControlPlaneOp`), §3.4 and §3.7 (bindings, non-interceptable RPCs), design/06 §3.5 (the recreate row) and §4 and design/11 §3.13.7 (the extension-credential outage) and §3.15.2 (the upgrade), design/08 (the Anthropic template), and the design docs and guides that name the pinned version.
- **Interfaces it implements / must not change:** `WriteKind` gains `StartSandbox` (and `StopSandbox` if the owner chooses intents for stops), and `ControlPlaneOp` gains a neutral sandbox-lifecycle variant: additive exceptions to the M01d freeze, decided by the coordinator on #442, with every match exhaustive. The interceptor's binding lists grow, `INTERCEPTABLE` becomes 29 OpenShell methods plus one `SandboxUpdates` method. No Fort proto, CLI command, config key or ledger kind changes; only the default of `openshell.expected_gateway_version`.
- **Contracts:**
  - **ICP-007:** `icp_007_binds_every_v019_interceptable_rpc` (Fort's validate list equals upstream v0.1.9 `routes.rs`, both services, by conformance diff).
  - **ICP-002:** `icp_002_suspend_resume_update_always_denied`.
  - **ICP-001/ICP-004:** `icp_004_start_sandbox_needs_intent`, `icp_001_foreign_start_denied`, and the Stop rule the owner picks: unbound (`icp_007_stop_sandbox_unbound` plus the failure test `stop_works_with_expired_extension_credential`), `icp_001_operator_stop_needs_no_intent`, or `icp_004_stop_sandbox_needs_intent`.
  - **ICP-006:** `icp_006_new_rpc_malformed_denied`.
  - **STP-006:** `stp_006_stop_reaches_gateway_through_interceptor` (fake server with the interceptor bound on Stop).
  - **LED-012:** `led_012_routes_by_device_container_uid` and `led_012_names_by_device_container_name` (re-captured v0.1.9 fixtures).
  - **RTM-007:** `rtm_007_expected_gateway_version_019`.
  - **RTM-008** (design/11 §3.15.2 [decision]): `rtm_008_openshell_change_recreates_every_sandbox` (fake runtime: a new gateway version recreates each agent's sandbox delete-then-create under generation + 1, and never runs two at once).
  - **PRV (design/08 §6.2):** `prv_anthropic_existing_profile_unchanged`, `prv_catalog_builds_with_registered_anthropic`, `prv_anthropic_bearer_credential_map`, `prv_manifest_hashes_match`; enforcement e2e rows for both placements.
  - **No mixed versions (design/11 §3.15.2):** `runtime_upgrade_failed_last_known_good_never_started`, `stp_008_released_agent_on_old_runtime_comes_back_new_generation`, `runtime_upgrade_stop_switch_rows_unchanged`.
  - **ARC-001:** unchanged; `cargo xtask check-deps`.
- **Acceptance:** `cargo xtask check`; `cargo nextest run`; the vendored-proto hash test; on fresh GCP VMs, one suite per VM, x86 (n2-standard-4) and arm (t2a-standard-8): `fort up` installs gateway 0.1.9 and the control, enforcement, security and ops suites pass; every re-confirmed finding recorded. **Upgrade check, both arches, after the v0.0.0 release** (it needs the published artefacts): a v0.0.0 install (OpenShell v0.1.5) with running agents, upgraded in place by this build's `fort up` keeping its databases, ledger and agent records, brings every agent back under a new generation; every running sandbox's supervisor image digest is v0.1.9's; the gateway's `openshell.db` migrated; stop and start work; provider credentials resolve; governed calls are decided; and each ledger chain continues and verifies across the upgrade. If `fort up` cannot carry an install across, the lane asks before changing the v0 reinstall guidance.
- **Depends on:** the v0.0.0 tag (no card).
- **Size:** L (estimate about 3,000 changed lines without fixtures and plans; over 3,000 goes to the coordinator, AGENTS.md step 8).
- **Review tier:** A
- **Can run in parallel with:** SPA-693 (the wedged-sandbox replacement) touches the reconciler, not these files; rebase in merge order if both edit extension-points or design/11.
- **Notes / [live] dependencies:** research (source read at both tags) found that v0.1.9, and v0.1.10, fix none of the four defects above; step 3 confirms it live. Whether the gateway accepts a `SandboxUpdates` binding when the Docker driver offers no updates is a live question. Moving the middleware off the deprecated `EvaluateHttpRequest` (removed in OpenShell 0.2.0) and OpenShell v0.1.10 are separate follow-ups.

---

## 7. Lane brief template

Start a build lane with this text as its prompt, replacing `<lane>` and the card list. The coordinating session uses it for every lane.

For M08e2b, M08e2 and M08e2c, dispatch in that order after merged prerequisites. Each reused-code delivery gets fresh plans and all three exact-head gates; #191 stays parked until the docs split is accepted. M08e2b gate 2 must obtain recorded approval of the exact shared-control API/lifecycle before code. The dated writer/reviewer policy is read from current AGENTS.md and the owner’s active instruction, not copied from the parked lane.

```text
You are build lane <lane> for the Fort repo (getfort/fort). Build these build-plan cards
one at a time, in this order: <IDs>. Each card gets one branch and one PR.

For each card:
- git fetch origin; git switch -c <branch> origin/main (slug rule: build-plan §1.1). Read
  AGENTS.md and the card on origin/main and follow them. If the Rust toolchain is missing,
  install the version pinned in rust-toolchain.toml with rustup.
- Move the card's Linear issue to In Progress when you start coding, and comment the PR link.
- Pass the three Codex gates of AGENTS.md "How cards run" with the PR as a DRAFT throughout:
  1. commit docs/plans/<ID>/plan.md, open the draft PR (title <ID> (SPA-xxx): <card title>),
     push, then run "fort-codex-local-review <pr> plan <session>" on its own;
  2. the same with docs/plans/<ID>/impl-plan.md and gate "impl". Write no code before gate 2
     is clean;
  3. write tests first (// contract: <ID>), run cargo xtask check and
     cargo nextest run --workspace, push, then "fort-codex-local-review <pr> code <session>".
  The command runs Codex with the owner's pinned model and posts the review as
  fort-reviewer[bot]; run it in the background. Fix or answer every P0-P2 finding in a PR
  comment, push, and review again. Up to 12 rounds per gate without asking; after 12, ask the coordinating session (AGENTS.md "How cards run"). If the command
  fails, say so on the PR and tell the coordinating session.
- Mark the PR ready (gh pr ready) only when Codex is clean on the latest commit, both local
  checks are green and the owner brief (AGENTS.md step 7) is posted. Set the issue In Review.
  If anything is found after that, gh pr ready --undo, fix it on the draft, mark it ready again.
- Ask (AGENTS.md "Escalations"): product decisions and weaker protections go to the owner, in
  one "[session <lane>] OWNER DECISION NEEDED:" comment per review round with one reply line,
  copied to the Linear issue. Everything else goes to the coordinating session, in a
  "[session <lane>] COORDINATOR DECISION NEEDED:" comment. Go on with other work until it is answered.
- Every comment you write starts with [session <lane>]. Never write "Decision:" or
  "Approved at". Never merge, approve or close a PR: the codex-gate merges.
- Never edit AGENTS.md or CLAUDE.md. Edit .github/**, xtask/**, migrations or other Tier A
  paths only where your card's Owns lists them; that PR is then Tier A. Any other Tier A
  edit needs an escalation.
- Rules you must not break (AGENTS.md "Non-negotiables", engineering-standards.md): OpenShell
  types only in fort-openshell; SQL only in fort-store; fail closed; no unwrap/expect/panic/
  unsafe outside tests; no secrets or tool arguments in logs; files at most 500 counted lines.

Done: every card has a ready PR with Codex clean, or an escalation. End with a list of each
card, its PR link and its status.
```

---

## 8. Integration milestones

### 8.1 E2E environment

Cloud sessions cannot run Docker-in-VM end to end. E2E cards are written in cloud sessions and executed by CI on **self-hosted GitHub runners**: fresh Ubuntu 24.04 VMs (x86_64 and arm64), Docker 28, nothing else installed, created per run from a golden image and destroyed after. Each run installs Fort with `fort up` from the PR's build, then runs `cargo xtask e2e --suite <name>`. Egress from the VM is restricted to an allowlist (ARC-006): the IdP (the testkit fake IdP container on the VM in CI), Slack (unused in CI), image registries (ghcr.io, nvcr.io), and the fake model server — any other connection fails the job. A card's e2e acceptance is satisfied by a linked green CI run.

### M18 — E2E harness and threat-model suite

#### M18a — `cargo xtask e2e` harness and runners

- **ID:** M18a
- **Title:** E2E harness, runners and egress allowlist
- **Goal:** `cargo xtask e2e [--suite <name>] [--keep]` that builds release binaries, provisions a runner VM (or uses the current one in CI), runs `fort up` with test OIDC (testkit fake IdP container) and test providers, applies suite fixtures, runs the suite's tests (Rust integration tests under `tests/e2e/`, driving the CLI, Docker and `ss`), collects journald, ledger exports and `docker inspect` output as artefacts, and enforces the egress allowlist; the `e2e.yml` workflow (x86_64 + arm64; required on main, nightly and on demand for PRs labelled `e2e`).
- **Read:** §8.1 above; design/11 §7; design/06 §7.3; design/04 §7.4; RESOLUTIONS R21; CONTRACTS ARC-006, ARC-007.
- **Owns:** `xtask/src/e2e/**`, `tests/e2e/{harness,common}/**`, `.github/workflows/e2e.yml`, `ci/runner-image/**` (Packer or cloud-init for the golden image).
- **Interfaces it implements / must not change:** `cargo xtask e2e` CLI from M01b.
- **Contracts:** ARC-006 (`arc_006_egress_allowlist` — the firewall logs no connection outside the allowlist during the whole run; `arc_006_no_telemetry_hosts`), ARC-007 (`arc_007_listeners_snapshot` — `ss -ltnp` equals architecture §A table).
- **Acceptance:** `cargo xtask e2e --suite smoke` green on both architectures in CI: install, `fort doctor` exit 0, listeners snapshot, egress check.
- **Depends on:** M15b2, M08i2
- **Size:** L
- **Can run in parallel with:** M04e, M16a, M16b
- **Notes / [live] dependencies:** L-A1 (pinned digests), L-I9 (gateway STS egress destinations in the allowlist; accepted as blocked by the owner 2026-10-28 — verify before shipping the Bedrock or Vertex provider).

#### M18b — E2E: enforcement path (gate, interceptor, relay, providers)

- **ID:** M18b
- **Title:** E2E suite: enforcement path
- **Goal:** Real-OpenShell end-to-end tests of every enforcement contract whose proof needs the gateway: gate allow/deny/ask through a real supervisor, attestation and relay, interceptor bindings and refusals, provider reachability and key custody, tool-container isolation.
- **Read:** design/02 §13.3 (E2E paragraph); design/07 §7.3; design/08 §7.3; design/10 §7 E2E items 1–7; design/11 §7 (`ops_016_firewall`); CONTRACTS ENF-020, ICP-001, ICP-002, ICP-003, ICP-004, ICP-006, ICP-007, RTM-012, PRV-002, PRV-007, PRV-008, TLH-001, TLH-002, TLH-003, TLH-004, TLH-006, TLH-011, TLH-013, OPS-016.
- **Owns:** `tests/e2e/harness/tests/enforcement/**` (the suite's Rust root and modules: ARC-008 keeps a test root at Cargo's default inside the harness package, so a `[[test]]` sets no `path`), `tests/e2e/enforcement/**` (its data, which `cargo xtask e2e` reads by suite name: `images/`, `tools.txt`, `fixed-answers.txt`), `tests/e2e/fixtures/enforcement/**`.
- **Interfaces it implements / must not change:** none.
- **Contracts:** ENF-024 (`e2e_enf_024_claude_code_stopped_agent`: Claude Code during the start-up race gets JSON-RPC errors; against a stopped agent its handshake is denied through the deny stamp and nothing is allowed; it writes no `mcp-needs-auth-cache.json`, a missed stop cycle's being the v0 gap the owner accepted on #418 (SPA-646); and it uses the server after release; as narrowed by FU-SPA-627, `docs/plans/FU-SPA-627/plan.md`), PRV-001 (`e2e_prv_001_telemetry_paths_denied`: with the compiled opt-out variables OCSF shows only the three allowed api.anthropic.com paths; with them unset in the agent's command, Claude Code's telemetry paths are denied by L7 and the run still succeeds), ENF-020 (gateway starts with our Describe — `e2e_gateway_starts`), ICP-007 (`e2e_icp_gateway_starts_with_exact_bindings`), ICP-001 (`e2e_icp_foreign_operator_denied`), ICP-004 (`e2e_icp_copied_operator_cert_denied`), ICP-002 (`e2e_icp_advisor_inert`), ICP-006 (`e2e_icp_fortd_down_writes_fail_closed`), ICP-003 (`e2e_icp_post_commit_ledger`), RTM-012 (`e2e_icp_no_supervisor_sync`), PRV-002 (`prv_002_declared_provider_reaches`, `prv_002_undeclared_host_denied`, `prv_002_unlisted_binary_denied`, `prv_credential_endpoint_mismatch`), PRV-007 (`prv_007_catalog_equals_rendered`), PRV-008 (`prv_008_sandbox_env_scan`), TLH-002/TLH-011 (`tlh_e2e_container_inspect`), TLH-003 (`tlh_e2e_env_scan`), TLH-004 (`tlh_e2e_digest_pinned`), TLH-001/TLH-006 (`tlh_e2e_relay_without_and_replayed_attestation`), TLH-013 (`tlh_e2e_relay_listener`), OPS-016 (`ops_016_firewall`).
- **Also checks:** `e2e_prv_sentinel_lint`: the real gateway's `LintProviderProfiles` accepts Fort's credential-less sentinel profile (design/08 §9 #11; owner decision on #168).
- **Acceptance:** `cargo xtask e2e --suite enforcement` green on x86_64 and arm64.
- **Depends on:** M18a, M04c, M09b, M10c3, M12d
- **Size:** L
- **Can run in parallel with:** M18c
- **Notes / [live] dependencies:** every L-C, L-D, L-F, L-I, L-J result.

#### M18c — E2E: control plane, evidence and operations

- **ID:** M18c
- **Title:** E2E suite: control plane, ledger and operations
- **Goal:** Real-OpenShell end-to-end tests of the reconciler, daemon lifecycle, ledger and install contracts. The upgrade, rollback and uninstall cases move past v0 with M15e2 (§6.1).
- **Read:** design/06 §7.3; design/04 §7.4; design/11 §7; design/03 §7.6 (E2E paragraph); CONTRACTS RTM-001, RTM-003, RTM-006, RTM-010, RTM-014, STP-002, LED-003, LED-004, LED-014, LED-019, OPS-001…OPS-018 (e2e halves), AUTH-009, SEC-007.
- **Owns:** `tests/e2e/harness/tests/{control,ops}/**` (the suites' Rust roots and modules: ARC-008 keeps a test root at Cargo's default inside the harness package, so a `[[test]]` sets no `path`), `tests/e2e/{control,ops}/**` (their data, which `cargo xtask e2e` reads by suite name: `images/`, `tools.txt`, `fixed-answers.txt`, and the driver scripts and fixtures), `tests/e2e/fixtures/{releases,ledger}/**` (release N−1 fixture).
- **Interfaces it implements / must not change:** none.
- **Contracts:** RTM-001 (`e2e_apply_sre_example`), RTM-006 (`e2e_restart_daemon_mid_create`), RTM-003/RTM-014 (`e2e_wipe_state_and_adopt`), RTM-010 (`e2e_out_of_band_policy_corrected`), STP-002 (`e2e_stop_switch_survives_restart`), LED-003/LED-014 (`led_003_e2e_export_verify`), LED-004 (`led_e2e_otlp_from_supervisor`), LED-019 (`ops_017_disk_low` fills the disk: gate denies `arc_fail_ledger_disk`, doctor warns — OPS-017), SEC-007 (`led_e2e_rollback`; `led_e2e_accept_heads`: after a flagged rollback, `fort ledger accept-heads` over the admin socket, then doctor D15 passes, FU SPA-474), OPS-001 (`ops_001_up_twice`), OPS-002 (`ops_002_telemetry_off`), OPS-003 (`ops_003_ready_order`), OPS-004/OPS-009 (`ops_004_migrate_from_n_minus_1`, `ops_009_backup_retention`), OPS-018 (`ops_004_newer_schema_refuses`), OPS-005 (`ops_005_prereq_block`), OPS-006 (`ops_006_hash_mismatch`), OPS-007 (`ops_007_drift`), OPS-008 (`ops_008_one_operator_cert`), OPS-011 (`ops_011_doctor`), OPS-012 (`ops_012_watchdog`), OPS-013/AUTH-009 (`ops_013_bootstrap_once`), OPS-015 (`ops_015_backup_restore`). OPS-010 (`ops_010_failed_upgrade_rolls_back`) and OPS-014 (`ops_014_uninstall_keeps`) are proven by M15e2 and its e2e cases, which are post-v0.
- **Acceptance:** `cargo xtask e2e --suite control` and `--suite ops` green on x86_64 and arm64.
- **Depends on:** M18a, M15d, M15e1, M06e, M08e1b (crash recovery, for `e2e_restart_daemon_mid_create`), M08i3 (the watchdog and start-timeout extensions, for `ops_012_watchdog`), M08s4b, M08e2, M08e2c (complete runtime/adoption/probe behavior)
- **Size:** L
- **Can run in parallel with:** M18b, M18d
- **Notes / [live] dependencies:** L-A*, L-G*, L-H* results; the release N−1 fixture is synthesised from the first tagged build until a real previous release exists. Before M20a, `e2e_global_policy_absence_vs_active` verifies the global-policy absence/active/error answers on real v0.1.5. Its live runs (22 and 25, SPA-647) showed `NOT_FOUND` before any global policy was set, a revision that is `LOADED` at once with `active_version` 0 while one is set, and, after a delete, the same revision as `SUPERSEDED` with `active_version` 0 (never `NOT_FOUND` again), so `global_policy_active` is false for `NOT_FOUND` and for `SUPERSEDED` with `active_version` 0, true for any other OK answer with a revision (design/06 §3.9).

#### M18d — Threat-model suite (design/12)

- **ID:** M18d
- **Title:** Threat-model attack suite
- **Goal:** The cross-cutting security tests of design/12 §7 as an e2e suite plus corpus-based checks: bypass probes from inside the sandbox (via `doctor --probe` and direct attempts), file-mode audit of every key and secret, ledger-rollback detection, forced gateway values under hand edits, image digests everywhere, the log-scrubbing corpus that injects known secrets through every input path and greps journald, and the fuzz target inventory; one test per threat in design/12 §3.1 that has a mitigation contract, named `threat_<nn>_<slug>`.
- **Read:** design/12 (all); design/16 §3.2, §7 (probe attempts and e2e tests); design/10 §7 E2E item 5; RESOLUTIONS R42, R61, O5, O9, O10; CONTRACTS SEC-001…SEC-010, TRU-003, POL-014, POL-019.
- **Owns:** `tests/e2e/security/**`, `tests/e2e/fixtures/security/**`, `.github/workflows/fuzz.yml` (adds the relay, OTLP and Slack targets to the scheduled list).
- **Interfaces it implements / must not change:** none.
- **Contracts:** SEC-001 and SEC-005 (`sec_005_file_audit`), SEC-002 (`sec_002_log_scrub_corpus`), SEC-003 → POL-019 (`sec_003_compiled_policies_on_disk_have_no_fail_open`), SEC-004 → TRU-003 (`sec_004_bypass_probe`, `tru_003_probe_all_blocked`, `tru_003_probe_detects_escape`), SEC-006 → POL-014 (`sec_006_runtime_no_mcp_outside_relay`), SEC-007 (`sec_007_restore_older_ledger_flagged`), SEC-008 (`sec_008_hand_edit_detected`), SEC-009 (`sec_009_digests_everywhere`), SEC-010 (`sec_010_no_key_file_shared` on the installed VM), TRU-003, TRU-004 (`tru_004_probe_entry_verifies_offline`), MCP-005 (fuzz inventory complete).
- **Acceptance:** `cargo xtask e2e --suite security` green on x86_64 and arm64, with the one accepted threat-37 step: `xtask e2e` passes the suite only when every planned step in `steps.jsonl` passed, except `threat_37_agent_policy_proposals_denied` with its exact recorded reason (coordinator decision, [#211](https://github.com/spawningpool/fort/pull/211#issuecomment-7045435318)); the scheduled fuzz workflow lists every fuzz target in the repo (`fuzz_inventory` test).
- **Depends on:** M18a, M16b, M18b (the shared driver agent in `tests/e2e/common/driver/`; coordinator, #211)
- **Size:** L
- **Can run in parallel with:** M18c
- **Notes / [live] dependencies:** O5 (tool-container egress unrestricted — the suite asserts metadata and host listeners are blocked, not general egress); O9 (TCP egress counted with allowlisted hosts).

### M19 — SRE flagship e2e and weekly conformance

#### M19a — SRE demo in CI on every merge

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **ID:** M19a
- **Title:** SRE flagship e2e on every merge
- **Goal:** CI job that runs `examples/sre/demo.sh --ci` on a fresh runner after `fort up` on every merge to main (and nightly), publishing the ledger export, the offline verification output, the probe report and per-step timings as artefacts; red blocks the next release.
- **Read:** design/14 §3.4, §3.5, §7; CONTRACTS SRE-001, SRE-005, SRE-008, LED-003, TLH-003, TRU-003.
- **Owns:** `.github/workflows/sre-demo.yml`, `tests/e2e/sre/**` (wrapper that calls `demo.sh --ci` and gathers artefacts).
- **Interfaces it implements / must not change:** none.
- **Contracts:** SRE-001 (`sre_001_demo_ci` steps 3–16), SRE-005 (job runs on every merge), SRE-008 (`sre_008_bypass_probe` = step 16), LED-003 (step 15 offline verify on a clean container with no network), TLH-003 (step 16 secret absence).
- **Acceptance:** the `sre-demo` workflow is green on x86_64 and arm64 for main; artefacts downloadable; total runtime < 20 min.
- **Depends on:** M17d, M18a
- **Size:** S
- **Can run in parallel with:** M18b, M18c, M18d, M19b
- **Notes / [live] dependencies:** none beyond those of M17.

#### M19b — Weekly conformance against OpenShell stable

> **Post-v0** (owner, 2026-11-07): this card moves past v0 and starts once v0 runs completely (§6.1). No v0 card depends on it.

- **ID:** M19b
- **Title:** Weekly conformance against OpenShell stable
- **Goal:** A weekly workflow that runs the `smoke`, `enforcement` and SRE suites against the latest OpenShell stable release (not the pinned one) and diffs upstream extension surfaces against our pins: `routes.rs` interceptable list, middleware and interceptor proto files, provider profile schema; any addition or change opens an issue and fails the job.
- **Read:** design/07 Issues 9 (routes diff), ICP-007; SPEC §4.3 ("weekly conformance"); openshell-extension-points §1 (stability).
- **Owns:** `.github/workflows/conformance.yml`, `xtask/src/e2e/conformance.rs`.
- **Interfaces it implements / must not change:** none.
- **Contracts:** ICP-007 (`icp_007_upstream_routes_unchanged` weekly diff), API-003 (re-runs `buf breaking` against the last release as a sanity check).
- **Acceptance:** one manual dispatch of the workflow against v0.1.5 passes (no diff); a synthetic diff fixture fails it with a readable report.
- **Depends on:** M18a
- **Size:** S
- **Can run in parallel with:** M18b, M18c, M18d
- **Notes / [live] dependencies:** none.

### M20 — Release pipeline and user documentation

#### M20a — Release: binaries, manifest, images, SBOM, signing

- **ID:** M20a
- **Title:** Release pipeline
- **Goal:** `cargo xtask release` and a tag-triggered workflow producing static `fort` and `fortd` binaries for x86_64 and arm64, the embedded and published release manifest (filled with the M0-qualified OpenShell hashes and digests), the install script, the probe image pushed to `ghcr.io/getfort/fort-probe` (design/16 §2.4), referenced by digest (the example images under `ghcr.io/spawningpool/fort-examples/*` are not published in v0: their publishing and digest pinning move past v0 with M17d and M17e, §6.1), an SBOM, minisign signatures; release gates: blocking ENF-009 benchmark and the e2e suites (M18b–M18d) green on the tagged commit, `buf breaking` against the previous release, no `testkit-endpoints` feature in release binaries.
- **Read:** architecture §H (release row); design/11 §2.2 (manifest, signing [decision]), §3.15; design/08 §7.3 (`testkit-endpoints` refusal); CONTRACTS ENF-009, API-003, OPS-006, OPS-010, SEC-009.
- **Owns:** `xtask/src/release/**`, `xtask/src/contracts.rs` (the `cargo xtask contracts` check of §9), `.github/workflows/release.yml`, `install.sh`, `RELEASING.md`.
- **Interfaces it implements / must not change:** the release-manifest format of design/11 §2.2. It also reads the supervisor fields the e2e suite writes into `<run>/images.json` (`cargo xtask e2e`, #407/SPA-612): `supervisor_derived` (boolean) and `supervisor_image` (the supervisor that ran), both always present, and, when `supervisor_derived` is true, `supervisor_base`, `ca_layer` and `supervisor_proof {derived, image, base_layers, derived_layers, extra_layer, extra_layer_files}`. `release e2e-result` refuses the evidence unless `supervisor_derived` is false and `supervisor_image` equals the shipped `release.toml`'s supervisor pin, or `supervisor_derived` is true, `supervisor_base` equals that pinned `@sha256:` supervisor, `supervisor_image` equals `supervisor_proof.image`, and `ca_layer` is true (the derived image's layers are the base's plus one holding only the CA bundle, checked by xtask; COORDINATOR DECISION, https://github.com/spawningpool/fort/pull/407#issuecomment-7009718492). A missing or unreadable record refuses (ENF-011).
- **Contracts:** ENF-009 (release blocks on `enf_009_bench` p99 < 20 ms), API-003 (`buf breaking` against the previous tag), OPS-006 (`release_manifest_hashes_match_artifacts`), SEC-009 (`release_images_by_digest`), `release_refuses_testkit_endpoints`, and `cargo xtask contracts` (every contract ID except A2A-*, CON-*, ARC-018 and the post-v0 OPS-010, OPS-014, SRE-005 and SRE-008 cited by at least one test (ARC-018's card M01m is post-v0, and gate 3 checks it by hand until then); CON-* are checked by the console track, whose e2e card M22j is post-v0).
- **Acceptance:** a dry-run release on a `v0.0.0-rc` tag produces every artefact, the SBOM, verifiable signatures, and `fort up --dry-run` from the produced binary resolves every manifest entry.
- **Depends on:** M18b, M18c, M18d, M04e, M20a2, M08h4
- **Size:** M
- **Can run in parallel with:** —
- **Notes / [live] dependencies:** the release-mode e2e staging seam (`FORT_E2E_BIN_DIR` in `xtask/src/e2e/stage.rs`) is M20a2, split out so this card stays under its 7,400-line ceiling; L-A1 values; [decision] minisign (design/11 §9); fills the manifest's optional `[fort.images] probe` and `[signing] minisign_pubkey` (M15a), and `cargo xtask release` refuses to build while either, or a `[profiles]` hash, is missing.

#### M20a2 — Release-mode e2e staging

- **ID:** M20a2
- **Title:** Release-mode e2e staging (`FORT_E2E_BIN_DIR`)
- **Goal:** `cargo xtask e2e` runs a suite on the shipped binaries instead of building them. With `FORT_E2E_BIN_DIR` set (a folder, relative to the checkout or absolute, that holds `fort`, `fortd` and `release.toml`), staging:
  - **refuses, in this order and before it builds or pulls anything:** (1) a checkout whose embedded manifest pins no probe image by digest (`[fort.images] probe` must hold an `@sha256:` reference); (2) a folder missing `fort`, `fortd` or `release.toml`; (3) a `release.toml` that is not byte-equal to the checkout's `EMBEDDED` manifest text; (4) a `fort` or `fortd` whose bytes do not contain that text;
  - copies `fort`, `fortd` (modes kept) and `release.toml` to `<run>/release`, which is the run's release folder; builds no `fort` or `fortd`; and never rewrites the manifest;
  - writes `<run>/images.json` as M18a does, with `manifest_rewritten: false` and one more field, `release_toml_sha256`: the lowercase hex SHA-256 of the shipped `release.toml`'s bytes, which M20a's `release e2e-result` compares with the one it ships;
  - pulls the manifest's pinned images, the probe among them, logged in to ghcr.io: `docker login ghcr.io -u <GITHUB_ACTOR, or fort-e2e> --password-stdin` with `FORT_E2E_REGISTRY_TOKEN` written to stdin, only when that variable is set and not empty, and `docker logout ghcr.io` afterwards whether or not the pull worked. The token is never in an argument, a log line or an error.

  Without `FORT_E2E_BIN_DIR` (or with it empty), staging is M18a's, unchanged.
- **Read:** `xtask/src/e2e/stage.rs` and `images.rs` (M18a, #173, on main); design/11 §2.2; CONTRACTS SEC-002. The staging behaviour it must implement is the Goal and Acceptance below.
- **Owns:** `xtask/src/e2e/stage.rs` and `xtask/src/e2e/stage_tests.rs`, for the release-mode seam only (M18a's default path does not change).
- **Interfaces it implements / must not change:** M18a's staging path as merged (`Mode::Source` is today's behaviour); the `images.json` fields M20a's release gate reads (`manifest_rewritten`, `release_toml_sha256`).
- **Contracts:** SEC-002 (`the_registry_token_is_never_an_argument`: the token reaches `docker login` on stdin, never in an argument, because xtask logs every command line it runs). Named tests: `stage_release_mode_is_chosen_by_the_binary_folder`, `stage_release_mode_uses_shipped_manifest`, `stage_release_mode_needs_the_probe_pinned`, `stage_release_mode_copies_the_shipped_files`, `stage_release_mode_records_the_shipped_manifest_hash`.
- **Acceptance:** with `FORT_E2E_BIN_DIR` unset or empty, M18a's staging tests pass unchanged. With it set: each of the four refusals in the Goal stops staging with an error naming the cause, before anything is built or pulled; a good folder yields `<run>/release/{fort,fortd,release.toml}`, `manifest_rewritten: false` and the matching `release_toml_sha256` in `images.json`; the `docker login` argument vector is exactly `login ghcr.io -u <user> --password-stdin`. `cargo xtask check` and `cargo nextest run` are green.
- **Depends on:** M18a
- **Size:** S (about 360 changed lines, mostly tests)
- **Can run in parallel with:** M18b, M18c, M18d
- **Notes / [live] dependencies:** split out of M20a by the coordinator's decision on #212 (2026-11-14): M20a's final ceiling is 7,400 changed lines and this seam would have taken it past it. It stands on M18a's code alone and uses no helper from M20a. M20a's `release.yml` e2e jobs depend on it. The probe image it pulls is the digest the owner's `probe-<v>` tag run pins (M20a's pins commit), so a real run also waits for M16b (#209).

#### M20b — User documentation for v0

- **ID:** M20b
- **Title:** User documentation for v0
- **Goal:** The SPEC §4.4 documentation set under `docs/guide/`: VM install, policy reference (generated tables from the schema types where possible), RBAC guide, approvals guide (incl. per-IdP step-up setup from L-K1), ledger verification, agent integration guide (reason codes, retry behaviour, image requirements), threat model summary with design/12 §3.5 "what Fort does not protect against", and the support matrix (providers, IdPs, MCP clients, OpenShell pin).
- **Read:** SPEC §4; design/01 §2.4, design/02 §8.3–§8.4, design/03 §3.5–§3.7, design/04 §3.10, design/05 §2.2, design/08 §3.8, design/11 §3.1–§3.2, §3.13, design/12 §3.5; `docs/spike/M0-report.md`. The "deploy a governed SRE agent" tutorial (the demo as a guide) and the upgrade guide (`fort upgrade`, rollback, uninstall) are post-v0 (§6.1): v0 documents a reinstall to move to a new version, and the backup commands (M15e1).
- **Owns:** `docs/guide/**`, `README.md` (quick start section).
- **Interfaces it implements / must not change:** none.
- **Contracts:** documents ARC-006 (no telemetry statement with the exact outbound list), TRU-001…TRU-004 (how to read an agent card and the probe report), LED-003 and LED-015 (verification walkthrough with the finding codes); `docs_commands_exist` test: every `fort …` command line in `docs/guide/` parses with the shipped clap tree.
- **Acceptance:** `cargo nextest run -p fort-cli -E 'test(docs_commands_exist)'`; a fresh reader follows the install guide on a new VM in one afternoon (owner check, SPEC §4).
- **Depends on:** M15e1, M16a, M16b
- **Size:** L (prose)
- **Can run in parallel with:** M18b, M18c, M18d, M20a
- **Notes / [live] dependencies:** L-K1 (per-IdP settings), L-A5 (AppArmor note), L-I* (provider support matrix).

---

## 9. "v0 done" checklist (SPEC §5)

v0 is done when every box is ticked on a tagged release candidate. Each line names the SPEC §5 item, the tasks that build it, and the evidence that proves it.

| SPEC §5 item | Built by | Proven by (green on the RC) |
|---|---|---|
| One-VM install (`fort up`), Ubuntu 24.04, Docker driver | M15a–M15e1, M08i1–M08i3, M01f | M18a `smoke`, M18c `ops` (OPS-001…018 except the post-v0 OPS-010 and OPS-014) on x86_64 and arm64 |
| Agents as any OCI image, declared as code, reconciled | M02a–M02d, M08a–M08f2, M08h | M18c `control` (RTM-001…015); `e2e_apply_sre_example` |
| A widening apply needs a human step-up; CI applies one only a human pre-approved (owner decision O1) | M08h3, M08h4, M02e (and M08h5, for installs with local accounts and no IdP) | API-013 and AUTH-019 tests; `e2e_widening_apply_needs_step_up` |
| Six LLM providers, keys outside the sandbox, per-agent provider allowlist | M10a–M10d, M08c | M18b `prv_002_*`, `prv_008_sandbox_env_scan`; one fake per kind in `FakeModelServer` |
| Fort-run tool servers behind the relay; MCP argument-level allow/ask/deny | M12a–M12d, M03a–M03d, M04a–M04d, M02f | M18b TLH and gate tests |
| Approvals with human step-up (OIDC browser or Slack), grants bound to the exact call | M05a–M05e, M07c, M14a–M14b | APR matrix tests; Slack path in M14 suite against the fake Socket Mode server and once by hand in the customer demo |
| Stop switch | M05d, M08h2, M08e1a, M08e2b, M08e2, M11b, M14a | STP tests; `e2e_stop_switch_survives_restart` |
| Evidence ledger with offline verification | M06a–M06g, M13c | LED tests; `led_003_e2e_export_verify` (offline verify, M18c); `led_e2e_rollback` |
| OIDC + local tokens, permissions, built-in and custom roles, global or per-project bindings | M07a–M07f | AUTH and RBAC matrices; `ops_013_bootstrap_once` |
| Operator MCP server, CLI, Slack notifier | M11a–M11b, M13a–M13c, M14a–M14b | OPM snapshots; `opm_001_approve_only_begins`; CLI command snapshot; Slack suite |
| Trust you can check: plain-English agent cards and the `doctor --probe` escape test | M16a, M16b | TRU-001…004; `tru_003_probe_all_blocked` in M18d |
| Two-person approvals (`ask.quorum`; owner 2026-11-04) | M23a–M23d (console: M22k) | APR-021…APR-025 tests; `apr_020_rebase_quorum_raised`, `enf_023_grant_ignored_when_quorum_raised` |

The SRE reference agent and demo, the payments example and the console's payments demo are not in this checklist. They follow once v0 runs completely (§6.1; owner, 2026-11-07: "The SRE AND the PAYMENTS DEMO TOOLS are after v0 is running completely"). The merged SRE code (M17a–M17c) stays in the repository and its unit and snapshot tests keep running.

Also required for v0 (cross-cutting):

- [ ] M0 spike report signed; no `[live]` marker left in architecture.md, CONTRACTS.md or design/01–12, 14, 15 (A2A's L-M items may remain in design/13).
- [ ] Every contract ID in CONTRACTS.md (except A2A-* and CON-*, which belong to the post-v0 and parallel console tracks; ARC-018, whose card M01m is post-v0; and OPS-010, OPS-014, SRE-005 and SRE-008, whose cards are post-v0) has at least one test whose name or comment cites it — checked by `cargo xtask contracts` (added in M20a: greps tests for every ID and fails on any missing).
- [ ] Coverage thresholds of engineering-standards §7 met for every crate.
- [ ] `cargo deny`, `buf lint`, `buf breaking`, the scheduled fuzz run and the ENF-009 benchmark green.
- [ ] Every OWNER decision O1–O12 recorded as decided in RESOLUTIONS and reflected in the code.
- [ ] If the local-accounts cards (M25a–M25e) ship in v0, M08h5 ships with them: an install with local accounts and no IdP can apply a widening policy, its first included, through a pre-approval a local approver confirms in the browser (O1 question 5, owner #346); `e2e_local_approver_preapproves_first_widening_policy` is green.
- [ ] Docs for SPEC §4.4 exist (M20b): VM install, policy reference, RBAC guide, approvals guide, ledger verification, threat model, support matrix.
- [ ] No telemetry: ARC-006 egress allowlist test green for the whole M18a smoke run.

---

## Appendix A — contract → task index

Generated from the cards' **Contracts** fields (`check_plan.py` keeps it honest). A2A-* belong to the post-v0 track (§6); CON-* to the parallel console track (§6a). Cards that §6.1 moves past v0 still list their contracts here. A contract whose only proving cards are post-v0 (ARC-018, OPS-010, OPS-014, SRE-005, SRE-008, and the end-to-end half of SRE-001) is not a v0 contract.

| Contract | Tasks |
|---|---|
| ARC-001 | M01b, M01d, M01i |
| ARC-002 | M01b, M01j |
| ARC-003 | M01b, M01j |
| ARC-004 | M01b, M01l |
| ARC-005 | M01a, M01b |
| ARC-006 | M18a, M20b, M25e |
| ARC-007 | M08g, M08i2, M18a, M25e |
| ARC-008 | M01a, M01b |
| ARC-009 | M01b, M01e, M01g |
| ARC-010 | M01b, M01e, M05c |
| ARC-011 | M01b, M01f, M25a, M08h3 |
| ARC-012 | M01b, M01f |
| ARC-013 | M01b, M01f, M25a |
| ARC-014 (see-entry: ARC-009) | M01b, M01e |
| ARC-015 | M01b |
| ARC-016 | M01b, M01f, M05c, M08j |
| POL-001 | M02a, M22f |
| POL-002 | M02b |
| POL-003 | M02b |
| POL-004 | M02c, M10b |
| POL-005 | M08c |
| POL-006 | M08c |
| POL-007 | M02c, M10b, M17c, M17e |
| POL-008 | M02d, M02f, M23a, M17e |
| POL-009 | M02d |
| POL-010 | M02d, M02f, M04c |
| POL-011 | M02b |
| POL-012 | M02b, M23a, M17e, M23c |
| POL-013 | M02c, M10b |
| POL-014 | M02c, M18d |
| POL-015 | M02c |
| POL-016 | M02d, M17e |
| POL-017 | M02e, M23a |
| POL-018 | M02f |
| POL-019 | M08c, M18d |
| POL-020 | M02b |
| POL-021 | M02a |
| POL-022 | M02d, M02f, M23a |
| POL-023 | M02c, M02d |
| MCP-001 | M03b |
| MCP-002 | M03c |
| MCP-003 | M03c |
| MCP-004 | M03c |
| MCP-005 | M03a, M03b, M04e, M18d |
| MCP-006 | M03a |
| MCP-007 | M03a |
| MCP-008 | M03b |
| MCP-009 | M03b |
| MCP-010 | M03c |
| ENF-001 | M04a, M04d |
| ENF-002 | M01k, M04d |
| ENF-003 | M04b, M05d |
| ENF-004 | M01c, M04b |
| ENF-005 | M03d, M04c, M12c |
| ENF-006 | M04a |
| ENF-007 | M04c, M05a |
| ENF-008 | M04c, M05a, M05c |
| ENF-009 | M04e, M20a |
| ENF-010 | M01c, M04a |
| ENF-011 | M04b, M08e2b, M08e2 |
| ENF-012 | M04c |
| ENF-013 | M04b |
| ENF-014 | M04d |
| ENF-015 | M04b |
| ENF-016 | M04c |
| ENF-017 | M04c |
| ENF-018 | M04c, M05a, M23c |
| ENF-019 | M04a, M04d |
| ENF-020 | M04d, M15a, M18b |
| ENF-021 | M03b, M04b |
| ENF-022 | M04b |
| ENF-023 | M04b, M04c, M08e1a, M08h, M16a, M23c |
| ENF-024 | M01c, M03d, M04c, M12c, M18b |
| APR-001 | M05b, M05c, M05e, M07c, M14a, M23b, M23c, M25c, M25d |
| APR-002 | M05b, M23c, M25c |
| APR-003 | M05b, M08f1b, M23c, M25c, M25d |
| APR-004 | M05a |
| APR-005 | M05b, M23c |
| APR-006 | M05b, M05c, M23b, M25a, M25c |
| APR-007 | M05a |
| APR-008 | M05b, M11b, M13c, M14b, M22e, M23d |
| APR-009 | M05a |
| APR-010 | M05a |
| APR-011 | M05b, M05e, M23c, M25c |
| APR-012 | M05e, M07c |
| APR-013 | M14a |
| APR-014 | M05a |
| APR-015 | M05a |
| APR-016 | M05b, M08e1a |
| APR-017 | M05b, M05e, M13c, M14b, M22e, M23d, M25c, M25d |
| APR-018 | M05b |
| APR-019 | M05b, M05e, M07c, M25c |
| APR-020 | M05b, M05c, M23c, M25c |
| APR-021 | M23b, M23c, M25c, M25d |
| APR-022 | M23b, M23c, M25c |
| APR-023 | M23b, M23c |
| APR-024 | M23b, M23c, M25c |
| APR-025 | M23d, M22k, M22l |
| STP-001 | M05d, M08h2 |
| STP-002 | M05c, M05d, M08i2, M18c |
| STP-003 | M05d |
| STP-004 | M07d, M08h2, M13b, M22d |
| STP-005 | M05c, M05d |
| STP-006 | M08e1a, M08e2b, M08e2, M08e2c |
| STP-007 | M05c, M05d, M08h2 |
| STP-008 | M05d, M08e1a |
| STP-009 | M05d |
| LED-001 | M06a |
| LED-002 | M01f, M06c, M06e |
| LED-003 | M06b, M06f, M13c, M18c, M19a, M20b |
| LED-004 | M06d, M18c |
| LED-005 | M04b, M06b |
| LED-006 | M01d, M04c, M06b, M23b |
| LED-007 | M06d |
| LED-008 | M06a |
| LED-009 | M01d, M06a, M06f, M23b, M08h3, M08h4 |
| LED-010 | M06b, M06c |
| LED-011 | M06d |
| LED-012 | M06d |
| LED-013 | M06b, M06d |
| LED-014 | M06e, M06g, M18c |
| LED-015 | M06f, M20b |
| LED-016 | M06e, M08j |
| LED-017 | M05c, M06b, M06c, M23b, M25a |
| LED-018 | M06e, M08i2 |
| LED-019 | M04b, M06b, M18c |
| AUTH-001 | M07a1, M22a |
| AUTH-002 | M07b, M25d |
| AUTH-003 | M07f, M13a |
| AUTH-004 | M07b |
| AUTH-005 | M07a1, M22a |
| AUTH-006 | M07a1 |
| AUTH-007 | M07b, M07e2, M07e3 |
| AUTH-008 | M07f, M13a, M25d |
| AUTH-009 | M07b, M15b2, M18c, M25d |
| AUTH-010 | M07c, M25c |
| AUTH-011 | M07c, M14a |
| AUTH-012 | M07a1, M25b |
| AUTH-013 | M07b, M25d |
| RBAC-001 | M07d, M07e1, M07e2 |
| RBAC-002 | M07d |
| RBAC-003 | M01h, M01l, M08g, M08h3 |
| RBAC-004 | M07d |
| RBAC-005 | M07d, M08h, M22f, M08h3, M08h4, M08h5 |
| RBAC-006 | M07e1, M07e2 |
| RBAC-007 | M07d, M25a |
| RBAC-008 | M07d, M07e2, M07e3, M25b |
| RBAC-009 | M07d |
| RBAC-010 | M07d, M25a, M25e |
| RBAC-011 | M07d |
| RBAC-012 | M07d |
| API-001 | M08g, M22b |
| API-002 | M07e3, M10c2, M12a2, M12d, M22h, M22i, M25a |
| API-003 | M01h, M19b, M20a |
| API-004 | M05e, M06g, M08g, M08h, M12d |
| API-005 | M08g |
| API-006 | M08f1b, M08h, M08h4 |
| API-007 | M08h, M08h2, M13b, M22d, M22f, M08h4 |
| API-008 | M08g |
| API-009 | M08g, M22b |
| API-010 | M08g |
| API-011 | M24a (new with the card) |
| API-012 | M24b (new with the card) |
| API-013 | M08h4 (new with the card), M08h5 |
| RTM-001 | M08a, M08b, M18c |
| RTM-002 | M08d |
| RTM-003 | M08b, M08e2, M18c, M08e2b |
| RTM-004 | M08e1a, M08f1b |
| RTM-005 | M08b, M10c2 |
| RTM-006 | M08a, M08b, M08e1b, M18c |
| RTM-007 | M08e2, M08e2b |
| RTM-008 | M08d, M08f2 |
| RTM-009 | M08e2, M08e2b |
| RTM-010 | M08e2, M18c, M08e2b |
| RTM-011 | M08e1a, M08e1b, M08e2b, M08e2, M08e2c |
| RTM-012 | M08c, M18b |
| RTM-013 | M08d |
| RTM-014 | M08e2, M18c |
| RTM-015 | M08d |
| ICP-001 | M09a, M18b |
| ICP-002 | M09a, M18b |
| ICP-003 | M09b, M18b |
| ICP-004 | M09a, M18b |
| ICP-005 | M09b |
| ICP-006 | M09a, M09b, M18b |
| ICP-007 | M09b, M15a, M18b, M19b |
| ICP-008 | M09a |
| ICP-009 | M08c, M09a |
| ICP-010 | M09a |
| PRV-001 | M10a, M10b, M18b |
| PRV-002 | M10b, M10d, M18b |
| PRV-003 | M10a |
| PRV-004 | M10c2, M13b, M13c |
| PRV-005 | M10a |
| PRV-006 | M10b |
| PRV-007 | M10c1, M18b |
| PRV-008 | M10a, M18b |
| PRV-009 | M10c3 |
| PRV-010 | M10b, M12b1, M22b |
| OPM-001 | M11b, M23d |
| OPM-002 | M11a |
| OPM-003 | M01b, M11b, M16a, M23d |
| OPM-004 | M11a |
| OPM-005 | M11a |
| OPM-006 | M11b |
| OPM-007 | M11b |
| OPM-008 | M11a |
| OPM-009 | M11a |
| TLH-001 | M03d, M12c, M18b |
| TLH-002 | M12b2b, M18b |
| TLH-003 | M12b2b, M18b, M19a |
| TLH-004 | M12b2b, M18b |
| TLH-005 | M12a1, M12a2 |
| TLH-006 | M12c, M18b |
| TLH-007 | M12c |
| TLH-008 | M12c |
| TLH-009 | M12c |
| TLH-010 | M12c |
| TLH-011 | M12b2b, M18b |
| TLH-012 | M12c |
| TLH-013 | M12c, M18b |
| TLH-014 | M01b, M12a1 |
| TLH-015 | M12c |
| OPS-001 | M15b2, M18c, M25d |
| OPS-002 | M15a, M18c |
| OPS-003 | M08i2, M15a, M18c |
| OPS-004 | M08i1, M08i3, M08j, M18c |
| OPS-005 | M08i2, M15b1, M18c |
| OPS-006 | M15a, M15b2, M18c, M20a |
| OPS-007 | M15d, M18c |
| OPS-008 | M15c, M18c |
| OPS-009 | M08i1, M18c |
| OPS-010 | M15e2, M18c |
| OPS-011 | M15d, M18c |
| OPS-012 | M08i3, M18c |
| OPS-013 | M07b, M15b2, M18c, M25d |
| OPS-014 | M15e2, M18c |
| OPS-015 | M15e1, M18c |
| OPS-016 | M18b |
| OPS-017 | M15d, M18c |
| OPS-018 | M01k, M08i1, M08i2, M18c |
| SEC-001 | M15b1, M15c, M18d, M25d, M25e |
| SEC-002 | M12a1, M18d, M20a2, M22a, M25b, M25e, M25d |
| SEC-003 (see-entry: POL-019) | M08c, M18d |
| SEC-004 (see-entry: TRU-003) | M16b, M18d |
| SEC-005 | M15b1, M15c, M18d |
| SEC-006 (see-entry: POL-014) | M02c, M18d |
| SEC-007 | M06e, M18c, M18d |
| SEC-008 | M01k, M15a, M18d |
| SEC-009 | M08c, M15a, M18d, M20a |
| SEC-010 | M14a, M15c, M18d, M25b |
| TRU-001 | M16a, M20b, M23d |
| TRU-002 | M16a |
| TRU-003 | M05b, M08f2, M12b1, M16b, M18d, M22b, M23c |
| TRU-004 | M06b, M16b, M18d, M20b |
| A2A-001 | post-v0 (M21) |
| A2A-002 | post-v0 (M21) |
| A2A-003 | post-v0 (M21) |
| A2A-004 | post-v0 (M21) |
| A2A-005 | post-v0 (M21) |
| A2A-006 | post-v0 (M21) |
| A2A-007 | post-v0 (M21) |
| A2A-008 | post-v0 (M21) |
| A2A-009 | post-v0 (M21) |
| A2A-010 | post-v0 (M21) |
| A2A-011 | post-v0 (M21) |
| A2A-012 | post-v0 (M21) |
| A2A-013 | post-v0 (M21) |
| A2A-014 | post-v0 (M21) |
| SRE-001 | M17c, M17d, M19a |
| SRE-002 | M17b |
| SRE-003 | M17a |
| SRE-004 | M17a |
| SRE-005 | M17d, M19a |
| SRE-006 | M17b |
| SRE-007 | M17c |
| SRE-008 | M17d, M19a |
| CON-001 | M22b, M22e, M22j, M22k, M22l, M25c, M25d |
| CON-002 | M22a, M25b |
| CON-003 | M22a, M22j, M25b, M25c, M08h5 |
| CON-004 | M22a, M22b, M25b |
| CON-005 | M22b, M22c, M22j, M25d |
| CON-006 | M22b, M25e |
| CON-007 | M22a |
| CON-008 | M22a, M22j, M25b |
| CON-009 | M22a, M25b, M25c |
| CON-010 | M22c, M22d, M22e, M22g, M22h, M22i, M22j, M22l, M25d |

M25 contract IDs adopted by M25a under the recorded design/18 §7 decision (R119):

| Contract | Task |
|---|---|
| AUTH-014 | M25a, M25b, M25c, M25d |
| AUTH-015 | M25a, M25b, M25d, M25e |
| AUTH-016 | M25a, M25b, M25d |
| AUTH-017 | M25a, M25c, M25d |
| AUTH-018 | M25b |
| AUTH-019 | M08h3 (new with the card), M08h5 |
| OPS-019 | M25d, M25e |

## Appendix B — crate → owning tasks

Every crate of architecture §B and both bins, with the cards whose **Owns** field names them (module-level split in §2.3).

| Crate | Tasks |
|---|---|
| `fort-core` | M01a, M01c, M01d, M03d, M09a, M22a, M23a, M23b, M08e2b, M08e2, M25a, M08h3 |
| `fort-config` | M01a, M01k, M15b1, M15c, M22a, M23c, M25a, M25b, M25d, M08h3 |
| `fort-store` | M01a, M01e, M01f, M05c, M06c, M07e1, M08f1a, M08f1b, M08f2, M08h2, M08i1, M08j, M10c1, M12a1, M12d, M23b, M08e2b, M08e2, M25a, M08h3, M08h4, M08h5 |
| `fort-warden-policy` | M01a, M01j, M02a, M02b, M02c, M02d, M02e, M10b, M16a, M17c, M23a, M23d, M17e, M23c, M25a |
| `fort-warden-cedar` | M01a, M01j, M02f, M07d, M23a, M25a |
| `fort-warden-inspect` | M01a, M01j, M03a, M03b, M03c, M25a |
| `fort-warden-gate` | M01a, M01j, M04a, M04b, M04c, M04e, M09a, M23c, M23a, M23b, M25a |
| `fort-warden-approvals` | M01a, M01j, M05a, M05b, M05d, M23c, M23a, M23b, M25a, M25c |
| `fort-authn` | M01a, M01k, M07a1, M07b, M07c, M07f, M22a, M25a, M25b, M25c, M08h5 |
| `fort-authz` | M01a, M01k, M07d, M07e2, M25a, M25b |
| `fort-ledger` | M01a, M01k, M06a, M06b, M06d, M06e, M06f, M06g, M08i1, M08i3, M23b, M08h3 |
| `fort-openshell` | M01a, M01i, M04d, M06d, M08b, M08c, M09b, M10a, M10b, M10c1, M15a, M17c, M17e, M08e2b, M08e2c |
| `fort-toolhost` | M01a, M01l, M12a1, M12b1, M12b2a, M12b2b, M12b3a, M12b3b, M12b3c, M12c, M15b2, M22b |
| `fort-reconciler` | M01a, M01l, M08d, M08e1a, M08e1b, M08e2, M15d, M08i3, M08e2b, M08e2c |
| `fort-api` | M01a, M01h, M01l, M05e, M06g, M07e3, M08g, M08h, M08h2, M10c1, M10c2, M10c3, M12a2, M12d, M16a, M16b, M23d, M23c, M25a, M25b, M25c, M25d, M08h3, M08h4, M08h5 |
| `fort-operator-mcp` | M01a, M01l, M11a, M11b, M16a, M23d |
| `fort-notify-slack` | M01a, M01k, M14a, M14b, M23d, M23c |
| `fort-cli` | M01a, M01l, M11b, M13a, M13b, M13c, M15a, M15b1, M15b2, M15c, M15d, M15e1, M15e2, M16a, M16b, M23d, M17e, M25d, M25e, M08h4, M08h5 |
| `fort-testkit` | M01a, M01g, M04d, M06d, M07a1, M07a2, M08a, M08h2, M09b, M10d, M11a, M12b2a, M14a, M22a, M23b, M08e2b, M08e2, M08e2c, M25a, M08h3, M08h4 |
| `fort-console` | M22a, M22b, M25a, M25b, M25c, M08h5 |
| `console/` (TypeScript, not a crate) | M22c, M22d, M22e, M22f, M22g, M22h, M22i, M22j, M22k, M23d, M22l, M25d, M08h3, M08h4, M08h5 |
| `bins/fortd` | M01a, M01l, M04d, M06d, M08i1, M08i2, M08i3, M08j, M09b, M10c1, M10c2, M10c3, M12b1, M12b3c, M12c, M14a, M22b, M08e2b, M08e2, M08e2c, M25b, M25c, M25d, M08h3, M08h4, M08h5 |
| `bins/fort` | M01a, M01l, M13a |

| `deploy/terraform/customer/` (deployment, not a crate) | M15f, M15g (`oci/**` and a shared test row), M25e |
