# Engineering standards

Rules for every line of Fort code, whoever writes it. Rules marked **[CI]** are enforced by `cargo xtask check` and fail the build; the rest are enforced in review. Contract IDs (`ARC-*`) are in [`CONTRACTS.md`](CONTRACTS.md).

## 1. Size and shape

- **File length [CI]:** a Rust source file is at most **400 lines** (warning) and never more than **500 lines** (failure). Counted lines are non-blank, non-comment lines. Generated code (`*/generated/*`, `OUT_DIR`), SQL migrations and test-vector fixtures are exempt. Unit tests live in a sibling `tests.rs` / `*_tests.rs` module so they don't push production files over the limit. *(ARC-008)*
- **Function length [CI]:** at most 60 lines (`clippy::too_many_lines`, threshold 60). Cognitive complexity ≤ 15 (`clippy::cognitive_complexity`).
- **Module layout:** one responsibility per module. When a file approaches 400 lines, split by responsibility (e.g. `gate/pipeline.rs`, `gate/grants.rs`), not by arbitrary halves.
- **Arguments:** at most 6 parameters per function (`clippy::too_many_arguments`); beyond that, a named struct.
- **PR size (review):** AGENTS.md step 8 holds the card sizes and the size limit, what is excluded, and how a card that won't fit is split into new cards, never into stacked PRs.

## 2. Data access layer

- **All database access goes through `fort-store` [CI].** It is the only crate allowed to depend on `sqlx` or contain SQL. Every other crate uses the repository traits (`AgentRepo`, `ApprovalRepo`, …) from `fort-store`. *(ARC-009)*
- **Repositories return domain types** from `fort-core` or record types from `fort-store::types` (design/15 §2.5.2), never `sqlx` rows or types, and never a type of a higher crate (architecture §B "Type placement", ARC-017). No `sqlx` or other driver type, and no backend concept (rowid, pragma, connection, transaction handle), appears in a public signature of `fort-store`. *(ARC-009)*
- **Queries are compile-time checked:** `sqlx::query!` / `query_as!` only; no string-built SQL; no `format!` into SQL. The offline query metadata (`.sqlx/`) is committed so CI builds without a database. The only exception is linted, prepared plugin statements run by `fort-store::plugin` (v0.x). *(ARC-010, ARC-015)*
- **Transactions** are opened inside the store via explicit unit-of-work methods (e.g. `ApprovalRepo::decide_and_grant(unit)`; the full list is design/15 §2.5.4), never passed around by callers.
- **Every repository has a fake** in `fort-testkit` that passes the same repository conformance tests as the SQLite implementation, so higher layers are tested without SQLite.
- **No business rules in SQL** beyond integrity constraints (keys, uniqueness, foreign keys, CHECKs).

## 3. Database migrations

- **Tool:** `sqlx` migrations, embedded in the binary with `sqlx::migrate!()`. Two independent sets: `crates/fort-store/migrations/state/` and `…/migrations/ledger/`.
- **Naming:** `NNNN_short_description.sql` (four digits, monotonic). One logical change per migration.
- **Forward-only [CI]:** an applied migration is never edited or deleted; CI compares checksums of existing migrations against `main` and fails on any change. Fixes are new migrations. *(ARC-011)*
- **When they run:** `fortd` runs pending migrations at startup, **before** binding any listener and before `READY=1`. Each migration runs in its own transaction. Plugin migrations (`ext_<plugin>_*` tables, v0.x) run after the core migrations, each plugin with its own tracking table; a plugin's storage failure never stops `fortd` from starting. *(OPS-004, ARC-015)*
- **Safety net:** before applying any pending migration, `fortd` writes a consistent snapshot of the database with `VACUUM INTO /var/lib/fort/backups/<db>-<schema_version>-<timestamp>.db`, checks it (`PRAGMA integrity_check` for `state.db`; `PRAGMA quick_check` plus a hash-chain and checkpoint re-verification for `ledger.db`, M0 finding 14; it extends its systemd start timeout with `EXTEND_TIMEOUT_USEC` while the backup, the check and the migrations run), and keeps the last 5 (a plain file copy of a WAL database is not consistent). It refuses to start if the backup cannot be written. A `ledger.db` grows about 33 GB/year at reference load, so ledger migrations are rare and announced, and `doctor` checks free space before an upgrade. Downgrades are not supported; rollback = stop, restore the backup, start the previous binary. *(OPS-004, OPS-009)*
- **Additive only [CI]:** a migration may create tables and indexes, add nullable or defaulted columns, insert seed rows and backfill `state.db`; it never rebuilds a table or changes ledger entries. Dropping a column takes two releases (stop using → remove), and the removing migration carries the marker `-- arc:destructive <column> deprecated-in <version>`; `xtask check-migrations` rejects a drop without it. *(ARC-013)*
- **Compatibility:** a release's migrations must be applicable to the database of the previous release (tested in CI by migrating a fixture DB from release N-1).
- **Schema rules:** every table and column follows [`design/15`](design/15-data-model-and-extensibility.md) (org scoping ARC-012, portable SQL subset ARC-016, versioned JSON specs, `TimestampMs` integer timestamps, `ActorRef` for every `*_by` column).
- **Visibility:** `fort doctor` prints both schema versions; a schema newer than the binary refuses to start.
- **Ledger rule:** ledger migrations may add tables, columns and indexes but never rewrite existing entries (LED-002).

## 4. Interfaces first

- **Contracts-first scaffolding (milestone M1):** every crate exists with its public traits, types, error enums, proto files and the first migrations, compiling and documented, before any feature work starts. Feature tasks implement against those interfaces.
- **Changing a public interface** of a crate other than the one a task owns requires updating `architecture.md` and the owning design doc in the same PR, and is called out in the PR description.
- **Types over strings:** ids are typed newtypes (`AgentId`, `ApprovalId`, …); permissions, reason codes and entry kinds are enums or validated newtypes, never bare `String` in public APIs.
- **Public items are documented [CI]:** `#![warn(missing_docs)]` on library crates, promoted to error in CI.

## 5. Errors, panics and safety

- **No panics in production paths [CI]:** `clippy::unwrap_used`, `expect_used`, `panic`, `indexing_slicing` denied outside tests. Errors are `thiserror` enums in libraries, `miette` reports only in the CLI.
- **No `unsafe` [CI]:** `#![forbid(unsafe_code)]` in every crate.
- **Fail closed:** any error on an enforcement path returns deny (ENF-011). Never default to allow.
- **Timeouts:** every outbound call (OpenShell, IdP, Slack, Docker) has an explicit timeout from config.

## 6. Logging and secrets

- `tracing` only; structured fields, no string-interpolated secrets.
- **Never log** tokens, keys, provider secrets, tool-call bodies or tool arguments (SEC-002). Secret types implement `Debug` as `"[redacted]"` and do not implement `Display`.
- Log levels: `error` = needs an operator; `warn` = degraded; `info` = lifecycle; `debug` = per-request (off by default).

## 7. Tests

- Every test that checks a contract names it (`// contract: ENF-007` or `fn enf_007_once_grant_consumed_once()`).
- Unit tests next to code; integration tests per crate in `tests/`; cross-crate scenarios use `fort-testkit`.
- Coverage **[CI]:** `cargo llvm-cov` line coverage ≥ 80% for `fort-warden-policy`, `fort-warden-inspect`, `fort-warden-gate`, `fort-warden-approvals`, `fort-ledger`, `fort-authz`; ≥ 60% elsewhere.
- Property tests (proptest) for every state machine and canonicalisation function; fuzzing for every parser that sees agent-controlled bytes.
- No sleeping in tests; time comes from the injected `Clock`.

## 8. Dependencies

- New external crates need a one-line justification in the PR and must pass `cargo deny` (permissive licence on the `deny.toml` allow-list, no advisories) **[CI]**.
- Versions pinned once in `[workspace.dependencies]` (ARC-005).
- No crate that phones home or collects telemetry (ARC-006).

## 9. Style

- `rustfmt` default config **[CI]**; clippy `-D warnings` with `clippy::pedantic` warnings reviewed (allow-list kept in `[workspace.lints.clippy]` of the root `Cargo.toml`, each entry with a reason; thresholds in `clippy.toml`).
- Names follow the architecture docs exactly; no synonyms (an approval is never a "request", a grant is never a "permit").
- Comments explain *why*, not *what*. A comment that restates the code is removed in review.

## 10. Git and PRs

- One build-plan task = one branch = one PR. Branch `m<milestone>-<task>-<slug>`.
- Conventional commit subjects (`feat(gate): …`, `fix(store): …`).
- A PR description lists: task id, contracts touched, interfaces changed (if any), how it was tested, and "Review rounds"; its first comment is the owner brief (AGENTS.md "How to work a task" steps 5–8).
- Main is protected: the required CI checks green, the three Codex review gates clean, and, for Tier A, the owner's own `Approved at <head SHA>`. The codex-gate merges (AGENTS.md "Review model").
