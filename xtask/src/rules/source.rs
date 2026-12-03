//! Source-scan rules: file size (ARC-008) and forbidden symbols in product code.

/// ARC-008: a file over this many counted lines gets a warning.
pub const SIZE_WARN: usize = 400;
/// ARC-008: a file over this many counted lines fails.
pub const SIZE_MAX: usize = 500;
/// ARC-008: generated Rust sources committed to the repository, exempt from the limit
/// (none yet: generated code is written to `OUT_DIR`). Test fixtures, under a crate's own
/// `tests/fixtures/`, are exempt too; no `src/**` folder is, whatever its name.
pub const SIZE_GENERATED: &[&str] = &[];

/// Directories the walkers never enter at the repository root (build output, vendored
/// third-party code). Hidden root directories (`.git`, `.claude`, …) are skipped too.
pub const SKIP_DIRS: &[&str] = &["target", "third_party", "node_modules"];

/// Repository-relative directories the walkers never enter, at any depth (M22c): the console's
/// pnpm install, whose symbolic links the walkers would otherwise refuse. It is git-ignored, and
/// `check-size` fails if git tracks any file under it ([`crate::size::tracked_in_skipped`]), so
/// the skip cannot hide committed code.
pub const SKIP_PATHS: &[&str] = &["console/node_modules"];

/// ARC-008: macros that compile another file as code; it must be a `.rs` file at or below
/// the including file.
pub const CODE_INCLUDES: &[&str] = &["include"];
/// ARC-008: macros that read another file as data (see [`INCLUDE_DATA`]).
pub const DATA_INCLUDES: &[&str] = &["include_str", "include_bytes"];
/// The one attribute that makes a `mod` test-only for the test-module exemptions
/// (`crate::modtree`); any other spelling counts as production code.
pub const CFG_TEST: &str = "#[cfg(test)]";

/// ARC-008: the data files `include_str!`/`include_bytes!` may read, as (including file
/// prefix, included file). The store's migrations are scanned by check-sql-portable; the
/// ledger payload tests (M01d) read their JSON fixtures and the design/04 kind list; `fort init
/// --example sre` embeds the SRE example policy; the strict JSON fold tests read Unicode's
/// `CaseFolding.txt` and its NOTICE; the local sign-in pages' one stylesheet is the console's own
/// tokens.css and base.css plus local.css, read at build time so it cannot drift from the console
/// or go missing when `console/dist` is absent (SPA-659).
pub const INCLUDE_DATA: &[(&str, PathPat)] = &[
    (
        "crates/fort-store/",
        PathPat::new("crates/fort-store/migrations/", ".sql"),
    ),
    (
        "crates/fort-core/src/ledger_payload_tests.rs",
        PathPat::new("crates/fort-core/src/ledger_payload/fixtures.json", ""),
    ),
    (
        "crates/fort-core/src/ledger_payload_tests.rs",
        PathPat::new("docs/design/04-evidence-ledger.md", ""),
    ),
    // The local-password blocklist, vendored with its provenance (M25b; coordinator decision on
    // #362).
    (
        "crates/fort-authn/src/local/blocklist.rs",
        PathPat::new("third_party/seclists/", ".txt"),
    ),
    // `fort init --example sre` embeds the SRE example policy (SPA-361, M17c).
    (
        "crates/fort-cli/src/cmd/bundle/example.rs",
        PathPat::new("examples/sre/policy/", ".yaml"),
    ),
    // The key folding is checked against the vendored Unicode data and its pinned hash (SPA-334).
    (
        "crates/fort-warden-inspect/src/json_fold_tests.rs",
        PathPat::new("third_party/unicode/CaseFolding.txt", ""),
    ),
    (
        "crates/fort-warden-inspect/src/json_fold_tests.rs",
        PathPat::new("third_party/unicode/NOTICE", ""),
    ),
    // The local pages' stylesheet: the console's design tokens and base, then its own rules
    // (SPA-659; coordinator decision on #424).
    (
        "crates/fort-console/src/local/frame.rs",
        PathPat::new("console/src/design/tokens.css", ""),
    ),
    (
        "crates/fort-console/src/local/frame.rs",
        PathPat::new("console/src/design/base.css", ""),
    ),
    (
        "crates/fort-console/src/local/frame.rs",
        PathPat::new("crates/fort-console/src/local/local.css", ""),
    ),
];

/// Directories holding product code (the architecture §B crates and bins).
pub const PRODUCT_DIRS: &[&str] = &["crates", "bins"];

/// A path pattern: matches paths that start with `prefix` and end with `suffix`.
#[derive(Debug, Clone, Copy)]
pub struct PathPat {
    /// Leading part of the repository-relative path.
    pub prefix: &'static str,
    /// Trailing part of the path; empty matches anything.
    pub suffix: &'static str,
    /// Matches only test modules: `tests.rs` or `*_tests.rs` files that only test builds
    /// compile (`crate::modtree`).
    pub tests: bool,
}

impl PathPat {
    /// A pattern (a `const fn` so the rule tables stay one line per pattern).
    pub const fn new(prefix: &'static str, suffix: &'static str) -> Self {
        Self {
            prefix,
            suffix,
            tests: false,
        }
    }

    /// The test modules (`tests.rs`, `*_tests.rs` under `#[cfg(test)]`) under `prefix`.
    pub const fn tests(prefix: &'static str) -> Self {
        Self {
            prefix,
            suffix: "tests.rs",
            tests: true,
        }
    }

    /// Whether `path` (repository-relative, `/`-separated) matches; a test pattern also
    /// needs `path` in `test_only`.
    pub fn matches_with(self, path: &str, test_only: &std::collections::BTreeSet<String>) -> bool {
        let name = path.rsplit('/').next().unwrap_or(path);
        let test_module = name == "tests.rs" || name.ends_with("_tests.rs");
        self.matches(path) && (!self.tests || test_module && test_only.contains(path))
    }

    /// Whether `path` matches by name alone.
    pub fn matches(self, path: &str) -> bool {
        path.starts_with(self.prefix) && path.ends_with(self.suffix)
    }
}

/// What a source rule looks for.
#[derive(Debug, Clone, Copy)]
pub enum Matcher {
    /// A use of one of these function names, compared in snake case: a lower-case
    /// identifier anywhere in code (a call, a function pointer `X::name`, an import, a macro
    /// argument), except its definition (`fn name`) or a field (`name:` outside a macro);
    /// an upper-case one (`ReleaseAgent`) only when called (`.Name(…)`, `::Name(…)`).
    /// Constants, types and enum variants do not match.
    MethodCalls(&'static [&'static str]),
    /// One of these paths in code (comments and strings ignored), at identifier boundaries.
    Path(&'static [&'static str]),
    /// One of these texts in code or string literals (comments ignored).
    Text(&'static [&'static str]),
    /// A re-export of one of these crates or of anything in it (`pub use sqlx::…`,
    /// `pub use {sqlx}`, `pub extern crate sqlx`), or a rename of one (`use sqlx as db`,
    /// which `pub use db` would re-export).
    ReExport(&'static [&'static str]),
    /// An item declared with unrestricted `pub` (`pub(crate)` and narrower are allowed so a
    /// composition root can be split into files).
    PubItem,
    /// An `allow(…)` or `expect(…)` attribute naming one of these lints or built from a
    /// macro fragment (`#[allow($lint)]`), or a `clippy::` lint of the list named outside
    /// any attribute (passed to a macro that builds one).
    AllowLint(&'static [&'static str]),
}

/// One forbidden-symbol rule.
#[derive(Debug, Clone, Copy)]
pub struct SourceRule {
    /// Contract the finding names.
    pub contract: &'static str,
    /// Paths scanned (prefixes).
    pub scope: &'static [&'static str],
    /// File extensions scanned (`toml` files are read as text without `#` comments).
    pub extensions: &'static [&'static str],
    /// Paths where a match is allowed.
    pub allowed: &'static [PathPat],
    /// What is forbidden.
    pub matcher: Matcher,
    /// Message; `{crate}` and `{found}` are replaced.
    pub message: &'static str,
}

const RS: &[&str] = &["rs"];

/// The forbidden-symbol rules (ARC-001, ARC-003, ARC-004, ARC-010, TLH-014, OPM-003).
pub const SOURCE_RULES: &[SourceRule] = &[
    // ARC-001: the vendored OpenShell protos are compiled only by the adapter.
    SourceRule {
        contract: "ARC-001",
        scope: PRODUCT_DIRS,
        extensions: &["rs", "toml"],
        allowed: &[PathPat::new("crates/fort-openshell/", "")],
        matcher: Matcher::Text(&["third_party/openshell", "include_proto!(\"openshell"]),
        message: "crate {crate} depends on openshell protos (`{found}`)",
    },
    // ARC-003: no I/O and no async runtime in the inspector's code (grouped `use std::{…}`
    // imports included). Its tests may read golden vector files.
    SourceRule {
        contract: "ARC-003",
        scope: &["crates/fort-warden-inspect/src/"],
        extensions: RS,
        allowed: &[PathPat::tests("crates/fort-warden-inspect/src/")],
        matcher: Matcher::Path(&[
            "std::net",
            "std::fs",
            "std::process",
            "std::os::unix::net",
            "std::os::fd",
            "tokio",
            "sqlx",
        ]),
        message: "crate {crate} performs no I/O and has no async runtime; it uses `{found}`",
    },
    // ARC-004: bins are composition only.
    SourceRule {
        contract: "ARC-004",
        scope: &["bins/"],
        extensions: RS,
        allowed: &[
            PathPat::new("bins/fortd/tests/", ""),
            PathPat::new("bins/fort/tests/", ""),
        ],
        matcher: Matcher::PubItem,
        message: "binary {crate} defines a `pub` item; bins contain composition only",
    },
    // ARC-010: the disallowed-methods allow is confined to fort-store::plugin. Store tests
    // (`tests/` and the sibling `tests.rs` / `*_tests.rs` modules) may read the schema with
    // plain queries.
    SourceRule {
        contract: "ARC-010",
        scope: PRODUCT_DIRS,
        extensions: RS,
        allowed: &[
            PathPat::new("crates/fort-store/src/plugin/", ""),
            PathPat::new("crates/fort-store/src/plugin.rs", ""),
            PathPat::new("crates/fort-store/tests/", ""),
            PathPat::tests("crates/fort-store/src/"),
            // The maintenance modules of rules::sql::STORE_MAINTENANCE: `PRAGMA optimize` and
            // `wal_checkpoint` return no typed column, so `query!` cannot describe them.
            PathPat::new("crates/fort-store/src/sqlite/pool.rs", ""),
            PathPat::new("crates/fort-store/src/sqlite/pool/", ""),
            PathPat::new("crates/fort-store/src/sqlite/migrate.rs", ""),
            PathPat::new("crates/fort-store/src/sqlite/migrate/", ""),
            PathPat::new("crates/fort-store/src/sqlite/backup.rs", ""),
            PathPat::new("crates/fort-store/src/sqlite/backup/", ""),
            PathPat::new("crates/fort-store/src/sqlite/maintenance.rs", ""),
            PathPat::new("crates/fort-store/src/sqlite/maintenance/", ""),
            PathPat::new("crates/fort-store/src/maintenance.rs", ""),
            PathPat::new("crates/fort-store/src/maintenance/", ""),
        ],
        matcher: Matcher::AllowLint(&[
            "clippy::disallowed_methods",
            "clippy::disallowed_types",
            "clippy::style",
            "clippy::all",
            "clippy::disallowed_method",
            "clippy::disallowed_type",
            "renamed_and_removed_lints",
            "warnings",
        ]),
        message: "crate {crate} allows `{found}`; only fort-store::plugin and the store's maintenance modules may",
    },
    // TLH-014: only the toolhost container builder reveals a tool secret (including the
    // registry credentials of design/10 §3.3 `ensure_image`). The toolhost's own tests of the
    // secret store may call it too.
    SourceRule {
        contract: "TLH-014",
        scope: PRODUCT_DIRS,
        extensions: RS,
        allowed: &[
            PathPat::new("crates/fort-toolhost/src/container/builder.rs", ""),
            PathPat::new("crates/fort-toolhost/src/container/builder/", ""),
            PathPat::new("crates/fort-toolhost/tests/", ""),
            PathPat::tests("crates/fort-toolhost/src/"),
        ],
        matcher: Matcher::MethodCalls(&["reveal"]),
        message: "crate {crate} calls `ToolSecrets::{found}`; only fort-toolhost/src/container/builder.rs may",
    },
    // OPM-003 / design/09 §7 `opm_001_no_completion_rpc`: no RPC that completes a decision,
    // releases a stop, applies policy, or changes providers, identities, roles, bindings or
    // tokens. The card's names plus the matching RPCs of design/05, design/06 and design/08.
    // The crate's tests may name them (to assert they are never called).
    SourceRule {
        contract: "OPM-003",
        scope: &["crates/fort-operator-mcp/"],
        extensions: RS,
        allowed: &[
            PathPat::new("crates/fort-operator-mcp/tests/", ""),
            PathPat::tests("crates/fort-operator-mcp/src/"),
        ],
        matcher: Matcher::MethodCalls(&[
            "decide_and_grant",
            "decide_probe",
            "release",
            "release_agent",
            "release_all",
            "apply",
            "apply_bundle",
            "register_provider",
            "rotate_provider",
            "delete_provider",
            "put_role",
            "delete_role",
            "bind_role",
            "unbind_role",
            "issue_token",
            "revoke_token",
            "create_service_account",
            "delete_service_account",
            "enable_principal",
            "disable_principal",
            "link_slack_user",
            "unlink_slack_user",
            "put_tool_secret",
            "delete_tool_secret",
        ]),
        message: "crate {crate} calls `{found}`, which the operator MCP server may not call",
    },
    // OPM-003: no hand-built gRPC paths around the generated client.
    SourceRule {
        contract: "OPM-003",
        scope: &["crates/fort-operator-mcp/"],
        extensions: RS,
        allowed: &[],
        matcher: Matcher::Text(&["/fort.v1."]),
        message: "crate {crate} names a raw gRPC path (`{found}`); use the DaemonClient methods",
    },
    // ARC-008: a build script may not set a `cfg` (`cfg(test)` in a production build would
    // compile the test modules the rules above exempt; build-plan M01o). `rustc-check-cfg`
    // declarations are allowed.
    SourceRule {
        contract: "ARC-008",
        scope: PRODUCT_DIRS,
        extensions: RS,
        allowed: &[],
        matcher: Matcher::Text(&["rustc-cfg"]),
        message: "crate {crate} sets a `cfg` from a build script (`{found}`); `cfg(test)` would compile test-only code into production",
    },
    // ARC-009: the store never re-exports a driver crate (`cargo public-api` renders a
    // re-export as `crate::…`, so the denylist alone cannot see it).
    SourceRule {
        contract: "ARC-009",
        scope: &["crates/fort-store/src/"],
        extensions: RS,
        allowed: &[],
        matcher: Matcher::ReExport(&["sqlx", "libsqlite3_sys"]),
        message: "crate {crate} re-exports a database driver (`{found}`)",
    },
];

/// ARC-009/ARC-010 `check_no_sql_strings`: word sequences that mark a string literal as SQL.
/// `*` matches any one word. In the store keywords match in upper case only (as SQL is
/// written in Fort), so an error message such as "cannot update the set" is not SQL there;
/// outside it they match in any case (build-plan M01o), so such prose must be reworded.
/// `SELECT … FROM` is matched separately.
pub const SQL_STRING_PATTERNS: &[&[&str]] = &[
    &["INSERT", "INTO"],
    &["DELETE", "FROM"],
    &["UPDATE", "*", "SET"],
    &["CREATE", "TABLE"],
    &["CREATE", "INDEX"],
    &["CREATE", "UNIQUE", "INDEX"],
    &["CREATE", "TRIGGER"],
    &["CREATE", "VIEW"],
    &["ALTER", "TABLE"],
    &["DROP", "TABLE"],
    &["DROP", "INDEX"],
    &["PRAGMA", "*"],
    &["VACUUM", "INTO"],
];
