//! The rule tables `cargo xtask check` enforces, kept as data (build-plan M01b). Changing a
//! table changes an architecture rule: it needs an interface-change PR that also updates the
//! doc the table cites. Source-scan rules are in `rules/source.rs`, SQL and schema rules in
//! `rules/sql.rs`.

/// One row of the architecture §B dependency table ("One declared order", R78).
#[derive(Debug, Clone, Copy)]
pub struct CrateRule {
    /// Package name.
    pub name: &'static str,
    /// Order number; every allowed dependency has a strictly lower order.
    pub order: u8,
    /// Workspace crates this crate may have as normal or build dependencies.
    pub may_depend_on: &'static [&'static str],
}

/// The crate every other crate may use only as a dev-dependency (ARC-017).
pub const TESTKIT: &str = "fort-testkit";

/// Crates whose dev-dependencies are checked against the table too: core names only core
/// types, so it has no workspace dependency of any kind (R69; `cargo tree -p fort-core`).
pub const ANY_KIND_CRATES: &[&str] = &["fort-core"];

/// Workspace members that are repository tooling, not part of the product graph. No
/// product crate may depend on them, and the product source rules do not scan them.
pub const TOOLING: &[&str] = &["xtask", "fort-e2e"];

const ORDER_4_AND_BELOW: &[&str] = &[
    "fort-core",
    "fort-config",
    "fort-proto",
    "fort-store",
    "fort-warden-inspect",
    "fort-warden-policy",
    "fort-warden-cedar",
    "fort-openshell",
    "fort-warden-approvals",
    "fort-ledger",
    "fort-authn",
    "fort-toolhost",
    "fort-authz",
    "fort-warden-gate",
    "fort-notify-slack",
    "fort-console",
    "fort-reconciler",
    "fort-api",
    "fort-operator-mcp",
];

/// Architecture §B dependency table. `fortd` and `fort` are the package names of
/// `bins/fortd` and `bins/fort`; `fort-testkit` (order "—" in the doc) is listed with the
/// order its rule implies.
pub const CRATE_TABLE: &[CrateRule] = &[
    CrateRule {
        name: "fort-core",
        order: 0,
        may_depend_on: &[],
    },
    CrateRule {
        name: "fort-config",
        order: 1,
        may_depend_on: &["fort-core"],
    },
    CrateRule {
        name: "fort-proto",
        order: 1,
        may_depend_on: &["fort-core"],
    },
    CrateRule {
        name: "fort-store",
        order: 1,
        may_depend_on: &["fort-core"],
    },
    CrateRule {
        name: "fort-warden-inspect",
        order: 1,
        may_depend_on: &["fort-core"],
    },
    CrateRule {
        name: "fort-warden-policy",
        order: 1,
        may_depend_on: &["fort-core"],
    },
    CrateRule {
        name: "fort-warden-cedar",
        order: 2,
        may_depend_on: &["fort-core", "fort-warden-policy"],
    },
    CrateRule {
        name: "fort-openshell",
        order: 2,
        may_depend_on: &["fort-core", "fort-config"],
    },
    CrateRule {
        name: "fort-warden-approvals",
        order: 2,
        may_depend_on: &["fort-core", "fort-config", "fort-store"],
    },
    CrateRule {
        name: "fort-ledger",
        order: 2,
        may_depend_on: &["fort-core", "fort-config", "fort-store"],
    },
    CrateRule {
        name: "fort-authn",
        order: 2,
        may_depend_on: &["fort-core", "fort-config", "fort-store", "fort-proto"],
    },
    CrateRule {
        name: "fort-toolhost",
        order: 2,
        may_depend_on: &["fort-core", "fort-config", "fort-store"],
    },
    CrateRule {
        name: "fort-authz",
        order: 3,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-store",
            "fort-warden-policy",
            "fort-authn",
        ],
    },
    CrateRule {
        name: "fort-warden-gate",
        order: 3,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-store",
            "fort-warden-policy",
            "fort-warden-inspect",
            "fort-warden-approvals",
        ],
    },
    CrateRule {
        name: "fort-notify-slack",
        order: 3,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-store",
            "fort-warden-approvals",
            "fort-authn",
        ],
    },
    CrateRule {
        name: "fort-console",
        order: 3,
        may_depend_on: &["fort-core", "fort-config", "fort-authn"],
    },
    CrateRule {
        name: "fort-reconciler",
        order: 3,
        may_depend_on: &["fort-core", "fort-config", "fort-store", "fort-toolhost"],
    },
    CrateRule {
        name: "fort-api",
        order: 4,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-proto",
            "fort-store",
            "fort-warden-policy",
            "fort-warden-inspect",
            "fort-warden-approvals",
            "fort-ledger",
            "fort-authn",
            "fort-authz",
            "fort-toolhost",
            "fort-reconciler",
        ],
    },
    CrateRule {
        name: "fort-operator-mcp",
        order: 4,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-proto",
            "fort-authn",
            "fort-warden-policy",
            "fort-ledger",
        ],
    },
    CrateRule {
        name: "fort-cli",
        order: 5,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-proto",
            "fort-authn",
            "fort-warden-policy",
            "fort-warden-cedar",
            "fort-ledger",
            "fort-openshell",
            "fort-store",
            "fort-toolhost",
            "fort-operator-mcp",
        ],
    },
    CrateRule {
        name: "fortd",
        order: 6,
        may_depend_on: &[
            "fort-core",
            "fort-config",
            "fort-proto",
            "fort-store",
            "fort-warden-inspect",
            "fort-warden-policy",
            "fort-warden-cedar",
            "fort-openshell",
            "fort-warden-approvals",
            "fort-ledger",
            "fort-authn",
            "fort-toolhost",
            "fort-authz",
            "fort-warden-gate",
            "fort-notify-slack",
            "fort-console",
            "fort-reconciler",
            "fort-api",
        ],
    },
    CrateRule {
        name: "fort",
        order: 6,
        may_depend_on: &["fort-cli"],
    },
    CrateRule {
        name: TESTKIT,
        order: 5,
        may_depend_on: ORDER_4_AND_BELOW,
    },
];

/// An edge of the table that is allowed only with some features of the dependency.
#[derive(Debug, Clone, Copy)]
pub struct FeatureEdgeRule {
    /// Dependent crate.
    pub from: &'static str,
    /// Dependency.
    pub to: &'static str,
    /// Features `from` may enable on `to`, directly or as built from `from`.
    pub allowed: &'static [&'static str],
}

/// Feature-restricted edges of architecture §B.
pub const FEATURE_EDGES: &[FeatureEdgeRule] = &[
    FeatureEdgeRule {
        from: "fort-cli",
        to: "fort-openshell",
        allowed: &["render", "profiles"],
    },
    FeatureEdgeRule {
        from: "fort-cli",
        to: "fort-ledger",
        allowed: &["verify-only"],
    },
    FeatureEdgeRule {
        from: "fort-operator-mcp",
        to: "fort-ledger",
        allowed: &["verify-only"],
    },
];

/// A crate whose workspace dependencies, built with only `features`, are restricted further.
#[derive(Debug, Clone, Copy)]
pub struct FeatureSetRule {
    /// The crate.
    pub krate: &'static str,
    /// Features enabled (default features off).
    pub features: &'static [&'static str],
    /// Workspace crates it may depend on when built so.
    pub may_depend_on: &'static [&'static str],
}

/// Architecture §B: "the `verify-only` feature depends on core only".
pub const FEATURE_SETS: &[FeatureSetRule] = &[FeatureSetRule {
    krate: "fort-ledger",
    features: &["verify-only"],
    may_depend_on: &["fort-core"],
}];

/// How an external package name is matched.
#[derive(Debug, Clone, Copy)]
pub enum NameMatch {
    /// The exact package name.
    Exact(&'static str),
    /// Every package whose name starts with this prefix.
    Prefix(&'static str),
}

impl NameMatch {
    /// Whether `name` matches.
    pub fn matches(self, name: &str) -> bool {
        match self {
            Self::Exact(n) => name == n,
            Self::Prefix(p) => name.starts_with(p),
        }
    }
}

/// External crates only some workspace crates may depend on (any dependency kind).
#[derive(Debug, Clone, Copy)]
pub struct ExclusiveDep {
    /// Contract the finding names.
    pub contract: &'static str,
    /// What the dependency is, for the message.
    pub what: &'static str,
    /// Matching package names.
    pub names: &'static [NameMatch],
    /// The only crates that may depend on them.
    pub owners: &'static [&'static str],
}

/// The "Only crate that may depend on" column of architecture §B, plus the ARC-009 drivers.
/// `fort-testkit` (dev-dependency only, ARC-017) may also use the non-contract rows for its
/// fakes: the rmcp test client of design/09 §7, a fake Docker, a fake Slack (R109).
pub const EXCLUSIVE_DEPS: &[ExclusiveDep] = &[
    ExclusiveDep {
        contract: "ARC-001",
        what: "openshell protos",
        names: &[
            NameMatch::Exact("opentelemetry-proto"),
            NameMatch::Prefix("openshell"),
        ],
        owners: &["fort-openshell"],
    },
    ExclusiveDep {
        contract: "ARC-002",
        what: "cedar-policy",
        names: &[NameMatch::Prefix("cedar-policy")],
        owners: &["fort-warden-cedar"],
    },
    ExclusiveDep {
        contract: "ARC-009",
        what: "a database driver",
        names: &[
            NameMatch::Prefix("sqlx"),
            NameMatch::Exact("libsqlite3-sys"),
            NameMatch::Exact("rusqlite"),
            NameMatch::Exact("sqlite"),
            NameMatch::Prefix("diesel"),
            NameMatch::Prefix("sea-orm"),
            NameMatch::Exact("postgres"),
            NameMatch::Exact("tokio-postgres"),
        ],
        owners: &["fort-store"],
    },
    ExclusiveDep {
        contract: "ARC-017",
        what: "the Docker and host-network crates",
        names: &[NameMatch::Exact("bollard"), NameMatch::Exact("nix")],
        owners: &["fort-toolhost", TESTKIT],
    },
    ExclusiveDep {
        contract: "ARC-017",
        what: "slack-morphism",
        names: &[NameMatch::Exact("slack-morphism")],
        owners: &["fort-notify-slack", TESTKIT],
    },
    ExclusiveDep {
        contract: "ARC-017",
        what: "rmcp",
        names: &[NameMatch::Exact("rmcp")],
        owners: &["fort-operator-mcp", TESTKIT],
    },
    ExclusiveDep {
        contract: "ARC-017",
        what: "tonic-web and rust-embed",
        names: &[
            NameMatch::Exact("tonic-web"),
            NameMatch::Prefix("rust-embed"),
        ],
        owners: &["fort-console"],
    },
];

/// ARC-010: the one `.cargo/config.toml` entry: `cargo xtask`. Any other key (`[env]`, `[build]`,
/// `[target]`, another alias, …) could change what clippy, rustc or `cargo xtask` run.
pub const CARGO_ALIAS: (&str, &str) = ("xtask", "run --package xtask --");

/// ARC-008: Cargo target sections that may not set `path` (a crate root stays where the
/// module-tree and source rules find it).
pub const TARGET_SECTIONS: &[&str] = &["lib", "bin", "test", "bench", "example"];

/// ARC-003: the crate that performs no I/O and has no async runtime.
pub const INSPECT_CRATE: &str = "fort-warden-inspect";
/// Async runtimes and drivers banned from its normal dependency closure, as built (ARC-003).
pub const INSPECT_FORBIDDEN_CLOSURE: &[&str] = &["tokio", "sqlx", "async-std", "smol"];
/// ARC-003: a banned crate is accepted only when built with a subset of these features.
/// fort-core takes tokio's `sync` for broadcast channels (R105, which lands with M01c's root
/// `tokio` pin without default features); that is no runtime and no I/O.
pub const INSPECT_ALLOWED_FEATURES: &[(&str, &[&str])] = &[("tokio", &["sync"])];

pub mod clippy;
pub mod source;
pub mod sql;
