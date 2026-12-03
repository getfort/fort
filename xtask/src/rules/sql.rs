//! Migration, schema and portable-SQL rules (design/15 §2.1, ARC-011…016) and the store
//! public-API denylist (ARC-009).

/// ARC-011/ARC-013: the core migration sets live under this directory.
pub const MIGRATIONS_DIR: &str = "crates/fort-store/migrations";
/// `fort-store` sources, scanned for `query!` SQL (ARC-015, ARC-016).
pub const STORE_SRC: &str = "crates/fort-store/src";
/// The only module that may run linted, prepared plugin statements (ARC-010, ARC-015).
pub const STORE_PLUGIN: &str = "crates/fort-store/src/plugin";

/// Whether `rel` is in the Rust module at `module` (`<module>.rs` or under `<module>/`), so
/// `plugin` never matches `plugins.rs`.
pub fn in_module(rel: &str, module: &str) -> bool {
    rel.strip_prefix(module)
        .is_some_and(|rest| rest == ".rs" || rest.starts_with('/'))
}
/// Baseline for ARC-011/ARC-013 unless `--base` is given.
pub const DEFAULT_BASE: &str = "origin/main";

/// Which tables of a migrated database must carry `org_id` (design/15 S1, ARC-012).
#[derive(Debug, Clone, Copy)]
pub enum OrgScope {
    /// Every table except these install-scoped ones.
    AllExcept(&'static [&'static str]),
    /// Only these tables are tenant-scoped.
    Only(&'static [&'static str]),
}

impl OrgScope {
    /// Whether `table` must have `org_id`.
    pub fn is_tenant(self, table: &str) -> bool {
        match self {
            Self::AllExcept(names) => !names.contains(&table),
            Self::Only(names) => names.contains(&table),
        }
    }
}

/// One migration set and its S1 rule.
#[derive(Debug, Clone, Copy)]
pub struct SchemaSet {
    /// Directory under [`MIGRATIONS_DIR`].
    pub dir: &'static str,
    /// Tenant-scoped tables.
    pub scope: OrgScope,
}

/// design/15 §2.1.1 S1: install-scoped tables are `schema_meta`, `plugins`, `bundles` and the
/// ledger.db tables other than `streams`.
pub const SCHEMA_SETS: &[SchemaSet] = &[
    SchemaSet {
        dir: "state",
        scope: OrgScope::AllExcept(&["schema_meta", "plugins", "bundles"]),
    },
    SchemaSet {
        dir: "ledger",
        scope: OrgScope::Only(&["streams"]),
    },
];

/// Tables the migrator and SQLite create for themselves; never checked by ARC-012.
pub const SCHEMA_INTERNAL_PREFIXES: &[&str] = &["sqlite_", "_sqlx_"];

/// Ledger tables whose rows no migration may change (ARC-013 M003, LED-002).
pub const LEDGER_IMMUTABLE_TABLES: &[&str] = &["entries", "checkpoints"];

/// ARC-013: the marker that allows dropping one deprecated column.
pub const DESTRUCTIVE_MARKER: &str = "arc:destructive";
/// ARC-016: opens a block exempt from the portable lint (replaced wholesale for Postgres).
pub const DIALECT_BEGIN: &str = "arc:dialect sqlite begin";
/// ARC-016: closes a dialect block.
pub const DIALECT_END: &str = "arc:dialect sqlite end";
/// ARC-016: any comment starting with this is a dialect marker and must be one of the two.
pub const DIALECT_PREFIX: &str = "arc:dialect";

/// ARC-015: core SQL never names a table with this prefix.
pub const PLUGIN_TABLE_PREFIX: &str = "ext_";

/// Column types allowed by the portable subset (design/15 S4, §2.1.4).
pub const PORTABLE_TYPES: &[&str] = &["TEXT", "INTEGER", "BLOB"];
/// P001: rowid features.
pub const ROWID_WORDS: &[&str] = &[
    "AUTOINCREMENT",
    "ROWID",
    "_ROWID_",
    "OID",
    "LAST_INSERT_ROWID",
];
/// P002: SQLite-only functions (and the `GLOB` operator); `JSON…` functions are matched by prefix.
pub const SQLITE_ONLY_FUNCTIONS: &[&str] = &[
    "IFNULL",
    "IIF",
    "GLOB",
    "PRINTF",
    "INSTR",
    "GROUP_CONCAT",
    "TYPEOF",
    "RANDOMBLOB",
    "ZEROBLOB",
    "CHANGES",
    "TOTAL_CHANGES",
    "SQLITE_VERSION",
];
/// P002: prefix of the JSON functions.
pub const JSON_FUNCTION_PREFIX: &str = "JSON";
/// P003: date and time functions.
pub const DATE_FUNCTIONS: &[&str] = &[
    "DATE",
    "TIME",
    "DATETIME",
    "JULIANDAY",
    "STRFTIME",
    "UNIXEPOCH",
    "TIMEDIFF",
];
/// P003: date and time keywords.
pub const DATE_KEYWORDS: &[&str] = &["CURRENT_TIMESTAMP", "CURRENT_DATE", "CURRENT_TIME"];
/// P008: column-level conflict clauses (`ON CONFLICT <word>`).
pub const CONFLICT_RESOLUTIONS: &[&str] = &["ROLLBACK", "ABORT", "FAIL", "IGNORE", "REPLACE"];
/// P010: statements that change the connection or database file, never in a migration or
/// repository SQL.
pub const CONNECTION_STATEMENTS: &[&str] = &["ATTACH", "DETACH", "PRAGMA", "VACUUM"];
/// P010 exception: the SQLite backend's maintenance statements of design/15 §3.1/§3.2
/// (`PRAGMA integrity_check`/`optimize`/`incremental_vacuum`/`wal_checkpoint`,
/// `VACUUM INTO`) are backend operations, not schema or repository SQL (R109).
pub const MAINTENANCE_STATEMENTS: &[&str] = &["PRAGMA", "VACUUM"];
/// Store modules (see [`in_module`]) that may run [`MAINTENANCE_STATEMENTS`]. `PRAGMA
/// optimize` and `wal_checkpoint(TRUNCATE)` return no typed column, so `query!` cannot
/// describe them: these modules may also use plain sqlx calls under an
/// `allow(clippy::disallowed_methods)`, and their literals are linted all the same.
pub const STORE_MAINTENANCE: &[&str] = &[
    "crates/fort-store/src/sqlite/pool",
    "crates/fort-store/src/sqlite/migrate",
    "crates/fort-store/src/sqlite/backup",
    "crates/fort-store/src/sqlite/maintenance",
    "crates/fort-store/src/maintenance",
];
/// The crate the `query_file!` paths are relative to.
pub const STORE_CRATE: &str = "crates/fort-store";

/// P010: the SQLite catalogue (backend-specific; maintenance code only).
pub const CATALOGUE_TABLES: &[&str] = &[
    "SQLITE_SCHEMA",
    "SQLITE_MASTER",
    "SQLITE_TEMP_SCHEMA",
    "SQLITE_TEMP_MASTER",
];
/// P010: prefix of SQLite's pragma table-valued functions (`pragma_table_info(…)`).
pub const CATALOGUE_FUNCTION_PREFIX: &str = "PRAGMA_";
/// P001: the only table that may be `WITHOUT ROWID` (design/15 §2.1.4, R-19).
pub const WITHOUT_ROWID_TABLES: &[&str] = &["ocsf_seen"];

/// P006: identifiers that are reserved in SQLite or Postgres, plus the words design/15 S7
/// names. SQLite's list is the keywords it rejects as a bare column name (3.51); Postgres'
/// is its "reserved" and "reserved (can be function or type)" keywords.
pub const RESERVED_WORDS: &[&str] = &[
    "add",
    "all",
    "alter",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "autoincrement",
    "between",
    "binary",
    "both",
    "by",
    "case",
    "cast",
    "check",
    "collate",
    "collation",
    "column",
    "commit",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "default",
    "deferrable",
    "delete",
    "desc",
    "distinct",
    "do",
    "drop",
    "else",
    "end",
    "escape",
    "except",
    "exists",
    "false",
    "fetch",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "group",
    "having",
    "ilike",
    "in",
    "index",
    "initially",
    "inner",
    "insert",
    "intersect",
    "into",
    "is",
    "isnull",
    "join",
    "lateral",
    "leading",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "natural",
    "not",
    "nothing",
    "notnull",
    "null",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "outer",
    "overlaps",
    "placing",
    "primary",
    "references",
    "returning",
    "right",
    "select",
    "session_user",
    "set",
    "similar",
    "some",
    "symmetric",
    "system_user",
    "table",
    "tablesample",
    "then",
    "to",
    "trailing",
    "transaction",
    "true",
    "union",
    "unique",
    "update",
    "user",
    "using",
    "values",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
];

/// P006 / design/15 S7: table and index names never start with these.
pub const FORBIDDEN_NAME_PREFIXES: &[&str] = &["ext_", "sqlite_", "_"];

/// ARC-014 → ARC-009: crates whose public API is checked with `cargo public-api`.
pub const PUBLIC_API_CRATES: &[&str] = &["fort-store"];
/// Nightly used only to build rustdoc JSON for `cargo public-api` 0.52 (CI installs both).
pub const PUBLIC_API_NIGHTLY: &str = "nightly-2026-01-15";
/// Paths that may not appear in the store's public API (driver crates).
pub const PUBLIC_API_DENY_PATHS: &[&str] = &[
    "sqlx::",
    "sqlx_core::",
    "sqlx_sqlite::",
    "sqlx_postgres::",
    "libsqlite3_sys::",
    "rusqlite::",
];
/// Identifier segments (snake or camel case) naming the backend concepts ARC-009 lists. The
/// SQLite backend's own module names (`sqlite::pool`) are not concepts leaking into a
/// signature, so `pool` is not on the list.
pub const PUBLIC_API_DENY_WORDS: &[&str] = &["rowid", "pragma", "connection", "transaction"];
