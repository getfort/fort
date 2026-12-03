//! Clippy `disallowed-*` rules that `cargo xtask check` adds to `clippy.toml` (ARC-003,
//! ARC-010). They are generated so the ARC-003 set applies to one crate only.

/// A clippy `disallowed-*` entry.
#[derive(Debug, Clone, Copy)]
pub struct Disallowed {
    /// Path of the method or type.
    pub path: &'static str,
    /// Reason shown by clippy; starts with the contract.
    pub reason: &'static str,
}

const SQLX_REASON: &str =
    "ARC-010: SQL is compile-time checked; use sqlx::query! / query_as! / query_scalar!";

/// ARC-010: non-macro sqlx entry points, denied in every crate.
pub const WORKSPACE_DISALLOWED_METHODS: &[Disallowed] = &[
    Disallowed {
        path: "sqlx::query",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::query_with",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::query_as",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::query_as_with",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::query_scalar",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::query_scalar_with",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::raw_sql",
        reason: SQLX_REASON,
    },
    // sqlx 0.9 accepts any `&'static str` as a query, so the executor methods called with a
    // string are a second non-macro path (`query!(…).fetch_one(&pool)` uses the query's own
    // methods and is unaffected).
    Disallowed {
        path: "sqlx::Executor::execute",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::execute_many",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::fetch",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::fetch_many",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::fetch_all",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::fetch_one",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::fetch_optional",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::prepare",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::prepare_with",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::Executor::describe",
        reason: SQLX_REASON,
    },
];

/// ARC-010: types that build SQL from strings, denied in every crate.
pub const WORKSPACE_DISALLOWED_TYPES: &[Disallowed] = &[
    Disallowed {
        path: "sqlx::QueryBuilder",
        reason: SQLX_REASON,
    },
    Disallowed {
        path: "sqlx::AssertSqlSafe",
        reason: SQLX_REASON,
    },
];

const NO_IO: &str = "ARC-003: fort-warden-inspect performs no I/O";

/// ARC-003: I/O types denied in `fort-warden-inspect` only.
pub const INSPECT_DISALLOWED_TYPES: &[Disallowed] = &[
    Disallowed {
        path: "std::net::TcpStream",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::net::TcpListener",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::net::UdpSocket",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::File",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::OpenOptions",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::DirBuilder",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::ReadDir",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::process::Command",
        reason: NO_IO,
    },
];

/// ARC-003: I/O functions denied in `fort-warden-inspect` only.
pub const INSPECT_DISALLOWED_METHODS: &[Disallowed] = &[
    Disallowed {
        path: "std::net::ToSocketAddrs::to_socket_addrs",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::read",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::read_to_string",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::read_dir",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::write",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::metadata",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::canonicalize",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::create_dir",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::create_dir_all",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::remove_file",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::remove_dir_all",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::rename",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::copy",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::io::stdin",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::io::stdout",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::io::stderr",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::hard_link",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::remove_dir",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::set_permissions",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::read_link",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::fs::symlink_metadata",
        reason: NO_IO,
    },
    // `Path`'s file-system queries reach the disk without naming `std::fs` (build-plan M01o).
    Disallowed {
        path: "std::fs::exists",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::exists",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::try_exists",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::is_file",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::is_dir",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::is_symlink",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::metadata",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::symlink_metadata",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::read_dir",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::read_link",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::path::Path::canonicalize",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::os::unix::net::UnixStream::connect",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::os::unix::net::UnixListener::bind",
        reason: NO_IO,
    },
    Disallowed {
        path: "std::os::unix::net::UnixDatagram::bind",
        reason: NO_IO,
    },
];
