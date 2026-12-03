//! `StoreError`, with no driver type inside (ARC-009).
//!
//! The variants are design/15 §2.5.2 plus `NotImplemented` for skeleton bodies.

/// Every error a store operation returns. No driver type is inside (ARC-009).
///
/// A store method that returns an error wrote nothing: every method is one transaction.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// `SQLITE_BUSY` after `busy_timeout`.
    #[error("database busy")]
    Busy,
    /// A compare-and-swap update matched no row.
    #[error("conflict")]
    Conflict,
    /// The row does not exist.
    #[error("not found")]
    NotFound,
    /// A key, FK or CHECK rejected the write; names the index or constraint, e.g.
    /// `approvals_one_pending`, or a store-level rule such as `decision_binding_digest`.
    #[error("constraint: {0}")]
    Constraint(&'static str),
    /// The database was migrated by a newer binary (OPS-004).
    #[error("schema {found} newer than binary {supported}")]
    SchemaTooNew {
        /// Highest migration version applied to the database.
        found: i64,
        /// Highest migration version embedded in this binary.
        supported: i64,
    },
    /// The disk or database is full.
    #[error("storage full")]
    Full,
    /// Integrity failure, an unknown enum value was read, or a stored value fails its
    /// `fort-core` validation.
    #[error("corrupt")]
    Corrupt,
    /// Any other I/O or driver failure.
    #[error("io")]
    Io,
    /// The operation is a skeleton whose body lands in a later task.
    #[error("not implemented")]
    NotImplemented,
}
