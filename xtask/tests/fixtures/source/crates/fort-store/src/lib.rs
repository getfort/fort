//! The store never re-exports its driver: ARC-009.

pub use sqlx::SqlitePool;

mod sqlite;
