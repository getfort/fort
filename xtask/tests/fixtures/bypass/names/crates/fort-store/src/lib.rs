//! Driver re-exports under other spellings: ARC-009.

pub use {sqlx};
use sqlx as db;
pub use db::SqlitePool;
pub use r#libsqlite3_sys::sqlite3;
