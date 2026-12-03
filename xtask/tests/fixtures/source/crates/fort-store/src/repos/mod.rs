//! SQL built from strings: ARC-010.

/// Builds a DELETE at run time.
pub fn delete(table: &str) -> String {
    format!("DELETE FROM {table} WHERE id = ?1")
}

/// Plain store SQL in a string is the store's business.
pub const OK: &str = "SELECT id FROM agents";
