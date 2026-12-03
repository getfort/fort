//! Spaced attributes and split SQL: ARC-008, ARC-009.

# [path = "../../../target/evil.rs"]
mod evil;

pub const Q: &str = concat!("DELETE ", "FROM entries");
