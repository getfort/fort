//! Escaped SQL: ARC-009.

pub const A: &str = "DELETE \x46ROM entries";
pub const B: &str = "delete\u{20}from entries";
