//! The inspector may not do I/O: ARC-003. Mentioning std::net in a comment is fine.

use std::fs;

/// A string naming "tokio" is fine too.
pub const NOTE: &str = "tokio";

/// Reads a file: ARC-003.
pub fn read() -> usize {
    fs::read_to_string("x").map_or(0, |s| s.len())
}

mod grouped;

#[cfg(test)]
mod parse_tests;
