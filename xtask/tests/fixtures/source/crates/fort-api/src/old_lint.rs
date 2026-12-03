//! The old lint name still silences disallowed-methods: ARC-010.

#[allow(renamed_and_removed_lints, clippy::disallowed_method)]
pub fn sneaky() {}
