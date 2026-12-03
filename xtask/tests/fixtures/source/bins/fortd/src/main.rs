//! A binary with logic in it: ARC-004.

/// Unrestricted `pub` in a bin.
pub fn helper() {}

pub(crate) fn wiring() {}

fn main() {
    wiring();
    helper();
}
