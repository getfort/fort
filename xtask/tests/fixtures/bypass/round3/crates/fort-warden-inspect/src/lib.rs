//! Grouped imports of a forbidden module's parent: ARC-003.

use std::{os};
use std::os::{unix};
use std::os::unix::{self};

pub fn f() {
    use std::{os::{unix}};
}
