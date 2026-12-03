//! What a module tree can reach: ARC-008.

#[path = ".hid/mod.rs"]
mod hid;

#[cfg_attr(unix, path = "../../../third_party/out.rs")]
mod out;

#[path = "sub/../sneaky.rs"]
mod sneaky;

include!("x.in");

pub const Q: &str = include_str!("q.sql");

pub const S: &str = include_str!(concat!("q", ".sql"));

macro_rules! inc {
    ($p:literal) => {
        include!($p)
    };
}

#[doc = include_str!("../README.md")]
pub fn documented() {}

#[path = "fine.rs"]
mod fine;
