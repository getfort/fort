//! A `mod` in a macro body resolves where the macro is invoked: OPM-003.

macro_rules! m {
    () => {
        #[path = "admin_tests.rs"]
        pub mod prod;
    };
}

pub mod inner {
    #[cfg(test)]
    mod admin_tests;
    m!();
}

/// An escaped character in a raw gRPC path.
pub const PATH: &str = "/fort\x2ev1.Daemon/Release";
