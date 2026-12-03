//! A macro-built `mod` could load a test-named file into production: nothing is test-only.

macro_rules! load {
    ($name:ident) => {
        mod $name;
    };
}

load!(store_tests);

#[cfg(test)]
mod store_tests;
