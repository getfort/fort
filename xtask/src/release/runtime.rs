//! What every release binary links statically but `cargo tree` never shows (#212 gate 3, round
//! 1): Rust's standard library (`std`, `core`, `alloc`) and, on the `*-linux-musl` release
//! targets, musl libc and LLVM's libunwind, both shipped with the toolchain. The SBOM lists them,
//! and the notices carry their licences.

/// The pinned toolchain (`rust-toolchain.toml`); a test keeps the two equal.
pub const TOOLCHAIN: &str = "1.95.0";

/// The musl that [`TOOLCHAIN`] bundles for its `*-linux-musl` targets (Rust 1.93 and later bundle
/// musl 1.2.5). A toolchain bump revisits it, since the test above fails first.
pub const MUSL_VERSION: &str = "1.2.5";

/// musl's copyright line, from its `COPYRIGHT` file, which licenses musl as a whole under the
/// standard MIT licence.
pub const MUSL_COPYRIGHT: &str = "Copyright © 2005-2020 Rich Felker, et al.";

/// The licence of Rust's standard library.
pub const STD_LICENSE: &str = "MIT OR Apache-2.0";

/// The licence of LLVM's libunwind, which the toolchain links into its `*-linux-musl` binaries.
pub const UNWIND_LICENSE: &str = "Apache-2.0 WITH LLVM-exception";

/// One statically linked runtime component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    /// Name.
    pub name: &'static str,
    /// Version.
    pub version: String,
    /// SPDX licence expression.
    pub license: &'static str,
    /// Package URL.
    pub purl: String,
}

/// The runtime linked into a binary built by `rustc` (its `rustc -V` line) for `target`.
pub fn components(rustc: &str, target: &str) -> Result<Vec<Runtime>, String> {
    let version = rustc
        .split_whitespace()
        .nth(1)
        .filter(|v| rustc.starts_with("rustc ") && !v.is_empty())
        .ok_or_else(|| format!("`{rustc}` is not a `rustc -V` line"))?;
    let mut out = vec![Runtime {
        name: "rust-std",
        version: version.to_owned(),
        license: STD_LICENSE,
        purl: format!("pkg:generic/rust-std@{version}"),
    }];
    if target.ends_with("-linux-musl") {
        out.push(Runtime {
            name: "musl",
            version: MUSL_VERSION.to_owned(),
            license: "MIT",
            purl: format!("pkg:generic/musl@{MUSL_VERSION}"),
        });
        // LLVM's libunwind, from this toolchain's own musl target files: its version is the
        // toolchain's.
        out.push(Runtime {
            name: "llvm-libunwind",
            version: version.to_owned(),
            license: UNWIND_LICENSE,
            purl: format!("pkg:generic/llvm-libunwind@{version}"),
        });
    }
    Ok(out)
}
