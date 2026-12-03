//! Compiles `proto/fort/v1` with protox into a descriptor set, which the authz layer decodes
//! requests with (design/06 §2.6). `fort-proto` writes one only into its own build directory,
//! so the API builds its own rather than change that crate's interface. It also declares the
//! test-only `test_probe_escape` cfg of `doctor --probe` (M16b); the cfg itself comes from
//! `RUSTFLAGS='--cfg test_probe_escape'` in M18d's test build only.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rustc-check-cfg=cfg(test_probe_escape)");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    let root = manifest.join("../../proto");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    for entry in fs::read_dir(root.join("fort/v1"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "proto") {
            files.push(path);
        }
    }
    files.sort();
    let mut compiler = protox::Compiler::new([&root])?;
    compiler.include_imports(true).open_files(&files)?;
    fs::write(
        out.join("fort_v1_descriptor.bin"),
        compiler.descriptor_pool().encode_to_vec(),
    )?;
    Ok(())
}
