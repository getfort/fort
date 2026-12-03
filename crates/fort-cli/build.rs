//! Compiles `proto/fort/v1` with protox into a descriptor set for proto3 JSON and YAML output
//! (design/06 §2.11). `fort-proto` writes one only into its own build directory, so the CLI
//! builds its own rather than change that crate's interface.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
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
