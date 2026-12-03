//! Compiles `proto/fort/v1` with protox, runs the RBAC-003 method-rule check, checks the
//! committed `src/permissions.rs` against it, writes the descriptor set and generates the tonic
//! code (design/06 §2.6). Any RPC without a valid permission or scope fails the build, naming
//! the method; so does a stale `src/permissions.rs` (`FORT_PROTO_BLESS=1` rewrites it).

// Under tests/ so that build.rs and the rbac_003 tests both reach it with a `#[path]` at or
// below their own directory (ARC-008).
#[path = "tests/build_check/rules_check.rs"]
mod rules_check;

use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use fort_core::identity::Permission;

/// Messages with a hand-written, redacting `Debug` in `src/redact.rs` (SEC-002).
const REDACTED: &[&str] = &[
    ".fort.v1.Approval",
    ".fort.v1.BeginApplyStepUpResponse",
    ".fort.v1.BeginDecisionResponse",
    ".fort.v1.ExportLedgerResponse",
    ".fort.v1.GetToolLogsResponse",
    ".fort.v1.IssueTokenResponse",
    ".fort.v1.LedgerEntry",
    ".fort.v1.LinkSlackUserResponse",
    ".fort.v1.PutToolSecretRequest",
    ".fort.v1.SecretPart",
    ".fort.v1.StageLocalAccountResponse",
];

fn main() -> Result<(), Box<dyn Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    let root = manifest.join("../../proto");
    println!("cargo:rerun-if-changed={}", root.display());
    let files = proto_files(&root.join("fort/v1"))?;

    let mut compiler = protox::Compiler::new([&root])?;
    compiler.include_imports(true).open_files(&files)?;
    let pool = compiler.descriptor_pool();

    let catalogue: Vec<(&str, bool)> = Permission::ALL
        .iter()
        .map(|p| (p.as_str(), p.global_only()))
        .collect();
    let rules = rules_check::check(&pool, &catalogue).map_err(|errors| {
        BuildError(format!(
            "RBAC-003: every RPC needs a valid (fort.v1.permission) and (fort.v1.scope):\n  {}",
            errors.join("\n  ")
        ))
    })?;
    // `Permission`'s derived `Debug` is its variant name; a custom `Debug` would make the
    // generated table fail to compile (closed, never a wrong permission).
    let variants: Vec<(&str, String)> = Permission::ALL
        .iter()
        .map(|p| (p.as_str(), format!("{p:?}")))
        .collect();
    committed_table(
        &manifest.join("src/permissions.rs"),
        &rules_check::render(&rules, &variants)?,
    )?;
    // For the authz layer's request decoding (design/06 §2.6, M08g).
    fs::write(out.join("fort_v1_descriptor.bin"), pool.encode_to_vec())?;

    tonic_prost_build::configure()
        .skip_debug(REDACTED)
        // Secret chunks are `Bytes`, so the CLI sends views of its wiped buffers and makes no
        // unwiped copy (PRV-004, SPA-393). Other bytes fields stay `Vec<u8>`.
        .bytes(".fort.v1.PutToolSecretRequest.chunk")
        .bytes(".fort.v1.SecretPart.chunk")
        .compile_fds(compiler.file_descriptor_set())?;
    Ok(())
}

/// Every `.proto` file in `dir`, sorted, each registered for `rerun-if-changed`.
fn proto_files(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "proto") {
            println!("cargo:rerun-if-changed={}", path.display());
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// `src/permissions.rs` must equal the rendered table. `FORT_PROTO_BLESS=1` rewrites it
/// instead, never in CI (where a rewrite would hide a stale committed table).
fn committed_table(path: &Path, rendered: &str) -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-env-changed=FORT_PROTO_BLESS");
    println!("cargo:rerun-if-env-changed=CI");
    let committed = fs::read_to_string(path).ok();
    if committed.as_deref() == Some(rendered) {
        return Ok(());
    }
    let bless = std::env::var("FORT_PROTO_BLESS").is_ok_and(|v| v == "1");
    if bless && std::env::var_os("CI").is_none() {
        fs::write(path, rendered)?;
        return Ok(());
    }
    Err(BuildError(format!(
        "RBAC-003: {} does not match proto/fort/v1; run `FORT_PROTO_BLESS=1 cargo build -p fort-proto` locally and commit it",
        path.display()
    ))
    .into())
}

/// A build failure; `Debug` prints the text as is, since `main` reports errors with it.
struct BuildError(String);

impl fmt::Debug for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for BuildError {}
