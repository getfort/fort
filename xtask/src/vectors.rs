//! `cargo xtask vectors`: re-checks the shared test vectors byte for byte on this machine
//! (MCP-010). The vectors are committed JSON (`xtask/vectors/canonical/grant_v1.json`, made by
//! its `gen.py`, and the ledger's `call` vector); the Rust tests that read them carry `_vectors`
//! in their names. A failing or missing test run is an error, never a pass.

use std::path::Path;

use crate::cmd;
use crate::report::{Result, XtaskError};

/// The test-name filter: `mcp_003_vectors`, `mcp_004_vectors`, `mcp_007_reject_vectors`.
const FILTER: &str = "_vectors";

/// Runs the vector tests of `fort-warden-inspect`.
pub fn run() -> Result<()> {
    run_at(&crate::root::current()?)
}

/// Runs the vector tests in the invocation's already selected source workspace.
pub fn run_at(root: &Path) -> Result<()> {
    let mut command = cmd::cargo();
    command.current_dir(root);
    command.args([
        "test",
        "--locked",
        "-p",
        "fort-warden-inspect",
        "--lib",
        "--",
        FILTER,
    ]);
    if cmd::status(&mut command)? {
        Ok(())
    } else {
        Err(XtaskError::Command {
            command: format!("cargo test -p fort-warden-inspect --lib -- {FILTER}"),
            detail: "a vector does not reproduce byte for byte".into(),
        })
    }
}
