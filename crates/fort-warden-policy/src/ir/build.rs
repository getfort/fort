//! The `PolicyIr` builder over the core IR types (design/01 §3.1 step 7, R69).

use std::collections::BTreeMap;

use fort_core::BundleHash;
use fort_core::policy_ir::{
    CompilerVersion, IR_VERSION, IrHash, PolicyIr, ProjectIr, ProjectName, TOOLS_CALL,
};

use super::hash::{HashError, ir_hash};
use super::runtime::derive_runtime;

/// What the compiler hands the builder: resolved projects whose agents carry the schema part of
/// their runtime intent (image, argv, user env, resources, restart, binaries, providers, egress).
#[derive(Clone, Debug)]
pub struct IrParts {
    /// `fort.yaml` `schema_version`.
    pub source_schema_version: u32,
    /// The canonical bundle's hash (POL-001).
    pub bundle_hash: BundleHash,
    /// Projects by name.
    pub projects: BTreeMap<ProjectName, ProjectIr>,
}

/// Why the builder refused its input: a compiler bug (E0901), never a user error.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum IrBuildError {
    /// The input breaks an IR invariant.
    #[error("inconsistent IR input: {0}")]
    Inconsistent(String),
    /// The IR could not be hashed.
    #[error(transparent)]
    Hash(#[from] HashError),
}

/// The compiler version written into every IR.
pub const COMPILER_VERSION: &str = concat!("fort-warden-policy@", env!("CARGO_PKG_VERSION"));

/// Builds the IR: checks map keys against names, sorts and deduplicates every agent's rules by
/// id (a ruleset listed and also `applies_to: all` appears once), derives every agent's
/// [`RuntimeIntent`](super::runtime::RuntimeIntent) and computes `ir_hash`. The input carries
/// the user's env only: a built IR's agents already hold the injected `FORT_*` variables, so
/// they cannot be built again.
pub fn build_ir(parts: IrParts) -> Result<PolicyIr, IrBuildError> {
    let fail = |m: String| IrBuildError::Inconsistent(m);
    let mut projects = parts.projects;
    for (name, project) in &mut projects {
        if &project.name != name {
            return Err(fail(format!("project key {name}")));
        }
        let snapshot = project.clone();
        for (agent_name, agent) in &mut project.agents {
            if &agent.key.agent != agent_name || agent.key.project != *name {
                return Err(fail(format!("agent key {name}/{agent_name}")));
            }
            for (server, access) in &mut agent.tool_access {
                if &access.server != server
                    || access.methods.iter().any(|m| m.as_str() == TOOLS_CALL)
                {
                    return Err(fail(format!("{}: tool access {server}", agent.key)));
                }
                access.rules.sort_by(|a, b| a.id.cmp(&b.id));
                access.rules.dedup();
                if access
                    .rules
                    .windows(2)
                    .any(|w| matches!(w, [a, b] if a.id == b.id))
                {
                    return Err(fail(format!("{}: one rule id, two rules", agent.key)));
                }
            }
            agent.runtime = derive_runtime(&snapshot, agent)?;
        }
    }
    let compiler_version = CompilerVersion::new(COMPILER_VERSION)
        .map_err(|e| fail(format!("compiler version: {e}")))?;
    let mut ir = PolicyIr {
        ir_version: IR_VERSION,
        source_schema_version: parts.source_schema_version,
        compiler_version,
        bundle_hash: parts.bundle_hash,
        ir_hash: IrHash::from_bytes([0; 32]),
        projects,
    };
    ir.ir_hash = ir_hash(&ir)?;
    Ok(ir)
}

#[cfg(test)]
#[path = "build_tests.rs"]
mod tests;
