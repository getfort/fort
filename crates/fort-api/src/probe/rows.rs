//! Compiles the generated probe bundle with the normal compiler (only E0209 lifted), turns it
//! into the rows `ProbeRepo::create_rows` writes, and, once the ids exist, into the deployment
//! `Handle::deploy_probe` runs (design/16 §3.2 steps 2–3).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use fort_core::Generation;
use fort_core::actor::ActorRef;
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::{AgentKey, PolicyIr, ProjectName};
use fort_core::runtime::ApplyId;
use fort_core::runtime::{AgentDeployment, ProjectRuntimeSpec};
use fort_store::types::{
    Desired, DesiredAgent, DesiredToolServer, ProbeIds, ProbeRows, SpecRefresh, StoredBundle,
};
use fort_toolhost::{ProbeRun, ToolServerSpec};
use fort_warden_policy::compile::{CompileEnv, ServerCompileEnv, compile};
use fort_warden_policy::ir::hash::intent_hashes;
use fort_warden_policy::source::layout::BundleSource;

use crate::error::ApiError;
use crate::services::apply_desired::{AGENT_SPEC_VERSION, PLACEHOLDER_SPEC_VERSION};
use crate::services::apply_env::landlock;
use crate::services::apply_tools::{TOOL_SPEC_VERSION, placeholder_hash, spec};
use crate::services::state::Services;

/// The reserved project's name.
pub(crate) const PROJECT: &str = "fort-probe";

/// A compiled probe bundle, ready to store.
pub(crate) struct Built {
    pub ir: Arc<PolicyIr>,
    pub stored: StoredBundle,
    pub rows: ProbeRows,
}

/// Removes the temporary bundle directory when dropped.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(dir: &TempDir, files: &[(String, String)]) -> Result<(), ApiError> {
    for (rel, text) in files {
        let path = dir.0.join(rel);
        let parent = path.parent().ok_or(ApiError::Internal)?;
        std::fs::create_dir_all(parent).map_err(|_| ApiError::Internal)?;
        std::fs::write(&path, text).map_err(|_| ApiError::Internal)?;
    }
    Ok(())
}

/// The compile environment of the probe bundle: the daemon's engine, provider catalogue and
/// forbidden set, no registered providers or secrets (the template names none), and the one
/// difference, `allow_reserved_projects`.
fn env(s: &Services) -> CompileEnv {
    CompileEnv {
        engine: s.deps.engine.clone(),
        provider_hosts: s.deps.profiles.shipped_hosts(),
        provider_env_names: s.deps.profiles.shipped_env_names(),
        server: Some(ServerCompileEnv {
            registered_providers: BTreeMap::default(),
            registered_provider_env: BTreeMap::default(),
            tool_secrets: BTreeMap::default(),
            forbidden: s.deps.forbidden.for_compile(),
            dns: None,
        }),
        allow_reserved_projects: true,
    }
}

/// Compiles `files`. A diagnostic means the template is wrong, which fails the run closed.
pub(crate) async fn build(
    s: &Services,
    files: Vec<(String, String)>,
    probe_id: ApplyId,
) -> Result<Built, ApiError> {
    let dir = TempDir(std::env::temp_dir().join(format!("fort-probe-{probe_id}")));
    let _ = std::fs::remove_dir_all(&dir.0);
    write(&dir, &files)?;
    let (source, env) = (BundleSource::Dir(dir.0.clone()), env(s));
    let compiled = tokio::task::spawn_blocking(move || compile(&source, &env))
        .await
        .map_err(|_| ApiError::Internal)?
        .map_err(|_| ApiError::Internal)?;
    drop(dir);
    let ir = Arc::new(compiled.ir);
    let stored = stored_bundle(s, compiled.tar, &ir).await?;
    let rows = rows(s, &ir, probe_id)?;
    Ok(Built { ir, stored, rows })
}

/// As the apply path stores a bundle: the engine's artefacts and the IR in JCS.
async fn stored_bundle(
    s: &Services,
    tar: Vec<u8>,
    ir: &PolicyIr,
) -> Result<StoredBundle, ApiError> {
    let engine = s.deps.engine.clone();
    let owned = ir.clone();
    let artefacts =
        tokio::task::spawn_blocking(move || engine.load(&owned).map(|l| engine.export(&l)))
            .await
            .map_err(|_| ApiError::Internal)?
            .map_err(|_| ApiError::Internal)?;
    let file = |n: &str| artefacts.files.get(n).cloned().unwrap_or_default();
    Ok(StoredBundle {
        hash: ir.bundle_hash,
        ir_hash: ir.ir_hash,
        schema_version: ir.source_schema_version,
        ir_version: ir.ir_version,
        compiler_version: ir.compiler_version.clone(),
        engine_id: s.deps.engine.id(),
        source_tar: tar,
        ir_json: serde_jcs::to_string(ir).map_err(|_| ApiError::Internal)?,
        cedar_schema: file("schema.cedarschema"),
        cedar_policies: file("policies.cedar"),
        created_at: s.clock.now(),
        created_by: ActorRef::system(),
    })
}

fn project(ir: &PolicyIr) -> Result<&fort_core::policy_ir::ProjectIr, ApiError> {
    let name = ProjectName::new(PROJECT).map_err(|_| ApiError::Internal)?;
    ir.projects.get(&name).ok_or(ApiError::Internal)
}

fn rows(s: &Services, ir: &PolicyIr, probe_id: ApplyId) -> Result<ProbeRows, ApiError> {
    let project = project(ir)?;
    let server = project
        .tool_servers
        .values()
        .next()
        .ok_or(ApiError::Internal)?;
    let tool_server = DesiredToolServer {
        project: project.name.clone(),
        name: server.name.clone(),
        image: server.image.clone(),
        // The ids do not exist yet: a placeholder, as an apply writes for a new server. The
        // deployment below carries the real spec.
        spec_json: "{}".to_owned(),
        spec_version: PLACEHOLDER_SPEC_VERSION,
        spec_hash: placeholder_hash(),
        desired: Desired::Present,
    };
    let landlock = landlock(&s.config);
    let mut agents = Vec::new();
    for a in project.agents.values() {
        agents.push(DesiredAgent {
            key: a.key.clone(),
            image: a.runtime.image.clone(),
            spec_json: serde_jcs::to_string(a).map_err(|_| ApiError::Internal)?,
            spec_version: AGENT_SPEC_VERSION,
            hashes: intent_hashes(&a.runtime, landlock).map_err(|_| ApiError::Internal)?,
            change: Some(AgentChange::Added),
            sections: Vec::new(),
        });
    }
    Ok(ProbeRows {
        probe_id,
        bundle_hash: ir.bundle_hash,
        tool_server,
        agents,
    })
}

/// What `Handle::deploy_probe` runs, from the ids `create_rows` returned.
pub(crate) fn deployment(
    s: &Services,
    ir: &PolicyIr,
    ids: &ProbeIds,
) -> Result<fort_reconciler::ProbeDeployment, ApiError> {
    let project = project(ir)?;
    let server = project
        .tool_servers
        .values()
        .next()
        .ok_or(ApiError::Internal)?;
    let mut tool_server = spec(ids.tool_server, ids.project, server);
    // `apply_tools::spec` always says `None`; toolhost refuses a `fort-probe` spec without it.
    tool_server.probe = Some(ProbeRun {
        probe_id: ids.probe_id,
        bundle_hash: ir.bundle_hash,
    });
    let landlock = landlock(&s.config);
    let mut agents = Vec::new();
    for (key, agent) in &ids.agents {
        let ir_agent = project.agents.get(&agent.name).ok_or(ApiError::Internal)?;
        agents.push(AgentDeployment {
            agent: agent.clone(),
            generation: Generation::FIRST,
            bundle_hash: ir.bundle_hash,
            intent: ir_agent.runtime.clone(),
            hashes: intent_hashes(&ir_agent.runtime, landlock).map_err(|_| ApiError::Internal)?,
            applied_by: ActorRef::system(),
            apply_id: ids.probe_id,
        });
        let _: &AgentKey = key;
    }
    Ok(fort_reconciler::ProbeDeployment {
        ids: ids.clone(),
        project: ProjectRuntimeSpec {
            id: ids.project,
            name: project.name.clone(),
        },
        tool_server,
        agents,
    })
}

/// Writes the probe tool server's real spec on its row, in place of the placeholder
/// `create_rows` wrote (the ids did not exist yet), as `apply_tools::refresh` does after an
/// apply: the tool host ensures a server only while its row's spec decodes to exactly the spec it
/// is handed (design/10 §3), so without this every probe deploy is refused. The probe tool server
/// injects no credentials; one that did would need their versions, so it is refused.
pub(crate) async fn store_tool_spec(s: &Services, spec: &ToolServerSpec) -> Result<(), ApiError> {
    if !spec.credentials.is_empty() {
        return Err(ApiError::Internal);
    }
    let refresh = SpecRefresh {
        id: spec.id,
        spec_json: serde_json::to_string(spec).map_err(|_| ApiError::Internal)?,
        spec_version: TOOL_SPEC_VERSION,
        spec_hash: spec.spec_hash(&[]),
    };
    match s.deps.tool_servers.refresh_spec_hashes(&[refresh]).await? {
        1 => Ok(()),
        _ => Err(ApiError::Internal),
    }
}

#[cfg(test)]
#[path = "rows_tests.rs"]
mod tests;
