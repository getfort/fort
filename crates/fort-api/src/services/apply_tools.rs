//! Tool-server spec hashes (decision F1). `ToolServerSpec::spec_hash` covers the server's and
//! its project's ids, which `commit_apply` assigns for new ones, and the referenced secret
//! versions. So an apply writes a placeholder for a new server (version 0, which the executor
//! never ensures), and [`refresh`] writes the real spec right after the commit. A failed refresh
//! leaves `tools_fresh` clear; a replay, a no-change apply, any later apply and start-up's
//! [`rehash_tool_servers`] repair it.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use fort_core::policy_ir::{BackendTarget, PolicyIr, ProjectName, ServerName, ToolServerIr};
use fort_core::toolhost::{BackendHost, SecretMeta, SecretName, SpecHash, ToolServerId};
use fort_core::{OrgId, ProjectId};
use fort_store::repos::{ProjectRepo, ToolSecretRepo, ToolServerRepo};
use fort_store::types::{Desired, SpecRefresh, ToolServerRecord};
use fort_toolhost::ToolServerSpec;
use sha2::{Digest, Sha256};

use super::apply_changes::{ApplyChanges, Delta, ServerDelta};
use super::apply_desired::ToolSpec;
use super::state::Services;
use crate::error::ApiError;

/// `tool_servers.spec_version` of a real spec: the JSON of [`ToolServerSpec`].
pub(crate) const TOOL_SPEC_VERSION: u32 = 1;

/// The spec of one server of the IR. It is the only builder: the executor decodes `spec_json`
/// and never builds a spec of its own, so both sides hash the same value. Every field comes
/// from the IR; toolhost's config only bounds them when the container is built.
pub(crate) fn spec(id: ToolServerId, project: ProjectId, ir: &ToolServerIr) -> ToolServerSpec {
    let backends = ir
        .backends
        .iter()
        .map(|b| match &b.target {
            BackendTarget::Host(host) => BackendHost::Host {
                host: host.clone(),
                ports: b.ports.clone(),
            },
            BackendTarget::Cidr(net) => BackendHost::Cidr {
                net: *net,
                ports: b.ports.clone(),
            },
        })
        .collect();
    ToolServerSpec {
        id,
        project,
        name: ir.name.clone(),
        image: ir.image.clone(),
        registry_auth: ir.registry_auth.clone(),
        port: ir.listen_port,
        path: ir.listen_path.clone(),
        command: ir.command.clone(),
        args: ir.args.clone(),
        run_as: ir.run_as,
        allow_root: ir.allow_root,
        env: ir
            .env
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
        credentials: ir.credentials.clone(),
        backends,
        resources: ir.resources,
        health: ir.health.clone(),
        mcp: ir.mcp.clone(),
        response_headers_timeout: ir.response_headers_timeout,
        // An applied bundle's tool server is never a probe's (design/16 §3.2).
        probe: None,
    }
}

/// The hash of the empty spec `{}` with no secrets, as `ToolServerSpec::spec_hash` frames it:
/// the hash of every placeholder row.
pub(crate) fn placeholder_hash() -> SpecHash {
    let mut h = Sha256::new();
    h.update(b"fort/toolserver/spec/v1");
    h.update([0]);
    h.update(b"{}");
    SpecHash::from_bytes(h.finalize().into())
}

/// The stored spec of server `id` with the versions of the credentials it injects, from
/// `metas` (metadata only, never `reveal`), as toolhost's `desired_hash` computes it. A
/// credential with no stored secret is `INTERNAL`: the compile checked it, so the store moved.
pub(crate) fn full_spec(
    id: ToolServerId,
    project: ProjectId,
    ir: &ToolServerIr,
    metas: &[SecretMeta],
) -> Result<ToolSpec, ApiError> {
    let spec = spec(id, project, ir);
    let mut versions: Vec<(SecretName, u32)> = Vec::with_capacity(spec.credentials.len());
    for c in &spec.credentials {
        let meta = metas
            .iter()
            .find(|m| m.name == c.secret)
            .ok_or(ApiError::Internal)?;
        versions.push((c.secret.clone(), meta.version));
    }
    Ok(ToolSpec {
        json: serde_json::to_string(&spec).map_err(|_| ApiError::Internal)?,
        version: TOOL_SPEC_VERSION,
        hash: spec.spec_hash(&versions),
    })
}

/// What the pre-commit spec of each server of an apply needs: the live rows and the secret
/// metadata of their projects, read before the commit.
#[derive(Debug, Default)]
pub(crate) struct PreCommit {
    rows: BTreeMap<(ProjectName, ServerName), ToolServerRecord>,
    metas: HashMap<ProjectId, Vec<SecretMeta>>,
}

impl PreCommit {
    /// Reads every live tool-server row of the projects `changes` names, by name.
    pub(crate) async fn read(
        s: &Services,
        changes: &ApplyChanges,
        project_ids: &BTreeMap<ProjectName, ProjectId>,
    ) -> Result<Self, ApiError> {
        let mut out = Self::default();
        if changes.tool_servers.is_empty() {
            return Ok(out);
        }
        let by_id: HashMap<&ProjectId, &ProjectName> =
            project_ids.iter().map(|(n, id)| (id, n)).collect();
        for row in s.deps.tool_servers.desired_all().await? {
            if let Some(name) = by_id.get(&row.project_id) {
                out.rows.insert(((*name).clone(), row.name.clone()), row);
            }
        }
        for t in changes
            .tool_servers
            .iter()
            .filter(|t| t.delta != Delta::Removed)
        {
            let Some(row) = out.rows.get(&(t.project.clone(), t.name.clone())) else {
                continue;
            };
            let project = row.project_id;
            if let Entry::Vacant(e) = out.metas.entry(project) {
                e.insert(s.deps.tool_secrets.list_meta(&project).await?);
            }
        }
        Ok(out)
    }

    /// The spec to write for `t`: the full spec when its row and project already exist, else
    /// the placeholder. A removed server keeps the spec its row holds.
    pub(crate) fn spec_for(&self, t: &ServerDelta) -> Result<ToolSpec, ApiError> {
        let row = self.rows.get(&(t.project.clone(), t.name.clone()));
        match row {
            Some(r) if t.delta == Delta::Removed => Ok(ToolSpec {
                json: r.spec_json.clone(),
                version: r.spec_version,
                hash: r.spec_hash,
            }),
            Some(r) => {
                let metas = self.metas.get(&r.project_id).map_or(&[][..], Vec::as_slice);
                full_spec(r.id, r.project_id, &t.ir, metas)
            }
            None => Ok(ToolSpec::placeholder(placeholder_hash())),
        }
    }
}

/// After a tool-secret rotation (`PutToolSecret`, SPA-377): under the apply mutex, refresh every
/// present server's spec hash against the active bundle, then trigger the reconciler. A failure
/// is the RPC's error after the write; the secret stays written, `tools_fresh` stays clear, and
/// the next apply, replay or start-up repairs it. It runs inline, on the write's own task, which
/// the drain admitted and waits for: a drain that starts after the write does not stop the
/// refresh (gate 3 round 10).
pub(crate) async fn refresh_after_rotation(s: &Arc<Services>) -> Result<(), ApiError> {
    let _guard = super::apply::lock(s).await?;
    let generation = s.tools_generation();
    let Some((_, _, ir)) = super::policy::active(s).await? else {
        // No bundle, so no tool server to refresh.
        s.mark_tools_fresh_at(generation);
        return Ok(());
    };
    refresh(s, &ir).await?;
    s.deps.reconcile.enqueue_all();
    Ok(())
}

/// Rewrites the spec of every present tool server of `active` (decision F1), clearing
/// `tools_fresh` first and setting it on success. Returns how many rows changed.
pub(crate) async fn refresh(s: &Services, active: &PolicyIr) -> Result<u32, ApiError> {
    let generation = s.tools_generation();
    let deps = &s.deps;
    let n = rehash_tool_servers(
        &*deps.tool_servers,
        &*deps.tool_secrets,
        &*deps.projects,
        active,
    )
    .await
    .inspect_err(|_| s.invalidate_tools())?;
    s.mark_tools_fresh_at(generation);
    Ok(n)
}

/// The start-up repair (for M08i): the spec and hash of every present tool server of `active`,
/// written where they differ from the row (a placeholder left by a crash or a failed refresh
/// included). A row whose server is not in `active` is skipped; `fort-probe`'s rows are not
/// returned by `desired_all`. Returns how many rows changed; any store error fails the call.
pub async fn rehash_tool_servers(
    tools: &dyn ToolServerRepo,
    secrets: &dyn ToolSecretRepo,
    projects: &dyn ProjectRepo,
    active: &PolicyIr,
) -> Result<u32, ApiError> {
    let rows: Vec<ToolServerRecord> = tools
        .desired_all()
        .await?
        .into_iter()
        .filter(|r| r.desired == Desired::Present)
        .collect();
    let mut names: HashMap<ProjectId, Option<ProjectName>> = HashMap::new();
    let mut metas: HashMap<ProjectId, Vec<SecretMeta>> = HashMap::new();
    let mut updates = Vec::new();
    for row in rows {
        if let Entry::Vacant(e) = names.entry(row.project_id) {
            e.insert(project_name(projects, &row.org_id, row.project_id).await?);
        }
        let name = names.get(&row.project_id).cloned().flatten();
        let Some(ir) = name
            .and_then(|n| active.projects.get(&n))
            .and_then(|p| p.tool_servers.get(&row.name))
        else {
            continue;
        };
        if let Entry::Vacant(e) = metas.entry(row.project_id) {
            e.insert(secrets.list_meta(&row.project_id).await?);
        }
        let m = metas.get(&row.project_id).map_or(&[][..], Vec::as_slice);
        let want = full_spec(row.id, row.project_id, ir, m)?;
        if want.json != row.spec_json
            || want.version != row.spec_version
            || want.hash != row.spec_hash
        {
            updates.push(SpecRefresh {
                id: row.id,
                spec_json: want.json,
                spec_version: want.version,
                spec_hash: want.hash,
            });
        }
    }
    if updates.is_empty() {
        return Ok(0);
    }
    Ok(tools.refresh_spec_hashes(&updates).await?)
}

async fn project_name(
    projects: &dyn ProjectRepo,
    org: &OrgId,
    id: ProjectId,
) -> Result<Option<ProjectName>, ApiError> {
    Ok(projects
        .resolve(org, &id.to_string())
        .await?
        .map(|p| p.name))
}
