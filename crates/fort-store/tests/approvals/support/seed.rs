//! The rows the suites need from tables whose SQLite repositories are not written yet (M08f,
//! M07e): projects, bundles, applies, agents, sandboxes and users, inserted with plain SQL.
//! Only the methods the suites call do anything; the rest return `NotImplemented`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::identity::{BindingId, TokenId, TokenPrefix};
use fort_core::identity::{IssuerUrl, PrincipalKind, RoleName, SlackTeamId, SlackUserId};
use fort_core::ledger::SystemRecord;
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::toolhost::ToolServerId;
use fort_core::{
    AgentId, AgentRef, BundleHash, Generation, OrgId, PrincipalId, ProjectId, SandboxId,
};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, IdentityRepo, ProbeRepo, SandboxMapRepo};
use fort_store::types::{
    ActiveBundle, AdminHolders, AgentQuery, AgentRecord, AgentStatus, AgentTransition, ApplyRecord,
    ApplyState, AuthzSnapshot, BeginGeneration, BindOutcome, Binding, BindingFilter, BundleSummary,
    CommitApply, DeletedServiceAccount, Desired, DesiredAgent, LinkSandbox, NewBinding,
    NewServiceAccount, NewToken, NewUser, OpKind, OpState, Page, PageOf, Principal,
    PrincipalFilter, ProbeIds, ProbeRows, RecordPolicy, Role, RuntimeOp, SandboxRecord, StageApply,
    StoredBundle, StoredToken, TimestampMs, TokenInfo, UserSeen,
};
use sqlx::Row;
use ulid::Ulid;

use super::harness::Harness;

type R<T> = Result<T, StoreError>;

#[allow(clippy::needless_pass_by_value, reason = "the `map_err` adapter")]
fn io(e: sqlx::Error) -> StoreError {
    eprintln!("seed statement failed: {e}");
    StoreError::Io
}

/// Implements a fixture trait for [`Harness`]: a method with `=> f` calls `f(self, args..)`,
/// any other returns `NotImplemented`.
macro_rules! seeded {
    ($tr:ident { $(fn $name:ident(&self $(, $arg:ident: $argty:ty)*) -> $ret:ty $(=> $f:path)?;)* }) => {
        #[async_trait]
        impl $tr for Harness {
            $(async fn $name(&self $(, $arg: $argty)*) -> Result<$ret, StoreError> {
                seeded!(@body self ($($arg),*) $($f)?)
            })*
        }
    };
    (@body $s:ident ($($arg:ident),*) $f:path) => { $f($s $(, $arg)*).await };
    (@body $s:ident ($($arg:ident),*)) => {{ let _ = ($($arg,)*); Err(StoreError::NotImplemented) }};
}

async fn put_bundle(h: &Harness, b: &StoredBundle) -> R<()> {
    sqlx::query(
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version, \
         engine_id, source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (hash) DO NOTHING",
    )
    .bind(b.hash.as_bytes().as_slice())
    .bind(b.ir_hash.as_bytes().as_slice())
    .bind(i64::from(b.schema_version))
    .bind(i64::from(b.ir_version))
    .bind(b.compiler_version.as_str())
    .bind(b.engine_id.as_str())
    .bind(&b.source_tar)
    .bind(&b.ir_json)
    .bind(&b.cedar_schema)
    .bind(&b.cedar_policies)
    .bind(b.created_at.as_millis())
    .bind(b.created_by.as_str())
    .execute(&h.raw)
    .await
    .map_err(io)?;
    Ok(())
}

async fn stage_apply(h: &Harness, s: StageApply) -> R<ApplyRecord> {
    put_bundle(h, &s.bundle).await?;
    sqlx::query(
        "INSERT INTO applies (id, bundle_hash, applied_by, state, diff_json, diff_version, \
         created_at) VALUES (?, ?, ?, 'staged', ?, ?, ?)",
    )
    .bind(s.apply_id.to_string())
    .bind(s.bundle.hash.as_bytes().as_slice())
    .bind(s.applied_by.as_str())
    .bind(&s.diff_json)
    .bind(i64::from(s.diff_version))
    .bind(s.now.as_millis())
    .execute(&h.raw)
    .await
    .map_err(io)?;
    Ok(ApplyRecord {
        id: s.apply_id,
        org_id: s.org_id,
        bundle_hash: s.bundle.hash,
        previous_hash: None,
        applied_by: s.applied_by,
        authorised_by: None,
        request_id: s.request_id,
        state: ApplyState::Staged,
        diff_json: s.diff_json,
        diff_version: s.diff_version,
        created_at: s.now,
        finished_at: None,
        abort_reason: String::new(),
    })
}

/// Inserts the project if it is new; its id.
async fn project(h: &Harness, name: &str, now: TimestampMs) -> R<ProjectId> {
    let existing: Option<String> = sqlx::query_scalar("SELECT id FROM projects WHERE name = ?")
        .bind(name)
        .fetch_optional(&h.raw)
        .await
        .map_err(io)?;
    if let Some(id) = existing {
        return id.parse().map_err(|_| StoreError::Corrupt);
    }
    let id = ProjectId::from_ulid(Ulid::generate());
    sqlx::query(
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, \
         updated_at) VALUES (?, ?, ?, 'present', 'ready', ?, ?)",
    )
    .bind(id.to_string())
    .bind(name)
    .bind(name)
    .bind(now.as_millis())
    .bind(now.as_millis())
    .execute(&h.raw)
    .await
    .map_err(io)?;
    Ok(id)
}

/// Inserts one agent of `bundle`, last changed by `apply` (`None` for a probe agent).
async fn agent(
    h: &Harness,
    a: &DesiredAgent,
    bundle: BundleHash,
    apply: Option<ApplyId>,
    now: TimestampMs,
) -> R<AgentRef> {
    let project_id = project(h, a.key.project.as_str(), now).await?;
    let id = AgentId::from_ulid(Ulid::generate());
    sqlx::query(
        "INSERT INTO agents (id, project_id, name, image_digest, spec_json, spec_version, \
         intent_static_hash, intent_network_hash, bundle_hash, policy_apply_id, desired, status, \
         created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'present', 'pending', ?, ?)",
    )
    .bind(id.to_string())
    .bind(project_id.to_string())
    .bind(a.key.agent.as_str())
    .bind(a.image.to_string())
    .bind(&a.spec_json)
    .bind(i64::from(a.spec_version))
    .bind(a.hashes.static_hash.as_slice())
    .bind(a.hashes.network_hash.as_slice())
    .bind(bundle.as_bytes().as_slice())
    .bind(apply.map(|x| x.to_string()))
    .bind(now.as_millis())
    .bind(now.as_millis())
    .execute(&h.raw)
    .await
    .map_err(io)?;
    let agent = AgentRef {
        id,
        project_id,
        project_name: a.key.project.clone(),
        name: a.key.agent.clone(),
    };
    let rec = AgentRecord {
        agent: agent.clone(),
        org_id: OrgId::default(),
        image: a.image.clone(),
        spec_json: a.spec_json.clone(),
        spec_version: a.spec_version,
        hashes: a.hashes,
        bundle_hash: bundle,
        policy_apply_id: apply,
        widening_apply_id: None,
        generation: None,
        desired: Desired::Present,
        status: AgentStatus::Pending,
        status_reason: String::new(),
        stopped: false,
        restart_request: None,
        last_restart_count: 0,
        stable_restart_count: None,
        stable_since: None,
        failure_count: 0,
        failure_window_start: None,
        next_attempt_at: None,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    h.agents.lock().expect("agents").insert(id, rec);
    Ok(agent)
}

async fn commit_apply(h: &Harness, c: CommitApply) -> R<(ApplyRecord, AgentIds)> {
    let row = sqlx::query("SELECT bundle_hash FROM applies WHERE id = ?")
        .bind(c.apply_id.to_string())
        .fetch_one(&h.raw)
        .await
        .map_err(io)?;
    let hash: Vec<u8> = row.get(0);
    let bundle = BundleHash::from_bytes(hash.try_into().map_err(|_| StoreError::Corrupt)?);
    let mut ids = BTreeMap::new();
    for a in &c.agents {
        let r = match moved(h, a, c.apply_id).await? {
            Some(r) => r,
            None => agent(h, a, bundle, Some(c.apply_id), c.now).await?,
        };
        ids.insert(a.key.clone(), r);
    }
    sqlx::query("UPDATE applies SET state = 'committed', finished_at = ? WHERE id = ?")
        .bind(c.now.as_millis())
        .bind(c.apply_id.to_string())
        .execute(&h.raw)
        .await
        .map_err(io)?;
    let rec = ApplyRecord {
        id: c.apply_id,
        org_id: c.org_id,
        bundle_hash: bundle,
        previous_hash: None,
        applied_by: fort_core::ActorRef::system(),
        authorised_by: None,
        request_id: None,
        state: ApplyState::Committed,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        created_at: c.now,
        finished_at: Some(c.now),
        abort_reason: String::new(),
    };
    Ok((rec, ids))
}

/// An agent the store already has: a later apply moves only its `policy_apply_id` (the suites'
/// later applies change rules only, so the runtime bundle stays, R9).
async fn moved(h: &Harness, a: &DesiredAgent, apply: ApplyId) -> R<Option<AgentRef>> {
    let id: Option<String> = sqlx::query_scalar(
        "SELECT g.id FROM agents g JOIN projects p ON p.id = g.project_id \
         WHERE p.name = ? AND g.name = ?",
    )
    .bind(a.key.project.as_str())
    .bind(a.key.agent.as_str())
    .fetch_optional(&h.raw)
    .await
    .map_err(io)?;
    let Some(id) = id else {
        return Ok(None);
    };
    sqlx::query("UPDATE agents SET policy_apply_id = ? WHERE id = ?")
        .bind(apply.to_string())
        .bind(&id)
        .execute(&h.raw)
        .await
        .map_err(io)?;
    let id: AgentId = id.parse().map_err(|_| StoreError::Corrupt)?;
    let mut agents = h.agents.lock().expect("agents");
    let rec = agents.get_mut(&id).ok_or(StoreError::Corrupt)?;
    rec.policy_apply_id = Some(apply);
    Ok(Some(rec.agent.clone()))
}

async fn create_rows(h: &Harness, r: &ProbeRows, now: TimestampMs) -> R<ProbeIds> {
    let mut agents = BTreeMap::new();
    for a in &r.agents {
        agents.insert(a.key.clone(), agent(h, a, r.bundle_hash, None, now).await?);
    }
    Ok(ProbeIds {
        probe_id: r.probe_id,
        project: project(h, r.tool_server.project.as_str(), now).await?,
        tool_server: ToolServerId::from_ulid(Ulid::generate()),
        agents,
    })
}

async fn get_agent(h: &Harness, id: AgentId) -> R<Option<AgentRecord>> {
    let rec = h.agents.lock().expect("agents").get(&id).cloned();
    Ok(rec)
}

async fn begin_generation(h: &Harness, b: BeginGeneration) -> R<(AgentRecord, RuntimeOp)> {
    let rec = {
        let mut agents = h.agents.lock().expect("agents");
        let rec = agents.get_mut(&b.id).ok_or(StoreError::NotFound)?;
        let next = rec
            .generation
            .map_or(Ok(Generation::FIRST), |g| Generation::new(g.get() + 1))
            .map_err(|_| StoreError::Corrupt)?;
        rec.generation = Some(next);
        rec.status = AgentStatus::Creating;
        rec.clone()
    };
    let next = rec.generation.ok_or(StoreError::Corrupt)?;
    let op = RuntimeOp {
        id: b.op,
        org_id: OrgId::default(),
        kind: OpKind::CreateSandbox,
        agent_id: Some(b.id),
        project_id: Some(rec.agent.project_id),
        generation: Some(next),
        target: b.target.as_str().to_owned(),
        payload_digest: b.payload_digest,
        state: OpState::Issued,
        attempts: 0,
        last_error: String::new(),
        created_at: b.now,
        updated_at: b.now,
    };
    sqlx::query("UPDATE agents SET generation = ?, status = 'creating' WHERE id = ?")
        .bind(i64::try_from(next.get()).map_err(|_| StoreError::Corrupt)?)
        .bind(b.id.to_string())
        .execute(&h.raw)
        .await
        .map_err(io)?;
    Ok((rec, op))
}

async fn link(h: &Harness, l: LinkSandbox) -> R<SandboxRecord> {
    sqlx::query(
        "INSERT INTO sandboxes (sandbox_id, agent_id, generation, sandbox_name, workspace, \
         bundle_hash, intent_static_hash, intent_network_hash, last_op_id, adopted, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
    )
    .bind(l.sandbox_id.as_str())
    .bind(l.agent_id.to_string())
    .bind(i64::try_from(l.generation.get()).map_err(|_| StoreError::Corrupt)?)
    .bind(l.name.as_str())
    .bind(l.workspace.as_str())
    .bind(l.bundle_hash.as_bytes().as_slice())
    .bind(l.hashes.static_hash.as_slice())
    .bind(l.hashes.network_hash.as_slice())
    .bind(l.op.to_string())
    .bind(l.now.as_millis())
    .execute(&h.raw)
    .await
    .map_err(io)?;
    Ok(SandboxRecord {
        sandbox_id: l.sandbox_id,
        org_id: OrgId::default(),
        agent_id: l.agent_id,
        generation: l.generation,
        name: l.name,
        workspace: l.workspace,
        policy_version: 0,
        policy_hash: String::new(),
        bundle_hash: l.bundle_hash,
        hashes: l.hashes,
        last_op_id: l.op,
        adopted: l.adopted,
        created_at: l.now,
        ended_at: None,
    })
}

/// The user and its outbox row in one transaction, as `IdentityRepo::create_user` does.
async fn create_user(h: &Harness, u: &NewUser, rec: SystemRecord) -> R<Principal> {
    let mut tx = h.raw.begin().await.map_err(io)?;
    let taken: i64 =
        sqlx::query_scalar("SELECT count(*) FROM principals WHERE oidc_iss = ? AND oidc_sub = ?")
            .bind(u.iss.as_str())
            .bind(&u.sub)
            .fetch_one(&mut *tx)
            .await
            .map_err(io)?;
    if taken > 0 {
        return Err(StoreError::Constraint("principals_oidc"));
    }
    sqlx::query(
        "INSERT INTO principals (id, kind, oidc_iss, oidc_sub, display, placeholder, created_at, \
         created_by) VALUES (?, 'user', ?, ?, ?, ?, ?, ?)",
    )
    .bind(u.id.to_string())
    .bind(u.iss.as_str())
    .bind(&u.sub)
    .bind(&u.display)
    .bind(i64::from(u.placeholder))
    .bind(u.now.as_millis())
    .bind(u.created_by.as_str())
    .execute(&mut *tx)
    .await
    .map_err(io)?;
    super::outbox_row(&mut tx, &rec).await?;
    tx.commit().await.map_err(io)?;
    Ok(Principal {
        id: u.id,
        org_id: u.org_id.clone(),
        kind: PrincipalKind::User,
        oidc_iss: Some(u.iss.clone()),
        oidc_sub: Some(u.sub.clone()),
        name: None,
        display: u.display.clone(),
        placeholder: u.placeholder,
        disabled_at: None,
        disabled_by: None,
        groups: vec![],
        groups_observed_at: None,
        last_seen_at: None,
        created_at: u.now,
        created_by: u.created_by.clone(),
    })
}

seeded!(BundleRepo {
    fn get(&self, h: &BundleHash) -> Option<StoredBundle>;
    fn get_apply(&self, id: ApplyId) -> Option<ApplyRecord>;
    fn legacy_wideners(&self, agent: fort_core::AgentId) -> Vec<ApplyId>;
    fn active(&self, org: &OrgId) -> Option<ActiveBundle>;
    fn list(&self, page: Page) -> PageOf<BundleSummary>;
    fn find_apply_by_request(&self, org: &OrgId, r: &OpId) -> Option<ApplyRecord>;
    fn stage_apply(&self, s: StageApply) -> ApplyRecord => stage_apply;
    fn commit_apply(&self, c: CommitApply) -> (ApplyRecord, AgentIds) => commit_apply;
    fn abort_apply(&self, id: ApplyId, reason: &str, now: TimestampMs) -> ();
    fn staged_applies(&self) -> Vec<ApplyRecord>;
});
seeded!(ProbeRepo {
    fn put_bundle(&self, b: &StoredBundle) -> () => put_bundle;
    fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> ProbeIds => create_rows;
    fn remove_rows(&self, probe: &ProbeIds, now: TimestampMs) -> ();
    fn leftovers(&self) -> Vec<ProbeIds>;
});
seeded!(AgentRepo {
    fn list(&self, q: AgentQuery) -> PageOf<AgentRecord>;
    fn get(&self, id: AgentId) -> Option<AgentRecord> => get_agent;
    fn desired_all(&self) -> Vec<AgentRecord>;
    fn transition(&self, t: AgentTransition) -> AgentRecord;
    fn begin_generation(&self, b: BeginGeneration) -> (AgentRecord, RuntimeOp) => begin_generation;
    fn refresh_intent_hashes(&self, updates: &[(AgentId, IntentHashes)]) -> u32;
    fn request_restart(&self, r: fort_store::types::RestartWrite) -> ();
});
seeded!(SandboxMapRepo {
    fn live_for_agent(&self, a: AgentId) -> Option<SandboxRecord>;
    fn by_sandbox_id(&self, id: &SandboxId) -> Option<SandboxRecord>;
    fn by_name(&self, ws: &WorkspaceRef, n: &SandboxName) -> Option<SandboxRecord>;
    fn live_all(&self) -> Vec<SandboxRecord>;
    fn link(&self, l: LinkSandbox) -> SandboxRecord => link;
    fn link_expecting(&self, l: LinkSandbox, expected: fort_store::types::AgentStatus) -> SandboxRecord;
    fn record_policy(&self, p: RecordPolicy) -> ();
    fn end(&self, id: &SandboxId, at: TimestampMs) -> ();
});
seeded!(IdentityRepo {
    fn get_principal(&self, id: &PrincipalId) -> Option<Principal>;
    fn find_user_by_oidc(&self, org: &OrgId, iss: &IssuerUrl, sub: &str) -> Option<Principal>;
    fn find_by_slack(&self, t: &SlackTeamId, u: &SlackUserId) -> Option<Principal>;
    fn list_principals(&self, f: &PrincipalFilter, page: Page) -> PageOf<Principal>;
    fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Principal => create_user;
    fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> ();
    fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> bool;
    fn create_service_account(&self, a: &NewServiceAccount, rec: SystemRecord) -> Principal;
    fn delete_service_account(&self, id: &PrincipalId, rec: SystemRecord) -> DeletedServiceAccount;
    fn set_disabled(&self, id: &PrincipalId, disabled: bool, at: TimestampMs, rec: SystemRecord) -> ();
    fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> TokenInfo;
    fn find_token_by_prefix(&self, p: &TokenPrefix) -> Option<StoredToken>;
    fn list_tokens(&self, org: &OrgId, principal: Option<&PrincipalId>, page: Page) -> PageOf<TokenInfo>;
    fn count_active_tokens(&self, principal: &PrincipalId, now: TimestampMs) -> u32;
    fn revoke_token(&self, id: &TokenId, at: TimestampMs, rec: SystemRecord) -> TokenInfo;
    fn touch_token(&self, id: &TokenId, at: TimestampMs) -> ();
    fn list_roles(&self, org: &OrgId) -> Vec<Role>;
    fn put_role(&self, org: &OrgId, r: &Role, rec: SystemRecord) -> ();
    fn delete_role(&self, org: &OrgId, name: &RoleName, rec: SystemRecord) -> ();
    fn sync_builtin_roles(&self, org: &OrgId, cat: &[Role], rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync)) -> u32;
    fn list_bindings(&self, f: &BindingFilter) -> Vec<Binding>;
    fn insert_binding(&self, b: &NewBinding, rec: SystemRecord) -> BindOutcome;
    fn delete_binding(&self, id: &BindingId, rec: SystemRecord) -> Binding;
    fn authz_snapshot(&self, org: &OrgId) -> AuthzSnapshot;
    fn admin_holders(&self, org: &OrgId, group_seen_after: TimestampMs) -> AdminHolders;
    fn link_slack(&self, id: &PrincipalId, t: &SlackTeamId, u: &SlackUserId, rec: SystemRecord) -> ();
    fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> ();
});
