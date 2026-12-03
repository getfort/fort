//! `ProbeRepo` (R79): the probe bundle is stored without an apply, a run's rows are inserted in
//! one transaction with `apply_id = probe_id` and `applied_by = system`, never over live rows,
//! and removed by soft delete with their approvals refused and grants revoked; `leftovers`
//! lists the live runs (R101, R102). The store side of TRU-003.

use std::collections::BTreeMap;

use fort_core::approval::{ApprovalState, GrantState, RefusalReason};
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, StreamRef};
use fort_core::policy_ir::ServerName;
use fort_core::runtime::ApplyId;
use fort_core::{AgentRef, OrgId, PrincipalId};

use super::fixtures::{
    Declared, T0, World, added, apply, approval, at, bundle, draft, hashes, live_sandbox,
    probe_rows, probe_unit, tool_server, try_apply, ulid,
};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{
    AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, LabelRepo, LedgerOutboxRepo, ProbeRepo,
    ProjectRepo, SandboxMapRepo, ToolServerRepo,
};
use crate::types::{
    AgentStatus, DecideRow, Desired, EntityKind, Label, LabelSelector, OpenRow, Page, ProbeIds,
    ProbeRows,
};

/// The label that groups a run's rows.
const PROBE_LABEL: &str = "fort.io/probe";

/// Runs every probe case, each on a fresh store.
pub async fn run<S>(fresh: impl AsyncFn() -> S) -> Outcome
where
    S: BundleRepo
        + ProbeRepo
        + AgentRepo
        + SandboxMapRepo
        + ApprovalRepo
        + GrantRepo
        + LabelRepo
        + ProjectRepo
        + LedgerOutboxRepo
        + ToolServerRepo,
{
    create_rows(&fresh().await).await?;
    create_refusals(&fresh().await).await?;
    remove_refuses_foreign_rows(&fresh().await).await?;
    remove_rows_and_leftovers(&fresh().await).await
}

/// Applies bundle 1 with agent `proj/worker` and returns it.
async fn worker<S: BundleRepo>(s: &S, case: &'static str) -> Result<AgentRef, Failure> {
    let a = added(("proj", "worker"), hashes(1), case)?;
    let ids = apply(s, 1, bundle(1, case)?, None, vec![a], case).await?;
    ids.into_values().next().ctx(case)
}

async fn labels_of<S: LabelRepo>(
    s: &S,
    kind: EntityKind,
    id: String,
    case: &'static str,
) -> Result<Vec<Label>, Failure> {
    s.for_entity(&OrgId::default(), kind, &id).await.ctx(case)
}

/// The run's `fort.io/probe` label, as `create_rows` writes it.
fn run_label(probe: ApplyId) -> Vec<Label> {
    vec![Label {
        key: PROBE_LABEL.to_owned(),
        value: probe.to_string(),
        source: "probe".to_owned(),
        updated_at: at(T0),
    }]
}

async fn create_rows<S>(s: &S) -> Outcome
where
    S: BundleRepo + ProbeRepo + AgentRepo + LabelRepo + LedgerOutboxRepo,
{
    const CASE: &str = "probe_create_rows";
    worker(s, CASE).await?;
    let ids = probe_rows(s, 50, CASE).await?;
    let items = s.pending(500).await.ctx(CASE)?;
    for a in ids.agents.values() {
        let rec = AgentRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
        check_eq(CASE, "agent ref", &rec.agent, a)?;
        let got = (
            rec.status,
            rec.desired,
            rec.policy_apply_id,
            rec.bundle_hash,
        );
        let want = (
            AgentStatus::Pending,
            Desired::Present,
            None,
            bundle(200, CASE)?.hash,
        );
        check_eq(CASE, "probe agent row", &got, &want)?;
        let labels = labels_of(s, EntityKind::Agent, a.id.to_string(), CASE).await?;
        check_eq(CASE, "agent label", &labels, &run_label(ids.probe_id))?;
        let stream = StreamRef::Agent(a.id).id();
        let mine: Vec<_> = items
            .iter()
            .filter(|i| i.draft.stream_id() == &stream)
            .collect();
        let [item] = mine.as_slice() else {
            return Err(Failure {
                case: CASE,
                detail: format!("{} outbox rows on {stream:?}, want 1", mine.len()),
            });
        };
        check_eq(CASE, "actor", item.draft.actor(), &Actor::System {})?;
        let EntryBody::AgentDesired(d) = item.draft.body() else {
            return Err(Failure {
                case: CASE,
                detail: format!("outbox row is {:?}, want agent_desired", item.draft.kind()),
            });
        };
        check_eq(CASE, "agent_desired apply_id", &d.apply_id, &ids.probe_id)?;
    }
    let server = ids.tool_server.to_string();
    let server = labels_of(s, EntityKind::ToolServer, server, CASE).await?;
    check_eq(CASE, "tool server label", &server, &run_label(ids.probe_id))?;
    let active = s.active(&OrgId::default()).await.ctx(CASE)?;
    let active = active.map(|a| a.bundle_hash);
    check_eq(CASE, "active bundle", &active, &Some(bundle(1, CASE)?.hash))?;
    let probe_apply = s.get_apply(ids.probe_id).await.ctx(CASE)?;
    check_eq(CASE, "apply of the probe id", &probe_apply, &None)
}

/// Run `n` in `fort-probe`: agent `fort-probe/<agent>` and tool server `server`.
fn named(n: u128, server: &str, agent: &str, case: &'static str) -> Result<ProbeRows, Failure> {
    let mut tool_server = tool_server("fort-probe", case)?;
    tool_server.name = ServerName::new(server).ctx(case)?;
    Ok(ProbeRows {
        probe_id: ApplyId::from_ulid(ulid(n)),
        bundle_hash: bundle(200, case)?.hash,
        tool_server,
        agents: vec![added(("fort-probe", agent), hashes(200), case)?],
    })
}

async fn create_refusals<S: BundleRepo + ProbeRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "probe_create_refusals";
    // `put_bundle` is idempotent (`create_rows` checks it makes no apply).
    let probe = bundle(200, CASE)?;
    for _ in 0..2 {
        s.put_bundle(&probe).await.ctx(CASE)?;
    }
    let stored = BundleRepo::get(s, &probe.hash).await.ctx(CASE)?;
    check_eq(CASE, "probe bundle", &stored, &Some(probe))?;
    let mut other_server = named(1, "ops", "probe", CASE)?;
    other_server.tool_server = tool_server("proj", CASE)?;
    let mut other_agent = named(1, "ops", "probe", CASE)?;
    other_agent.agents = vec![added(("proj", "probe"), hashes(200), CASE)?];
    let mut twice = named(1, "ops", "probe", CASE)?;
    twice.agents.push(twice.agents.first().cloned().ctx(CASE)?);
    let mut no_bundle = named(1, "ops", "probe", CASE)?;
    no_bundle.bundle_hash = bundle(201, CASE)?.hash;
    let probe_only = StoreError::Constraint("fort_probe_only");
    let refusals = [
        (
            "tool server outside fort-probe",
            other_server,
            probe_only.clone(),
        ),
        ("agent outside fort-probe", other_agent, probe_only),
        (
            "one name twice",
            twice,
            StoreError::Constraint("agents_live_name"),
        ),
        (
            "unknown bundle",
            no_bundle,
            StoreError::Constraint("agents_bundle"),
        ),
    ];
    for (what, r, want) in refusals {
        let got = s.create_rows(&r, at(T0)).await.map(|i| i.probe_id);
        check_eq(CASE, what, &got, &Err(want))?;
    }
    check_eq(
        CASE,
        "no outbox rows",
        &s.pending(500).await.ctx(CASE)?.len(),
        &0,
    )?;
    live_name_clashes(s).await
}

/// A run never takes over another run's live rows (decision 3).
async fn live_name_clashes<S: ProbeRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "probe_create_refusals";
    let first = s
        .create_rows(&named(1, "ops", "probe", CASE)?, at(T0))
        .await
        .ctx(CASE)?;
    let outbox = s.pending(500).await.ctx(CASE)?.len();
    let clashes = [
        (
            "live tool server",
            named(2, "ops", "probe", CASE)?,
            "tool_servers_live_name",
        ),
        (
            "live agent",
            named(2, "ops2", "probe", CASE)?,
            "agents_live_name",
        ),
    ];
    for (what, r, name) in clashes {
        let got = s.create_rows(&r, at(T0)).await.map(|i| i.probe_id);
        check_eq(CASE, what, &got, &Err(StoreError::Constraint(name)))?;
    }
    check_eq(
        CASE,
        "outbox after clashes",
        &s.pending(500).await.ctx(CASE)?.len(),
        &outbox,
    )?;
    check_eq(CASE, "runs", &s.leftovers().await.ctx(CASE)?, &vec![first])
}

/// Decision 6: `remove_rows` of run A naming run B's tool server, or one outside `fort-probe`,
/// is refused and writes nothing.
async fn remove_refuses_foreign_rows<S: BundleRepo + ProbeRepo + ToolServerRepo>(s: &S) -> Outcome {
    const CASE: &str = "probe_remove_refuses_foreign_rows";
    let declared = Declared {
        tool_servers: vec![tool_server("proj", CASE)?],
        ..Declared::default()
    };
    try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?;
    let outside = ToolServerRepo::desired_all(s).await.ctx(CASE)?;
    let outside = outside.first().map(|t| t.id).ctx(CASE)?;
    s.put_bundle(&bundle(200, CASE)?).await.ctx(CASE)?;
    let a = s
        .create_rows(&named(1, "ops", "probe", CASE)?, at(T0))
        .await
        .ctx(CASE)?;
    let b = s
        .create_rows(&named(2, "ops2", "probe2", CASE)?, at(T0))
        .await;
    let b = b.ctx(CASE)?;
    for (what, server) in [("run B's tool server", b.tool_server), ("outside", outside)] {
        let foreign = ProbeIds {
            tool_server: server,
            ..a.clone()
        };
        let got = s.remove_rows(&foreign, at(T0 + 1)).await;
        check_eq(
            CASE,
            what,
            &got,
            &Err(StoreError::Constraint("fort_probe_only")),
        )?;
    }
    let both = vec![a.clone(), b.clone()];
    check_eq(
        CASE,
        "runs after refusals",
        &s.leftovers().await.ctx(CASE)?,
        &both,
    )?;
    s.remove_rows(&a, at(T0 + 2)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "run B left",
        &s.leftovers().await.ctx(CASE)?,
        &vec![b],
    )
}

/// The tool servers labelled with run `p`'s id that are still live.
async fn live_servers<S: LabelRepo>(
    s: &S,
    p: &ProbeIds,
    case: &'static str,
) -> Result<Vec<String>, Failure> {
    let sel = LabelSelector {
        equals: BTreeMap::from([(PROBE_LABEL.to_owned(), p.probe_id.to_string())]),
    };
    let org = OrgId::default();
    let page = s.select(&org, EntityKind::ToolServer, &sel, Page::default());
    Ok(page.await.ctx(case)?.items)
}

/// Run `p`'s agent with a live sandbox: a pending approval and an approved one with its grant.
async fn approvals<S>(
    s: &S,
    p: &ProbeIds,
    case: &'static str,
) -> Result<[fort_core::ApprovalId; 2], Failure>
where
    S: AgentRepo + SandboxMapRepo + ApprovalRepo,
{
    let agent = p.agents.values().next().cloned().ctx(case)?;
    let (generation, sandbox) = live_sandbox(s, &agent, 1, case).await?;
    let w = World {
        agent,
        generation,
        sandbox,
        bundle: bundle(200, case)?.hash,
        principal: PrincipalId::from_ulid(ulid(900)),
        policy_apply: None,
    };
    let (pending, approved) = (approval(&w, 1, 1, case)?, approval(&w, 2, 2, case)?);
    for a in [&pending, &approved] {
        let opened = s.open(a, &[draft(case)?]).await.ctx(case)?;
        check_eq(case, "opened", &opened, &OpenRow::Created)?;
    }
    let decided = s.decide_and_grant(&probe_unit(&approved, 2, case)?).await;
    if !matches!(decided, Ok(DecideRow::Approved { .. })) {
        return Err(Failure {
            case,
            detail: format!("probe decision: {decided:?}"),
        });
    }
    Ok([pending.id, approved.id])
}

async fn remove_rows_and_leftovers<S>(s: &S) -> Outcome
where
    S: BundleRepo
        + ProbeRepo
        + AgentRepo
        + SandboxMapRepo
        + ApprovalRepo
        + GrantRepo
        + LabelRepo
        + ProjectRepo,
{
    const CASE: &str = "probe_remove_rows_and_leftovers";
    let worker = worker(s, CASE).await?;
    let run1 = probe_rows(s, 60, CASE).await?;
    let [pending, approved] = approvals(s, &run1, CASE).await?;
    check_eq(
        CASE,
        "runs before",
        &s.leftovers().await.ctx(CASE)?,
        &vec![run1.clone()],
    )?;
    let server = vec![run1.tool_server.to_string()];
    check_eq(
        CASE,
        "live server",
        &live_servers(s, &run1, CASE).await?,
        &server,
    )?;

    intruder_refused(s, &run1, &worker, pending).await?;
    s.remove_rows(&run1, at(T0 + 20)).await.ctx(CASE)?;
    removed(s, &run1, pending, approved).await?;
    after_removal(s, &run1).await
}

/// Decision 6: a live agent outside `fort-probe` named with live run 1 refuses the whole call;
/// run 1 and the agent are unchanged.
async fn intruder_refused<S: ProbeRepo + AgentRepo + ApprovalRepo>(
    s: &S,
    run1: &ProbeIds,
    worker: &AgentRef,
    pending: fort_core::ApprovalId,
) -> Outcome {
    const CASE: &str = "probe_remove_rows_and_leftovers";
    let mut intruder = run1.clone();
    let key = fort_core::policy_ir::AgentKey {
        project: worker.project_name.clone(),
        agent: worker.name.clone(),
    };
    intruder.agents.insert(key, worker.clone());
    let got = s.remove_rows(&intruder, at(T0 + 10)).await;
    let refused = Err(StoreError::Constraint("fort_probe_only"));
    check_eq(CASE, "agent outside fort-probe", &got, &refused)?;
    for a in intruder.agents.values() {
        let rec = AgentRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
        check_eq(CASE, "agent untouched", &rec.deleted_at, &None)?;
    }
    let a = ApprovalRepo::get(s, pending).await.ctx(CASE)?.ctx(CASE)?.0;
    check_eq(
        CASE,
        "approval untouched",
        &a.state,
        &ApprovalState::Pending,
    )?;
    check_eq(
        CASE,
        "run 1 left",
        &s.leftovers().await.ctx(CASE)?,
        &vec![run1.clone()],
    )
}

/// What `remove_rows` left of run `run1`: soft-deleted rows, the approval refused and the grant
/// revoked, the project and the labels kept (decision 2).
async fn removed<S>(
    s: &S,
    run1: &ProbeIds,
    pending: fort_core::ApprovalId,
    approved: fort_core::ApprovalId,
) -> Outcome
where
    S: ProbeRepo + AgentRepo + ApprovalRepo + GrantRepo + LabelRepo + ProjectRepo,
{
    const CASE: &str = "probe_remove_rows_and_leftovers";
    let agent = run1.agents.values().next().cloned().ctx(CASE)?;
    let rec = AgentRepo::get(s, agent.id).await.ctx(CASE)?.ctx(CASE)?;
    let removed = (Desired::Absent, Some(at(T0 + 20)));
    check_eq(
        CASE,
        "agent removed",
        &(rec.desired, rec.deleted_at),
        &removed,
    )?;
    check_eq(
        CASE,
        "server removed",
        &live_servers(s, run1, CASE).await?,
        &Vec::<String>::new(),
    )?;
    let a = ApprovalRepo::get(s, pending).await.ctx(CASE)?.ctx(CASE)?.0;
    let refused = (ApprovalState::Refused, Some(RefusalReason::AgentRemoved));
    check_eq(
        CASE,
        "pending approval",
        &(a.state, a.refusal_reason),
        &refused,
    )?;
    let g = s.for_approval(approved).await.ctx(CASE)?.ctx(CASE)?;
    let revoked = (GrantState::Revoked, Some(RefusalReason::AgentRemoved));
    check_eq(CASE, "grant", &(g.state, g.revoked_reason), &revoked)?;
    let project = s.resolve(&OrgId::default(), "fort-probe").await.ctx(CASE)?;
    check_eq(
        CASE,
        "project stays",
        &project.map(|p| p.id),
        &Some(run1.project),
    )?;
    let labels = labels_of(s, EntityKind::Agent, agent.id.to_string(), CASE).await?;
    check_eq(CASE, "labels stay", &labels, &run_label(run1.probe_id))?;
    check_eq(CASE, "runs after", &s.leftovers().await.ctx(CASE)?, &vec![])
}

/// A repeat keeps the first time; a new run reuses the names with new ids.
async fn after_removal<S: BundleRepo + ProbeRepo + AgentRepo>(s: &S, run1: &ProbeIds) -> Outcome {
    const CASE: &str = "probe_remove_rows_and_leftovers";
    let agent = run1.agents.values().next().cloned().ctx(CASE)?;
    s.remove_rows(run1, at(T0 + 30)).await.ctx(CASE)?;
    let rec = AgentRepo::get(s, agent.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "repeat keeps deleted_at",
        &rec.deleted_at,
        &Some(at(T0 + 20)),
    )?;
    let run2 = probe_rows(s, 61, CASE).await?;
    if run2.agents.values().next().map(|a| a.id) == Some(agent.id)
        || run2.tool_server == run1.tool_server
    {
        return Err(Failure {
            case: CASE,
            detail: "a new run reused the removed run's ids".to_owned(),
        });
    }
    check_eq(
        CASE,
        "runs at the end",
        &s.leftovers().await.ctx(CASE)?,
        &vec![run2],
    )
}
