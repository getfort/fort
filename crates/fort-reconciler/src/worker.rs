//! Workers and timers (design/06 §3.8): `workers` tasks lease keys from the queue, read the
//! bundle fence `H`, load the key, re-run a missing post-link step, settle its open ops, plan
//! it, and hand the plan to the executor; a resync timer re-queues every key and a drift timer
//! every agent, both behind any backoff floor. A failed step is retried with backoff and never
//! counted as done; a fenced key comes back after a short fixed delay, not as a failure.
//!
//! Each pass races its lease's cancel token: the stop dispatcher (started first, outside the
//! pool) cancels a stopped agent's pass in flight, which ends like a crash (whatever op it left
//! open stays open; a Stop call it made runs on in its own task).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fort_core::OrgId;
use fort_core::runtime::RuntimeError;
use fort_store::types::{AgentStatus, Page, ProjectQuery};

use crate::backoff::{Backoff, JitterSource, SystemJitter};
use crate::beat::{IDLE_TICK, ReconcilerBeat};
use crate::drift;
use crate::exec::{
    self, AgentWork, Bound, Exec, FENCE_DELAY, Fence, Outcome, Settlement, StopState,
};
use crate::model::{
    DesiredAgent, Governance, Loader, ObservedAgent, ProviderCache, Readiness,
    tool_server_references,
};
use crate::plan::{AgentPlan, Plan, PlanConfig, plan, plan_project, plan_tool_server};
use crate::queue::{KeyedQueue, Lease};
use crate::{QueueKey, ReconcileError, ReconcilerDeps};

/// When a pass that is not finished for a reason other than a failure is tried again.
const AGAIN_DELAY: Duration = Duration::from_secs(2);

/// What a worker hands the executor.
#[derive(Debug)]
pub(crate) enum Work {
    /// One agent's plan, with the snapshot it was made from (the ledger fields' source).
    Agent(Box<AgentWork>),
    /// A project's or tool server's plan.
    Other(Plan),
}

/// What the workers and the stop dispatcher share.
pub(crate) struct Shared {
    pub(crate) deps: ReconcilerDeps,
    pub(crate) queue: Arc<KeyedQueue>,
    /// The Stop calls and stop ids this process knows.
    pub(crate) stops: Arc<StopState>,
    providers: ProviderCache,
    failures: Mutex<HashMap<QueueKey, u32>>,
    warned: Mutex<HashSet<QueueKey>>,
    /// Keys in a fence episode (warned once each).
    fenced: Mutex<HashSet<QueueKey>>,
    /// Sandboxes whose post-link step completed in this process.
    bound: Bound,
    /// The per-sandbox watch tasks.
    watchers: Arc<crate::watchers::Watchers>,
    /// Open drift episodes and the detections still owed.
    drifts: crate::drift::Drifts,
    /// The progress the watchdog reads: each pass is a lease, each idle worker ticks.
    pub(crate) beat: ReconcilerBeat,
}

/// Starts the stop dispatcher, then the workers, the timers, and the task that closes the
/// queue at shutdown.
pub(crate) fn start(deps: &ReconcilerDeps, queue: &Arc<KeyedQueue>, beat: &ReconcilerBeat) {
    let shared = Arc::new(Shared {
        deps: deps.clone(),
        queue: Arc::clone(queue),
        stops: deps.control.enforcer().map_or_else(
            || Arc::new(StopState::new(Arc::clone(queue))),
            |e| e.stops.clone(),
        ),
        providers: ProviderCache::new(deps.config.provider_cache_ttl.get()),
        failures: Mutex::new(HashMap::new()),
        warned: Mutex::new(HashSet::new()),
        fenced: Mutex::new(HashSet::new()),
        bound: Bound::default(),
        watchers: Arc::default(),
        drifts: crate::drift::Drifts::default(),
        beat: beat.clone(),
    });
    if let Some(enforcer) = deps.control.enforcer() {
        enforcer.attach(&shared);
    }
    exec::resume_open_ops(deps, queue);
    crate::runtime_status::follow::start(deps, queue, beat);
    crate::adopt::start(deps, queue);
    // Terminal Stop history need not leave an open op to seed current recovery.
    let initial = shared.clone();
    deps.tasks.spawn(async move {
        tokio::select! {
            () = initial.deps.cancel.cancelled() => {},
            () = push_all(&initial.deps, &initial.queue, false, true) => {},
        }
    });
    for _ in 0..deps.config.workers.max(1) {
        deps.tasks.spawn(work(Arc::clone(&shared)));
    }
    let every = [
        (deps.config.resync_interval.get(), false),
        (deps.config.drift_interval.get(), true),
    ];
    for (interval, agents_only) in every {
        deps.tasks
            .spawn(tick(Arc::clone(&shared), interval, agents_only));
    }
    let (cancel, queue) = (deps.cancel.clone(), Arc::clone(queue));
    deps.tasks.spawn(async move {
        cancel.cancelled().await;
        queue.close();
    });
}

async fn tick(shared: Arc<Shared>, every: Duration, agents_only: bool) {
    let mut interval = tokio::time::interval(every);
    interval.tick().await;
    loop {
        tokio::select! {
            () = shared.deps.cancel.cancelled() => break,
            _ = interval.tick() => {
                push_all(&shared.deps, &shared.queue, true, agents_only).await;
            }
        }
    }
}

/// Queues every key (`resync`: behind each key's backoff floor).
pub(crate) fn enqueue_all(deps: &ReconcilerDeps, queue: &Arc<KeyedQueue>, resync: bool) {
    let (deps2, queue) = (deps.clone(), Arc::clone(queue));
    deps.tasks
        .spawn(async move { push_all(&deps2, &queue, resync, false).await });
}

async fn push_all(deps: &ReconcilerDeps, queue: &KeyedQueue, resync: bool, agents_only: bool) {
    let mut keys = Vec::new();
    if !agents_only {
        // Every page, not just the first.
        let mut page = Page::default();
        loop {
            let q = ProjectQuery {
                org: OrgId::default(),
                include_deleted: false,
                page: page.clone(),
            };
            let Ok(projects) = deps.projects.list(q).await else {
                break;
            };
            keys.extend(projects.items.iter().map(|p| QueueKey::Project(p.id)));
            match projects.next {
                Some(token) => page.after = Some(token),
                None => break,
            }
        }
        if let Ok(servers) = deps.tool_servers.desired_all().await {
            keys.extend(servers.iter().map(|s| QueueKey::ToolServer(s.id)));
        }
    }
    if let Ok(agents) = deps.agents.desired_all().await {
        keys.extend(agents.iter().map(|a| QueueKey::Agent(a.agent.id)));
    }
    let now = tokio::time::Instant::now();
    for key in keys {
        if resync {
            queue.push_resync(key, now);
        } else {
            queue.push(key, now);
        }
    }
}

/// One worker: leases keys until the queue closes. With no lease open it ticks the workers'
/// beat every [`IDLE_TICK`], so a quiet pool reads as alive and a dead one as stale; a worker
/// inside a pass never ticks it (the pass's own steps do, as a lease).
async fn work(shared: Arc<Shared>) {
    loop {
        match tokio::time::timeout(IDLE_TICK, shared.queue.next()).await {
            Ok(Some(lease)) => run_lease(&shared, lease, None).await,
            Ok(None) => break,
            Err(_idle) => shared.beat.idle_tick(),
        }
    }
}

/// One pass of `lease`'s key, then the lease back to the queue. A cancelled pass (a stop) is
/// planned again shortly; `settle_budget` bounds settlement (the stop dispatcher's pass). At
/// shutdown the pass ends at once, crash-equivalent: whatever op it left open stays open.
pub(crate) async fn run_lease(shared: &Shared, lease: Lease, settle_budget: Option<Duration>) {
    let key = lease.key;
    let now = tokio::time::Instant::now();
    let token = shared.queue.token(&lease);
    let stop_pass = shared.queue.stop_pass(&lease);
    let pass = async {
        tokio::select! {
            biased;
            () = shared.deps.cancel.cancelled() => None,
            () = token.cancelled() => {
                tracing::debug!(?key, "pass cancelled by a stop");
                Some(Ok(Outcome::Again))
            }
            r = Box::pin(step(shared, key, settle_budget, stop_pass)) => Some(r),
        }
    };
    let Some(result) = shared.beat.lease(pass).await else {
        return;
    };
    let retry = retry_at(shared, key, now, result);
    shared.queue.finish(lease, retry);
}

/// When the key comes back after a pass that began at `now`: a failure backs off, a fence or
/// an unfinished pass waits a fixed delay, a finished pass clears the floor.
fn retry_at(
    shared: &Shared,
    key: QueueKey,
    now: tokio::time::Instant,
    result: Result<Outcome, ReconcileError>,
) -> Option<tokio::time::Instant> {
    match result {
        Ok(Outcome::Done) => {
            lock(&shared.failures).remove(&key);
            lock(&shared.fenced).remove(&key);
            None
        }
        Ok(Outcome::Fenced) => {
            if lock(&shared.fenced).insert(key) {
                tracing::warn!(
                    ?key,
                    "waiting for the gate and the store to load the active bundle"
                );
            }
            Some(now + FENCE_DELAY)
        }
        Ok(Outcome::Again) => Some(now + AGAIN_DELAY),
        Err(e) => Some(fail(shared, key, &e)),
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Logs the failure (a step not implemented yet once per key) and returns the retry time.
fn fail(shared: &Shared, key: QueueKey, e: &ReconcileError) -> tokio::time::Instant {
    let n = {
        let mut failures = lock(&shared.failures);
        let n = failures.entry(key).or_insert(0);
        *n = n.saturating_add(1);
        *n
    };
    let stub = matches!(e, ReconcileError::NotImplemented { .. });
    if !stub || lock(&shared.warned).insert(key) {
        tracing::warn!(?key, error = %e, "reconcile step not done; retrying with backoff");
    }
    let delay = Backoff::from_config(&shared.deps.config).delay(n, SystemJitter.unit());
    tokio::time::Instant::now() + delay
}

async fn step(
    shared: &Shared,
    key: QueueKey,
    settle_budget: Option<Duration>,
    stop_pass: Option<Arc<crate::queue::StopPass>>,
) -> Result<Outcome, ReconcileError> {
    let deps = &shared.deps;
    let loader = Loader {
        deps,
        providers: &shared.providers,
        toolhost_adopted: false,
    };
    let x = Exec {
        deps,
        bound: &shared.bound,
        stops: &shared.stops,
        fence: Fence::default(),
        stop_pass: stop_pass.clone(),
    };
    let work = match key {
        QueueKey::Agent(id) => {
            return agent_step(shared, &loader, (key, id), settle_budget, stop_pass).await;
        }
        QueueKey::Project(id) => {
            // Its open ops first; while one stays open, nothing is planned beside it.
            if exec::settle_project(&x, id).await? {
                return Ok(Outcome::Again);
            }
            project_work(deps, &loader, id).await?
        }
        QueueKey::ToolServer(id) => tool_server_work(deps, &loader, id).await?,
    };
    match work {
        Some(w) => exec::execute(&x, key, w).await,
        None => Ok(Outcome::Done),
    }
}

/// One agent's pass: `H` before the rows, re-bind, settle (within `settle_budget`, if given: what
/// is left open stays open), plan, execute, then finish the Stop ops settlement reported. What
/// holds permissive writes (a fenced replay, an open Start, a failed bind) still lets a stop, an
/// ungoverned runtime's Stop or a removal be planned, with only its restrictive writes.
/// A pass that leaves an op of the key open comes back after [`AGAIN_DELAY`], not as a failure.
async fn agent_step(
    shared: &Shared,
    loader: &Loader<'_>,
    (key, id): (QueueKey, fort_core::AgentId),
    settle_budget: Option<Duration>,
    stop_pass: Option<Arc<crate::queue::StopPass>>,
) -> Result<Outcome, ReconcileError> {
    let deps = &shared.deps;
    let ex = Exec {
        deps,
        bound: &shared.bound,
        stops: &shared.stops,
        fence: Fence::read(deps).await,
        stop_pass,
    };
    let Some((mut d, mut o)) = loader.agent(id).await? else {
        return Ok(Outcome::Done);
    };
    if deps.control.known_loss() {
        o.governance = Governance::Ungoverned;
    }
    deps.status.fill(id, &mut o);
    // The gate's binding first: settlement may stage a recovered update on the sandbox. A
    // failed bind still lets a restrictive plan out; the pass then fails and is retried.
    let unbound = match exec::rebind(&ex, &d, &o).await {
        Ok(Some(out)) => return Ok(out),
        Ok(None) => None,
        Err(e) if restrictive(&d, &o) => Some(e),
        Err(e) => return Err(e),
    };
    let settled = settle_pass(&ex, &d, &o, id, settle_budget).await?;
    if settled.waiting_for_stop {
        // Release this real lease on the existing bounded retry cadence; a held
        // planner Delete must not occupy it while the restrictive Stop is due.
        return Ok(Outcome::Again);
    }
    if settled.changed {
        let Some(again) = loader.agent(id).await? else {
            exec::finish_reported(deps, &settled.reported).await?;
            return Ok(Outcome::Done);
        };
        (d, o) = again;
    }
    if deps.control.known_loss() {
        o.governance = Governance::Ungoverned;
    }
    deps.status.fill(id, &mut o);
    if settled.complete.is_complete() {
        o.open_op = settled.planner_open_op();
    }
    // A fenced replay, or an open Start (a continuation: nothing else decides the agent's
    // state until it ends), holds every permissive plan; a stop, an ungoverned runtime or a
    // removal is still planned, with only its restrictive writes.
    let held = held_outcome(&settled, unbound.is_some(), &o);
    // A held pass plans nothing permissive, but still records drift, and a drift hold's Stop
    // still goes out beside the open Start (design/06 §3.9).
    let drift_only = held.is_some() && !restrictive(&d, &o);
    let out = plan_and_run(shared, &ex, (key, id), (d, o, (held, drift_only)), settled).await?;
    if let Some(e) = unbound {
        return Err(e);
    }
    if out == Outcome::Done && open_after(deps, id).await {
        return Ok(held.unwrap_or(Outcome::Again));
    }
    Ok(held.filter(|_| out == Outcome::Done).unwrap_or(out))
}

fn held_outcome(settled: &Settlement, unbound: bool, o: &ObservedAgent) -> Option<Outcome> {
    if settled.fenced {
        Some(Outcome::Fenced)
    } else {
        (unbound || settled.holds_start(o)).then_some(Outcome::Again)
    }
}

async fn settle_pass(
    ex: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
    id: fort_core::AgentId,
    budget: Option<Duration>,
) -> Result<Settlement, ReconcileError> {
    if let Some(budget) = budget {
        if let Ok(settled) = tokio::time::timeout(budget, exec::settle(ex, d, o)).await {
            return settled;
        }
        let mut unsettled = Settlement::unsettled(ex.deps, id).await?;
        // Interrupted Removal (also a present `deleting` agent) or a pre-transition replacement
        // must retry before a later Delete can hold this lease. Requeue only, no authority.
        let replacing = exec::enforcer::worker::replacement_pending(ex.deps, d, o, &unsettled.open);
        unsettled.waiting_for_stop =
            exec::enforcer::worker::removal_recovery(d.present, d.record.status) || replacing;
        Ok(unsettled)
    } else {
        exec::settle(ex, d, o).await
    }
}

/// The planner takes a restrictive row: a stop covers the agent, the runtime is ungoverned, or
/// the agent is removed.
fn restrictive(d: &DesiredAgent, o: &crate::model::ObservedAgent) -> bool {
    d.stop.is_some() || !d.present || o.governance == Governance::Ungoverned
}

/// An op of agent `id` is still open (a failed read counts as one).
async fn open_after(deps: &ReconcilerDeps, id: fort_core::AgentId) -> bool {
    // Failed-but-uncertain owned Stops still need the existing bounded retry turn.
    if !deps.control.snapshot().inventory_ready
        || deps.control.enforcer().is_none_or(|e| e.worker_debt(id))
    {
        return true;
    }
    deps.ops
        .open_ops()
        .await
        .map_or(true, |open| open.iter().any(|op| op.agent_id == Some(id)))
}

/// Plan and execute the agent's snapshot (bound before settlement; a create settlement links
/// is bound by its link); then the reported Stop ops end.
async fn plan_and_run(
    shared: &Shared,
    ex: &Exec<'_>,
    (key, id): (QueueKey, fort_core::AgentId),
    (d, o, (held, drift_only)): (
        DesiredAgent,
        crate::model::ObservedAgent,
        (Option<Outcome>, bool),
    ),
    settled: Settlement,
) -> Result<Outcome, ReconcileError> {
    let deps = &shared.deps;
    let reported = settled.reported;
    let sandbox = o.sandbox.clone();
    // A failed read is not a converged pass: retry with backoff, never wait for resync.
    let unknown = o.readiness != Readiness::Known || o.governance == Governance::Unknown;
    let cfg = PlanConfig::from_config(&deps.config, SystemJitter.unit());
    let planned = if drift_only {
        AgentPlan::default()
    } else {
        plan(&d, &o, deps.clock.now(), &cfg)
    };
    // Every pass records drift before anything runs; an empty plan may become its remedy.
    let (planned, unrecorded) = drift::check(&shared.drifts, deps, &d, &o, planned).await?;
    let out = if planned == AgentPlan::default() {
        Outcome::Done
    } else {
        let work = Work::Agent(Box::new(AgentWork {
            plan: planned,
            d,
            o,
            open: settled.open,
            reported: reported.clone(),
            held,
        }));
        exec::execute(ex, key, work).await?
    };
    exec::finish_reported(deps, &reported).await?;
    shared
        .watchers
        .ensure(deps, &shared.queue, id, sandbox.as_ref());
    if let Some(e) = unrecorded {
        return Err(e);
    }
    if unknown && out == Outcome::Done && !drift_only {
        return Err(ReconcileError::Runtime(RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        }));
    }
    Ok(out)
}

async fn project_work(
    deps: &ReconcilerDeps,
    loader: &Loader<'_>,
    id: fort_core::ProjectId,
) -> Result<Option<Work>, ReconcileError> {
    let Some((d, o)) = loader.project(&OrgId::default(), id).await? else {
        return Ok(None);
    };
    let agents = deps.agents.desired_all().await?;
    let left = agents
        .iter()
        .filter(|a| a.agent.project_id == id && a.status != AgentStatus::Deleted)
        .count();
    let p = plan_project(&d, &o, u32::try_from(left).unwrap_or(u32::MAX));
    Ok((!p.actions.is_empty()).then_some(Work::Other(p)))
}

async fn tool_server_work(
    deps: &ReconcilerDeps,
    loader: &Loader<'_>,
    id: fort_core::toolhost::ToolServerId,
) -> Result<Option<Work>, ReconcileError> {
    let servers = deps.tool_servers.desired_all().await?;
    let Some(record) = servers.iter().find(|s| s.id == id).cloned() else {
        return Ok(None);
    };
    let lookup = |n: &str| {
        servers
            .iter()
            .find(|s| s.project_id == record.project_id && s.name.as_str() == n)
            .map(|s| s.id)
    };
    let agents: Vec<DesiredAgent> = deps
        .agents
        .desired_all()
        .await?
        .into_iter()
        .filter(|a| a.agent.project_id == record.project_id)
        .map(|a| DesiredAgent::new(a, None, lookup))
        .collect();
    let referencing = tool_server_references(&agents, id);
    let (d, o, referenced) = loader.tool_server(record.clone(), &referencing).await?;
    let p = plan_tool_server(&d, &o, referenced);
    Ok((!p.actions.is_empty()).then_some(Work::Other(p)))
}
