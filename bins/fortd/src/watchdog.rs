//! The watchdog (OPS-012, design/06 §3.2 step 15) and the start-up timeout extension (OPS-004).
//! The task sends `WATCHDOG=1` every `WatchdogSec/2`, and only while every watched part has made
//! progress: the gate, the ledger writer, OTLP, the interceptor and the approval sweeper each
//! within [`PROGRESS`], a `state.db` write inside [`WRITE_PROBE`], and the reconciler by its own
//! rule (`ReconcilerBeat::check`, measured against [`step_allowance`]). A stuck part stops the
//! keep-alives and systemd restarts `fortd`; every tool call is denied while it is down.

pub(crate) mod extend;

use std::sync::Arc;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::Heartbeat;
use fort_reconciler::ReconcilerBeat;
use fort_store::repos::MetaRepo;
use tokio_util::sync::CancellationToken;

use crate::notify::Notifier;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A watched part must have made progress within this (OPS-012).
pub(crate) const PROGRESS: Duration = Duration::from_secs(15);
/// An idle loop of ours ticks this often, so idleness reads as progress.
pub(crate) const IDLE_TICK: Duration = Duration::from_secs(5);
/// With no lease open, the reconciler's idle workers must have ticked within this.
pub(crate) const RECONCILER_IDLE: Duration = Duration::from_mins(1);
/// The state.db write probe must finish within this.
pub(crate) const WRITE_PROBE: Duration = Duration::from_secs(1);

/// What a watchdog decision is measured against.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Each watched part's beat must be younger than this.
    pub(crate) progress: Duration,
    /// With no lease open, the reconciler's idle workers must have ticked within this.
    pub(crate) reconciler_idle: Duration,
    /// The write probe must finish within this.
    pub(crate) write_probe: Duration,
    /// The longest a reconciler lease may go without completing a step.
    pub(crate) allowance: Duration,
}

impl Limits {
    /// The production limits; the allowance is computed from `fortd.toml`.
    pub(crate) fn production(cfg: &DaemonConfig) -> Self {
        Self {
            progress: PROGRESS,
            reconciler_idle: RECONCILER_IDLE,
            write_probe: WRITE_PROBE,
            allowance: step_allowance(cfg),
        }
    }
}

/// One watched part: its name for the log, and every beat that must be fresh.
pub(crate) struct Part {
    pub(crate) name: &'static str,
    pub(crate) beats: Vec<Heartbeat>,
}

impl Part {
    /// The parts named, each with its beats.
    pub(crate) fn list<const N: usize>(parts: [(&'static str, Vec<Heartbeat>); N]) -> Vec<Self> {
        parts
            .into_iter()
            .map(|(name, beats)| Self { name, beats })
            .collect()
    }
}

/// The keep-alive task's inputs.
pub(crate) struct Watchdog {
    pub(crate) parts: Vec<Part>,
    /// The `state.db` write probe: `MetaRepo::record_opened`, an idempotent upsert of one key.
    pub(crate) meta: Arc<dyn MetaRepo>,
    pub(crate) reconciler: ReconcilerBeat,
    pub(crate) notifier: Notifier,
    pub(crate) limits: Limits,
}

impl Watchdog {
    /// `Ok` while every part is making progress, else the name of the first that is not.
    pub(crate) async fn healthy(&self) -> Result<(), &'static str> {
        let l = &self.limits;
        for part in &self.parts {
            // A beat that never ticked is stale, so a part that never started stops the pings.
            if part.beats.iter().any(|b| b.age() >= l.progress) {
                return Err(part.name);
            }
        }
        let wrote = tokio::time::timeout(l.write_probe, self.meta.record_opened(VERSION)).await;
        if !matches!(wrote, Ok(Ok(()))) {
            return Err("state_db_write");
        }
        self.reconciler.check(l.reconciler_idle, l.allowance)
    }

    /// Sends `WATCHDOG=1` every `every` while [`Watchdog::healthy`], until `cancel`. The first
    /// stalled part is logged when it changes (a name, never a value), and once more when the
    /// daemon is healthy again.
    pub(crate) async fn run(self, every: Duration, cancel: CancellationToken) {
        // The first check is one period in: the servers have only just been released.
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stalled = None;
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            self.beat(&mut stalled).await;
        }
    }

    /// One period: a keep-alive if healthy, else the log of the stalled part.
    async fn beat(&self, stalled: &mut Option<&'static str>) {
        match self.healthy().await {
            Ok(()) => {
                self.notifier.watchdog();
                if stalled.take().is_some() {
                    log_recovered();
                }
            }
            Err(part) if *stalled != Some(part) => {
                log_stalled(part);
                *stalled = Some(part);
            }
            Err(_) => {}
        }
    }
}

/// Docker calls one tool-server deployment can make after the pull: create, start, three
/// inspects, remove, stop, and one of slack (`fort-toolhost` `deploy.rs`).
const DOCKER_CALLS_PER_ENSURE: u32 = 8;
/// The most outbound RPCs one runtime method makes before it returns: `policy_status` makes
/// two and `ensure_project` three (`fort-openshell` `client/`), so four. `Runtime::adopt` pages
/// inside the client and reports each page through `with_page_progress` instead.
const RPCS_PER_STEP: u32 = 4;
/// The allowance never falls below this, whatever the configuration.
const ALLOWANCE_FLOOR: Duration = Duration::from_mins(30);

fn log_stalled(part: &'static str) {
    tracing::warn!(
        part,
        "watchdog: a part is not making progress; the keep-alives stop"
    );
}

fn log_recovered() {
    tracing::info!("watchdog: every part is making progress again");
}

/// systemd's watchdog period from `WATCHDOG_USEC` (what `WatchdogSec=` becomes), as the interval
/// at which keep-alives are sent: half of it. `None` when the unit sets no watchdog, or sets
/// it for another process (`WATCHDOG_PID`).
pub(crate) fn interval(usec: Option<&str>, pid: Option<&str>, own_pid: u32) -> Option<Duration> {
    if let Some(p) = pid
        && p.parse::<u32>().ok()? != own_pid
    {
        return None;
    }
    let usec: u64 = usec?.trim().parse().ok().filter(|u| *u > 0)?;
    Some(Duration::from_micros(usec / 2))
}

/// [`interval`] from the process environment.
pub(crate) fn interval_from_env() -> Option<Duration> {
    let usec = std::env::var("WATCHDOG_USEC").ok();
    let pid = std::env::var("WATCHDOG_PID").ok();
    interval(usec.as_deref(), pid.as_deref(), std::process::id())
}

/// The longest a reconciler lease may go without completing a step before it is a stall
/// (coordinator decision `M08i3-reconciler B2`), computed once from `fortd.toml`: the largest
/// single wait a step can contain, plus the OpenShell retry schedule for the most RPCs one
/// runtime method makes, with a floor of 30 min.
///
/// A step is one completed unit of the reconciler's own work, so a long loop of quick steps (a
/// project removal deleting many providers) never approaches it. The largest wait is a whole
/// `ToolHost::ensure` (an image pull, then the launch calls, which the reconciler awaits as one
/// step), or the readiness and delete waits. M08i1 measured a 30 GB ledger's upgrade at about
/// 28 min, which is not a reconciler step; it is covered by the start-up extension.
pub(crate) fn step_allowance(cfg: &DaemonConfig) -> Duration {
    let t = Terms::of(cfg);
    (t.wait + t.retries).max(ALLOWANCE_FLOOR)
}

/// The two terms of [`step_allowance`].
struct Terms {
    /// The largest single wait a step can contain.
    wait: Duration,
    /// One OpenShell retry schedule for the most RPCs one runtime method makes.
    retries: Duration,
}

impl Terms {
    fn of(cfg: &DaemonConfig) -> Self {
        let secs = |s: u32| Duration::from_secs(u64::from(s));
        let t = &cfg.toolhost;
        let ensure = secs(t.pull_timeout_secs)
            + secs(t.start_timeout_secs)
            + secs(t.docker_timeout_secs) * DOCKER_CALLS_PER_ENSURE
            + secs(t.stop_grace_secs);
        let r = &cfg.reconciler;
        let wait = ensure
            .max(r.ready_timeout.get())
            .max(r.tool_ready_timeout.get())
            .max(r.delete_wait_timeout.get());
        let o = &cfg.openshell;
        let attempt = o.create_timeout.get().max(o.rpc_timeout.get()) + o.retry_max_backoff.get();
        Self {
            wait,
            retries: attempt * (RPCS_PER_STEP * o.retry_max_attempts),
        }
    }
}

/// Logs the allowance and each of its terms at start-up (M08i3).
pub(crate) fn log_allowance(cfg: &DaemonConfig) {
    let t = Terms::of(cfg);
    tracing::info!(
        allowance_secs = step_allowance(cfg).as_secs(),
        wait_secs = t.wait.as_secs(),
        retries_secs = t.retries.as_secs(),
        floor_secs = ALLOWANCE_FLOOR.as_secs(),
        "reconciler lease allowance"
    );
}

#[cfg(test)]
#[path = "watchdog_tests.rs"]
mod tests;
