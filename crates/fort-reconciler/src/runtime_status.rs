//! The runtime's status (design/06 §3.16): what the API and the gauges read, plus the
//! `gateway_extension_auth` degraded state and the gateway view the planner reads.
//!
//! It owns no restriction state. Whether the runtime is connected, governed, under a global
//! policy, or unknown is [`RestrictionControl`]'s, and creates are blocked exactly when the
//! control holds them. What is here is what the control cannot know: the interceptor-bound write
//! results ([`auth`]), the reconnect stamp, and the counters. The control reaches it through a
//! weak slot, so `deps.runtime` stays the exact `Arc` that `wrap_runtime` returned.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::runtime::{RuntimeError, SandboxObservation, SandboxPhase};
use fort_core::{AgentId, Clock, SandboxId, TimestampMs};

use crate::control::RestrictionControl;
use crate::model::{AuthExit, ObservedAgent, Readiness};

mod auth;
pub(crate) mod follow;
pub(crate) mod quiet;

/// Consecutive `Denied{gateway_extension_auth}` results that enter the degraded state.
const ENTER_AFTER: u32 = 3;
/// The quiet exit: nothing delayed and no denial for this long.
pub(crate) const QUIET_FOR: Duration = Duration::from_mins(10);
/// A sandbox held by row 17b counts as delayed for this long (the worst-case refresh is 48 min).
pub(crate) const HELD_COUNTS_FOR: Duration = Duration::from_hours(1);
/// Watcher reconnect hints closer together than this are one reconnect.
const HINT_DEBOUNCE: Duration = Duration::from_secs(10);
/// The condition row 17b holds on (M0 finding 12).
const CONFIGURATION_READY: &str = "ConfigurationReady";
const CONFIGURATION_PENDING: &str = "ConfigurationPending";
/// Row 17d's reason: a supervisor that exited, held the same way (SPA-640).
const SUPERVISOR_EXITED: &str = "ControlSupervisorExited";

/// What the API and the gauges read. Unknown is never healthy.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags of one snapshot, read together"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatusSnapshot {
    /// The last contact with the runtime succeeded.
    pub connected: bool,
    /// It answered governed, and no governance loss is known.
    pub governed: bool,
    /// A global policy is known to be active.
    pub global_policy_active: bool,
    /// The global-policy state is known (`false`: unknown, which is never "none").
    pub global_policy_known: bool,
    /// Creates, updates and starts are refused: the control holds them (fail closed, RTM-007).
    pub creates_blocked: bool,
    /// `gateway_extension_auth` is degraded.
    pub degraded: bool,
}

/// How a write's result bears on the degraded state (§3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// `Denied{gateway_extension_auth}`: the gateway sent no valid credential.
    AuthDenied,
    /// The gateway attached its credential and the interceptor ran.
    Validated,
    /// Says nothing either way (`Unavailable`, `Timeout`, `Denied{role}` …).
    Neutral,
}

impl Seen {
    /// The class of one interceptor-bound write's result (`None`: it succeeded). `Rejected`
    /// and `NotFound` prove nothing: the adapter also returns them for a local compile or
    /// validation failure and for a preliminary read, before any intercepted call (fail
    /// closed, the quiet exit still applies).
    pub(crate) fn of(e: Option<&RuntimeError>) -> Self {
        match e {
            None | Some(RuntimeError::AlreadyExists | RuntimeError::Conflict) => Self::Validated,
            Some(RuntimeError::Denied { reason }) if reason == "gateway_extension_auth" => {
                Self::AuthDenied
            }
            Some(RuntimeError::Denied { reason }) if reason == "interceptor" => Self::Validated,
            Some(_) => Self::Neutral,
        }
    }
}

/// What the quiet exit checks: nothing is delayed by the outage (§3.16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Delayed {
    /// An agent is `pending/runtime_write_denied`.
    pub(crate) agents_denied: bool,
    /// A `runtime_ops` row of an interceptor-bound kind is open.
    pub(crate) ops_open: bool,
}

#[derive(Default)]
struct Auth {
    streak: u32,
    streak_since: Option<TimestampMs>,
    degraded_since: Option<TimestampMs>,
    exit: Option<AuthExit>,
    last_denial: Option<TimestampMs>,
    quiet_since: Option<TimestampMs>,
    held: HashMap<SandboxId, TimestampMs>,
    /// Each agent's sandbox still held at its last read pass: what the quiet exit waits on
    /// (`held` keeps the first-held times row 17b reads).
    current: HashMap<AgentId, SandboxId>,
    restarted: HashSet<SandboxId>,
}

#[derive(Default)]
struct State {
    reconnected_at: Option<TimestampMs>,
    last_hint: Option<TimestampMs>,
    last_contact: Option<TimestampMs>,
    auth: Auth,
}

/// The status. See the module docs.
pub struct RuntimeStatus {
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
    control: Arc<RestrictionControl>,
    drift: Mutex<HashMap<&'static str, u64>>,
    watch_reconnects: AtomicU64,
    abandoned: AtomicU64,
}

impl std::fmt::Debug for RuntimeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeStatus")
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl RuntimeStatus {
    /// A status over `control`, registered with it so write results reach it. fortd builds one
    /// before `control.wrap_runtime`; it must outlive the reconciler (the control holds it
    /// weakly).
    pub fn new(clock: Arc<dyn Clock>, control: Arc<RestrictionControl>) -> Arc<Self> {
        let status = Arc::new(Self {
            state: Mutex::new(State::default()),
            clock,
            control,
            drift: Mutex::new(HashMap::new()),
            watch_reconnects: AtomicU64::new(0),
            abandoned: AtomicU64::new(0),
        });
        status.control.attach_status(Arc::downgrade(&status));
        status
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the API reads. A projection of the control's knowledge; it never permits anything.
    pub fn snapshot(&self) -> StatusSnapshot {
        let c = self.control.snapshot();
        let connected = c.connected;
        StatusSnapshot {
            connected,
            governed: connected && c.governed && !self.control.known_loss(),
            global_policy_active: c.global_policy_active == Some(true),
            global_policy_known: c.global_policy_active.is_some(),
            creates_blocked: self.control.held(None),
            degraded: self.lock().auth.degraded_since.is_some(),
        }
    }

    /// The last successful contact, stamped by the follower.
    pub fn last_contact(&self) -> Option<TimestampMs> {
        self.lock().last_contact
    }

    pub(crate) fn note_contact(&self) {
        let now = self.clock.now();
        self.lock().last_contact = Some(now);
    }

    /// No start while the gateway's extension auth is degraded (§3.16).
    pub(crate) fn blocks_start(&self) -> bool {
        self.lock().auth.degraded_since.is_some()
    }

    /// The reported link came back after a failure: row 17a's reference time.
    pub(crate) fn note_reconnect(&self) {
        let now = self.clock.now();
        self.lock().reconnected_at = Some(now);
    }

    /// A watcher's stream lagged or ended: the adapter reconnected to the gateway (or will). One
    /// reconnect per [`HINT_DEBOUNCE`]; returns whether this hint counted.
    pub(crate) fn reconnect_hint(&self) -> bool {
        let now = self.clock.now();
        let mut s = self.lock();
        let recent = s
            .last_hint
            .and_then(|t| now.duration_since(t))
            .is_some_and(|d| d < HINT_DEBOUNCE);
        if recent {
            return false;
        }
        s.last_hint = Some(now);
        s.reconnected_at = Some(now);
        drop(s);
        self.watch_reconnects.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Feeds the planner's gateway and extension-auth views for one agent.
    pub fn fill(&self, agent: AgentId, o: &mut ObservedAgent) {
        let now = self.clock.now();
        let id = o.sandbox.as_ref().map(|s| s.sandbox_id.clone());
        let held_now = o.runtime.as_ref().is_some_and(held);
        let mut s = self.lock();
        o.gateway.reconnected_at = s.reconnected_at;
        let a = &mut s.auth;
        o.extension_auth.degraded = a.degraded_since.is_some();
        o.extension_auth.exit = a.exit;
        // A hold ends once a pass reads the sandbox out of it, stopped or gone (an unread one
        // stays held: fail closed).
        if o.readiness == Readiness::Known && !held_now {
            a.current.remove(&agent);
        }
        let Some(id) = id else { return };
        if a.degraded_since.is_some() && held_now {
            a.held.entry(id.clone()).or_insert(now);
            a.current.insert(agent, id.clone());
        }
        o.extension_auth.held_since = a.held.get(&id).copied();
        o.extension_auth.restarted_this_outage = a.restarted.contains(&id);
    }

    /// Row 17b restarted this sandbox for the current outage.
    pub(crate) fn note_restart_after_gateway(&self, sbx: &SandboxId) {
        self.lock().auth.restarted.insert(sbx.clone());
    }

    /// Counts one drift detection (`fort_runtime_drift_total{kind}`).
    pub(crate) fn count_drift(&self, kind: &'static str) {
        let mut m = self.drift.lock().unwrap_or_else(PoisonError::into_inner);
        *m.entry(kind).or_insert(0) += 1;
    }

    /// A drift hold's correction record was waived (its drift could not be decided).
    pub(crate) fn count_abandoned(&self) {
        self.abandoned.fetch_add(1, Ordering::Relaxed);
    }

    /// The status gauges and counters, in Prometheus text, for fortd's `/metrics`.
    pub fn render_metrics(&self) -> String {
        let snap = self.snapshot();
        let mut out = String::new();
        let gauge = |b: bool| u8::from(b);
        let _ = writeln!(out, "# TYPE fort_runtime_connected gauge");
        let _ = writeln!(out, "fort_runtime_connected {}", gauge(snap.connected));
        let _ = writeln!(out, "# TYPE fort_runtime_governed gauge");
        let _ = writeln!(out, "fort_runtime_governed {}", gauge(snap.governed));
        let _ = writeln!(out, "# TYPE fort_degraded gauge");
        let _ = writeln!(
            out,
            "fort_degraded{{reason=\"gateway_extension_auth\"}} {}",
            gauge(snap.degraded)
        );
        let _ = writeln!(out, "# TYPE fort_runtime_watch_reconnects_total counter");
        let n = self.watch_reconnects.load(Ordering::Relaxed);
        let _ = writeln!(out, "fort_runtime_watch_reconnects_total {n}");
        let _ = writeln!(out, "# TYPE fort_drift_correction_abandoned_total counter");
        let n = self.abandoned.load(Ordering::Relaxed);
        let _ = writeln!(out, "fort_drift_correction_abandoned_total {n}");
        let _ = writeln!(out, "# TYPE fort_runtime_drift_total counter");
        let drift = self.drift.lock().unwrap_or_else(PoisonError::into_inner);
        let mut kinds: Vec<_> = drift.iter().collect();
        kinds.sort();
        for (kind, n) in kinds {
            let _ = writeln!(out, "fort_runtime_drift_total{{kind=\"{kind}\"}} {n}");
        }
        out
    }
}

/// Rows 17b/17d's hold: in error with the policy configuration still pending, or with its
/// supervisor exited. Either one delays the quiet exit, as its Start would fail while the
/// gateway's credential is still expired.
fn held(rt: &SandboxObservation) -> bool {
    rt.phase == SandboxPhase::Error
        && rt.conditions.iter().any(|c| {
            (c.kind == CONFIGURATION_READY && c.reason == CONFIGURATION_PENDING)
                || c.reason == SUPERVISOR_EXITED
        })
}

#[cfg(test)]
#[path = "runtime_status_tests.rs"]
mod tests;
