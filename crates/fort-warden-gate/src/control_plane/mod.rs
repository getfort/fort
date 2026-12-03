//! `ControlPlaneGuardImpl`: Warden's decisions on gateway control-plane writes (\[decision\] D1,
//! design/07 §2.2): the validate table (§3.4), post-commit recording (§3.6) and rate-limited
//! denial records (ICP-008). Logs name only the RPC, the caller kind and the reason code, never
//! an op's labels, annotations, names or fingerprints (SEC-002).

mod commit;
mod denials;
mod rules;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::Clock;
use fort_core::control_plane::{
    CommittedOp, ControlPlaneGuard, ControlPlaneOp, GuardDecision, RuntimePrincipal,
};
use fort_core::ledger::{Actor, DecisionSink, LedgerRecord, StreamRef, U53};
use fort_core::ledger_payload::{CallerKind, EntryBody, InterceptorObservationLost};
use fort_core::time::TimestampMs;
use fort_core::write_intent::WriteIntents;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};

use self::commit::WriteMemo;
use self::denials::DenialRecorder;

/// The guard's limits, from `[interceptor]` (design/07 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardLimits {
    /// How long a write intent lives (`intent_ttl`).
    pub intent_ttl: Duration,
    /// Individual denial entries per second per `(rpc, caller kind)`.
    pub denial_ledger_rate_per_second: u32,
    /// Budget of each store lookup in `committed`.
    pub committed_lookup_budget: Duration,
    /// The v1 seam; `true` is refused in v0 (ICP-010).
    pub require_bundle_signature: bool,
}

impl Default for GuardLimits {
    fn default() -> Self {
        Self {
            intent_ttl: WriteIntents::DEFAULT_TTL,
            denial_ledger_rate_per_second: 10,
            committed_lookup_budget: Duration::from_millis(50),
            require_bundle_signature: false,
        }
    }
}

/// What the guard is built from (design/07 §2.2).
#[derive(Clone)]
pub struct GuardDeps {
    /// fortd's operator certificate fingerprint plus `extra_operator_fingerprints`.
    pub pinned: BTreeSet<String>,
    /// Shared with `OpenShellRuntime` (design/06 §2.8).
    pub intents: Arc<WriteIntents>,
    /// `fort-mcp`; the translator counts policy entries by it.
    pub middleware_name: String,
    /// The ledger (design/04 §2.7).
    pub ledger: Arc<dyn DecisionSink>,
    /// `committed()`: a sandbox's agent stream, workspace and name.
    pub sandboxes: Arc<dyn SandboxMapRepo>,
    /// `committed()`: the op-id attribution check.
    pub ops: Arc<dyn RuntimeOpRepo>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The `[interceptor]` limits.
    pub limits: GuardLimits,
}

/// The guard cannot be built.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardBuildError {
    /// `require_bundle_signature = true`: bundle signatures are a v1 seam (ICP-010).
    #[error("interceptor.require_bundle_signature is not supported in v0")]
    SignatureNotSupported,
}

/// Warden's [`ControlPlaneGuard`], hosted by the adapter's interceptor shell.
pub struct ControlPlaneGuardImpl {
    deps: GuardDeps,
    denials: DenialRecorder,
    memo: WriteMemo,
    lost: Mutex<Lost>,
}

/// Observations the ledger refused, written as `interceptor_observation_lost` by `flush`.
#[derive(Default)]
struct Lost {
    count: u64,
    since: Option<TimestampMs>,
}

impl ControlPlaneGuardImpl {
    /// A guard over `deps`; refuses `require_bundle_signature` (ICP-010).
    pub fn new(deps: GuardDeps) -> Result<Self, GuardBuildError> {
        let l = deps.limits;
        if l.require_bundle_signature {
            return Err(GuardBuildError::SignatureNotSupported);
        }
        Ok(Self {
            denials: DenialRecorder::new(l.denial_ledger_rate_per_second),
            memo: WriteMemo::new(l.intent_ttl),
            lost: Mutex::new(Lost::default()),
            deps,
        })
    }

    /// Writes the pending denial summaries and the lost-observation count. The interceptor
    /// wiring (M09b) calls it every `[interceptor] denial_summary_interval` (10 s) and owns that
    /// cadence; a refused write is retried next time.
    pub fn flush(&self) {
        let now = self.deps.clock.monotonic();
        self.denials
            .flush(now, |b| self.write(StreamRef::System, Actor::System {}, b));
        let mut lost = self.lost.lock().unwrap_or_else(PoisonError::into_inner);
        let (Some(since), Ok(count)) = (lost.since, U53::new(lost.count)) else {
            return;
        };
        let body =
            EntryBody::InterceptorObservationLost(InterceptorObservationLost { count, since });
        if self.write(StreamRef::System, Actor::System {}, body) {
            *lost = Lost::default();
        }
    }

    /// Denials since start (the I34 metric).
    pub fn denials_total(&self) -> u64 {
        self.denials.total()
    }

    /// Records `body` without waiting; `false` when the ledger refused it.
    fn write(&self, stream: StreamRef, actor: Actor, body: EntryBody) -> bool {
        let now = self.deps.clock.now();
        match LedgerRecord::new(stream, now, actor, None, body, None) {
            Ok(rec) => self.deps.ledger.try_record(rec).is_ok(),
            Err(e) => {
                tracing::warn!(error = %e, "control-plane entry rejected");
                false
            }
        }
    }

    /// Records a gateway observation; a refused one is counted as lost.
    fn observe(&self, stream: StreamRef, body: EntryBody) {
        if !self.write(stream, Actor::Runtime {}, body) {
            let mut lost = self.lost.lock().unwrap_or_else(PoisonError::into_inner);
            lost.count = lost.count.saturating_add(1);
            lost.since.get_or_insert_with(|| self.deps.clock.now());
        }
    }
}

#[async_trait]
impl ControlPlaneGuard for ControlPlaneGuardImpl {
    /// In-memory only: no store, no `.await` (design/07 §3.4).
    async fn check(&self, op: ControlPlaneOp, caller: RuntimePrincipal) -> GuardDecision {
        let verdict = rules::decide(&self.deps.pinned, &self.deps.intents, &op, &caller);
        let now = self.deps.clock.monotonic();
        match verdict.decision {
            GuardDecision::Allow => {
                if let Some(w) = verdict.allowed {
                    self.memo.remember(w, now);
                }
            }
            GuardDecision::Deny { reason } => {
                let key = (rules::rpc(&op), caller_kind(&caller));
                tracing::debug!(rpc = key.0, caller = key.1.as_str(), reason = %reason, "control-plane write denied");
                self.denials.denied(key, reason, now, |b| {
                    self.write(StreamRef::System, Actor::System {}, b)
                });
            }
        }
        verdict.decision
    }

    async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal) {
        commit::record(self, op, &caller).await;
    }
}

/// The ledger's name for a caller's kind.
const fn caller_kind(c: &RuntimePrincipal) -> CallerKind {
    match c {
        RuntimePrincipal::Operator { .. } => CallerKind::Operator,
        RuntimePrincipal::Sandbox { .. } => CallerKind::Sandbox,
        RuntimePrincipal::User { .. } => CallerKind::User,
        RuntimePrincipal::Peer { .. } => CallerKind::Peer,
        RuntimePrincipal::Anonymous => CallerKind::Anonymous,
        RuntimePrincipal::Unknown => CallerKind::Unknown,
    }
}
