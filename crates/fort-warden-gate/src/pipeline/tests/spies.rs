//! The spies and scripts the gate's pipeline tests plug in: a reference engine that records its
//! calls and can fail, run late, park or panic; the real stop switch, spied on; a limiter that
//! answers as told; and a signal that answers its script. `support.rs` builds the gate with them.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{
    StopChange, StopError, StopOutcome, StopReason, StopScope, StopSwitch, StopTarget, StopVia,
};
use fort_core::limiter::{LimitOutcome, LimitReason, Limiter, Reservation};
use fort_core::policy_ir::PolicyIr;
use fort_core::signal::{DecisionContext, Signal, SignalId, SignalOutcome};
use fort_core::{ActorRef, AgentId, EngineId};
use fort_testkit::TestClock;
use fort_warden_approvals::Stops;
use fort_warden_policy::authz_ir::{AuthzIr, AuthzRequest, AuthzVerdict};
use fort_warden_policy::{
    EngineArtifacts, EngineFailure, LoadedAuthz, LoadedPolicy, ModelCallContext, PolicyEngine,
    PolicyError, ReferenceEngine, ToolCallContext, Verdict,
};
use serde_json::Value;
use tokio::sync::broadcast;

/// What the spy engine does.
#[derive(Clone, Copy, Debug)]
pub(super) enum Mode {
    /// The reference engine's answer.
    Reference,
    /// `Error { failure }`.
    Fail(EngineFailure),
    /// Advances the test clock by this much, then the reference engine's answer.
    Late(Duration),
    /// Blocks the calling thread until [`SpyEngine::release`], then the reference answer: an
    /// engine that never returns, behind a shell that has long since timed out (OPS-012).
    Park,
    /// Panics, as a faulty engine would.
    Panic,
}

/// The gate a [`Mode::Park`] engine holds shut.
#[derive(Default)]
pub(super) struct Park {
    open: Mutex<bool>,
    cv: std::sync::Condvar,
}

/// The reference engine, recording the arguments of every call.
pub(super) struct SpyEngine {
    pub(super) mode: Mutex<Mode>,
    pub(super) seen: Mutex<Vec<Option<Value>>>,
    clock: TestClock,
    park: Park,
}

impl SpyEngine {
    /// A spy answering with the reference engine, nothing seen yet, over `clock` (for `Mode::Late`).
    pub(super) fn new(clock: TestClock) -> Self {
        Self {
            mode: Mutex::new(Mode::Reference),
            seen: Mutex::new(Vec::new()),
            clock,
            park: Park::default(),
        }
    }

    /// Lets every parked call go on.
    pub(super) fn release(&self) {
        *self.park.open.lock().unwrap() = true;
        self.park.cv.notify_all();
    }
}

impl PolicyEngine for SpyEngine {
    fn id(&self) -> EngineId {
        ReferenceEngine.id()
    }
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        ReferenceEngine.load(ir)
    }
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        self.seen.lock().unwrap().push(c.arguments.cloned());
        let mode = *self.mode.lock().unwrap();
        match mode {
            Mode::Reference => ReferenceEngine.decide_tool_call(p, c),
            Mode::Fail(failure) => Verdict::error(p, failure),
            Mode::Late(d) => {
                self.clock.advance(d);
                ReferenceEngine.decide_tool_call(p, c)
            }
            Mode::Park => {
                let mut open = self.park.open.lock().unwrap();
                while !*open {
                    open = self.park.cv.wait(open).unwrap();
                }
                drop(open);
                ReferenceEngine.decide_tool_call(p, c)
            }
            Mode::Panic => panic!("the engine panics on purpose"),
        }
    }
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict {
        ReferenceEngine.decide_model_call(p, c)
    }
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        ReferenceEngine.load_authz(ir)
    }
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        ReferenceEngine.authorize(p, r)
    }
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        ReferenceEngine.export(p)
    }
}

/// One `stop()` the gate made.
pub(super) type StopCall = (StopTarget, ActorRef, StopVia, Option<StopReason>);

/// The real stop switch, recording every `stop()`; with `fail` set, `stop()` refuses.
pub(super) struct SpyStops {
    pub(super) real: Arc<Stops>,
    pub(super) calls: Mutex<Vec<StopCall>>,
    pub(super) fail: AtomicBool,
}

#[async_trait]
impl StopSwitch for SpyStops {
    async fn stop(
        &self,
        t: StopTarget,
        by: &ActorRef,
        via: StopVia,
        reason: Option<&StopReason>,
    ) -> Result<StopOutcome, StopError> {
        let call = (t, by.clone(), via, reason.cloned());
        self.calls.lock().unwrap().push(call);
        if self.fail.load(Ordering::SeqCst) {
            return Err(StopError::Internal);
        }
        self.real.stop(t, by, via, reason).await
    }
    async fn release(
        &self,
        t: StopTarget,
        by: &ActorRef,
        reason: Option<&StopReason>,
    ) -> Result<u32, StopError> {
        self.real.release(t, by, reason).await
    }
    fn is_stopped(&self, a: AgentId) -> Option<StopScope> {
        self.real.is_stopped(a)
    }
    fn subscribe(&self) -> broadcast::Receiver<StopChange> {
        self.real.subscribe()
    }
}

/// What the limiter answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Limit {
    Within,
    Ask,
    Deny,
}

/// A limiter answering `limit`, recording what it reserved and released.
pub(super) struct SpyLimiter {
    pub(super) limit: Mutex<Limit>,
    pub(super) reserved: AtomicU64,
    pub(super) released: Mutex<Vec<u64>>,
}

impl Limiter for SpyLimiter {
    fn check_and_reserve(&self, _: &DecisionContext) -> LimitOutcome {
        match *self.limit.lock().unwrap() {
            Limit::Within => LimitOutcome::Within(Reservation::new(
                self.reserved.fetch_add(1, Ordering::SeqCst) + 1,
            )),
            Limit::Ask => LimitOutcome::Ask {
                reason: "soft".into(),
            },
            Limit::Deny => LimitOutcome::Deny {
                reason: LimitReason::new("budget").unwrap(),
            },
        }
    }
    fn release(&self, r: Reservation) {
        self.released.lock().unwrap().push(r.id());
    }
}

/// A signal answering its script (each after its delay), then `then`.
pub(super) struct ScriptSignal {
    pub(super) id: &'static str,
    pub(super) script: Mutex<VecDeque<(Duration, SignalOutcome)>>,
    pub(super) then: SignalOutcome,
    pub(super) assessed: AtomicUsize,
}

impl ScriptSignal {
    pub(super) fn new(id: &'static str, script: Vec<(Duration, SignalOutcome)>) -> Arc<Self> {
        Arc::new(Self {
            id,
            script: Mutex::new(script.into()),
            then: SignalOutcome::None,
            assessed: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl Signal for ScriptSignal {
    fn id(&self) -> SignalId {
        SignalId::new(self.id).unwrap()
    }
    async fn assess(&self, _: &DecisionContext) -> SignalOutcome {
        self.assessed.fetch_add(1, Ordering::SeqCst);
        let next = self.script.lock().unwrap().pop_front();
        let (delay, outcome) = next.unwrap_or((Duration::ZERO, self.then.clone()));
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        outcome
    }
}
