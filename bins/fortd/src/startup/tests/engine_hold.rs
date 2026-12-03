//! A policy engine that can hold one tool-call evaluation until the test releases it
//! (SPA-464, Q6). It delegates every method to the real engine and never changes a verdict;
//! it only delays one `decide_tool_call`.

use std::sync::{Arc, Condvar, Mutex, PoisonError};

use fort_core::EngineId;
use fort_core::policy_ir::PolicyIr;
use fort_warden_policy::{
    AuthzIr, AuthzRequest, AuthzVerdict, EngineArtifacts, LoadedAuthz, LoadedPolicy,
    ModelCallContext, PolicyEngine, PolicyError, ToolCallContext, Verdict,
};

use crate::startup::EngineWrap;

#[derive(Default)]
struct State {
    armed: bool,
    released: bool,
    /// An evaluation is blocked inside the hold.
    entered: bool,
}

/// The test's handle: arm the hold, wait until an evaluation is inside it, release it.
#[derive(Clone, Default)]
pub(crate) struct Hold {
    state: Arc<(Mutex<State>, Condvar)>,
    entered: Arc<tokio::sync::Notify>,
}

impl Hold {
    /// The next `decide_tool_call` blocks until [`Self::release`].
    pub(crate) fn arm(&self) {
        let (m, _) = &*self.state;
        *m.lock().unwrap_or_else(PoisonError::into_inner) = State {
            armed: true,
            released: false,
            entered: false,
        };
    }

    /// Returns once an evaluation is inside the hold.
    pub(crate) async fn until_entered(&self) {
        self.entered.notified().await;
    }

    /// Whether an evaluation is blocked inside the hold right now.
    pub(crate) fn is_entered(&self) -> bool {
        let (m, _) = &*self.state;
        m.lock().unwrap_or_else(PoisonError::into_inner).entered
    }

    pub(crate) fn release(&self) {
        let (m, cv) = &*self.state;
        m.lock().unwrap_or_else(PoisonError::into_inner).released = true;
        cv.notify_all();
    }

    /// The `StartOptions.engine_wrap` that puts this hold in front of the engine.
    pub(crate) fn wrap(&self) -> EngineWrap {
        let hold = self.clone();
        Arc::new(move |inner| {
            Arc::new(Held {
                inner,
                hold: hold.clone(),
            })
        })
    }
}

/// Releases the hold when dropped, so a test that fails early never leaves an evaluation
/// blocking a runtime worker thread.
pub(crate) struct ReleaseOnDrop(pub(crate) Hold);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct Held {
    inner: Arc<dyn PolicyEngine>,
    hold: Hold,
}

impl PolicyEngine for Held {
    fn id(&self) -> EngineId {
        self.inner.id()
    }
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        self.inner.load(ir)
    }
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        let (m, cv) = &*self.hold.state;
        let armed = {
            let mut s = m.lock().unwrap_or_else(PoisonError::into_inner);
            let armed = s.armed;
            if armed {
                s.armed = false;
                s.entered = true;
            }
            armed
        };
        if armed {
            self.hold.entered.notify_one();
            // The evaluation is synchronous, so waiting blocks its thread. `block_in_place` first
            // hands the worker's other tasks to another thread: a blocked worker that was the
            // runtime's last driver of timers left every `timeout` in the test unfired, which
            // hung it under load (found by stress-running the suite).
            tokio::task::block_in_place(|| {
                let mut s = m.lock().unwrap_or_else(PoisonError::into_inner);
                while !s.released {
                    s = cv.wait(s).unwrap_or_else(PoisonError::into_inner);
                }
            });
        }
        self.inner.decide_tool_call(p, c)
    }
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict {
        self.inner.decide_model_call(p, c)
    }
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        self.inner.load_authz(ir)
    }
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        self.inner.authorize(p, r)
    }
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        self.inner.export(p)
    }
}

#[test]
fn held_engine_changes_no_verdict() {
    // Unarmed, a wrapped engine decides what the real one does. Armed, it delays the decision
    // until released and then returns the very same verdict.
    use fort_core::policy_ir::{AgentKey, ServerName};
    use fort_warden_cedar::CedarEngine;
    let hold = Hold::default();
    let real: Arc<dyn PolicyEngine> = Arc::new(CedarEngine);
    let wrapped = (hold.wrap())(real.clone());
    assert_eq!(wrapped.id(), real.id());
    let compiled = super::seed::compiled();
    let (loaded, direct) = (
        wrapped.load(&compiled.ir).unwrap(),
        real.load(&compiled.ir).unwrap(),
    );
    let key = AgentKey {
        project: "acme".parse().unwrap(),
        agent: "bot".parse().unwrap(),
    };
    let server: ServerName = "ops".parse().unwrap();
    let args = serde_json::json!({});
    let call = ToolCallContext {
        agent: &key,
        server: &server,
        tool: "delete_pod",
        arguments: Some(&args),
        caller_chain: &[],
    };
    let want = real.decide_tool_call(&direct, &call);
    assert_eq!(wrapped.decide_tool_call(&loaded, &call), want, "unarmed");
    hold.arm();
    std::thread::scope(|scope| {
        let decided = scope.spawn(|| wrapped.decide_tool_call(&loaded, &call));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !hold.is_entered() {
            assert!(
                std::time::Instant::now() < until,
                "the decision never entered the hold"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!decided.is_finished(), "an armed hold delays the decision");
        hold.release();
        assert_eq!(
            decided.join().unwrap(),
            want,
            "the same verdict after release"
        );
    });
}
