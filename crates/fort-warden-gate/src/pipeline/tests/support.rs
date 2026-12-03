//! A gate for the pipeline tests: example-a active and sandbox 1 bound to `sre/sre-agent`, over a
//! `FakeLedger`, a `TestClock`, the real stop switch (spied on), a scriptable signal and limiter,
//! and the reference engine (spied on, and able to fail or run late).

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use fort_core::approval::{StopSwitch, StopTarget, StopVia};
use fort_core::attest::{self, AttestError, Freshness, RequestView, Verified};
use fort_core::gate::{
    Attestation, EgressRequest, GateDecision, GateRegistry, HttpMethod, SandboxDisplay, Scheme,
    Target, ToolCallGate,
};
use fort_core::identity::PermissionCheck;
use fort_core::ledger::payload::{EntryBody, McpDecision};
use fort_core::ledger::{DecisionSink, LedgerRecord};
use fort_core::policy_ir::{PolicyIr, Sha256Digest};
use fort_core::signal::Signal;
use fort_core::{ActorRef, AgentId, ApprovalId, BundleHash, Clock, MonotonicInstant, SandboxId};
use fort_testkit::TestClock;
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::book;
use super::repos::{SlowApprovals, SlowRepos};
pub(super) use super::spies::{Limit, Mode, ScriptSignal, SpyEngine, SpyLimiter, SpyStops};
use crate::record::BuildFault;
use crate::state::{Gate, GateConfig};
use crate::test_support::{
    self, PROBE_AGENT, PROBE_PROJECT_ID, agent_ref, apply_id, entry, example_ir, generation,
    ids_of, sandbox, sre,
};

/// The gate and handles on its fakes.
pub(super) struct World {
    pub(super) gate: Gate,
    pub(super) ledger: FakeLedger,
    pub(super) clock: TestClock,
    pub(super) stops: Arc<SpyStops>,
    pub(super) engine: Arc<SpyEngine>,
    pub(super) limiter: Arc<SpyLimiter>,
    /// The approval book's store, seeded by `book::seed`.
    pub(super) store: Arc<FakeStore>,
    /// The book's grant rows, which a test can hold.
    pub(super) repos: Arc<SlowRepos>,
    /// The book's approval opens, which a test can hold.
    pub(super) approvals: Arc<SlowApprovals>,
}

/// Example-a's bundle hash.
pub(super) fn hash() -> BundleHash {
    example_ir().bundle_hash
}

impl World {
    /// Example-a active, sandbox 1 bound to the agent at generation 1.
    pub(super) async fn new() -> Self {
        Self::build(Vec::new(), |_| {}).await
    }

    /// [`World::new`] with `signals` and the config changed by `tweak`.
    pub(super) async fn build(
        signals: Vec<Arc<dyn Signal>>,
        tweak: impl FnOnce(&mut GateConfig),
    ) -> Self {
        Self::build_with(signals, tweak, Arc::new(test_support::Fakes)).await
    }

    /// [`World::build`] with the book's RBAC answered by `permissions`.
    pub(super) async fn build_with(
        signals: Vec<Arc<dyn Signal>>,
        tweak: impl FnOnce(&mut GateConfig),
        permissions: Arc<dyn PermissionCheck>,
    ) -> Self {
        let w = Self::bare_with(signals, tweak, permissions).await;
        let ir = example_ir();
        w.gate
            .load_bundle(ir.bundle_hash, apply_id(), ir, ids_of(&sre()))
            .await
            .unwrap();
        w.gate
            .bind_sandbox(sandbox(1), sre().id, generation(1), hash())
            .await
            .unwrap();
        w
    }

    /// No bundle loaded and no sandbox bound; the book rebuilt over the seeded store.
    pub(super) async fn bare(
        signals: Vec<Arc<dyn Signal>>,
        tweak: impl FnOnce(&mut GateConfig),
    ) -> Self {
        Self::bare_with(signals, tweak, Arc::new(test_support::Fakes)).await
    }

    /// [`World::bare`] with the book's RBAC answered by `permissions`.
    pub(super) async fn bare_with(
        signals: Vec<Arc<dyn Signal>>,
        tweak: impl FnOnce(&mut GateConfig),
        permissions: Arc<dyn PermissionCheck>,
    ) -> Self {
        Self::bare_over(signals, tweak, permissions, |l, _| Arc::new(l.clone())).await
    }

    /// [`World::build`] over the sink `sink` makes from the world's ledger and clock (the
    /// records still land in `World::ledger`).
    pub(super) async fn build_with_ledger(
        signals: Vec<Arc<dyn Signal>>,
        tweak: impl FnOnce(&mut GateConfig),
        sink: impl FnOnce(&FakeLedger, &TestClock) -> Arc<dyn DecisionSink>,
    ) -> Self {
        let permissions: Arc<dyn PermissionCheck> = Arc::new(test_support::Fakes);
        let w = Self::bare_over(signals, tweak, permissions, sink).await;
        w.load_example().await;
        w
    }

    /// The loaded example bundle and sandbox 1 bound to its agent at generation 1.
    async fn load_example(&self) {
        let ir = example_ir();
        self.gate
            .load_bundle(ir.bundle_hash, apply_id(), ir, ids_of(&sre()))
            .await
            .unwrap();
        self.gate
            .bind_sandbox(sandbox(1), sre().id, generation(1), hash())
            .await
            .unwrap();
    }

    async fn bare_over(
        signals: Vec<Arc<dyn Signal>>,
        tweak: impl FnOnce(&mut GateConfig),
        permissions: Arc<dyn PermissionCheck>,
        sink: impl FnOnce(&FakeLedger, &TestClock) -> Arc<dyn DecisionSink>,
    ) -> Self {
        let store = Arc::new(FakeStore::new());
        let rows = book::seed(&store, hash()).await;
        assert_eq!(
            rows,
            (sre(), probe_ref()),
            "test_support's ids are the store's"
        );
        let clock = TestClock::new(book::at(book::T0));
        let repos = Arc::new(SlowRepos {
            store: Arc::clone(&store),
            clock: clock.clone(),
            ..SlowRepos::default()
        });
        let book_clock: Arc<dyn Clock> = Arc::new(clock.clone());
        let approvals = Arc::new(SlowApprovals {
            store: Arc::clone(&store),
            ..SlowApprovals::default()
        });
        let (mut deps, real) = test_support::deps_with(
            Arc::clone(&store),
            repos.clone(),
            approvals.clone(),
            book_clock,
            permissions,
        );
        real.load().await.unwrap();
        deps.book.rebuild(clock.now()).await.unwrap();
        let ledger = FakeLedger::new();
        let stops = Arc::new(SpyStops {
            real,
            calls: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
        });
        let engine = Arc::new(SpyEngine::new(clock.clone()));
        let limiter = Arc::new(SpyLimiter {
            limit: Mutex::new(Limit::Within),
            reserved: AtomicU64::new(0),
            released: Mutex::new(Vec::new()),
        });
        tweak(&mut deps.config);
        deps.ledger = sink(&ledger, &clock);
        deps.clock = Arc::new(clock.clone());
        deps.stops = stops.clone();
        deps.engine = engine.clone();
        deps.limiter = limiter.clone();
        deps.signals = signals;
        Self {
            gate: Gate::new(deps),
            ledger,
            clock,
            stops,
            engine,
            limiter,
            store,
            repos,
            approvals,
        }
    }

    /// Evaluates `r` and names what the agent gets: `allow`, `ask`, or the deny code (a deny
    /// stamp's code too).
    pub(super) async fn eval(&self, r: EgressRequest) -> String {
        let d = self.gate.evaluate(r.clone()).await;
        self.outcome(&r, &d)
    }

    /// `allow` (a verified allow stamp), `ask`, or the deny code: a plain deny's, or a verified
    /// handshake deny stamp's. An allow without a stamp fails the test (ENF-005).
    pub(super) fn outcome(&self, r: &EgressRequest, d: &GateDecision) -> String {
        match d {
            GateDecision::Allow { stamp } => {
                let stamp = stamp.as_ref().expect("every allow is stamped");
                match self.verify(r, stamp).unwrap() {
                    Verified::Allow(_) => "allow".into(),
                    Verified::HandshakeDenial(d) => d.rc.as_str().into(),
                }
            }
            GateDecision::Ask { .. } => "ask".into(),
            GateDecision::Deny { code } => code.as_code().as_str().into(),
        }
    }

    /// Verifies `stamp` against `r` as the relay would (design/02 §7.2 steps 1–7).
    pub(super) fn verify(
        &self,
        r: &EgressRequest,
        stamp: &Attestation,
    ) -> Result<Verified, AttestError> {
        let view = RequestView {
            method: r.target.method.as_str(),
            path: &r.target.path,
            query: &r.target.query,
            body_sha256: Sha256Digest::from_bytes(Sha256::digest(&r.body).into()),
        };
        let keys = &self.gate.deps().attest;
        attest::verify(
            keys,
            &stamp.header_value,
            &view,
            self.clock.now(),
            Freshness::default(),
        )
    }

    /// Stops `agent` (CLI, by `system`).
    pub(super) async fn stop(&self, agent: AgentId) {
        let (t, sys) = (StopTarget::Agent(agent), ActorRef::system());
        self.stops
            .real
            .stop(t, &sys, StopVia::Cli, None)
            .await
            .unwrap();
    }

    /// Releases `agent`'s stop.
    pub(super) async fn release(&self, agent: AgentId) {
        let (t, sys) = (StopTarget::Agent(agent), ActorRef::system());
        self.stops.real.release(t, &sys, None).await.unwrap();
    }

    /// The approval of an `ask` answer.
    pub(super) async fn ask(&self, r: EgressRequest) -> ApprovalId {
        match self.gate.evaluate(r).await {
            GateDecision::Ask { approval } => approval,
            d => panic!("not an ask: {d:?}"),
        }
    }

    /// What each of the next full record builds does, in order (`record::BuildFault`).
    pub(super) fn fail_builds(&self, faults: &[BuildFault]) {
        self.gate
            .state
            .build_faults
            .lock()
            .unwrap()
            .extend(faults.iter().copied());
    }

    /// How many times the engine decided a call.
    pub(super) fn engine_calls(&self) -> usize {
        self.engine.seen.lock().unwrap().len()
    }
}

/// The probe agent `fort-probe/probe`.
pub(super) fn probe_ref() -> fort_core::AgentRef {
    agent_ref(PROBE_AGENT, PROBE_PROJECT_ID, "fort-probe", "probe")
}

/// A POST of `body` to the `ops` server from sandbox `n`, its entry naming generation 1 of
/// example-a.
pub(super) fn post(n: u8, body: &str) -> EgressRequest {
    request(sandbox(n), body, HttpMethod::Post)
}

/// A request from sandbox `id` with the example-a entry.
pub(super) fn request(id: SandboxId, body: &str, method: HttpMethod) -> EgressRequest {
    let headers = match method {
        HttpMethod::Post => vec![("content-type".into(), "application/json".into())],
        _ => vec![("accept".into(), "text/event-stream".into())],
    };
    EgressRequest {
        sandbox_id: id,
        request_id: "r-1".into(),
        entry: entry(1, hash()),
        target: Target {
            scheme: Scheme::Http,
            host: "host.openshell.internal".into(),
            port: 7450,
            method,
            path: "/tools/ops/mcp".into(),
            query: String::new(),
        },
        headers,
        body: body.as_bytes().to_vec(),
        display: SandboxDisplay {
            sandbox_name: "a1".into(),
            workspace: "sre".into(),
        },
        received_at: MonotonicInstant(0),
    }
}

/// A `tools/call` body for `tool` with `arguments` (JSON text).
pub(super) fn call(tool: &str, arguments: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
    )
}

/// A batch POST of `items` (JSON texts) from sandbox `n`, under revision 2025-03-26 (the only
/// one with batches).
pub(super) fn batch_post(n: u8, items: &[&str]) -> EgressRequest {
    let mut r = post(n, &format!("[{}]", items.join(",")));
    r.headers
        .push(("mcp-protocol-version".into(), "2025-03-26".into()));
    r
}

/// A `restart_deployment` call of deployment `name`: an ask whose rule allows run grants with
/// any step-up.
pub(super) fn restart(name: &str) -> String {
    call(
        "restart_deployment",
        &format!(r#"{{"name":"{name}","namespace":"checkout"}}"#),
    )
}

/// The gate's decision records, oldest first: the decision and the payload.
pub(super) fn decisions(w: &World) -> Vec<(LedgerRecord, McpDecision)> {
    let decided = |r: LedgerRecord| match r.body() {
        EntryBody::ToolCallDecided(m) | EntryBody::McpDecided(m) => {
            let m = m.clone();
            Some((r, m))
        }
        _ => None,
    };
    w.ledger.records().into_iter().filter_map(decided).collect()
}

/// The last decision record.
pub(super) fn last_decision(w: &World) -> (LedgerRecord, McpDecision) {
    decisions(w).pop().expect("a decision was recorded")
}

/// A one-item `tools/list` body.
pub(super) const TOOLS_LIST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

/// `ir` with its `#allow-reads` rules turned into denies `reads_frozen`, under hash `[n; 32]`.
pub(super) fn freeze_reads(ir: &PolicyIr, n: u8) -> Arc<PolicyIr> {
    edit_rules(ir, n, |rule| {
        if rule["id"].as_str().unwrap().ends_with("#allow-reads") {
            rule["outcome"] = "deny".into();
            rule["reason"] = "reads_frozen".into();
        }
    })
}

/// Example-a under `project`/`agent` and hash `[n; 32]`, with tools renamed `from` → `to`.
pub(super) fn renamed_tools(
    project: &str,
    agent: &str,
    n: u8,
    renames: &[(&str, &str)],
) -> Arc<PolicyIr> {
    let ir = test_support::renamed_ir(project, agent, n);
    let mut text = serde_json::to_string(&*ir).unwrap();
    for (from, to) in renames {
        text = text.replace(from, to);
    }
    Arc::new(serde_json::from_str(&text).unwrap())
}

/// `ir` with `edit` applied to every rule, under hash `[n; 32]`.
pub(super) fn edit_rules(ir: &PolicyIr, n: u8, edit: impl Fn(&mut Value)) -> Arc<PolicyIr> {
    let mut v = serde_json::to_value(ir).unwrap();
    for project in v["projects"].as_object_mut().unwrap().values_mut() {
        for agent in project["agents"].as_object_mut().unwrap().values_mut() {
            for access in agent["tool_access"].as_object_mut().unwrap().values_mut() {
                for rule in access["rules"].as_array_mut().unwrap() {
                    edit(rule);
                }
            }
        }
    }
    let mut ir: PolicyIr = serde_json::from_value(v).unwrap();
    ir.bundle_hash = BundleHash::from_bytes([n; 32]);
    Arc::new(ir)
}
