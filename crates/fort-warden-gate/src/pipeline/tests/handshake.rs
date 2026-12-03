use std::sync::{Arc, Mutex};

use fort_core::attest::{JsonRpcIds, RpcId, Verified};
use fort_core::gate::{
    EgressRequest, EntryKind, GateDecision, GateRegistry, HttpMethod, ProbeTap, ToolCallGate,
};
use fort_core::ledger::{DecisionVerdict, LedgerUnavailable};
use fort_core::reason::{ReasonCode, codes};
use fort_core::{AgentId, BundleHash, Generation, TimestampMs};
use serde_json::{Value, json};

use super::flow::{probe_post, probe_slot};
use super::support::{
    TOOLS_LIST, World, batch_post, call, hash, last_decision, post, renamed_tools, request,
};
use crate::attest::Stamp;
use crate::test_support::{
    PROBE_AGENT, PROBE_PROJECT_ID, agent, apply_id, generation, ids_of, sandbox, sre,
};

const INIT: &str = r#"{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
const NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

/// The handshake bodies and the ids their stamps carry.
fn handshakes() -> [(&'static str, JsonRpcIds); 3] {
    [
        (INIT, JsonRpcIds::One(RpcId::Str("init-1".into()))),
        (NOTE, JsonRpcIds::Null),
        (TOOLS_LIST, JsonRpcIds::One(RpcId::Int(1))),
    ]
}

/// `r` is answered with an allow carrying exactly the deny stamp of `rc` and `ids` for `who` (no
/// `aid`/`gen` when `None`), as the relay verifies it.
async fn stamped(
    w: &World,
    r: EgressRequest,
    rc: &ReasonCode,
    ids: &JsonRpcIds,
    who: Option<(AgentId, Generation)>,
) {
    let d = w.gate.evaluate(r.clone()).await;
    let GateDecision::Allow { stamp: Some(s) } = &d else {
        panic!("not a deny stamp: {d:?}");
    };
    let Ok(Verified::HandshakeDenial(v)) = w.verify(&r, s) else {
        panic!("not a verified deny stamp");
    };
    assert_eq!((&v.rc, &v.ids), (rc, ids));
    let now = TimestampMs::from_millis(v.ts * 1000);
    let keys = &w.gate.deps().attest;
    let rebuilt = Stamp {
        keys,
        now,
        did: v.did,
        r: &r,
    };
    let want = rebuilt.deny(who, rc.clone(), ids.clone()).unwrap();
    assert_eq!(s.header_value, want.header_value, "aid/gen must be {who:?}");
}

/// `r` is answered with the plain deny `rc` (HTTP 403).
async fn plain(w: &World, r: EgressRequest, rc: &ReasonCode) {
    assert_eq!(w.gate.evaluate(r).await, GateDecision::deny(rc.clone()));
}

// contract: ENF-024
// contract: ENF-005
#[tokio::test]
async fn enf_024_handshake_denials() {
    let w = World::new().await;
    for (body, ids) in handshakes() {
        // An unbound sandbox (the L-C7 race): no aid/gen; recorded as the deny.
        stamped(&w, post(3, body), &codes::DENY_SANDBOX_UNKNOWN, &ids, None).await;
        let (rec, _) = last_decision(&w);
        assert_eq!(rec.decision().unwrap().verdict, DecisionVerdict::Deny);
        // The entry names another generation: the gate does not vouch for it.
        let mut r = post(1, body);
        r.entry.generation = generation(2);
        stamped(&w, r, &codes::DENY_SANDBOX_MISMATCH, &ids, None).await;
        // A step-0 ledger denial: no record, no aid/gen.
        w.ledger
            .fail_next_append_with(LedgerUnavailable::DiskCritical, 1);
        stamped(&w, post(1, body), &codes::FAIL_LEDGER_DISK, &ids, None).await;
    }
    // A stopped agent: its own stamp.
    w.stop(agent()).await;
    let (stop, me) = (codes::STOP_AGENT, Some((agent(), generation(1))));
    for (body, ids) in handshakes() {
        stamped(&w, post(1, body), &stop, &ids, me).await;
    }
    // A 2025-03-26 batch of handshake items: the request ids in body order.
    let list2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let ids = JsonRpcIds::Batch(vec![RpcId::Int(2)]);
    stamped(&w, batch_post(1, &[NOTE, list2]), &stop, &ids, me).await;
    // Not handshake-only, or not a request a stamp can answer: the plain 403.
    let list = call("list_deployments", "{}");
    plain(&w, batch_post(1, &[TOOLS_LIST, &list]), &stop).await;
    plain(&w, post(1, r#"{"jsonrpc":"#), &stop).await;
    plain(&w, batch_post(1, &[]), &stop).await;
    plain(&w, request(sandbox(1), "", HttpMethod::Get), &stop).await;
    let mut query = post(1, INIT);
    query.target.query = "x=1".into();
    plain(&w, query, &stop).await;
    // Eight 256-byte ids: the stamp would exceed 2,048 bytes.
    let id = |i| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"{}{i}","method":"tools/list"}}"#,
            "x".repeat(255)
        )
    };
    let long: Vec<String> = (0..8).map(id).collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    plain(&w, batch_post(1, &long), &stop).await;
    w.release(agent()).await;
    // The target is not the relay, or the entry is not MCP: their own codes, plain.
    let mut elsewhere = post(1, INIT);
    elsewhere.target.port = 8080;
    plain(&w, elsewhere, &codes::DENY_TARGET_UNKNOWN).await;
    let mut model = post(1, INIT);
    model.entry.kind = EntryKind::Model;
    plain(&w, model, &codes::DENY_ENTRY_CONFIG).await;
    // No active bundle (a fresh install): `arc_fail_policy_unloaded` as a stamp, no aid/gen.
    let w = World::bare(Vec::new(), |_| {}).await;
    w.gate
        .stage_deployment(&sre(), generation(1), hash(), None)
        .await
        .unwrap();
    for (body, ids) in handshakes() {
        stamped(&w, post(1, body), &codes::FAIL_POLICY_UNLOADED, &ids, None).await;
    }
}

/// Records every report it is handed.
#[derive(Default)]
pub(super) struct Tap(pub(super) Mutex<Vec<(AgentId, Value)>>);

impl ProbeTap for Tap {
    fn deliver(&self, agent: AgentId, report: Value) {
        self.0.lock().unwrap().push((agent, report));
    }
}

// design/16 §3.2 step 5: an allowed `report` of a probe agent reaches the tap, once
#[tokio::test]
async fn probe_report_delivered() {
    let w = World::bare(Vec::new(), |_| {}).await;
    let tap = Arc::new(Tap::default());
    let ir = renamed_tools("fort-probe", "probe", 9, &[("list_deployments", "report")]);
    probe_slot(
        &w,
        PROBE_PROJECT_ID,
        ir,
        Arc::clone(&tap) as Arc<dyn ProbeTap>,
    )
    .await;
    let probe_post = |body: &str| probe_post(BundleHash::from_bytes([9; 32]), body);
    let report = call("report", r#"{"run_id":"r1","attempts":[]}"#);
    assert_eq!(w.eval(probe_post(&report)).await, "allow");
    let probe: AgentId = PROBE_AGENT.parse().unwrap();
    let want = vec![(probe, json!({"run_id": "r1", "attempts": []}))];
    assert_eq!(*tap.0.lock().unwrap(), want);
    // A denied report is not delivered.
    w.stop(probe).await;
    assert_eq!(
        w.eval(probe_post(&report)).await,
        codes::STOP_AGENT.as_str()
    );
    w.release(probe).await;
    // Another agent's allowed `report` is not delivered either.
    let active = renamed_tools("sre", "sre-agent", 0x77, &[("list_deployments", "report")]);
    let h = active.bundle_hash;
    w.gate
        .load_bundle(h, apply_id(), active, ids_of(&sre()))
        .await
        .unwrap();
    w.gate
        .bind_sandbox(sandbox(1), agent(), generation(1), hash())
        .await
        .unwrap();
    assert_eq!(w.eval(post(1, &report)).await, "allow");
    assert_eq!(tap.0.lock().unwrap().len(), 1);
}
