//! A stop denial's record (SPA-645, design/04 §2.3): the stop decides first and alone; the
//! record then lists the items the request inspects into, or `items: []`.

use fort_core::attest::{JsonRpcIds, Verified};
use fort_core::gate::{EgressRequest, GateDecision, HttpMethod, ToolCallGate};
use fort_core::ledger::payload::{EntryKind, McpItemKind};
use fort_core::ledger::{DecisionVerdict, StreamRef};
use fort_core::reason::{ReasonCode, codes};

use fort_warden_policy::{PolicyEngine, ReferenceEngine};

use super::super::FINISH_MARGIN;
use super::support::{TOOLS_LIST, World, batch_post, call, hash, last_decision, post, request};
use crate::test_support::{agent, sandbox};

const INIT: &str =
    r#"{"jsonrpc":"2.0","id":"i","method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
const NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

/// What the agent is told: whether a deny stamp, its code, and the stamp's ids.
fn told(w: &World, r: &EgressRequest, d: &GateDecision) -> (bool, String, Option<JsonRpcIds>) {
    match d {
        GateDecision::Allow { stamp: Some(s) } => match w.verify(r, s) {
            Ok(Verified::HandshakeDenial(v)) => (true, v.rc.as_str().into(), Some(v.ids)),
            other => panic!("a stopped agent got an allow: {other:?}"),
        },
        GateDecision::Deny { code } => (false, code.as_code().as_str().into(), None),
        other => panic!("a stopped agent got {other:?}"),
    }
}

/// The answer and the recorded verdict and code for `r`, and how many items were recorded.
async fn run(
    w: &World,
    r: EgressRequest,
) -> (
    (bool, String, Option<JsonRpcIds>),
    (DecisionVerdict, Option<ReasonCode>),
    usize,
) {
    let d = w.gate.evaluate(r.clone()).await;
    let (rec, m) = last_decision(w);
    let rd = rec.decision().unwrap();
    (
        told(w, &r, &d),
        (rd.verdict, rd.reason_code.clone()),
        m.items.len(),
    )
}

/// Requests of every shape a stopped agent may send.
fn requests() -> Vec<EgressRequest> {
    let list = call("list_deployments", "{}");
    let list2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let mut query = post(1, INIT);
    query.target.query = "x=1".into();
    let mut unbound = post(1, INIT);
    unbound.target.path = "/tools/nope/mcp".into();
    vec![
        post(1, INIT),
        post(1, NOTE),
        post(1, TOOLS_LIST),
        post(1, &list),
        batch_post(1, &[NOTE, list2]),
        batch_post(1, &[TOOLS_LIST, &list]),
        request(sandbox(1), "", HttpMethod::Get),
        post(1, r#"{"jsonrpc":"#),
        query,
        unbound,
    ]
}

// contract: LED-006
// contract: ENF-024 (SPA-645: a stop denial names what it refused, as step 3 would have parsed it)
#[tokio::test]
async fn stop_denial_records_its_items() {
    let w = World::new().await;
    w.stop(agent()).await;
    let stop = codes::STOP_AGENT;
    let deny = DecisionVerdict::Deny;
    // A handshake: answered with the deny stamp, recorded with its method.
    assert_eq!(w.eval(post(1, INIT)).await, stop.as_str());
    let (rec, m) = last_decision(&w);
    assert_eq!(rec.body().kind(), EntryKind::McpDecided);
    assert_eq!(rec.stream(), &StreamRef::Agent(agent()));
    let d = rec.decision().unwrap();
    assert_eq!((d.verdict, d.reason_code.as_ref()), (deny, Some(&stop)));
    assert_eq!((m.mcp_revision.as_deref(), m.batch), (None, false));
    // LED-006: the snapshot's bundle and engine, as for any decision after step 1.
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (hash(), &ReferenceEngine.id())
    );
    let named: Vec<_> = m
        .items
        .iter()
        .map(|i| {
            (
                i.kind,
                i.method.as_deref(),
                i.verdict,
                i.reason_code.as_ref(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [(McpItemKind::Call, Some("initialize"), deny, Some(&stop))]
    );
    // A batch with a call: a `tool_call_decided` that names the tool, every item denied.
    let list = call("list_deployments", "{}");
    assert_eq!(w.eval(batch_post(1, &[NOTE, &list])).await, stop.as_str());
    let (rec, m) = last_decision(&w);
    assert_eq!(rec.body().kind(), EntryKind::ToolCallDecided);
    assert_eq!(
        (m.mcp_revision.as_deref(), m.batch),
        (Some("2025-03-26"), true)
    );
    let named: Vec<_> = m
        .items
        .iter()
        .map(|i| {
            (
                i.kind,
                i.method.as_deref(),
                i.tool.as_deref(),
                i.reason_code.as_ref(),
            )
        })
        .collect();
    let note = (
        McpItemKind::Notification,
        Some("notifications/initialized"),
        None,
        Some(&stop),
    );
    let called = (
        McpItemKind::Call,
        Some("tools/call"),
        Some("list_deployments"),
        Some(&stop),
    );
    assert_eq!(named, [note, called]);
    assert!(
        m.items
            .iter()
            .all(|i| i.verdict == deny && i.approval_id.is_none() && i.rule_ids.is_empty())
    );
    assert!(rec.decision().unwrap().rule_ids.is_empty());
}

// contract: ENF-011 (an inspection that fails or panics for the record changes no stop denial)
// contract: ENF-003
#[tokio::test]
async fn stop_denial_survives_a_failed_or_panicking_inspection() {
    let w = World::new().await;
    w.stop(agent()).await;
    let stop = codes::STOP_AGENT;
    let denied = (DecisionVerdict::Deny, Some(stop.clone()));
    // Inspection fails: a body that does not parse, a query string, a server the agent lacks.
    for r in requests().into_iter().skip(7) {
        // The answer is the stop's, stamped or plain as before (a handshake to a server the agent
        // lacks is still stamped; the other test compares answers in full).
        let (answer, recorded, items) = run(&w, r).await;
        assert_eq!(answer.1, stop.as_str());
        assert_eq!((recorded, items), (denied.clone(), 0));
    }
    // Inspection panics: caught, so the stop's own answer goes out and is recorded.
    for r in [post(1, INIT), post(1, &call("list_deployments", "{}"))] {
        w.gate.state.faults.panic_inspecting_stopped();
        let (answer, recorded, items) = run(&w, r).await;
        assert_eq!(answer.1, stop.as_str());
        assert_eq!((recorded, items), (denied.clone(), 0));
    }
    // `items: []` does not mean a 403 (design/04 §2.3): a handshake to a server the agent lacks,
    // or one whose inspection panicked, records no items and is still answered with the stamp.
    let mut lacking = post(1, INIT);
    lacking.target.path = "/tools/nope/mcp".into();
    let (answer, _, items) = run(&w, lacking).await;
    assert_eq!(
        (answer.0, answer.1.as_str(), items),
        (true, stop.as_str(), 0)
    );
    w.gate.state.faults.panic_inspecting_stopped();
    let (answer, _, items) = run(&w, post(1, INIT)).await;
    assert_eq!(
        (answer.0, answer.1.as_str(), items),
        (true, stop.as_str(), 0)
    );
    // The gate is unharmed: the next stopped request is inspected for its record again.
    let (_, recorded, items) = run(&w, post(1, INIT)).await;
    assert_eq!((recorded, items), (denied, 1));
}

// contract: ENF-003 (the stop alone decides: the record's inspection changes neither the answer
// nor the recorded verdict and code)
// contract: ENF-024
#[tokio::test]
async fn stop_answer_is_the_same_with_or_without_the_inspection() {
    let w = World::new().await;
    w.stop(agent()).await;
    for r in requests() {
        let (with, recorded_with, _) = run(&w, r.clone()).await;
        w.gate.state.faults.panic_inspecting_stopped();
        let (without, recorded_without, items) = run(&w, r).await;
        assert_eq!(items, 0, "the panicking inspection recorded nothing");
        assert_eq!(with, without);
        assert_eq!(recorded_with, recorded_without);
        assert_eq!(with.1, codes::STOP_AGENT.as_str());
    }
}

// contract: ENF-003 (with little of the deadline left, the record-only inspection is skipped, so it
// can never turn the stop into `arc_fail_timeout`)
#[tokio::test]
async fn stop_near_its_deadline_skips_the_inspection() {
    // At step 1 the request has 1.5 finish margins left: enough to answer, too little to inspect.
    let w = World::build(Vec::new(), |c| c.deadline = FINISH_MARGIN * 3 / 2).await;
    w.stop(agent()).await;
    let (answer, recorded, items) = run(&w, post(1, INIT)).await;
    assert_eq!(
        (answer.0, answer.1.as_str()),
        (true, codes::STOP_AGENT.as_str())
    );
    assert_eq!(
        (recorded, items),
        ((DecisionVerdict::Deny, Some(codes::STOP_AGENT)), 0)
    );
}
