//! A decision whose full record cannot be built still leaves one record (LED-005, LED-006,
//! ENF-011): the slim deny, with the bundle, engine and grant evidence the draft holds. The
//! builder's faults are injected with `World::fail_builds`, one per full build in call order
//! (the first is `finish`'s, the second the late rebuild's).

use fort_core::approval::{Decision, GrantScope};
use fort_core::ledger::payload::{CallOmitted, EntryBody, EntryKind};
use fort_core::ledger::{Actor, DecisionVerdict, StreamRef};
use fort_core::reason::codes;
use fort_warden_policy::{PolicyEngine, ReferenceEngine};

use super::support::{
    Mode, TOOLS_LIST, World, batch_post, call, decisions, hash, last_decision, post, request,
    restart,
};
use crate::record::BuildFault::{self, Panic, Pass, Refuse};
use crate::test_support::sandbox;

const LIST: &str = "list_deployments";

/// The `arc_fail_internal` refusals the next `gate_overload` summaries carry (design/02 §6.2).
fn internal_refusals(w: &World) -> u32 {
    w.gate.flush_overload();
    let counts = |r: &fort_core::ledger::LedgerRecord| match r.body() {
        EntryBody::GateOverload(g) => g.counts_by_code.get(&codes::FAIL_INTERNAL).copied(),
        _ => None,
    };
    w.ledger.records().iter().filter_map(counts).sum()
}

// contract: LED-005
// contract: ENF-011
#[tokio::test]
async fn led_005_panicked_decision_recorded() {
    let w = World::new().await;
    let list = call(LIST, "{}");
    *w.engine.mode.lock().unwrap() = Mode::Panic;
    let before = decisions(&w).len();
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(post(1, &list)).await, internal.as_str());
    // Exactly one record for the panicked decision, with what it learned before the panic.
    let records = decisions(&w);
    assert_eq!(records.len(), before + 1, "exactly one record");
    let (rec, m) = last_decision(&w);
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.verdict, d.reason_code.as_ref()),
        (DecisionVerdict::Deny, Some(&internal))
    );
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (hash(), &ReferenceEngine.id())
    );
    assert_eq!(m.items.len(), 1);
    assert_eq!(m.items[0].tool.as_deref(), Some(LIST));
    // The limiter's reservation went with the unwind, and the gate goes on.
    let reserved = w.limiter.reserved.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(w.limiter.released.lock().unwrap().len() as u64, reserved);
    *w.engine.mode.lock().unwrap() = Mode::Reference;
    assert_eq!(w.eval(post(1, &list)).await, "allow");
}

// contract: LED-006
#[tokio::test]
async fn led_006_refused_build_slim_record() {
    let w = World::new().await;
    w.fail_builds(&[Refuse]);
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(post(1, &call(LIST, "{}"))).await, internal.as_str());
    let records = decisions(&w);
    assert_eq!(records.len(), 1, "exactly one record");
    let (rec, m) = last_decision(&w);
    assert_eq!(rec.body().kind(), EntryKind::ToolCallDecided);
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.verdict, d.reason_code.as_ref()),
        (DecisionVerdict::Deny, Some(&internal))
    );
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (hash(), &ReferenceEngine.id())
    );
    assert!(d.rule_ids.is_empty());
    // The item's facts stay; the call body and its rules do not.
    let item = &m.items[0];
    assert_eq!(item.tool.as_deref(), Some(LIST));
    assert!(item.call_hash.is_some());
    assert_eq!(
        (item.call.is_none(), item.call_omitted),
        (true, Some(CallOmitted::Disabled))
    );
    assert!(item.rule_ids.is_empty());
    assert_eq!(internal_refusals(&w), 1, "the refusal is still counted");
}

// contract: LED-006
// contract: ENF-011
#[tokio::test]
async fn led_006_builder_panic_slim_record() {
    let w = World::new().await;
    w.fail_builds(&[Panic]);
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(post(1, &call(LIST, "{}"))).await, internal.as_str());
    assert_eq!(decisions(&w).len(), 1, "exactly one record");
    let (rec, m) = last_decision(&w);
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.verdict, d.reason_code.as_ref()),
        (DecisionVerdict::Deny, Some(&internal))
    );
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (hash(), &ReferenceEngine.id())
    );
    assert_eq!(m.items.len(), 1);
    // The next call is decided as ever.
    assert_eq!(w.eval(post(1, &call(LIST, "{}"))).await, "allow");
    assert_eq!(internal_refusals(&w), 1);
}

/// A world where an approved `once` grant is consumed by a retry whose consume answers only
/// after the decision's deadline, so its record waits for the consume (`late_consume_recorded`).
/// `faults` are the next full builds' fate.
async fn late_world(
    faults: &[BuildFault],
) -> (World, fort_core::ApprovalId, Option<fort_core::GrantId>) {
    let w = World::build(Vec::new(), |c| c.deadline = c.store_timeout * 3 / 2).await;
    let id = w.ask(post(1, &restart("api"))).await;
    let g = w.decide(id, Decision::Approve, GrantScope::Once).await;
    *w.repos.delay.lock().unwrap() = w.gate.deps().config.store_timeout * 2;
    w.fail_builds(faults);
    (w, id, g)
}

/// The one record of the late retry: its grant, flag, bundle and engine.
fn assert_grant_kept(w: &World, g: Option<fort_core::GrantId>, before: usize) {
    let records = decisions(w);
    assert_eq!(records.len(), before + 1, "exactly one record");
    let (rec, m) = last_decision(w);
    let d = rec.decision().unwrap();
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.grant_ids, Vec::from_iter(g));
    assert!(m.grant_consumed_without_allow.is_some());
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (hash(), &ReferenceEngine.id())
    );
}

// contract: LED-006
#[tokio::test(start_paused = true)]
async fn led_006_late_consume_keeps_grant_after_two_refused_builds() {
    let (w, id, g) = late_world(&[Refuse, Refuse]).await;
    let before = decisions(&w).len();
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(post(1, &restart("api"))).await, internal.as_str());
    w.gate.drain_late().await;
    assert_grant_kept(&w, g, before);
    assert_eq!(w.grant_of(id).await.remaining_uses, 0);
    assert_eq!(internal_refusals(&w), 1, "counted once, not twice");
}

// contract: LED-006
#[tokio::test(start_paused = true)]
async fn led_006_late_rebuild_refused_counted_once() {
    // The first build succeeds (the answer is the timeout); only the rebuild after the consume
    // is refused.
    let (w, id, g) = late_world(&[Pass, Refuse]).await;
    let before = decisions(&w).len();
    let timeout = codes::FAIL_TIMEOUT;
    assert_eq!(w.eval(post(1, &restart("api"))).await, timeout.as_str());
    w.gate.drain_late().await;
    assert_grant_kept(&w, g, before);
    let (rec, _) = last_decision(&w);
    assert_eq!(rec.decision().unwrap().reason_code.as_ref(), Some(&timeout));
    assert_eq!(w.grant_of(id).await.remaining_uses, 0);
    assert_eq!(internal_refusals(&w), 1, "counted exactly once");
}

// contract: LED-006
// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn led_006_late_rebuild_panic_keeps_grant() {
    // The first build is refused; the rebuild after the consume, in the late task outside the
    // decision's unwind boundary, panics.
    let (w, id, g) = late_world(&[Refuse, Panic]).await;
    let before = decisions(&w).len();
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(post(1, &restart("api"))).await, internal.as_str());
    w.gate.drain_late().await;
    assert_grant_kept(&w, g, before);
    assert_eq!(w.grant_of(id).await.remaining_uses, 0);
}

// contract: LED-006
#[tokio::test]
async fn led_006_slim_record_unbound_sandbox() {
    let w = World::new().await;
    // What an unbound sandbox's deny records, as the gate has always written it.
    let unbound = || {
        request(
            sandbox(9),
            &call(LIST, "{}"),
            fort_core::gate::HttpMethod::Post,
        )
    };
    w.eval(unbound()).await;
    let (plain, _) = last_decision(&w);
    let plain = plain.decision().unwrap().clone();
    w.fail_builds(&[Refuse]);
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(unbound()).await, internal.as_str());
    let (rec, m) = last_decision(&w);
    assert_eq!(rec.stream(), &StreamRef::System);
    assert_eq!(rec.actor(), &Actor::Runtime {});
    assert!(m.items.is_empty());
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.verdict, d.reason_code.as_ref()),
        (DecisionVerdict::Deny, Some(&internal))
    );
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (plain.bundle_hash, &plain.engine_id)
    );
}

// contract: LED-006
#[tokio::test]
async fn led_006_slim_record_always_valid() {
    let w = World::new().await;
    // A three-item batch with two asks: the slim record keeps all three items and the approvals
    // in item order, and the ledger accepts it (the record was written).
    let scale = call(
        "scale_deployment",
        r#"{"name":"a","namespace":"b","replicas":3}"#,
    );
    let batch = batch_post(1, &[&call(LIST, "{}"), &restart("api"), &scale]);
    w.fail_builds(&[Refuse]);
    let internal = codes::FAIL_INTERNAL;
    assert_eq!(w.eval(batch).await, internal.as_str());
    let (rec, m) = last_decision(&w);
    assert_eq!(rec.body().kind(), EntryKind::ToolCallDecided);
    assert_eq!(m.items.len(), 3);
    assert_eq!(rec.decision().unwrap().approval_ids.len(), 2);
    // A request with no `tools/call` is an `mcp_decided`.
    w.fail_builds(&[Refuse]);
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, internal.as_str());
    let (rec, _) = last_decision(&w);
    assert_eq!(rec.body().kind(), EntryKind::McpDecided);
    assert_eq!(rec.decision().unwrap().verdict, DecisionVerdict::Deny);
}
