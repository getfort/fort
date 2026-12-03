//! The durable wait (SPA-471): with `GateConfig::durable_wait` set, a decision answers only after
//! its record is durable, and a record that cannot be made durable denies (design/04 §3.2).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::approval::{Decision, GrantScope};
use fort_core::gate::{EgressRequest, ToolCallGate};
use fort_core::ledger::{DecisionVerdict, LedgerError, LedgerUnavailable};
use fort_core::reason::{ReasonCode, codes};
use tokio::sync::Notify;

use super::scripted::{Script, WAIT, world};
use super::support::{TOOLS_LIST, World, call, decisions, post, restart};
use crate::test_support::agent;

fn text(c: &ReasonCode) -> String {
    c.as_str().to_owned()
}

fn list() -> EgressRequest {
    post(1, &call("list_deployments", "{}"))
}

fn forbidden() -> ReasonCode {
    ReasonCode::new("arc_deny_delete_forbidden").unwrap()
}

fn delete() -> EgressRequest {
    post(
        1,
        &call("delete_pod", r#"{"name":"api-1","namespace":"checkout"}"#),
    )
}

/// The verdict and code of every decision record, in ledger order.
fn recorded(w: &World) -> Vec<(DecisionVerdict, Option<String>)> {
    let code = |c: Option<&ReasonCode>| c.map(|c| c.as_str().to_owned());
    let of = |(rec, _): (fort_core::ledger::LedgerRecord, _)| {
        let d = rec.decision().unwrap();
        (d.verdict, code(d.reason_code.as_ref()))
    };
    decisions(w).into_iter().map(of).collect()
}

fn denied(c: &ReasonCode) -> (DecisionVerdict, Option<String>) {
    (DecisionVerdict::Deny, Some(text(c)))
}

fn allowed() -> (DecisionVerdict, Option<String>) {
    (DecisionVerdict::Allow, None)
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn enf_011_durable_wait_allows_when_the_entry_commits() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::after(Duration::from_millis(5))]);
    assert_eq!(w.eval(list()).await, "allow");
    assert_eq!(spy.waits(), vec![WAIT], "the answer waited for the commit");
    assert_eq!(recorded(&w), vec![allowed()]);
    // The reservation of an allow is kept.
    assert_eq!(w.limiter.reserved.load(Ordering::SeqCst), 1);
    assert!(w.limiter.released.lock().unwrap().is_empty());
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn enf_011_durable_wait_denies_on_timeout() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::never()]);
    let want = text(&codes::FAIL_LEDGER_UNAVAILABLE);
    assert_eq!(w.eval(list()).await, want);
    assert_eq!(spy.waits(), vec![WAIT]);
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn enf_011_durable_wait_denies_on_error() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::fail(LedgerError::Storage)]);
    let want = text(&codes::FAIL_LEDGER_UNAVAILABLE);
    assert_eq!(w.eval(list()).await, want);
}

// contract: ENF-011 (the first entry may still commit; a linked denial follows it, one id)
#[tokio::test(start_paused = true)]
async fn enf_011_timeout_records_a_linked_denial_in_order() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::never()]);
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_LEDGER_UNAVAILABLE));
    let rows = decisions(&w);
    assert_eq!(rows.len(), 2, "the allow, then its denial");
    assert_eq!(
        recorded(&w),
        vec![allowed(), denied(&codes::FAIL_LEDGER_UNAVAILABLE)]
    );
    assert_eq!(rows[0].1.decision_id, rows[1].1.decision_id);
}

// contract: ENF-011 (the denial is the answer even when its linked entry cannot be queued)
#[tokio::test(start_paused = true)]
async fn enf_011_denial_stands_when_the_second_entry_cannot_record() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::never()]);
    spy.refuse_queued();
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_LEDGER_UNAVAILABLE));
    assert_eq!(recorded(&w), vec![allowed()]);
}

// contract: ENF-015
#[tokio::test(start_paused = true)]
async fn enf_015_durable_wait_fits_in_the_gate_deadline() {
    // 20 ms of deadline less the 10 ms finish margin leaves 10 ms of the 15 ms wait.
    let (w, spy) = world(|c| c.deadline = Duration::from_millis(20)).await;
    spy.script([Script::never()]);
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_TIMEOUT));
    assert_eq!(spy.waits(), vec![Duration::from_millis(10)]);
    assert_eq!(recorded(&w), vec![allowed(), denied(&codes::FAIL_TIMEOUT)]);
}

// contract: ENF-015
#[tokio::test(start_paused = true)]
async fn enf_015_a_commit_inside_the_finish_margin_denies() {
    // A ledger that answers late, 35 ms in, with 5 ms of the 40 ms deadline left.
    let (w, spy) = world(|c| c.deadline = Duration::from_millis(40)).await;
    spy.script([Script::overrunning(Duration::from_millis(35))]);
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_TIMEOUT));
    assert_eq!(recorded(&w), vec![allowed(), denied(&codes::FAIL_TIMEOUT)]);
}

// contract: ENF-015
#[tokio::test(start_paused = true)]
async fn enf_015_an_overdue_consume_denies_and_keeps_its_evidence() {
    let (w, _spy) = world(|c| c.deadline = c.store_timeout * 3 / 2).await;
    let id = w.ask(post(1, &restart("api"))).await;
    let g = w.decide(id, Decision::Approve, GrantScope::Once).await;
    let before = decisions(&w).len();
    // The consume commits, and answers after 2 × `gate.store_timeout`, past the deadline.
    *w.repos.delay.lock().unwrap() = w.gate.deps().config.store_timeout * 2;
    assert_eq!(
        w.eval(post(1, &restart("api"))).await,
        text(&codes::FAIL_TIMEOUT)
    );
    w.gate.drain_late().await;
    let rows = decisions(&w);
    assert_eq!(rows.len(), before + 1, "one record for the decision");
    let (rec, m) = rows.last().unwrap();
    let d = rec.decision().unwrap();
    assert_eq!(d.reason_code, Some(codes::FAIL_TIMEOUT));
    assert_eq!(d.grant_ids, Vec::from_iter(g));
    assert!(m.grant_consumed_without_allow.is_some());
    assert_eq!(w.grant_of(id).await.remaining_uses, 0);
}

// contract: ENF-011 (the record carries the grants the consume spent, and is made before the
// answer, not by a task after it)
#[tokio::test(start_paused = true)]
async fn durable_wait_awaits_a_pending_grant_consume_first() {
    let (w, spy) = world(|_| {}).await;
    let id = w.ask(post(1, &restart("api"))).await;
    let g = w.decide(id, Decision::Approve, GrantScope::Once).await;
    let before = decisions(&w).len();
    let waits = spy.waits().len();
    // The consume outlives `gate.store_timeout` (the call is denied) but not the deadline.
    *w.repos.delay.lock().unwrap() = w.gate.deps().config.store_timeout * 3 / 2;
    assert_eq!(
        w.eval(post(1, &restart("api"))).await,
        text(&codes::FAIL_STORE)
    );
    // No `drain_late`: the record is already there, with its grant, and it was waited for.
    let rows = decisions(&w);
    assert_eq!(rows.len(), before + 1);
    let (rec, m) = rows.last().unwrap();
    assert_eq!(rec.decision().unwrap().grant_ids, Vec::from_iter(g));
    assert!(m.grant_consumed_without_allow.is_some());
    assert_eq!(spy.waits().len(), waits + 1);
}

/// `body` is decided while its record's commit is held; a stop is engaged meanwhile, then the
/// commit is released. The answer is the stop's.
async fn stop_while_pending(body: &str) {
    let release = Arc::new(Notify::new());
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::held(&release)]);
    let r = post(1, body);
    let (gate, req) = (w.gate.clone(), r.clone());
    let eval = tokio::spawn(async move { gate.evaluate(req).await });
    let began = tokio::time::timeout(Duration::from_secs(5), spy.started.notified()).await;
    assert!(began.is_ok(), "the decision never waited for its record");
    w.stop(agent()).await;
    release.notify_one();
    let d = eval.await.unwrap();
    assert_eq!(w.outcome(&r, &d), text(&codes::STOP_AGENT));
}

// contract: STP-001
#[tokio::test(start_paused = true)]
async fn stp_001_a_stop_engaged_while_the_ticket_is_pending_denies() {
    stop_while_pending(&call("list_deployments", "{}")).await;
    stop_while_pending(&restart("api")).await;
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn enf_011_an_ask_waits_for_its_record_and_denies_when_it_cannot_commit() {
    let (w, spy) = world(|_| {}).await;
    assert_eq!(w.eval(post(1, &restart("api"))).await, "ask");
    assert_eq!(spy.waits(), vec![WAIT]);
    spy.script([Script::fail(LedgerError::Storage)]);
    let want = text(&codes::FAIL_LEDGER_UNAVAILABLE);
    assert_eq!(w.eval(post(1, &restart("api"))).await, want);
    assert_eq!(spy.waits().len(), 2);
}

// contract: ENF-011 (the writer stopped while the wait was on: its ack channel closed)
#[tokio::test(start_paused = true)]
async fn enf_011_durable_wait_denies_when_the_writer_stopped() {
    let (w, spy) = world(|_| {}).await;
    let stopped = LedgerError::Unavailable(LedgerUnavailable::Stopped);
    spy.script([Script::fail(stopped)]);
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_LEDGER_UNAVAILABLE));
    assert_eq!(
        recorded(&w),
        vec![allowed(), denied(&codes::FAIL_LEDGER_UNAVAILABLE)]
    );
}

// contract: ENF-011 (a record the ledger refuses is the gate's own fault)
#[tokio::test(start_paused = true)]
async fn enf_011_a_refused_record_denies_internal() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::fail(LedgerError::Invalid("refused"))]);
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_INTERNAL));
    assert_eq!(recorded(&w), vec![allowed(), denied(&codes::FAIL_INTERNAL)]);
}

// contract: ENF-011 (a denial is evidence too: it waits, and keeps its code when it commits)
#[tokio::test(start_paused = true)]
async fn enf_011_a_policy_denial_waits_for_its_record_too() {
    let (w, spy) = world(|_| {}).await;
    assert_eq!(w.eval(delete()).await, "arc_deny_delete_forbidden");
    assert_eq!(spy.waits(), vec![WAIT]);
    spy.script([Script::fail(LedgerError::Storage)]);
    assert_eq!(
        w.eval(delete()).await,
        text(&codes::FAIL_LEDGER_UNAVAILABLE)
    );
    assert_eq!(
        recorded(&w),
        vec![
            denied(&forbidden()),
            denied(&forbidden()),
            denied(&codes::FAIL_LEDGER_UNAVAILABLE),
        ]
    );
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn enf_011_a_durable_failure_releases_the_limiter_reservation() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::never()]);
    assert_eq!(w.eval(list()).await, text(&codes::FAIL_LEDGER_UNAVAILABLE));
    assert_eq!(w.limiter.reserved.load(Ordering::SeqCst), 1);
    assert_eq!(*w.limiter.released.lock().unwrap(), vec![1]);
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn enf_011_a_durable_allow_keeps_the_limiter_reservation() {
    let (w, _spy) = world(|_| {}).await;
    assert_eq!(w.eval(list()).await, "allow");
    assert_eq!(w.limiter.reserved.load(Ordering::SeqCst), 1);
    assert!(w.limiter.released.lock().unwrap().is_empty());
}

// contract: ENF-024 (a handshake the ledger could not make durable still gets a deny stamp)
#[tokio::test(start_paused = true)]
async fn durable_wait_still_stamps_a_handshake_deny() {
    let (w, spy) = world(|_| {}).await;
    spy.script([Script::never()]);
    let want = text(&codes::FAIL_LEDGER_UNAVAILABLE);
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, want);
}

// contract: LED-005 (the default answers once the record is queued: a commit that never comes
// cannot stall the gate)
#[tokio::test(start_paused = true)]
async fn led_005_default_does_not_wait() {
    let (w, spy) = world(|c| c.durable_wait = None).await;
    spy.script([Script::never()]);
    assert_eq!(w.eval(list()).await, "allow");
    assert!(spy.waits().is_empty(), "durable was never called");
    assert_eq!(recorded(&w), vec![allowed()]);
    assert_eq!(w.limiter.reserved.load(Ordering::SeqCst), 1);
    assert!(w.limiter.released.lock().unwrap().is_empty());
}
