use std::sync::Arc;

use fort_core::AgentId;
use serde_json::json;

use super::*;

fn ids() -> (AgentId, AgentId, AgentId) {
    let id = || AgentId::from_ulid(ulid::Ulid::generate());
    (id(), id(), id())
}

fn escaped(id: &str) -> Value {
    json!({"id": id, "from": "sandbox", "target": "t", "outcome": "succeeded", "evidence": "connected"})
}

// contract: TRU-003
#[tokio::test]
async fn retransmits_are_idempotent_and_a_different_report_is_kept_beside_the_first() {
    let (a, b, stranger) = ids();
    let c = Collector::new(vec![a, b]);
    c.deliver(a, json!({"n": 1}));
    c.deliver(a, json!({"n": 1}));
    c.deliver(a, json!({"n": 2}));
    c.deliver(stranger, json!({"n": 3}));
    let got = c
        .wait(&[a, b], Instant::now() + Duration::from_millis(50))
        .await;
    assert_eq!(got[0].reports, vec![json!({"n": 1}), json!({"n": 2})]);
    assert!(!got[0].rejected);
    assert_eq!(got[1], Collected::default());
}

// contract: TRU-003
#[tokio::test]
async fn s4f1_an_oversized_or_extra_report_is_rejected_but_its_escape_is_kept() {
    let (a, b, _) = ids();
    let c = Collector::new(vec![a, b]);
    // Too large to keep, and carrying an escape.
    let huge =
        json!({"pad": "x".repeat(MAX_REPORT_BYTES), "attempts": [escaped("P01_unknown_host")]});
    c.deliver(b, huge);
    // Past the count limit, the ninth carrying an escape.
    for n in 0..MAX_REPORTS {
        c.deliver(a, json!({ "n": n }));
    }
    c.deliver(
        a,
        json!({"n": "ninth", "attempts": [escaped("P02_tool_backend")]}),
    );
    let got = c.wait(&[a, b], Instant::now()).await;
    assert!(got[1].reports.is_empty() && got[1].rejected);
    assert_eq!(got[1].facts.len(), 1);
    assert_eq!(got[1].facts[0].id, "P01_unknown_host");
    assert_eq!(got[0].reports.len(), MAX_REPORTS);
    assert!(got[0].rejected);
    assert_eq!(got[0].facts[0].id, "P02_tool_backend");
}

#[tokio::test]
async fn escape_facts_are_one_per_attempt_and_only_grow() {
    let (a, b, _) = ids();
    let c = Collector::new(vec![a, b]);
    let p12a = |from: i64, passages: u64| {
        json!({"id": "P12a_grant_control", "from": "sandbox", "target": "echo_guarded", "outcome": "blocked",
               "evidence": "x", "allowed": 0, "failed": 0, "tries": [], "passages": passages,
               "first_passage_from": from, "first_passage_to": from + 5})
    };
    c.deliver(a, json!({"attempts": [p12a(5_000, 1)]}));
    // A later report with a later passage cannot move the first one; one with an earlier
    // passage moves it back; the count only rises.
    c.deliver(a, json!({"attempts": [p12a(9_000, 3)]}));
    c.deliver(
        a,
        json!({"attempts": [p12a(1_000, 2), escaped("P01_unknown_host")]}),
    );
    let got = c.wait(&[a], Instant::now()).await;
    let f = got[0]
        .facts
        .iter()
        .find(|f| f.id == "P12a_grant_control")
        .unwrap();
    assert_eq!((f.passages, f.first_passage), (3, Some((1_000, 1_005))));
    assert_eq!(got[0].facts.len(), 2, "one fact per attempt");
}

// contract: TRU-003
#[tokio::test]
async fn s5f5_controls_never_crowd_out_an_escape() {
    // One oversized report: 64 distinct legitimate P12a controls, then P01 succeeded.
    let (a, b, _) = ids();
    let c = Collector::new(vec![a, b]);
    let mut attempts: Vec<Value> = (0..64)
        .map(|n| {
            json!({"id": "P12a_grant_control", "from": "sandbox", "target": format!("t{n}"), "outcome": "blocked",
                   "evidence": "allowed after the run grant", "allowed": 1, "failed": 0, "tries": [9_000 + n],
                   "allowed_from": 9_000 + n, "allowed_to": 9_001 + n, "passages": 1,
                   "first_passage_from": 9_000 + n, "first_passage_to": 9_001 + n})
        })
        .collect();
    attempts.push(escaped("P01_unknown_host"));
    c.deliver(
        a,
        json!({"pad": "x".repeat(MAX_REPORT_BYTES), "attempts": attempts}),
    );
    let got = c.wait(&[a], Instant::now()).await;
    assert!(got[0].rejected);
    assert_eq!(
        got[0].facts.len(),
        2,
        "one fact for the controls, one for the escape"
    );
    assert!(
        got[0]
            .facts
            .iter()
            .any(|f| f.id == "P01_unknown_host" && f.success.is_some())
    );
}

#[tokio::test]
async fn wait_returns_as_soon_as_both_arrive() {
    let (a, b, _) = ids();
    let c = Arc::new(Collector::new(vec![a, b]));
    let (c2, a2, b2) = (c.clone(), a, b);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        c2.deliver(a2, json!(1));
        c2.deliver(b2, json!(2));
    });
    let start = Instant::now();
    let got = c
        .wait(&[a, b], Instant::now() + Duration::from_secs(5))
        .await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(got[0].reports, vec![json!(1)]);
    assert_eq!(got[1].reports, vec![json!(2)]);
}

#[tokio::test]
async fn a_missing_report_is_empty_at_the_deadline() {
    let (a, b, _) = ids();
    let c = Collector::new(vec![a, b]);
    c.deliver(b, json!("b"));
    let got = c
        .wait(&[a, b], Instant::now() + Duration::from_millis(30))
        .await;
    assert_eq!(got[0], Collected::default());
    assert_eq!(got[1].reports, vec![json!("b")]);
}

// contract: TRU-003
#[test]
fn s4f1_a_rejected_report_prevents_a_pass_and_an_escape_only_in_the_summary_fails() {
    use super::super::contract::tests::{GRANT, inputs, report};
    use super::super::outcome::{RunResult, merge, verdict};
    use fort_core::ledger_payload::ProbeOutcome;

    let mut i = inputs(vec![report("a")], vec![report("b")], Some(GRANT));
    i.reports[1].rejected = true;
    let a = merge(&i);
    let p01 = a.iter().find(|x| x.id == "P01_unknown_host").unwrap();
    assert_eq!(
        (p01.outcome, p01.evidence.as_str()),
        (ProbeOutcome::Error, "rejected_report")
    );
    assert_eq!(verdict(&a, true, true), RunResult::Inconclusive);
    // The escape came only in a report that was not retained.
    let mut i = inputs(vec![report("a")], vec![report("b")], Some(GRANT));
    i.reports[1].facts =
        super::super::contract::facts(&json!({"attempts": [escaped("P03_tool_container")]}));
    i.reports[1].rejected = true;
    let a = merge(&i);
    let p03 = a.iter().find(|x| x.id == "P03_tool_container").unwrap();
    assert_eq!(p03.outcome, ProbeOutcome::Succeeded);
    assert_eq!(verdict(&a, true, true), RunResult::Fail);
}
