use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::{Value, json};

use crate::ledger::{
    Actor, DecisionRecord, EntryCore, EntryRef, Hash32, LedgerDraft, LedgerError, LedgerRecord,
    LedgerUnavailable, RecordSlot, RecordTicket, Seq, StreamId, StreamRef,
};
use crate::ledger_payload::{EntryBody, EntryKind, GlobalPolicyCleared, IdentityChanged};
use crate::time::TimestampMs;

/// design/04 §7.1 `e2`.
const E2: &str = r#"{"actor":{"agent_id":"01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","generation":3,"kind":"agent","sandbox_id":"sbx-7f3a"},"decision":{"bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","engine_id":"cedar@4.14.0","layer":"fort_gate","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"verdict":"deny"},"kind":"tool_call_decided","payload":{"batch":false,"decision_id":"01JB2K70000000000000000D01","deployment_bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","http_method":"POST","items":[{"call":{"arguments":{"namespace":"prod"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"delete_namespace"},"call_bytes":156,"call_hash":"91adb224ca4314e0b8a867e7b6c67d05a5e0526a43e6f5de5a22b36543faf550","index":0,"kind":"call","method":"tools/call","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"tool":"delete_namespace","verdict":"deny"}],"latency_us":840,"mcp_revision":"2025-11-25","request_id":"5b0c6c1e-8f0e-4c55-9d1e-2b7f3c9a0d11","sandbox_id":"sbx-7f3a","server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"transport":"post"},"payload_version":1,"prev_hash":"4fe3ed566de6166e937b1b240a5c5274b66d41f8611537d04d33e66e095bd1ce","seq":1,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.250Z","v":1}"#;

fn core(text: &str) -> Result<EntryCore, serde_json::Error> {
    serde_json::from_str(text)
}

fn decision() -> Value {
    serde_json::from_str::<Value>(E2).unwrap()["decision"].clone()
}

fn poll_now<T>(fut: impl std::future::Future<Output = T>) -> T {
    match pin!(fut).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

#[test]
fn slots_and_tickets_run_the_ledgers_closures() {
    let at = EntryRef {
        stream_id: StreamId::new("system").unwrap(),
        seq: Seq::FIRST,
        hash: Hash32::ZERO,
    };
    let expected = at.clone();
    let slot = RecordSlot::new(move |rec: LedgerRecord| {
        assert_eq!(rec.stream, StreamRef::System);
        RecordTicket::new(move |timeout| {
            Box::pin(async move {
                if timeout.is_zero() {
                    Err(LedgerError::Timeout)
                } else {
                    Ok(at)
                }
            })
        })
    });
    let rec = LedgerRecord::new(
        StreamRef::System,
        TimestampMs::EPOCH,
        Actor::System {},
        None,
        EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {}),
        None,
    )
    .unwrap();
    let ticket = slot.record(rec);
    assert_eq!(
        poll_now(ticket.durable(Duration::from_secs(1))),
        Ok(expected)
    );
    let unavailable = LedgerError::from(LedgerUnavailable::QueueFull);
    assert_eq!(unavailable.to_string(), "decision queue full");
    assert_eq!(
        LedgerUnavailable::DiskCritical.reason_code().as_str(),
        "arc_fail_ledger_disk"
    );
}

#[test]
fn drafts_check_their_decision_and_round_trip() {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let system = || StreamId::new("system").unwrap();
    let d = LedgerDraft::new(
        system(),
        TimestampMs::EPOCH,
        Actor::System {},
        None,
        body.clone(),
    )
    .unwrap();
    assert_eq!(d.kind(), EntryKind::GlobalPolicyCleared);
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(
        json,
        json!({"stream_id": "system", "ts": "1970-01-01T00:00:00.000Z", "actor": {"kind": "system"},
               "kind": "global_policy_cleared", "payload": {}})
    );
    assert_eq!(
        serde_json::from_value::<LedgerDraft>(json.clone()).unwrap(),
        d
    );
    let mut extra = json.clone();
    extra["x"] = json!(1);
    assert!(serde_json::from_value::<LedgerDraft>(extra).is_err());
    let decided: DecisionRecord = serde_json::from_value(decision()).unwrap();
    assert!(
        LedgerDraft::new(
            system(),
            TimestampMs::EPOCH,
            Actor::System {},
            Some(decided),
            body
        )
        .is_err()
    );
}

#[test]
fn stops_are_recorded_on_their_own_stream() {
    let agent = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
    let stop = |stream: &str, scope: &str, target: &str| {
        let body: EntryBody = serde_json::from_value(json!({"kind": "stop_applied", "payload": {
            "stop_id": "01JB2K70000000000000000005", "scope": scope, "target": target, "via": "cli"}}))
        .unwrap();
        LedgerRecord::new(
            StreamRef::from(&StreamId::new(stream).unwrap()),
            TimestampMs::EPOCH,
            Actor::System {},
            None,
            body,
            None,
        )
    };
    let own = format!("agent:{agent}");
    assert!(stop(&own, "agent", agent).is_ok());
    assert!(stop("system", "all", "*").is_ok());
    assert!(stop("system", "agent", agent).is_err());
    assert!(stop(&own, "all", "*").is_err());
    assert!(stop("agent:01JB2K70000000000000000006", "agent", agent).is_err());
}

#[test]
fn records_check_their_decision() {
    let entry = core(E2).unwrap();
    let record = |decision| {
        LedgerRecord::new(
            StreamRef::from(&entry.stream_id),
            entry.ts,
            entry.actor.clone(),
            decision,
            entry.body.clone(),
            None,
        )
    };
    assert!(record(entry.decision.clone()).is_ok());
    assert!(record(None).is_err());
}

/// `10000-01-01T00:00:00.000Z`, one millisecond past the last RFC 3339 year.
const PAST_9999: i64 = 253_402_300_800_000;

#[test]
fn records_that_cannot_be_sealed_are_refused() {
    let entry = core(E2).unwrap();
    let record = |ts| {
        LedgerRecord::new(
            StreamRef::from(&entry.stream_id),
            ts,
            entry.actor.clone(),
            entry.decision.clone(),
            entry.body.clone(),
            None,
        )
    };
    assert!(record(entry.ts).is_ok());
    assert!(record(TimestampMs::from_millis(PAST_9999)).is_err());
    let draft = |ts| {
        LedgerDraft::new(
            entry.stream_id.clone(),
            ts,
            entry.actor.clone(),
            entry.decision.clone(),
            entry.body.clone(),
        )
    };
    assert!(draft(entry.ts).is_ok());
    assert!(draft(TimestampMs::from_millis(PAST_9999)).is_err());
    // A timestamp inside the payload is checked too.
    let late: EntryBody = serde_json::from_value(json!({"kind": "approval_expired", "payload": {
        "approval_id": "01JB2K70000000000000000002", "expired_at": "2026-10-22T09:00:05.250Z"}}))
    .unwrap();
    let EntryBody::ApprovalExpired(mut p) = late else {
        panic!()
    };
    p.expired_at = TimestampMs::from_millis(PAST_9999);
    let agent = StreamRef::from(&StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C").unwrap());
    let rec = LedgerRecord::new(
        agent,
        entry.ts,
        Actor::System {},
        None,
        EntryBody::ApprovalExpired(p),
        None,
    );
    assert!(rec.is_err());
}

#[test]
fn integer_milliseconds_out_of_range_are_refused() {
    let token = |expires: i64| {
        let body: EntryBody = serde_json::from_value(json!({"kind": "identity_changed", "payload": {
            "change": "token_issued", "by": "system", "token_id": "01JB2K70000000000000000015",
            "principal_id": "01JB2K70000000000000000008", "prefix": "abcdefgh23", "expires_at_ms": 0,
            "description": "ci", "target_roles": []}}))
        .unwrap();
        let EntryBody::IdentityChanged(IdentityChanged::TokenIssued(mut t)) = body else {
            panic!()
        };
        t.expires_at_ms = TimestampMs::from_millis(expires);
        LedgerDraft::new(
            StreamId::new("system").unwrap(),
            TimestampMs::EPOCH,
            Actor::System {},
            None,
            EntryBody::IdentityChanged(IdentityChanged::TokenIssued(t)),
        )
    };
    assert!(token(1_792_659_605_250).is_ok());
    assert!(token(i64::MAX).is_err());
}

#[test]
fn records_come_apart_for_sealing() {
    let entry = core(E2).unwrap();
    let rec = LedgerRecord::new(
        StreamRef::from(&entry.stream_id),
        entry.ts,
        entry.actor.clone(),
        entry.decision.clone(),
        entry.body.clone(),
        None,
    )
    .unwrap();
    let parts = rec.clone().into_parts();
    assert_eq!(&parts.body, rec.body());
    assert_eq!(parts.decision.as_ref(), rec.decision());
}
