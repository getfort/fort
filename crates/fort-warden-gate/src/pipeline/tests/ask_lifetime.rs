//! How long an ask lives at the gate (design/03 §3.10, §3.17; SPA-554). Nothing the gate or the
//! book does ends a pending approval before its lifetime, and retries at the agent's pace keep
//! the same ID until it expires.

use std::time::Duration;

use fort_core::approval::ApprovalState;
use fort_core::gate::{EgressRequest, GateRegistry};
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::runtime::ApplyId;
use fort_core::{ApprovalId, Clock};
use ulid::Ulid;

use super::book;
use super::support::{Limit, World, call, edit_rules, post};
use crate::test_support::{example_ir, ids_of, sre};

/// A `scale_deployment` call, which example-a's `scale-needs-approval` rule asks about.
fn scale() -> String {
    call(
        "scale_deployment",
        r#"{"name":"api","namespace":"checkout","replicas":3}"#,
    )
}

/// The SRE agent's gaps between retries, summing to exactly `until`: it polls every 15 s, and
/// the fifth gap is the 60 s pause it takes after one failed retry. The last gap is cut short.
fn agent_pace(until: Duration) -> Vec<Duration> {
    let (poll, pause) = (Duration::from_secs(15), Duration::from_mins(1));
    let mut gaps = Vec::new();
    let mut left = until;
    while !left.is_zero() {
        let gap = if gaps.len() == 4 { pause } else { poll }.min(left);
        gaps.push(gap);
        left = left.saturating_sub(gap);
    }
    gaps
}

/// A POST of `body` from sandbox 1 whose 400 ms deadline starts now, as a real retry's would.
fn at_now(w: &World, body: &str) -> EgressRequest {
    let mut r = post(1, body);
    r.received_at = w.clock.monotonic();
    r
}

/// Waits `gap`, runs one sweeper tick, then retries `body`; returns the ask's approval.
async fn retry_after(w: &World, gap: Duration, body: &str) -> ApprovalId {
    w.clock.advance(gap);
    w.gate.deps().book.sweep(w.clock.now()).await.unwrap();
    w.ask(at_now(w, body)).await
}

/// The stored approval's lifetime: `expires_at − requested_at`.
async fn lifetime(w: &World, id: ApprovalId) -> Duration {
    let a = w.approval(id).await;
    a.expires_at.duration_since(a.requested_at).unwrap()
}

/// Asks `body`, checks the approval lives exactly `ttl` with retries at the agent's pace keeping
/// its ID, and that the retry at `ttl` finds it expired and opens a new one. Returns its ID.
async fn lives_exactly(w: &World, body: &str, ttl: Duration) -> ApprovalId {
    let id = w.ask(at_now(w, body)).await;
    assert_eq!(lifetime(w, id).await, ttl, "the lifetime set at opening");
    let mut waited = Duration::ZERO;
    for gap in agent_pace(ttl.saturating_sub(Duration::from_secs(1))) {
        waited += gap;
        let again = retry_after(w, gap, body).await;
        assert_eq!(again, id, "a retry {}s in reuses it", waited.as_secs());
    }
    let state = w.approval(id).await.state;
    assert_eq!(state, ApprovalState::Pending, "still pending 1 s before");
    let fresh = retry_after(w, Duration::from_secs(1), body).await;
    assert_ne!(fresh, id, "the retry at its lifetime opens a new approval");
    let state = w.approval(id).await.state;
    assert_eq!(state, ApprovalState::Expired, "expired at its lifetime");
    id
}

/// A world whose active bundle is example-a with every `ask.expiry` set to `secs`, under hash
/// `[n; 32]`, loaded before any approval opens.
async fn with_ask_expiry(secs: u64, n: u8) -> World {
    let w = World::new().await;
    let ir = edit_rules(&example_ir(), n, |rule| {
        if rule["ask"].is_object() {
            rule["ask"]["expiry"] = secs.into();
        }
    });
    let h = ir.bundle_hash;
    let apply = ApplyId::from_ulid(Ulid::from_parts(6, u128::from(n)));
    book::apply(&w.store, apply, h, AgentChange::Changed).await;
    w.gate
        .load_bundle(h, apply, ir, ids_of(&sre()))
        .await
        .unwrap();
    w
}

// contract: APR-005 (a rule with no expiry: the ask lives 15 min, then expires)
// contract: ENF-008 (every retry before then reuses the one pending approval)
#[tokio::test]
async fn apr_005_rule_without_expiry_lives_15_min_at_agent_pace() {
    let w = World::new().await;
    let id = lives_exactly(&w, &scale(), Duration::from_mins(15)).await;
    let a = w.approval(id).await;
    assert_eq!(
        a.step_up,
        StepUpRequirement::Any,
        "the scale rule's options"
    );
    assert!(!a.widen_allowed);
}

// contract: APR-005 (a rule's expiry sets the lifetime, held at the 1 min floor)
// contract: ENF-008
#[tokio::test]
async fn apr_005_rule_expiry_one_minute_lives_60_s_floor_holds() {
    // 30 s is below what the compiler accepts; the book's floor holds it at 1 min.
    for (secs, n) in [(60, 0x57), (30, 0x58)] {
        let w = with_ask_expiry(secs, n).await;
        lives_exactly(&w, &scale(), Duration::from_mins(1)).await;
    }
}

// contract: APR-005 (an ask the limiter raised takes approvals.default_ttl)
// contract: ENF-008
#[tokio::test]
async fn apr_005_raised_ask_takes_default_ttl() {
    let w = World::new().await;
    *w.limiter.limit.lock().unwrap() = Limit::Ask;
    let list = call("list_deployments", "{}");
    let id = lives_exactly(&w, &list, Duration::from_mins(15)).await;
    let a = w.approval(id).await;
    assert_eq!(a.step_up, StepUpRequirement::Oidc, "the strictest options");
}
