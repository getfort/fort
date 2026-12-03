//! A bundle load that goes wrong: a rebase failure other than "not rebuilt" fails the apply step,
//! and a panic while the new agents are built leaves the old bundle active (SPA-350).

use std::sync::Arc;

use fort_core::approval::{ApprovalState, RefusalReason};
use fort_core::gate::{GateError, GateRegistry};
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::ApplyId;
use fort_core::{ApprovalId, BundleHash};
use fort_warden_approvals::BookError;
use ulid::Ulid;

use super::book;
use super::grants::restart_rule;
use super::support::{World, hash, post, restart};
use crate::test_support::{ids_of, sre};

/// A world with a pending approval for restarting `web`, and a bundle that no longer allows its
/// run grant and needs OIDC (so loading it must refuse that approval, `policy_changed`).
async fn setup() -> (World, ApprovalId, Arc<PolicyIr>, BundleHash, ApplyId) {
    let w = World::new().await;
    let pending = w.ask(post(1, &restart("web"))).await;
    let tight = restart_rule(0xe1, |rule| {
        rule["ask"]["allow_run_grant"] = false.into();
        rule["ask"]["step_up"] = "oidc".into();
    });
    let h = tight.bundle_hash;
    let apply = ApplyId::from_ulid(Ulid::from_parts(6, 2));
    book::apply(&w.store, apply, h, AgentChange::Changed).await;
    (w, pending, tight, h, apply)
}

// contract: ENF-011 (a rebase failure that is not "book not rebuilt" is a failed apply step, not
// success: the tightened ask may not have reached the pending approval)
#[tokio::test]
async fn enf_011_load_bundle_fails_on_non_readiness_rebase_error() {
    let (w, pending, ir, h, apply) = setup().await;
    w.gate.state.faults.fail_rebase(BookError::Internal);
    let got = w.gate.load_bundle(h, apply, ir, ids_of(&sre())).await;
    assert!(matches!(got, Err(GateError::Load { .. })), "{got:?}");
    // Nothing was refused behind the failure's back.
    assert_eq!(w.approval(pending).await.state, ApprovalState::Pending);
}

// contract: APR-020 (the tightened ask refuses the pending approval when the bundle is loaded
// again)
// contract: ENF-023
// The second `load_bundle` is made directly on the gate, standing in for the operator's retry of
// the apply (`apply_replay`); nothing retries a failed load by itself.
#[tokio::test]
async fn apr_020_retry_after_failed_rebase_refuses_the_pending_ask() {
    let (w, pending, ir, h, apply) = setup().await;
    w.gate.state.faults.fail_rebase(BookError::Internal);
    let first = w
        .gate
        .load_bundle(h, apply, Arc::clone(&ir), ids_of(&sre()))
        .await;
    assert!(first.is_err(), "the first load fails");
    w.gate
        .load_bundle(h, apply, ir, ids_of(&sre()))
        .await
        .unwrap();
    let p = w.approval(pending).await;
    assert_eq!(
        (p.state, p.refusal_reason),
        (ApprovalState::Refused, Some(RefusalReason::PolicyChanged))
    );
}

// contract: ENF-023 (no half-applied load: the new rules never run with the old agent names)
#[tokio::test]
async fn enf_023_panic_building_agents_leaves_the_old_bundle_active() {
    let (w, _, ir, h, apply) = setup().await;
    let agents_before = w.gate.state.agents.load_full();
    w.gate.state.faults.panic_building_agents();
    let gate = w.gate.clone();
    let ids = ids_of(&sre());
    let load = {
        let ir = Arc::clone(&ir);
        tokio::spawn(async move { gate.load_bundle(h, apply, ir, ids).await })
    };
    assert!(load.await.unwrap_err().is_panic());
    assert_eq!(w.gate.active().map(|a| a.0), Some(hash()), "the old bundle");
    assert!(Arc::ptr_eq(
        &agents_before,
        &w.gate.state.agents.load_full()
    ));
    // The writer lock was poisoned by the panic and is recovered: the load goes through.
    w.gate
        .load_bundle(h, apply, ir, ids_of(&sre()))
        .await
        .unwrap();
    assert_eq!(w.gate.active().map(|a| a.0), Some(h));
}
