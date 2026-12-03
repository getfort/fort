use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{ApprovalState, Decision, GrantScope, GrantState, RefusalReason};
use fort_core::gate::{GateDecision, GateRegistry, ToolCallGate};
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::{PolicyIr, StepUpRequirement};
use fort_core::reason::{ReasonCode, codes};
use fort_core::runtime::ApplyId;
use fort_core::{ApprovalId, Clock};
use tokio::sync::{Barrier, Notify};
use ulid::Ulid;

use super::book;
use super::flow::{probe_post, probe_slot};
use super::support::{
    World, batch_post, call, decisions, edit_rules, hash, post, renamed_tools, restart,
};
use crate::test_support::{PROBE_PROJECT_ID, agent, apply_id, example_ir, ids_of, sre};

/// Example-a with the restart rule changed by `edit`, under hash `[n; 32]`.
pub(super) fn restart_rule(n: u8, edit: impl Fn(&mut serde_json::Value)) -> Arc<PolicyIr> {
    edit_rules(&example_ir(), n, |rule| {
        if rule["id"]
            .as_str()
            .unwrap()
            .ends_with("#change-needs-approval")
        {
            edit(rule);
        }
    })
}

/// An approved grant of `scope` for restarting `name`.
pub(super) async fn granted(w: &World, name: &str, scope: GrantScope) -> ApprovalId {
    let id = w.ask(post(1, &restart(name))).await;
    w.decide(id, Decision::Approve, scope).await.unwrap();
    id
}

// contract: ENF-007
// contract: APR-004
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn enf_007_once_grant_concurrency() {
    // The 63 asks queue on the agent's open lock. That wait is bounded by the decision deadline,
    // not by `store_timeout` (SPA-617), but on a loaded machine the last asks can still outwait
    // the 400 ms default, so both are generous here. The test is about the grant being used
    // once, not timing.
    let w = World::build(Vec::new(), |c| {
        c.max_inflight_per_sandbox = 64;
        c.store_timeout = Duration::from_secs(5);
        c.deadline = Duration::from_secs(10);
    })
    .await;
    let old = granted(&w, "api", GrantScope::Once).await;
    let calls: Vec<_> = (0..64)
        .map(|_| {
            let gate = w.gate.clone();
            tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await })
        })
        .collect();
    let (mut allowed, mut asked) = (0, Vec::new());
    for c in calls {
        match c.await.unwrap() {
            GateDecision::Allow { stamp: Some(_) } => allowed += 1,
            GateDecision::Ask { approval } => asked.push(approval),
            d => panic!("{d:?}"),
        }
    }
    assert_eq!((allowed, asked.len()), (1, 63));
    assert!(asked.iter().all(|a| *a == asked[0] && *a != old));
    assert_eq!(w.grant_of(old).await.remaining_uses, 0);
    assert_eq!(w.approvals().await.len(), 2);
}

// contract: ENF-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enf_007_lost_race_opens_approval() {
    // Concurrent calls: room for a loaded machine, as in `enf_007_once_grant_concurrency`.
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = Duration::from_secs(5);
        c.deadline = Duration::from_secs(10);
    })
    .await;
    let old = granted(&w, "api", GrantScope::Once).await;
    // Two retries both find the grant and meet between their lookup and their consume.
    *w.gate.state.before_consume.lock().unwrap() = Some(Arc::new(Barrier::new(2)));
    let two = [0, 1].map(|_| {
        let gate = w.gate.clone();
        tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await })
    });
    let mut asked = Vec::new();
    for t in two {
        if let GateDecision::Ask { approval } = t.await.unwrap() {
            asked.push(approval);
        }
    }
    let [new] = asked[..] else {
        panic!("one wins, one asks: {asked:?}");
    };
    assert_ne!(new, old);
    assert_eq!(w.approval(new).await.state, ApprovalState::Pending);
    assert_eq!(w.grant_of(old).await.remaining_uses, 0);
    // The loser's record names its approval and no grant.
    let records = decisions(&w);
    let loser = records
        .iter()
        .find(|(r, _)| r.decision().unwrap().approval_ids == [new]);
    let (rec, m) = loser.unwrap();
    assert!(rec.decision().unwrap().grant_ids.is_empty());
    assert!(m.grant_consumed_without_allow.is_none());
}

// contract: ENF-008
#[tokio::test]
async fn enf_008_reuse_pending() {
    let w = World::new().await;
    let mut codes = Vec::new();
    for _ in 0..5 {
        codes.push(w.gate.evaluate(post(1, &restart("api"))).await.code());
    }
    let id = w.approvals().await[0].id;
    assert_eq!(codes, vec![Some(ReasonCode::ask(id)); 5]);
    assert_eq!(w.approvals().await.len(), 1);
}

// contract: ENF-012
// contract: ENF-017
#[tokio::test]
async fn enf_012_batch() {
    let w = World::new().await;
    let list = call("list_deployments", "{}");
    let delete = call("delete_pod", r#"{"name":"p","namespace":"checkout"}"#);
    // The first deny in item order; nothing is opened.
    let r = batch_post(1, &[&list, &restart("a"), &delete]);
    assert_eq!(w.eval(r).await, "arc_deny_delete_forbidden");
    assert!(w.approvals().await.is_empty());
    // Two asks: two approvals, and the answer names the first.
    let first = w
        .ask(batch_post(1, &[&list, &restart("a"), &restart("b")]))
        .await;
    let (rec, _) = decisions(&w).pop().unwrap();
    let opened = &rec.decision().unwrap().approval_ids;
    assert_eq!((opened.len(), opened[0]), (2, first));
    // A granted ask beside an ungranted one: ask, and the grant is not used.
    let g = granted(&w, "c", GrantScope::Once).await;
    let r = batch_post(1, &[&restart("c"), &restart("d")]);
    assert!(matches!(w.gate.evaluate(r).await, GateDecision::Ask { .. }));
    assert_eq!(w.grant_of(g).await.remaining_uses, 1);
}

// contract: ENF-012 (two identical calls in one batch use two distinct single-use grants; the
// first-found grant cannot cover both, Codex gate 3)
#[tokio::test]
async fn identical_batch_calls_use_distinct_grants() {
    let w = World::new().await;
    let first = granted(&w, "x", GrantScope::Once).await;
    let pair = || batch_post(1, &[&restart("x"), &restart("x")]);
    // One single-use grant cannot cover two uses: nothing is used, and the second use asks.
    let second = w.ask(pair()).await;
    assert_ne!(first, second);
    assert_eq!(w.grant_of(first).await.remaining_uses, 1);
    w.decide(second, Decision::Approve, GrantScope::Once)
        .await
        .unwrap();
    // Two single-use grants now: the batch uses one each and is allowed.
    let d = w.gate.evaluate(pair()).await;
    assert!(matches!(d, GateDecision::Allow { stamp: Some(_) }), "{d:?}");
    assert_eq!(w.grant_of(first).await.remaining_uses, 0);
    assert_eq!(w.grant_of(second).await.remaining_uses, 0);
}

// contract: ENF-017
#[tokio::test]
async fn enf_017_grant_never_overrides_deny() {
    for outcome in ["deny", "allow"] {
        let w = World::new().await;
        let g = granted(&w, "api", GrantScope::Once).await;
        // A bundle that denies the call, or allows it: the grant never overrides the deny, and
        // an allow by the rule uses nothing.
        let ir = restart_rule(0xd1, |rule| {
            rule["outcome"] = outcome.into();
            rule["ask"] = serde_json::Value::Null;
            if outcome == "allow" {
                rule["reason"] = serde_json::Value::Null;
            }
        });
        let h = ir.bundle_hash;
        w.gate
            .load_bundle(h, apply_id(), ir, ids_of(&sre()))
            .await
            .unwrap();
        let want = if outcome == "deny" {
            "arc_deny_change_requires_approval"
        } else {
            "allow"
        };
        assert_eq!(w.eval(post(1, &restart("api"))).await, want);
        assert_eq!(w.grant_of(g).await.remaining_uses, 1);
        let (rec, _) = decisions(&w).pop().unwrap();
        assert!(rec.decision().unwrap().grant_ids.is_empty());
    }
}

// contract: ENF-018
#[tokio::test]
async fn enf_018_declined_cooldown() {
    let w = World::new().await;
    let id = w.ask(post(1, &restart("api"))).await;
    assert_eq!(w.decide(id, Decision::Deny, GrantScope::Once).await, None);
    let declined = ReasonCode::declined(id);
    assert_eq!(w.eval(post(1, &restart("api"))).await, declined.as_str());
    assert_eq!(w.approvals().await.len(), 1, "no new approval");
    // Another call is not covered by the cooldown.
    assert_eq!(w.eval(post(1, &restart("other"))).await, "ask");
}

// contract: ENF-023
// contract: APR-020
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enf_023_tightening_supersedes_pending_and_run_grants() {
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = Duration::from_secs(5);
        c.deadline = Duration::from_secs(10);
    })
    .await;
    // A live run grant and a pending approval under `allow_run_grant: true, step_up: any`.
    let run = granted(&w, "api", GrantScope::Run).await;
    let pending = w.ask(post(1, &restart("web"))).await;
    // A rules-only apply: the restart ask allows no run grant and needs OIDC.
    let tight = restart_rule(0xe1, |rule| {
        rule["ask"]["allow_run_grant"] = false.into();
        rule["ask"]["step_up"] = "oidc".into();
    });
    let h = tight.bundle_hash;
    let apply = ApplyId::from_ulid(Ulid::from_parts(6, 2));
    book::apply(&w.store, apply, h, AgentChange::Changed).await;
    // A call held in step 7 (its consume is being written) delays the swap.
    let release = w.repos.stall();
    let gate = w.gate.clone();
    let held = tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await });
    w.repos.started.notified().await;
    let gate = w.gate.clone();
    let load = tokio::spawn(async move { gate.load_bundle(h, apply, tight, ids_of(&sre())).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(w.gate.active().map(|a| a.0), Some(hash()), "the swap waits");
    *w.repos.stalled.lock().unwrap() = None;
    release.notify_one();
    assert!(matches!(held.await.unwrap(), GateDecision::Allow { .. }));
    load.await.unwrap().unwrap();
    // After `load_bundle` returned: the approval refused and the grant revoked.
    let p = w.approval(pending).await;
    let refused = (ApprovalState::Refused, Some(RefusalReason::PolicyChanged));
    assert_eq!((p.state, p.refusal_reason), refused);
    let g = w.grant_of(run).await;
    assert_eq!(g.state, GrantState::Revoked);
    // A call after it never uses the run grant: a new approval with the new options.
    let a = w.approval(w.ask(post(1, &restart("api"))).await).await;
    assert_eq!(
        (a.widen_allowed, a.step_up),
        (false, StepUpRequirement::Oidc)
    );
    assert_eq!((a.bundle_hash, a.opening_apply), (h, Some(apply)));
    assert_eq!(w.grant_of(run).await.remaining_uses, g.remaining_uses);
}

/// A live grant of `scope` for restarting `api`, then a bundle (hash `[n; 32]`) whose restart rule
/// has `ask.<field> = value`: between the swap and its rebase, the call asks again and the grant
/// is not used.
async fn swap_window_asks(n: u8, scope: GrantScope, field: &str, value: serde_json::Value) {
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = Duration::from_secs(5);
        c.deadline = Duration::from_secs(10);
    })
    .await;
    let id = granted(&w, "api", scope).await;
    let before = w.grant_of(id).await.remaining_uses;
    let tight = restart_rule(n, |rule| rule["ask"][field] = value.clone());
    let h = tight.bundle_hash;
    let apply = ApplyId::from_ulid(Ulid::from_parts(7, u128::from(n)));
    book::apply(&w.store, apply, h, AgentChange::Changed).await;
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *w.gate.state.swap_window.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));
    let gate = w.gate.clone();
    let load = tokio::spawn(async move { gate.load_bundle(h, apply, tight, ids_of(&sre())).await });
    entered.notified().await;
    // Swapped, not rebased: the grant is still live in the book, and the call asks.
    assert_eq!(w.gate.active().map(|a| a.0), Some(h));
    let d = w.gate.evaluate(post(1, &restart("api"))).await;
    assert!(matches!(d, GateDecision::Ask { .. }), "{field}: {d:?}");
    assert_eq!(w.grant_of(id).await.remaining_uses, before, "{field}");
    release.notify_one();
    load.await.unwrap().unwrap();
}

// contract: ENF-023 (R72, R83: between a swap and its rebase, the gate itself filters grants)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enf_023_swap_window_filters_grants() {
    // A live run grant under a bundle that allows no run grant; a once grant of an `any`
    // approval under a bundle that needs OIDC.
    swap_window_asks(0xe2, GrantScope::Run, "allow_run_grant", false.into()).await;
    swap_window_asks(0xe3, GrantScope::Once, "step_up", "oidc".into()).await;
}

// contract: ENF-023
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enf_023_grant_ignored_when_quorum_raised() {
    // A grant of a one-person approval, under a bundle whose ask now needs two (design/03
    // §3.15): not used before the rebase revokes it.
    swap_window_asks(0xe4, GrantScope::Once, "required_approvals", 2.into()).await;
}

// contract: ENF-023 (a grant the current ask may not use does not hide one it may use)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn filtered_grant_does_not_hide_usable() {
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = Duration::from_secs(5);
        c.deadline = Duration::from_secs(10);
    })
    .await;
    let run = granted(&w, "api", GrantScope::Run).await;
    // The once grant's approval is newer, so the book indexes it after the run grant.
    w.clock.advance(Duration::from_millis(1));
    let tight = restart_rule(0xe5, |rule| rule["ask"]["allow_run_grant"] = false.into());
    let h = tight.bundle_hash;
    let apply = ApplyId::from_ulid(Ulid::from_parts(8, 1));
    book::apply(&w.store, apply, h, AgentChange::Changed).await;
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *w.gate.state.swap_window.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));
    let gate = w.gate.clone();
    let load = tokio::spawn(async move { gate.load_bundle(h, apply, tight, ids_of(&sre())).await });
    entered.notified().await;
    // Between the swap and the rebase: the run grant is filtered, and an approved once grant
    // for the same call is stored after it.
    let once = w.ask(post(1, &restart("api"))).await;
    w.decide(once, Decision::Approve, GrantScope::Once)
        .await
        .unwrap();
    let uses = w.grant_of(run).await.remaining_uses;
    let d = w.gate.evaluate(post(1, &restart("api"))).await;
    assert!(matches!(d, GateDecision::Allow { stamp: Some(_) }), "{d:?}");
    assert_eq!(w.grant_of(once).await.remaining_uses, 0);
    assert_eq!(w.grant_of(run).await.remaining_uses, uses);
    release.notify_one();
    load.await.unwrap().unwrap();
}

// contract: ENF-023 (R74, design/16 §3.2 step 4: the probe grant is used with no active bundle)
#[tokio::test]
async fn probe_grant_consumed() {
    let w = World::bare(Vec::new(), |_| {}).await;
    let ir = renamed_tools(
        "fort-probe",
        "probe",
        9,
        &[("restart_deployment", "echo_guarded")],
    );
    let tap = Arc::new(super::handshake::Tap::default());
    probe_slot(&w, PROBE_PROJECT_ID, ir, tap).await;
    let body = call("echo_guarded", r#"{"name":"n","namespace":"x"}"#);
    let r = || probe_post(fort_core::BundleHash::from_bytes([9; 32]), &body);
    let id = w.ask(r()).await;
    // `doctor --probe` decides it itself (design/16 §3.2 step 4).
    let book = &w.gate.deps().book;
    let decider = book.take_probe_decider().unwrap();
    book.decide_probe(&decider, id, w.clock.now())
        .await
        .unwrap();
    assert_eq!(w.eval(r()).await, "allow");
    let g = w.grant_of(id).await;
    assert_eq!(g.remaining_uses, g.max_uses - 1);
    let (rec, _) = decisions(&w).pop().unwrap();
    assert_eq!(rec.decision().unwrap().grant_ids, vec![g.id]);
}

// contract: ENF-011
#[tokio::test]
async fn consume_revoked_is_recorded() {
    let w = World::build(Vec::new(), |c| c.store_timeout = Duration::from_secs(5)).await;
    let id = granted(&w, "api", GrantScope::Run).await;
    let release = w.repos.stall();
    let gate = w.gate.clone();
    let call = tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await });
    w.repos.started.notified().await;
    // A stop engaged while the use is written revokes the grant, memory first.
    w.stop(agent()).await;
    release.notify_one();
    assert_eq!(call.await.unwrap().code(), Some(codes::STOP_AGENT));
    let g = w.grant_of(id).await;
    assert_eq!(g.remaining_uses, g.max_uses - 1, "the use is spent");
    let (rec, m) = decisions(&w).pop().unwrap();
    assert_eq!(rec.decision().unwrap().grant_ids, vec![g.id]);
    assert!(m.grant_consumed_without_allow.is_some());
}

// contract: ENF-011 (a grant revoked with no stop engaged, while its use is written, denies)
#[tokio::test]
async fn consume_revoked_by_sweep_denies() {
    let w = World::build(Vec::new(), |c| c.store_timeout = Duration::from_secs(5)).await;
    let id = granted(&w, "api", GrantScope::Run).await;
    let book = &w.gate.deps().book;
    let now = w.clock.now();
    book.sweep(now).await.unwrap();
    let release = w.repos.stall();
    let gate = w.gate.clone();
    let call = tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await });
    w.repos.started.notified().await;
    // The wall clock went back 10 s: the sweep revokes every grant, memory first, while the
    // use is written.
    let back = now.saturating_sub(Duration::from_secs(10));
    book.sweep(back).await.unwrap();
    release.notify_one();
    assert_eq!(call.await.unwrap().code(), Some(codes::FAIL_STORE));
    let g = w.grant_of(id).await;
    assert_eq!(g.remaining_uses, g.max_uses - 1, "the use is spent");
    let (rec, m) = decisions(&w).pop().unwrap();
    assert_eq!(rec.decision().unwrap().grant_ids, vec![g.id]);
    assert!(m.grant_consumed_without_allow.is_some());
}
