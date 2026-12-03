//! `fort apply --wait` settles only when the live sandbox runs the applied intent: the
//! agent's `deployed_intent_hash` equals its `intent_hash` (design/06 §2.11, §3.4; SPA-460).

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{
    Agent, AgentState, ApplyBundleResponse, BundleDiff, ChangeKind, ObjectChange, RuntimeEffect,
    StopScope, WatchAgentsResponse,
};
use support::control::{agent, snapshot_end, upsert};
use support::{Fake, Run, config_dir, example, run};

use AgentState::{Completed, Crashed, Failed, Running, Stopped};

fn change(name: &str, kind: ChangeKind, effect: RuntimeEffect) -> ObjectChange {
    ObjectChange {
        kind: kind.into(),
        project: "p".into(),
        name: name.into(),
        sections: Vec::new(),
        effect: effect.into(),
    }
}

fn recreate(name: &str) -> ObjectChange {
    change(name, ChangeKind::Changed, RuntimeEffect::Recreate)
}

fn update(name: &str) -> ObjectChange {
    change(name, ChangeKind::Changed, RuntimeEffect::UpdateInPlace)
}

/// Bundle `B` applied over `A`, with these agent changes.
fn applied(agents: Vec<ObjectChange>) -> ApplyBundleResponse {
    ApplyBundleResponse {
        apply_id: "ap1".into(),
        bundle_hash: "B".into(),
        previous_bundle_hash: "A".into(),
        diff: Some(BundleDiff {
            agents,
            ..BundleDiff::default()
        }),
        ..ApplyBundleResponse::default()
    }
}

/// Agent `p/name` (`id`) in `state` at `generation`, with its intent and bundle hashes; its
/// live sandbox runs that intent unless [`still`] says otherwise.
fn at(
    id: &str,
    name: &str,
    state: AgentState,
    generation: u64,
    intent: &str,
    bundle: &str,
) -> Agent {
    Agent {
        intent_hash: intent.into(),
        deployed_intent_hash: intent.into(),
        bundle_hash: bundle.into(),
        ..agent(id, name, state, generation)
    }
}

/// `a` with its live sandbox still built from the `old` intent (`""`: no live sandbox).
fn still(a: Agent, old: &str) -> Agent {
    Agent {
        deployed_intent_hash: old.into(),
        ..a
    }
}

/// `a` at policy version `v`.
fn pv(a: Agent, v: u32) -> Agent {
    Agent {
        policy_version: v,
        ..a
    }
}

/// `fort apply a --wait` against a fake whose watch has `snapshot`, then `deltas`; with
/// `hold` the watch stays open and the wait ends at `--wait-timeout 1s`.
async fn wait(
    changes: Vec<ObjectChange>,
    snapshot: &[Agent],
    deltas: Vec<WatchAgentsResponse>,
    hold: bool,
) -> Run {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let mut batch: Vec<_> = snapshot.iter().map(upsert).collect();
    batch.push(snapshot_end());
    batch.extend(deltas);
    fake.ctl(|c| {
        c.apply = applied(changes);
        c.watch = vec![batch];
        c.watch_hold = hold;
    });
    let timeout = if hold { " --wait-timeout 1s" } else { "" };
    let line = format!("apply {} --wait{timeout}", example("a").display());
    run(&cfg, &line, "", None).await
}

fn ups(agents: &[Agent]) -> Vec<WatchAgentsResponse> {
    agents.iter().map(upsert).collect()
}

/// The watch ended before the change settled: exit 7, never success.
fn still_open(r: &Run) {
    assert_eq!(r.code, 7, "{}{}", r.out, r.err);
    assert!(r.err.contains("watch ended"), "{}", r.err);
}

fn ok(r: &Run) {
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
}

#[tokio::test]
async fn wait_stays_open_while_deployed_hash_is_old() {
    // A recreate: the new desired hash and a moved generation on the old sandbox.
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let stale = still(at("X", "x", Running, 2, "i1", "B"), "i0");
    let r = wait(
        vec![recreate("x")],
        &snap,
        ups(std::slice::from_ref(&stale)),
        false,
    )
    .await;
    still_open(&r);
    let done = ups(&[stale, at("X", "x", Running, 2, "i1", "B")]);
    ok(&wait(vec![recreate("x")], &snap, done, false).await);

    // An in-place update: the policy version moved, the sandbox still runs the old intent.
    let snap = [pv(at("X", "x", Running, 1, "i0", "A"), 1)];
    let stale = pv(still(at("X", "x", Running, 1, "i1", "B"), "i0"), 2);
    let r = wait(
        vec![update("x")],
        &snap,
        ups(std::slice::from_ref(&stale)),
        false,
    )
    .await;
    still_open(&r);
    let done = ups(&[stale, pv(at("X", "x", Running, 1, "i1", "B"), 2)]);
    ok(&wait(vec![update("x")], &snap, done, false).await);
}

#[tokio::test]
async fn wait_settles_when_deployed_hash_matches() {
    for state in [Running, Stopped, Completed] {
        let create = vec![change("n", ChangeKind::Added, RuntimeEffect::Create)];
        let r = wait(
            create,
            &[],
            ups(&[at("N", "n", state, 1, "k1", "B")]),
            false,
        )
        .await;
        ok(&r);

        let snap = [at("X", "x", Running, 1, "i0", "A")];
        let deltas = ups(&[at("X", "x", state, 2, "i1", "B")]);
        ok(&wait(vec![recreate("x")], &snap, deltas, false).await);

        let snap = [pv(at("X", "x", Running, 1, "i0", "A"), 1)];
        let deltas = ups(&[pv(at("X", "x", state, 1, "i1", "B"), 2)]);
        ok(&wait(vec![update("x")], &snap, deltas, false).await);
    }
}

#[tokio::test]
async fn wait_treats_empty_deployed_hash_as_not_settled() {
    // A daemon that never sends the deployed hash: RUNNING never settles.
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let deltas = ups(&[still(at("X", "x", Running, 2, "i1", "B"), "")]);
    let r = wait(vec![recreate("x")], &snap, deltas, true).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.err.contains("timed out waiting for p/x"), "{}", r.err);
}

#[tokio::test]
async fn wait_failed_agent_without_a_sandbox_still_fails() {
    // The new sandbox could not be created: a failure, not a timeout (decision 1a).
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let deltas = ups(&[still(at("X", "x", Failed, 2, "i1", "B"), "")]);
    let r = wait(vec![recreate("x")], &snap, deltas, true).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.err.contains("failed: p/x"), "{}", r.err);
    assert!(!r.err.contains("timed out"), "{}", r.err);
}

#[tokio::test]
async fn wait_settles_on_matching_hash_with_counters_unchanged() {
    // Generation and policy version at their snapshot baselines: the hashes alone decide.
    let snap = [pv(at("X", "x", Running, 1, "i0", "A"), 1)];
    let deltas = || ups(&[pv(at("X", "x", Running, 1, "i1", "B"), 1)]);
    ok(&wait(vec![recreate("x")], &snap, deltas(), false).await);
    ok(&wait(vec![update("x")], &snap, deltas(), false).await);
}

#[tokio::test]
async fn wait_stopped_under_stop_scope_settles_without_a_match() {
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let mut stopped = still(at("X", "x", Stopped, 1, "i1", "B"), "");
    stopped.stop_scope = StopScope::All.into();
    ok(&wait(vec![recreate("x")], &snap, ups(&[stopped]), false).await);
}

#[tokio::test]
async fn wait_sees_a_crash_after_settling_with_counters_unchanged() {
    // x settles on the hash with its counters at baseline, then goes down while y still
    // deploys: the wait fails naming x (design/06 §4).
    let snap = [
        at("X", "x", Running, 1, "i0", "A"),
        at("Y", "y", Running, 1, "j0", "A"),
    ];
    let down = [
        at("X", "x", Crashed, 1, "i1", "B"),
        still(at("X", "x", Failed, 1, "i1", "B"), ""),
    ];
    for x_down in down {
        let deltas = ups(&[
            at("X", "x", Running, 1, "i1", "B"),
            still(at("Y", "y", Running, 2, "j1", "B"), "j0"),
            x_down,
            at("Y", "y", Running, 2, "j1", "B"),
        ]);
        let r = wait(vec![recreate("x"), recreate("y")], &snap, deltas, false).await;
        assert_eq!(r.code, 1, "{}{}", r.out, r.err);
        assert!(r.err.contains("failed: p/x"), "{}", r.err);
        assert!(!r.err.contains("p/y"), "{}", r.err);
    }
}

#[tokio::test]
async fn apply_wait_ignores_pre_commit_recovery() {
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    // A recovery with the old intent moves the baseline to generation 2.
    let early = vec![
        at("X", "x", Running, 2, "i0", "A"),
        still(at("X", "x", Running, 2, "i1", "B"), "i0"),
    ];
    let r = wait(vec![recreate("x")], &snap, ups(&early), false).await;
    still_open(&r);
    let mut done = early;
    done.push(at("X", "x", Running, 3, "i1", "B"));
    ok(&wait(vec![recreate("x")], &snap, ups(&done), false).await);
}
