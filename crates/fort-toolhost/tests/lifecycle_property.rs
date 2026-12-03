//! `lifecycle_property`: random sequences of ensure, die, vanish, health changes, remove and
//! time over `FakeDocker`, with paused time (design/10 §7). No registered contract ID, so a
//! plain comment (ARC-018). Invariants after every step: at most one rev serving; the serving
//! rev is Healthy or nothing serves; never two containers with the same rev; revs only grow;
//! no switch back to an older rev; `remove` settles.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::ledger::payload::EntryBody;
use fort_toolhost::{EndpointLookup, ToolHost, ToolServerState as S};
use proptest::prelude::*;
use support::host::Harness;

#[derive(Clone, Copy, Debug)]
enum Target {
    Serving,
    Newest,
}

#[derive(Clone, Debug)]
enum Op {
    Ensure(u8),
    Die(Target),
    Vanish(Target),
    Health(Target, bool),
    Remove,
    Advance(u16),
}

fn target() -> impl Strategy<Value = Target> {
    prop_oneof![Just(Target::Serving), Just(Target::Newest)]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0u8..3).prop_map(Op::Ensure),
        2 => target().prop_map(Op::Die),
        1 => target().prop_map(Op::Vanish),
        3 => (target(), any::<bool>()).prop_map(|(t, ok)| Op::Health(t, ok)),
        1 => Just(Op::Remove),
        3 => (1u16..=400).prop_map(Op::Advance),
    ]
}

type Container = (String, u32, bool, Option<std::net::IpAddr>);

async fn pick(h: &Harness, t: Target) -> Option<Container> {
    let all = h.containers();
    match t {
        Target::Serving => {
            let cid = h.host.status(&h.spec.id).await?.container_id?;
            all.into_iter().find(|c| c.0 == cid)
        }
        Target::Newest => all.into_iter().max_by_key(|c| c.1),
    }
}

fn deployed_revs(h: &Harness) -> Vec<u32> {
    let bodies = h.bodies().into_iter();
    let revs = bodies.filter_map(|b| match b {
        EntryBody::ToolServerDeployed(d) => Some(d.rev),
        _ => None,
    });
    revs.collect()
}

async fn invariants(h: &Harness, known: &mut BTreeSet<u32>) {
    let all = h.containers();
    let revs: BTreeSet<u32> = all.iter().map(|c| c.1).collect();
    assert_eq!(revs.len(), all.len(), "two containers with one rev");
    assert!(all.len() <= 2, "at most two containers: {all:?}");
    let max_known = known.last().copied().unwrap_or(0);
    for rev in revs.difference(&known.clone()) {
        assert!(
            *rev > max_known,
            "rev {rev} after {max_known}: revs only grow"
        );
        known.insert(*rev);
    }
    let deployed = deployed_revs(h);
    assert!(
        deployed.windows(2).all(|w| w[0] < w[1]),
        "no switch back: {deployed:?}"
    );
    if let EndpointLookup::Healthy(a) = h.ep() {
        let serving: Vec<&Container> = all.iter().filter(|c| c.2 && c.3 == Some(a.ip())).collect();
        assert_eq!(serving.len(), 1, "one running container at the endpoint");
        assert_eq!(
            Some(serving[0].1),
            deployed.last().copied(),
            "the newest switched rev"
        );
        let state = h.host.status(&h.spec.id).await.unwrap().state;
        assert!(
            matches!(state, S::Healthy | S::UpdateFailed),
            "serving while {state:?}"
        );
    }
}

/// `remove` (no Docker fault is scripted) leaves nothing: `Unknown`, no container, Stopped.
async fn remove_settles(h: &Harness) {
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!((h.ep(), h.containers().len()), (EndpointLookup::Unknown, 0));
    if let Some(s) = h.host.status(&h.spec.id).await {
        assert_eq!(s.state, S::Stopped);
    }
}

async fn apply(h: &Harness, op: Op) {
    match op {
        Op::Ensure(i) => {
            let spec = if i < 2 { h.spec_v(i) } else { h.spec_img(2) };
            let spec = h.want(spec).await;
            let _ = h.host.ensure(&spec).await;
        }
        Op::Die(t) => {
            if let Some(c) = pick(h, t).await {
                h.docker.kill(&c.0, 1);
            }
        }
        Op::Vanish(t) => {
            if let Some(c) = pick(h, t).await {
                h.docker.vanish(&c.0);
            }
        }
        Op::Health(t, ok) => {
            if let Some(ip) = pick(h, t).await.and_then(|c| c.3) {
                h.probe.set(ip, ok);
            }
        }
        Op::Remove => remove_settles(h).await,
        Op::Advance(s) => tokio::time::sleep(Duration::from_secs(u64::from(s))).await,
    }
}

async fn run(ops: Vec<Op>) {
    let h = Harness::new().await;
    h.probe.healthy.store(true, SeqCst);
    let mut known = BTreeSet::new();
    for op in ops {
        apply(&h, op).await;
        Harness::settle().await;
        invariants(&h, &mut known).await;
    }
}

fn cases() -> u32 {
    let env = std::env::var("PROPTEST_CASES").ok();
    env.and_then(|v| v.parse().ok()).unwrap_or(64)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: cases(),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // lifecycle_property
    #[test]
    fn lifecycle_property(ops in prop::collection::vec(op(), 1..=16)) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(run(ops));
    }
}
