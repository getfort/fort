//! A network update ends converged (RTM-002, RTM-013; design/06 §3.5 rows 10–11), an apply made
//! while a sandbox is created still reaches it (rows 6, 10, 13), and image drift is the running
//! digest, compared whole (row 13).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

mod support;

use fort_core::Generation;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::AgentStatus as S;
use support::*;

#[test]
fn rtm_002_a_loaded_update_is_recorded_and_settles() {
    // contract: RTM-002
    let (_, mut o) = converged(hashes(1, 1));
    let mut r = record(S::Running, 1, hashes(1, 2));
    // Row 10: the network intent changed, so the update is requested.
    let p = plan(&desired(r.clone()), &o, at(1_000), &cfg());
    assert!(
        p.actions
            .iter()
            .any(|a| matches!(a, Action::UpdatePolicy { .. }))
    );
    r.status = p.next.unwrap().status;
    assert_eq!(r.status, S::Updating);
    // Row 11: revision 2, stored for this intent, is Loaded.
    let mut pol = for_intent(policy(PolicyLoadStatus::Loaded), hashes(1, 2));
    pol.latest.version = 2;
    "policy-v2".clone_into(&mut pol.latest.policy_hash);
    pol.active_version = 2;
    o.policy = Some(pol);
    let p = plan(&desired(r.clone()), &o, at(2_000), &cfg());
    let record_policy = Action::RecordPolicy {
        version: 2,
        policy_hash: "policy-v2".to_owned(),
        bundle_hash: r.bundle_hash,
        hashes: hashes(1, 2),
    };
    assert!(p.actions.contains(&record_policy), "{:?}", p.actions);
    r.status = p.next.unwrap().status;
    assert_eq!(r.status, S::Running);
    // `record_policy` writes the revision and the agent's intent hashes on the sandbox row.
    let sbx = o.sandbox.as_mut().unwrap();
    sbx.policy_version = 2;
    "policy-v2".clone_into(&mut sbx.policy_hash);
    sbx.hashes = r.hashes;
    // The next pass has nothing to do: no runtime write, no transition.
    let p = plan(&desired(r), &o, at(3_000), &cfg());
    assert_eq!(p, AgentPlan::default());
}

#[test]
fn rtm_013_image_drift_compares_the_digest_whole() {
    // contract: RTM-013
    let (d, mut o) = converged(hashes(1, 1));
    // The desired digest in the repository's name, a different one running.
    let other = "cd".repeat(32);
    let image = format!("registry.example/{}@sha256:{other}", DIGEST.repeat(32));
    o.runtime.as_mut().unwrap().image = image;
    let p = plan(&d, &o, at(1_000), &cfg());
    assert_eq!(p.next.map(|n| n.status), Some(S::Deleting), "replaced");
    assert!(p.actions.contains(&Action::Delete));
}

/// A `creating` agent whose sandbox (created for intent `(1, 1)`, nothing recorded yet) is
/// Ready on revision 1, after an apply moved the agent to `h`; the plan, then the plan after
/// its `RecordPolicy` was written to the sandbox row.
fn ready_after_apply(h: fort_core::runtime::IntentHashes) -> (Action, AgentPlan) {
    let mut r = record(S::Creating, 1, hashes(1, 1));
    r.generation = Generation::new(1).ok();
    let mut sbx = sandbox_row(&r, hashes(1, 1));
    sbx.policy_hash = String::new(); // link() records no revision
    sbx.policy_version = 0;
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(runtime(SandboxPhase::Ready));
    o.sandbox = Some(sbx);
    r.hashes = h; // the apply, while the sandbox was being created
    let p = plan(&desired(r.clone()), &o, at(1_000), &cfg());
    assert_eq!(p.next.as_ref().map(|n| n.status), Some(S::Running));
    let record_policy = p
        .actions
        .iter()
        .find(|a| matches!(a, Action::RecordPolicy { .. }))
        .cloned()
        .unwrap();
    let Action::RecordPolicy {
        version,
        policy_hash,
        bundle_hash,
        hashes: recorded,
    } = record_policy.clone()
    else {
        unreachable!()
    };
    let sbx = o.sandbox.as_mut().unwrap();
    sbx.policy_version = version;
    sbx.policy_hash = policy_hash;
    sbx.bundle_hash = bundle_hash;
    sbx.hashes = recorded;
    r.status = S::Running;
    (record_policy, plan(&desired(r), &o, at(2_000), &cfg()))
}

#[test]
fn rtm_013_an_apply_during_create_still_reaches_the_sandbox() {
    // contract: RTM-013
    // A network change: revision 1 is recorded with the create's hashes, so the update follows.
    let (record_policy, next) = ready_after_apply(hashes(1, 2));
    assert!(matches!(record_policy, Action::RecordPolicy { hashes: h, .. } if h == hashes(1, 1)));
    assert!(
        next.actions
            .iter()
            .any(|a| matches!(a, Action::UpdatePolicy { .. }))
    );
    assert_eq!(next.next.map(|n| n.status), Some(S::Updating));
    // A static change: the sandbox is replaced.
    let (_, next) = ready_after_apply(hashes(2, 1));
    assert_eq!(next.next.map(|n| n.status), Some(S::Deleting));
}

#[test]
fn rtm_013_a_revision_from_an_earlier_bundle_is_requested_again() {
    // contract: RTM-013
    // The recorded bundle must be the one the gate entry carries (POL-006).
    // An update for intent (1, 2) from bundle B is in flight; applies moved the intent away and
    // back, so the agent is at (1, 2) again under bundle D.
    let (_, mut o) = converged(hashes(1, 1));
    let mut r = record(S::Updating, 1, hashes(1, 2));
    r.bundle_hash = fort_core::BundleHash::from_bytes([4; 32]);
    "policy_update".clone_into(&mut r.status_reason);
    // B's revision is Loaded.
    let mut pol = for_intent(policy(PolicyLoadStatus::Loaded), hashes(1, 2));
    pol.latest.version = 2;
    pol.active_version = 2;
    o.policy = Some(pol);
    let p = plan(&desired(r), &o, at(2_000), &cfg());
    assert!(
        !p.actions
            .iter()
            .any(|a| matches!(a, Action::RecordPolicy { .. })),
        "B's revision is never recorded as D's"
    );
    assert!(
        p.actions
            .iter()
            .any(|a| matches!(a, Action::UpdatePolicy { .. })),
        "D's is requested"
    );
    assert_eq!(p.next.map(|n| n.status), Some(S::Updating));
}
