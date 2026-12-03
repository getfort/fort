//! Identity and epoch proofs without workers, adoption, drift or a status module.
use super::*;
use crate::exec::ledger_events::Common;
use crate::support::faults::denied;
use fort_core::ledger::Hash32;
use fort_core::runtime::{ApplyId, SandboxName, SandboxRef, WorkspaceRef};
use fort_core::{BundleHash, Generation};

fn probe(seed: u8) -> String {
    ApplyId::from_ulid(ulid::Ulid::from_bytes([seed; 16])).to_string()
}

pub(super) fn identity() -> Identity {
    let id = SandboxId::new("sbx-owned").unwrap();
    Identity {
        agent: "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C".parse().unwrap(),
        generation: Generation::FIRST,
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new("a1").unwrap(),
            id: Some(id.clone()),
        },
        origin: Origin::Mapped(id),
        probe: None,
        common: None,
        project: None,
        agent_row: false,
    }
}
pub(super) fn observation(identity: &Identity, phase: SandboxPhase) -> SandboxObservation {
    SandboxObservation {
        sandbox: identity.sandbox.clone(),
        phase,
        labels: BTreeMap::from([
            ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
            ("fort.io/agent".to_owned(), identity.agent.to_string()),
            (
                "fort.io/generation".to_owned(),
                identity.generation.to_string(),
            ),
        ]),
        annotations: BTreeMap::new(),
        image: "image".to_owned(),
        providers: vec![],
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 1,
    }
}

#[test]
fn rtm_009_old_stop_answer_cannot_cover_new_violation() {
    // contract: RTM-009
    let mut target = Target::new(identity());
    target.cause = Some(Cause::Switch(None));
    target.rearm();
    let old = StopReceipt {
        op: OpId::from_random([1; 16]),
        owner: Owner {
            key: target.verification_key(),
            sequence: 1,
        },
        dispatched: true,
        reported: false,
    };
    target.receipt = Some(old.clone());
    target.observe(Some(&observation(&target.identity, SandboxPhase::Stopped)));
    target.observe(Some(&observation(&target.identity, SandboxPhase::Ready)));
    assert!(!target.covered);
    target.returned(&old, true);
    assert!(
        !target.covered,
        "old response is not evidence for the new Start"
    );
    assert!(target.violation.is_some());
}

#[test]
fn rtm_003_readable_replacement_never_stopped() {
    // contract: RTM-003
    let mut target = Target::new(identity());
    let mut replacement = observation(&target.identity, SandboxPhase::Ready);
    replacement.sandbox.id = Some(SandboxId::new("foreign-id").unwrap());
    target.observe(Some(&replacement));
    assert!(target.replaced);
    assert!(!target.verified());
    assert!(!target.identity.proves(&replacement));
}

#[test]
fn rtm_003_generation_and_probe_mismatches_are_not_verified() {
    // contract: RTM-003
    let mut expected = identity();
    let mut observed = observation(&expected, SandboxPhase::Ready);
    observed
        .labels
        .insert("fort.io/generation".to_owned(), "2".to_owned());
    assert!(!expected.proves(&observed));
    expected.probe = Some(probe(1));
    let mut observed = observation(&expected, SandboxPhase::Ready);
    assert!(
        !expected.proves(&observed),
        "missing probe label is not our probe"
    );
    expected.probe = Some("malformed".to_owned());
    observed
        .labels
        .insert("fort.io/probe".to_owned(), "malformed".to_owned());
    assert!(!expected.proves(&observed));
}

#[test]
fn enf_011_discovery_ack_cannot_remove_a_newer_observation() {
    // contract: ENF-011
    let identity = identity();
    let mut registry = Registry::default();
    let first = AdoptedSandbox {
        agent: Some(identity.agent),
        generation: Some(identity.generation),
        observation: observation(&identity, SandboxPhase::Ready),
    };
    registry.discover(first.clone());
    let first_id = *registry.inbox.keys().next().unwrap();
    registry.discover(first.clone());
    assert_eq!(
        registry.inbox.len(),
        1,
        "unchanged listings do not fill the inbox"
    );
    let mut next = first;
    next.observation.resource_version += 1;
    registry.discover(next.clone());
    registry.ack(first_id);
    assert_eq!(registry.inbox.len(), 1);
    assert_eq!(registry.inbox.values().next(), Some(&next));
    assert!(registry.collisions.contains(&identity.agent));
}

#[test]
fn stp_006_unresolved_create_refresh_retains_proven_metadata() {
    // contract: STP-006
    let mut mapped = identity();
    let common = Common {
        generation: mapped.generation,
        bundle_hash: BundleHash::from_bytes([3; 32]),
        intent_hash: Hash32::from_bytes([4; 32]),
    };
    mapped.common = Some(common);
    mapped.agent_row = true;
    let key = mapped.key();
    let mut unresolved = mapped.clone();
    unresolved.origin = Origin::Creating(OpId::from_random([7; 16]));
    unresolved.sandbox.id = None;
    unresolved.common = None;
    let mut registry = Registry::default();
    registry.register(mapped);
    registry.register(unresolved);
    let t = &registry.targets[&key];
    assert_eq!(t.identity.common, Some(common));
    assert!(t.verified());
    assert!(matches!(t.identity.origin, Origin::Mapped(_)));
}

#[test]
fn rtm_003_denied_verification_revokes_old_proof_but_timeout_retains_verified_target() {
    // contract: RTM-003
    let mut target = Target::new(identity());
    target.finish_verification(Ok(Some(observation(&target.identity, SandboxPhase::Ready))));
    assert_eq!(target.proof, Some(target.verification_key()));
    target.finish_verification(Err(fort_core::runtime::RuntimeError::Denied {
        reason: "denied".to_owned(),
    }));
    assert_eq!(
        target.proof, None,
        "a non-timeout cannot reuse the prior proof"
    );
    target.finish_verification(Err(fort_core::runtime::RuntimeError::Timeout));
    assert_eq!(target.proof, Some(target.verification_key()));
    target.verified_identity = None;
    target.finish_verification(Err(fort_core::runtime::RuntimeError::Timeout));
    assert_eq!(target.proof, None, "timeout never verifies a new target");
}

#[test]
fn rtm_003_new_probe_identity_invalidates_earlier_verification() {
    // contract: RTM-003
    let known = identity();
    let key = known.key();
    let agent = known.agent;
    let mut registry = Registry::default();
    registry.register(known);
    let target = registry.targets.get_mut(&key).unwrap();
    target.proof = Some(target.verification_key());
    let old_episode = target.episode;
    registry.probe(agent, probe(3));
    let target = &registry.targets[&key];
    assert!(target.episode > old_episode);
    assert_eq!(target.proof, None);
    assert_eq!(target.identity.probe.as_deref(), Some(probe(3).as_str()));
    let current = target.episode;
    registry.probe(agent, probe(3));
    assert_eq!(
        registry.targets[&key].episode, current,
        "same identity does not rearm every refresh"
    );
}

#[test]
fn stp_006_lost_initial_proof_releases_only_its_unsent_dispatch() {
    // contract: STP-006
    let mut target = Target::new(identity());
    target.cause = Some(Cause::Switch(None));
    target.finish_verification(Ok(Some(observation_for_ready(&target.identity))));
    let old = target.begin_dispatch().unwrap();
    let read = target.begin_read().unwrap(); // actual denial revokes same-episode proof
    assert!(target.complete_read(&read, Err(denied("denied"))));
    target.release_unsent(&old);
    let read = target.begin_read().unwrap();
    assert!(target.complete_read(&read, Ok(Some(observation_for_ready(&target.identity)))));
    assert!(
        target.dispatching.is_none(),
        "matching proof can schedule a fresh Stop"
    );
    assert_eq!(target.proof, Some(target.verification_key()));
    target.rearm();
    target.finish_verification(Ok(Some(observation_for_ready(&target.identity))));
    let newer = target.begin_dispatch().unwrap();
    target.release_unsent(&old);
    assert_eq!(target.dispatching.as_ref(), Some(&newer));
}

pub(super) fn observation_for_ready(identity: &Identity) -> SandboxObservation {
    observation(identity, SandboxPhase::Ready)
}

#[test]
fn rtm_003_probe_timeout_requires_full_identity_provenance_after_refresh() {
    // contract: RTM-003
    for prior in [None, Some(probe(2))] {
        let mut mapped = identity();
        mapped.sandbox.workspace = WorkspaceRef::new("fort-probe").unwrap();
        mapped.probe = prior.clone();
        let key = mapped.key();
        let mut registry = Registry::default();
        registry.register(mapped.clone());
        if let Some(run) = prior {
            let t = registry.targets.get_mut(&key).unwrap();
            let mut observed = observation(&t.identity, SandboxPhase::Ready);
            observed.labels.insert("fort.io/probe".to_owned(), run);
            t.finish_verification(Ok(Some(observed)));
        }
        registry.probe(mapped.agent, probe(3));
        // A stale/weaker mapping refresh must not turn its known id into proof
        // of a different run's labels.
        registry.register(mapped);
        let t = registry.targets.get_mut(&key).unwrap();
        t.finish_verification(Err(fort_core::runtime::RuntimeError::Timeout));
        assert_eq!(t.proof, None);
        let mut fresh = observation(&t.identity, SandboxPhase::Ready);
        fresh.labels.insert("fort.io/probe".to_owned(), probe(3));
        t.finish_verification(Ok(Some(fresh)));
        assert!(t.proof.is_some());
        t.proof = None;
        t.finish_verification(Err(fort_core::runtime::RuntimeError::Timeout));
        assert!(t.proof.is_some(), "matching run was actually verified");
    }
}

#[test]
fn stp_006_matching_create_reply_registers_ownership_before_post_link_work() {
    // contract: STP-006
    let mut created = identity();
    let op = OpId::from_random([91; 16]);
    created.origin = Origin::Creating(op);
    let mut observed = observation(&created, SandboxPhase::Ready);
    observed
        .annotations
        .insert("fort.io/op-id".to_owned(), op.to_string());
    let mut registry = Registry::default();
    let key = created.key();
    registry.register_observed(created, &observed);
    let t = registry.targets.get_mut(&key).unwrap();
    assert!(t.verified());
    t.finish_verification(Err(fort_core::runtime::RuntimeError::Timeout));
    assert!(
        t.proof.is_some(),
        "validated returned identity survives held post-link reads"
    );
}

#[test]
fn stp_006_discovered_to_mapped_rearms_a_held_verification() {
    // contract: STP-006
    let mapped = identity();
    let mut discovered = mapped.clone();
    discovered.origin = Origin::Discovered(mapped.sandbox.id.clone().unwrap());
    let key = mapped.key();
    let mut registry = Registry::default();
    registry.register(discovered);
    let t = registry.targets.get_mut(&key).unwrap();
    t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
    let _dispatch = t.begin_dispatch().unwrap();
    let _read = t.begin_read().unwrap(); // old discovered-origin GetAgent is held
    let old = t.episode;
    registry.register(mapped);
    let t = registry.targets.get_mut(&key).unwrap();
    assert!(t.episode > old, "old full-identity reply is stale");
    assert!(
        t.reading.is_none(),
        "new identity owns a fresh verification"
    );
    assert!(t.dispatching.is_none());
    t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
    assert!(t.proof.is_some());
}

#[test]
fn rtm_003_read_ownership_matrix_preserves_newer_work_and_rejects_stale_replies() {
    // contract: RTM-003
    for change_probe in [false, true] {
        let mut t = Target::new(identity());
        let old = t.begin_read().unwrap();
        if change_probe {
            t.identity.probe = Some(probe(4));
        }
        t.rearm();
        let new = t.begin_read().unwrap();
        let old_answer = Ok(Some(observation_for_ready(&t.identity)));
        assert!(!t.complete_read(&old, old_answer));
        assert_eq!(t.reading.as_ref(), Some(&new));
        let mut observed = observation_for_ready(&t.identity);
        if change_probe {
            observed.labels.insert("fort.io/probe".to_owned(), probe(4));
        }
        assert!(t.complete_read(&new, Ok(Some(observed))));
        assert!(t.reading.is_none());
        assert_eq!(t.proof, Some(t.verification_key()));
    }
}

#[test]
fn stp_006_dispatch_owner_matrix_releases_only_the_exact_unsent_attempt() {
    // contract: STP-006
    let mut t = Target::new(identity());
    t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
    let old = t.begin_dispatch().unwrap();
    let read = t.begin_read().unwrap(); // actual denial before scheduled task snapshots
    assert!(t.complete_read(&read, Err(denied("denied"))));
    assert!(!t.dispatch_ready(&old));
    t.release_unsent(&old);
    let read = t.begin_read().unwrap();
    assert!(t.complete_read(&read, Ok(Some(observation_for_ready(&t.identity)))));
    let new = t.begin_dispatch().unwrap(); // same identity/episode, distinct owner
    t.release_unsent(&old);
    assert_eq!(t.dispatching.as_ref(), Some(&new));
    assert!(t.dispatch_ready(&new));
    t.rearm();
    t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
    let latest = t.begin_dispatch().unwrap();
    t.release_unsent(&new);
    assert_eq!(t.dispatching.as_ref(), Some(&latest));
}

#[test]
fn rtm_003_registration_collision_matrix_invalidates_old_read_and_dispatch() {
    // contract: RTM-003
    for kind in 0..3 {
        let known = identity();
        let key = known.key();
        let mut registry = Registry::default();
        registry.register(known.clone());
        let t = registry.targets.get_mut(&key).unwrap();
        t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
        let old_dispatch = t.begin_dispatch().unwrap();
        let old_read = t.begin_read().unwrap();
        let mut incoming = known;
        match kind {
            0 => incoming.sandbox.id = Some(SandboxId::new("replacement").unwrap()),
            1 => incoming.generation = Generation::new(2).unwrap(),
            _ => incoming.agent = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9D".parse().unwrap(),
        }
        registry.register(incoming);
        let t = registry.targets.get_mut(&key).unwrap();
        assert!(t.replaced);
        assert!(!t.verified());
        assert!(!t.dispatch_ready(&old_dispatch));
        assert!(!t.complete_read(&old_read, Ok(Some(observation_for_ready(&t.identity)))));
        assert!(t.reading.is_none() && t.dispatching.is_none());
    }
}

#[test]
fn rtm_003_readable_unlabelled_discovery_revokes_existing_name_proof() {
    // contract: RTM-003
    let known = identity();
    let key = known.key();
    let mut registry = Registry::default();
    registry.register(known.clone());
    let mut readable = observation_for_ready(&known);
    readable.labels.clear();
    registry.discover(AdoptedSandbox {
        agent: None,
        generation: None,
        observation: readable,
    });
    let t = &registry.targets[&key];
    assert!(t.replaced);
    assert!(!t.verified());
    assert!(t.proof.is_none());
}

#[test]
fn rtm_003_resolved_create_rejects_copied_labels_on_a_different_id() {
    // contract: RTM-003
    let mut created = identity();
    let op = OpId::from_random([92; 16]);
    created.origin = Origin::Creating(op);
    let mut replacement = observation_for_ready(&created);
    replacement
        .annotations
        .insert("fort.io/op-id".to_owned(), op.to_string());
    replacement.sandbox.id = Some(SandboxId::new("foreign-copy").unwrap());
    assert!(
        !created.proves(&replacement),
        "known id constrains Creating too"
    );
}

#[test]
fn rtm_003_final_receipt_claim_matrix_rechecks_exact_current_eligibility() {
    // contract: RTM-003
    for invalidation in 0..4 {
        let mut t = Target::new(identity());
        t.cause = Some(Cause::Switch(None));
        t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
        let owner = t.begin_dispatch().unwrap();
        let cause = t.cause;
        match invalidation {
            0 => t.proof = None,   // read error in the same episode
            1 => t.covered = true, // readable absence in the same episode
            2 => t.replace(),      // readable replacement
            _ => t.cause = None,   // cause cleared since the earlier snapshot
        }
        assert!(
            t.claim_receipt(&owner, OpId::from_random([93; 16]), cause)
                .is_none()
        );
        t.release_unsent(&owner);
        assert!(t.dispatching.is_none());
    }
}

#[test]
fn rtm_003_unresolved_create_needs_a_returned_sandbox_id() {
    // contract: RTM-003
    let mut creating = identity();
    let op = OpId::from_random([94; 16]);
    creating.origin = Origin::Creating(op);
    creating.sandbox.id = None;
    let mut unresolved = observation_for_ready(&creating);
    unresolved
        .annotations
        .insert("fort.io/op-id".to_owned(), op.to_string());
    assert!(!creating.proves(&unresolved));
    unresolved.sandbox.id = Some(SandboxId::new("first-matching-id").unwrap());
    assert!(creating.proves(&unresolved));
}

#[test]
fn stp_006_result_report_never_transfers_to_another_episode_or_identity() {
    // contract: STP-006
    // contract: RTM-009
    for change in 0..4 {
        let mut t = Target::new(identity());
        t.cause = Some(Cause::Switch(None));
        t.finish_verification(Ok(Some(observation_for_ready(&t.identity))));
        let owner = t.begin_dispatch().unwrap();
        let op = OpId::from_random([95; 16]);
        t.claim_receipt(&owner, op, t.cause).unwrap();
        assert!(t.issue_receipt(&owner, op, t.cause));
        assert!(
            !t.result_receipt().unwrap().reported,
            "pending is not reported"
        );
        t.receipt.as_mut().unwrap().reported = true;
        assert!(t.result_receipt().unwrap().reported);
        match change {
            0 => t.rearm(),
            1 => t.replace(),
            2 => t.cause = None,
            _ => t.identity.probe = Some(probe(5)),
        }
        assert!(
            t.result_receipt().is_none(),
            "old report is not current coverage"
        );
    }
}
