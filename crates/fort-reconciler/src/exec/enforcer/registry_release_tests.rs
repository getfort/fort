//! A2: acknowledging a discovery releases only its own sandbox's hold, only for good, and only
//! when nothing newer for that sandbox is waiting.
use super::tests::{identity, observation};
use super::*;

fn orphan(n: u8) -> (Identity, AdoptedSandbox) {
    let mut identity = identity();
    identity.agent = AgentId::from_ulid(ulid::Ulid::from_parts(u64::from(n), 1));
    identity.sandbox.name = fort_core::runtime::SandboxName::new(format!("orphan{n}")).unwrap();
    identity.sandbox.id = Some(SandboxId::new(format!("sbx-{n}")).unwrap());
    identity.origin = Origin::Discovered(SandboxId::new(format!("sbx-{n}")).unwrap());
    let listing = AdoptedSandbox {
        agent: Some(identity.agent),
        generation: Some(identity.generation),
        observation: observation(&identity, SandboxPhase::Ready),
    };
    (identity, listing)
}

fn first_item(r: &Registry, agent: AgentId) -> u64 {
    *r.inbox
        .iter()
        .find(|(_, s)| s.agent == Some(agent))
        .map(|(id, _)| id)
        .unwrap()
}

#[test]
fn rtm_008_release_clears_only_its_own_orphans_hold() {
    // contract: RTM-008
    let ((a, la), (b, lb)) = (orphan(1), orphan(2));
    let mut r = Registry::default();
    r.discover(la);
    r.discover(lb);
    assert!(r.collisions.contains(&a.agent) && r.collisions.contains(&b.agent));
    let item = first_item(&r, a.agent);
    r.ack_release(item);
    assert!(!r.collisions.contains(&a.agent), "its own hold ends");
    assert!(
        r.collisions.contains(&b.agent),
        "another orphan's hold stays"
    );
}

#[test]
fn rtm_008_a_released_hold_survives_the_next_relisting() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    r.ack_release(first_item(&r, a.agent));
    // The next 1 s listing carries the same sandbox, even changed: it is classified.
    let mut changed = la;
    changed.observation.resource_version += 1;
    r.discover(changed);
    assert!(!r.collisions.contains(&a.agent));
}

#[test]
fn rtm_008_a_newer_item_for_the_sandbox_keeps_the_hold() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let old = first_item(&r, a.agent);
    let mut changed = la;
    changed.observation.resource_version += 1;
    r.discover(changed);
    r.ack_release(old);
    assert!(r.collisions.contains(&a.agent), "the newer item decides");
    let newest = first_item(&r, a.agent);
    r.ack_release(newest);
    assert!(!r.collisions.contains(&a.agent));
}

#[test]
fn rtm_008_an_old_sandboxs_ack_never_ends_a_same_named_replacements_hold() {
    // contract: RTM-008
    // A malformed generation label: the unnamed class, so no named hard collision holds it.
    let (a, mut la) = orphan(1);
    la.generation = None;
    for (k, v) in [
        ("fort.io/managed-by", "fortd"),
        ("fort.io/generation", "bad"),
    ] {
        la.observation.labels.insert(k.to_owned(), v.to_owned());
    }
    let mut r = Registry::default();
    r.discover(la.clone());
    assert!(r.collisions.contains(&a.agent), "the unnamed orphan holds");
    let old = first_item(&r, a.agent);
    // The same name, another sandbox, listed before the old one's task acknowledges.
    let mut replacement = la;
    replacement.observation.sandbox.id = Some(SandboxId::new("sbx-replacement").unwrap());
    r.discover(replacement);
    r.ack_release(old);
    assert!(
        r.collisions.contains(&a.agent),
        "the replacement's own hold stays"
    );
    let newest = first_item(&r, a.agent);
    r.ack_release(newest);
    assert!(!r.collisions.contains(&a.agent));
}

#[test]
fn rtm_008_acknowledging_the_newest_item_settles_the_older_ones() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let mut changed = la;
    changed.observation.resource_version += 1;
    r.discover(changed);
    let newest = *r.inbox.keys().max().unwrap();
    r.ack_release(newest);
    assert!(r.inbox.is_empty(), "the older item is settled with it");
    assert!(!r.collisions.contains(&a.agent));
}

/// An unnamed listing whose labels name no agent: acknowledged, so classified.
fn classified_unnamed() -> (Identity, AdoptedSandbox, Registry) {
    let (a, mut la) = orphan(1);
    la.agent = None;
    la.generation = None;
    for (k, v) in [
        ("fort.io/managed-by", "fortd"),
        ("fort.io/agent", "bad"),
        ("fort.io/generation", "bad"),
    ] {
        la.observation.labels.insert(k.to_owned(), v.to_owned());
    }
    let mut r = Registry::default();
    r.discover(la.clone());
    let item = *r.inbox.keys().max().unwrap();
    r.ack_release(item);
    (a, la, r)
}

#[test]
fn rtm_008_a_relabelled_unnamed_orphan_is_held_again() {
    // contract: RTM-008
    let (a, mut la, mut r) = classified_unnamed();
    // Relabelled to name an agent, its generation still malformed.
    la.agent = Some(a.agent);
    la.observation
        .labels
        .insert("fort.io/agent".to_owned(), a.agent.to_string());
    r.discover(la);
    assert!(r.collisions.contains(&a.agent), "another identity is held");
}

#[test]
fn rtm_008_a_relabelled_orphan_that_now_names_its_target_is_held_again() {
    // contract: RTM-008
    let (a, mut la, mut r) = classified_unnamed();
    la.agent = Some(a.agent);
    la.generation = Some(a.generation);
    for (k, v) in [
        ("fort.io/agent", a.agent.to_string()),
        ("fort.io/generation", a.generation.get().to_string()),
    ] {
        la.observation.labels.insert(k.to_owned(), v);
    }
    r.discover(la);
    assert!(r.collisions.contains(&a.agent), "another identity is held");
}

#[test]
fn rtm_008_a_named_orphans_other_label_change_is_held_before_the_stale_ack() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let stale = first_item(&r, a.agent);
    // The same agent, generation and id, another `fort.io/*` label: another identity, published
    // before the stale item is acknowledged.
    let mut relabelled = la;
    relabelled
        .observation
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    r.discover(relabelled.clone());
    r.ack_release(stale);
    assert!(r.collisions.contains(&a.agent), "the fresh identity holds");
    // And once acknowledged, a later listing of the stale identity is no proof of it.
    let fresh = first_item(&r, a.agent);
    r.ack_release(fresh);
    assert!(!r.collisions.contains(&a.agent));
}

#[test]
fn rtm_008_a_classified_named_orphan_relabelled_is_held_again() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let item = first_item(&r, a.agent);
    r.ack_release(item);
    assert!(!r.collisions.contains(&a.agent), "classified: released");
    // The same sandbox id with another `fort.io/*` label is another identity: classifying the
    // old one is no proof of it.
    let mut relabelled = la;
    relabelled
        .observation
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    r.discover(relabelled);
    assert!(r.collisions.contains(&a.agent), "held again");
}

#[test]
fn rtm_008_an_obsolete_ack_classifies_nothing() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let item = first_item(&r, a.agent);
    r.ack_obsolete(item);
    assert!(!r.collisions.contains(&a.agent), "its hold ends");
    // Listed again (labels flipped A to B and back): nothing classified it, so it holds.
    r.discover(la);
    assert!(r.collisions.contains(&a.agent), "held again");
}

#[test]
fn rtm_008_a_classification_ends_when_its_sandbox_changes_identity() {
    // contract: RTM-008
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let item = first_item(&r, a.agent);
    r.ack_release(item);
    let mut relabelled = la.clone();
    relabelled
        .observation
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    r.discover(relabelled);
    let item = first_item(&r, a.agent);
    r.ack_obsolete(item);
    // Back to the first labels: classified once, but not since it changed.
    r.discover(la);
    assert!(r.collisions.contains(&a.agent), "classified anew");
}

#[test]
fn rtm_008_a_retired_targets_classification_ends_with_it() {
    // contract: RTM-008
    let id = super::tests::identity();
    let key = id.key();
    let mut r = Registry::default();
    r.register(id.clone());
    let listing = AdoptedSandbox {
        agent: Some(id.agent),
        generation: Some(id.generation),
        observation: super::tests::observation(&id, SandboxPhase::Ready),
    };
    r.discover(listing.clone());
    let item = first_item(&r, id.agent);
    r.ack_release(item);
    let t = r.targets.get_mut(&key).unwrap();
    let read = t.begin_read().unwrap();
    assert!(t.complete_read(&read, Ok(None)));
    let candidate = r.targets[&key].candidate(&key).unwrap();
    assert!(r.retire(&candidate));
    // Its mapping ended: the same listing is no longer known harmless.
    r.discover(listing);
    assert!(r.collisions.contains(&id.agent), "held and classified anew");
    assert_eq!(r.inbox.len(), 1, "republished for a fresh adoption pass");
}

#[test]
fn rtm_014_a_discovered_target_without_a_probe_label_never_proves_a_labelled_listing() {
    // contract: RTM-014
    // contract: ENF-011
    let (_, la) = orphan(1);
    let id = Identity::discovered(&la).unwrap();
    assert!(id.proves(&la.observation));
    let mut labelled = la.observation;
    let run = fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(3, 3));
    labelled
        .labels
        .insert("fort.io/probe".to_owned(), run.to_string());
    assert!(
        !id.proves(&labelled),
        "a probe run's sandbox is another identity"
    );
}

#[test]
fn rtm_008_an_unnamed_classification_ends_when_its_sandbox_changes_identity() {
    // contract: RTM-008
    let (a, mut la) = orphan(1);
    // Names its agent, but its generation is malformed: an unnamed target.
    la.generation = None;
    la.observation
        .labels
        .insert("fort.io/generation".to_owned(), "bad".to_owned());
    let mut r = Registry::default();
    r.discover(la.clone());
    let item = *r.inbox.keys().max().unwrap();
    r.ack_release(item);
    assert!(!r.collisions.contains(&a.agent), "classified");
    let mut relabelled = la.clone();
    relabelled
        .observation
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    r.discover(relabelled);
    let item = *r.inbox.keys().max().unwrap();
    r.ack_obsolete(item);
    // Back to the first labels: classified once, but not since it changed.
    r.discover(la);
    assert!(r.collisions.contains(&a.agent), "classified anew");
}

#[test]
fn rtm_008_two_acknowledged_identities_never_both_stay_classified() {
    // contract: RTM-008
    let (a, l1) = orphan(1);
    let mut r = Registry::default();
    r.discover(l1.clone());
    let first = first_item(&r, a.agent);
    let mut l2 = l1.clone();
    l2.observation
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    r.discover(l2);
    let second = *r.inbox.keys().max().unwrap();
    // Each acknowledged in turn, the older first.
    r.ack_release(first);
    r.ack_release(second);
    // Relabelled back: only the second is classified now, so the first holds again.
    r.discover(l1);
    assert!(r.collisions.contains(&a.agent), "held");
}

#[test]
fn rtm_014_a_forgotten_sandbox_is_classified_again() {
    // contract: RTM-014
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let item = first_item(&r, a.agent);
    r.ack_release(item);
    // Its mapping ended (forgotten, or seen gone) while it is still listed.
    r.forget_classification(la.observation.sandbox.id.as_ref().unwrap());
    r.discover(la);
    assert!(r.collisions.contains(&a.agent), "held again");
    assert_eq!(r.inbox.len(), 1, "republished for a fresh adoption pass");
}

#[test]
fn rtm_014_an_unacknowledged_sandbox_keeps_one_inbox_item() {
    // contract: RTM-014
    let (a, la) = orphan(1);
    let mut r = Registry::default();
    r.discover(la.clone());
    let first = first_item(&r, a.agent);
    // The same sandbox listed again and again, changed each time, never acknowledged.
    for n in 0..5_u32 {
        let mut changed = la.clone();
        changed.observation.restart_count = n + 1;
        r.discover(changed);
    }
    assert_eq!(r.inbox.len(), 1, "only the newest listing is kept");
    // The superseded first item, acknowledged late, removes nothing newer.
    r.ack_release(first);
    assert_eq!(r.inbox.len(), 1);
    assert!(
        r.collisions.contains(&a.agent),
        "the newer listing still holds"
    );
}
