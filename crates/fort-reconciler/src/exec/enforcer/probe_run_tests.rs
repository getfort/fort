//! Probe runs in the registry: the canonical label match, run-wide forgetting, and the
//! tombstone that keeps a removed run removed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fort_core::gate::AgentIds;
use fort_core::policy_ir::AgentKey;
use fort_core::runtime::{ApplyId, SandboxName, SandboxPhase, WorkspaceRef};
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentRef, SandboxId};

use super::super::tests::{identity, observation};
use super::*;
use crate::exec::enforcer::identity::{Identity, Origin};

fn run(seed: u64, agents: &[&AgentRef]) -> ProbeIds {
    let mut ids = AgentIds::default();
    for a in agents {
        ids.insert(
            AgentKey {
                project: a.project_name.clone(),
                agent: a.name.clone(),
            },
            (*a).clone(),
        );
    }
    ProbeIds {
        probe_id: ApplyId::from_ulid(ulid::Ulid::from_parts(seed, 1)),
        project: agents.first().map(|a| a.project_id).unwrap(),
        tool_server: ToolServerId::from_ulid(ulid::Ulid::from_parts(seed, 2)),
        agents: ids,
    }
}

fn agent(n: u128) -> AgentRef {
    crate::support::agent_ref(n, "fort-probe")
}

/// A probe sandbox of `a` as the registry holds it: in `fort-probe`, no run id yet.
fn sandbox_of(a: &AgentRef, name: &str, id: &str) -> Identity {
    let id = SandboxId::new(id).unwrap();
    let mut i = identity();
    i.agent = a.id;
    i.sandbox.workspace = WorkspaceRef::new("fort-probe").unwrap();
    i.sandbox.name = SandboxName::new(name).unwrap();
    i.sandbox.id = Some(id.clone());
    i.origin = Origin::Mapped(id);
    i
}

#[test]
fn probe_label_canonical_match() {
    let run = run(7, &[&agent(1)]);
    let canonical = run.probe_id.to_string();
    let mut id = sandbox_of(&agent(1), "a1", "sbx-1");
    id.probe = Some(canonical.clone());
    let mut obs = observation(&id, SandboxPhase::Ready);
    obs.labels
        .insert("fort.io/probe".to_owned(), canonical.to_lowercase());
    assert!(id.proves(&obs), "a lowercase label is the same run");
    obs.labels
        .insert("fort.io/probe".to_owned(), "not-a-run".to_owned());
    assert!(!id.proves(&obs), "a value that is no run never matches");
    let other = ApplyId::from_ulid(ulid::Ulid::from_parts(8, 1)).to_string();
    obs.labels.insert("fort.io/probe".to_owned(), other);
    assert!(!id.proves(&obs), "another run never matches");
    obs.labels.remove("fort.io/probe");
    assert!(!id.proves(&obs), "no label is no proof");
}

fn registered(registry: &mut Registry, run: &ProbeIds, agents: &[&AgentRef]) {
    for a in agents {
        registry.probe(a.id, run.probe_id.to_string());
        registry.register(sandbox_of(a, a.name.as_str(), &format!("sbx-{}", a.name)));
    }
}

#[test]
fn probe_enforcer_removed_run_unregistered_targets() {
    let (a, b, other) = (agent(1), agent(2), agent(3));
    let (run1, run2) = (run(7, &[&a, &b]), run(8, &[&other]));
    let mut registry = Registry::default();
    registered(&mut registry, &run1, &[&a, &b]);
    registered(&mut registry, &run2, &[&other]);
    assert_eq!(registry.targets.len(), 3);
    assert!(
        registry
            .targets
            .values()
            .all(|t| t.identity.probe.is_some()),
        "every target of a registered run carries its run"
    );
    registry.forget_probe(&run1);
    // The whole run goes at once: every agent's target and entry.
    assert_eq!(registry.targets.len(), 1);
    assert!(
        registry
            .targets
            .values()
            .all(|t| t.identity.agent == other.id)
    );
    assert_eq!(registry.probes.len(), 1);
    assert_eq!(
        registry.probes.get(&other.id),
        Some(&run2.probe_id.to_string()),
        "another run is untouched"
    );
}

#[test]
fn probe_enforcer_removed_run_stays_registered_until_forgotten() {
    let a = agent(1);
    let run = run(7, &[&a]);
    let mut registry = Registry::default();
    registered(&mut registry, &run, &[&a]);
    // Nothing but `forget_probe` ends a run: it stays supervised however long it is quiet.
    registry.register(sandbox_of(&a, a.name.as_str(), "sbx-0"));
    assert_eq!(registry.targets.len(), 1);
    assert!(registry.probes.contains_key(&a.id));
}

#[test]
fn probe_enforcer_removed_run_stale_registration_refused() {
    let (a, b) = (agent(1), agent(2));
    let run = run(7, &[&a]);
    let mut registry = Registry::default();
    registered(&mut registry, &run, &[&a]);
    registry.forget_probe(&run);
    // A late `register_probe`.
    registry.probe(a.id, run.probe_id.to_string());
    assert!(registry.probes.is_empty());
    // A late register of the run's agent: from a map, a create, or an old bootstrap snapshot.
    registry.register(sandbox_of(&a, a.name.as_str(), "sbx-0"));
    // A discovery that names the run by its label, for any agent.
    let mut labelled = sandbox_of(&b, b.name.as_str(), "sbx-9");
    labelled.probe = Some(run.probe_id.to_string());
    registry.register(labelled);
    assert!(registry.targets.is_empty(), "{:?}", registry.targets.keys());
    // A run that was never removed is registered as before.
    let fresh = self::run(9, &[&b]);
    registry.probe(b.id, fresh.probe_id.to_string());
    registry.register(sandbox_of(&b, b.name.as_str(), "sbx-9"));
    assert_eq!(registry.targets.len(), 1);
}

#[test]
fn probe_enforcer_removed_run_tombstone_evicts_the_oldest() {
    // A bounded memory of removed runs must never hold the rest of Fort: past the bound the
    // oldest run is forgotten, nothing global is held, and recent runs stay refused.
    let limit = u64::try_from(ENDED_LIMIT).unwrap();
    let mut registry = Registry::default();
    let agents: Vec<AgentRef> = (0..=limit).map(|n| agent(5_000 + u128::from(n))).collect();
    for (n, a) in (0..=limit).zip(&agents) {
        registry.forget_probe(&run(1_000 + n, &[a]));
    }
    assert!(!registry.overflow, "nothing is held for the bound");
    let (oldest, newest) = (&agents[0], &agents[agents.len() - 1]);
    // The newest runs are still remembered.
    registry.probe(
        newest.id,
        run(1_000 + limit, &[newest]).probe_id.to_string(),
    );
    assert!(
        registry.probes.is_empty(),
        "a recent removed run stays refused"
    );
    // The oldest was evicted: registering it works again (a supervised target, never a hold).
    registry.probe(oldest.id, run(1_000, &[oldest]).probe_id.to_string());
    assert_eq!(registry.probes.len(), 1);
    // Other agents register as before.
    let other = agent(9_999_999);
    registry.register(sandbox_of(&other, other.name.as_str(), "sbx-other"));
    assert_eq!(registry.targets.len(), 1);
}

#[test]
fn probe_enforcer_removed_run_discovered_sandbox_registers() {
    // A sandbox that appears after its run was removed (a stalled create that completed) is
    // found by a listing: it is registered as a target so a stop or a hold reaches it.
    let (a, b) = (agent(1), agent(2));
    let run = run(7, &[&a]);
    let mut registry = Registry::default();
    registered(&mut registry, &run, &[&a]);
    registry.forget_probe(&run);
    let mut late = sandbox_of(&a, a.name.as_str(), "sbx-late");
    late.origin = Origin::Discovered(SandboxId::new("sbx-late").unwrap());
    late.probe = Some(run.probe_id.to_string());
    registry.register(late);
    assert_eq!(
        registry.targets.len(),
        1,
        "the discovered sandbox is a target"
    );
    // The same run named by a label on another agent's discovery registers too.
    let mut labelled = sandbox_of(&b, b.name.as_str(), "sbx-9");
    labelled.origin = Origin::Discovered(SandboxId::new("sbx-9").unwrap());
    labelled.probe = Some(run.probe_id.to_string());
    registry.register(labelled);
    assert_eq!(registry.targets.len(), 2);
    // The tombstone still refuses a map, a create and a registration of the run.
    registry.probe(a.id, run.probe_id.to_string());
    assert!(registry.probes.is_empty());
}
