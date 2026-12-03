use std::sync::Arc;

use fort_core::gate::{AgentIds, EntryConfig, EntryKind, GateError, GateRegistry, ProbeTap};
use fort_core::mcp::CanonicalCall;
use fort_core::reason::codes;
use fort_core::{AgentId, BundleHash, ProjectId};
use fort_warden_approvals::{CurrentAsk, CurrentAskResult};

use super::*;
use crate::state::{Gate, Snapshot};
use crate::test_support::{
    PROBE_AGENT, PROBE_PROJECT_ID, SRE_PROJECT, agent, agent_ref, apply_id, entry, example_ir,
    gate, generation, ids_of, renamed_ir, sandbox, sre,
};

struct NoTap;
impl ProbeTap for NoTap {
    fn deliver(&self, _: AgentId, _: serde_json::Value) {}
}

fn probe_ref() -> fort_core::AgentRef {
    agent_ref(PROBE_AGENT, PROBE_PROJECT_ID, "fort-probe", "probe")
}

fn probe_entry(bundle: BundleHash) -> EntryConfig {
    EntryConfig {
        agent_id: PROBE_AGENT.parse().unwrap(),
        generation: generation(1),
        bundle_hash: bundle,
        kind: EntryKind::Mcp,
    }
}

/// A canonical `restart_deployment` call to `ops` with `namespace`.
fn restart(namespace: &str) -> CanonicalCall {
    let jcs = format!(
        r#"{{"arguments":{{"name":"api","namespace":"{namespace}"}},"server":{{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"}},"tool":"restart_deployment"}}"#
    );
    CanonicalCall::from_jcs(jcs.into_bytes()).unwrap()
}

#[tokio::test]
async fn gate_registry_active_returns_loaded_ir() {
    let g = gate();
    assert!(g.active().is_none());
    let ir = example_ir();
    let hash = ir.bundle_hash;
    g.load_bundle(hash, apply_id(), Arc::clone(&ir), ids_of(&sre()))
        .await
        .unwrap();
    let (got, got_ir) = g.active().unwrap();
    assert_eq!(got, hash);
    assert!(Arc::ptr_eq(&got_ir, &ir));
    // A probe bundle never shows as active.
    let probe = renamed_ir("fort-probe", "probe", 9);
    g.load_probe_bundle(
        PROBE_PROJECT_ID.parse().unwrap(),
        probe.bundle_hash,
        probe,
        ids_of(&probe_ref()),
        Arc::new(NoTap),
    )
    .await
    .unwrap();
    assert_eq!(g.active().map(|a| a.0), Some(hash));
    // A hash that is not the IR's is refused, and the active bundle stays.
    let wrong = g
        .load_bundle(
            BundleHash::from_bytes([5; 32]),
            apply_id(),
            example_ir(),
            ids_of(&sre()),
        )
        .await;
    assert!(matches!(wrong, Err(GateError::Load { .. })));
    assert_eq!(g.active().map(|a| a.0), Some(hash));
}

#[tokio::test]
async fn gate_registry_ids_map() {
    let g = gate();
    let ir = example_ir();
    let hash = ir.bundle_hash;
    // An IR agent missing from `ids` is refused (R80); nothing becomes active.
    let missing = g
        .load_bundle(hash, apply_id(), Arc::clone(&ir), Arc::new(AgentIds::new()))
        .await;
    assert!(matches!(missing, Err(GateError::IdsMismatch { .. })));
    assert!(g.active().is_none());
    g.load_bundle(hash, apply_id(), ir, ids_of(&sre()))
        .await
        .unwrap();
    // A new agent's first call after the load and its staging passes step 1.
    g.stage_deployment(&sre(), generation(1), hash, None)
        .await
        .unwrap();
    let r = g.resolve(&sandbox(1), &entry(1, hash)).unwrap();
    assert_eq!(r.agent.name.as_str(), "sre-agent");
    assert_eq!(
        r.agent.project_id,
        SRE_PROJECT.parse::<ProjectId>().unwrap()
    );
    assert!(matches!(r.snapshot, Snapshot::Active(_)));
    assert!(r.snapshot.bundle().agents.contains(&agent()));
}

#[tokio::test]
async fn enf_019_registry_lookup() {
    // contract: ENF-019
    use fort_core::gate::DeploymentState::{
        AgentNotInBundle, BundleUnknown, Live, NotStaged, Staged,
    };
    let g = gate();
    let ir = example_ir();
    let hash = ir.bundle_hash;
    let next = BundleHash::from_bytes([8; 32]);
    let stranger: AgentId = PROBE_AGENT.parse().unwrap();
    assert_eq!(g.deployment(agent(), generation(1), hash), BundleUnknown);
    g.load_bundle(hash, apply_id(), ir, ids_of(&sre()))
        .await
        .unwrap();
    assert_eq!(g.deployment(agent(), generation(1), hash), NotStaged);
    assert_eq!(
        g.deployment(stranger, generation(1), hash),
        AgentNotInBundle
    );
    assert_eq!(g.deployment(agent(), generation(1), next), BundleUnknown);
    // A create: staged on the view, then bound, then committed.
    g.stage_deployment(&sre(), generation(1), hash, None)
        .await
        .unwrap();
    assert_eq!(g.deployment(agent(), generation(1), hash), Staged);
    assert_eq!(g.deployment(agent(), generation(2), hash), NotStaged);
    g.bind_sandbox(sandbox(1), agent(), generation(1), hash)
        .await
        .unwrap();
    g.commit_deployment(agent(), generation(1), hash).await;
    assert_eq!(g.deployment(agent(), generation(1), hash), Live);
    // An update staged on the running sandbox names a bundle no load has made active.
    g.stage_deployment(&sre(), generation(2), next, Some(sandbox(1)))
        .await
        .unwrap();
    assert_eq!(g.deployment(agent(), generation(2), next), Staged);
    assert_eq!(g.deployment(agent(), generation(3), next), NotStaged);
    assert_eq!(g.deployment(agent(), generation(1), hash), Live);
    assert_eq!(g.deployment(stranger, generation(2), next), NotStaged);
    g.end_sandbox(sandbox(1)).await;
    assert_eq!(g.deployment(agent(), generation(1), hash), NotStaged);
    assert_eq!(g.deployment(agent(), generation(2), next), BundleUnknown);
}

/// Example-a active, the probe agent staged, and (with `slot`) the probe slot loaded for
/// `project`.
async fn probe_world(slot: Option<&str>) -> (Gate, BundleHash) {
    let g = gate();
    let ir = example_ir();
    g.load_bundle(ir.bundle_hash, apply_id(), ir, ids_of(&sre()))
        .await
        .unwrap();
    let probe = renamed_ir("fort-probe", "probe", 9);
    let hash = probe.bundle_hash;
    if let Some(project) = slot {
        let ids = ids_of(&probe_ref());
        let tap: Arc<dyn ProbeTap> = Arc::new(NoTap);
        g.load_probe_bundle(project.parse().unwrap(), hash, probe, ids, tap)
            .await
            .unwrap();
    }
    g.stage_deployment(&probe_ref(), generation(1), hash, None)
        .await
        .unwrap();
    (g, hash)
}

#[tokio::test]
async fn probe_slot_selection() {
    // A probe agent resolves to its project's slot, with the tap.
    let (g, hash) = probe_world(Some(PROBE_PROJECT_ID)).await;
    let r = g.resolve(&sandbox(5), &probe_entry(hash)).unwrap();
    assert_eq!(r.snapshot.bundle().hash, hash);
    assert!(r.snapshot.tap().is_some());
    // Unloaded, the probe agent is unknown: it never falls through to the active bundle.
    g.unload_probe_bundle().await;
    let gone = g.resolve(&sandbox(5), &probe_entry(hash)).err();
    assert_eq!(gone, Some(codes::DENY_SANDBOX_UNKNOWN));
    // A slot of another probe project is not its slot.
    let (other, hash) = probe_world(Some(SRE_PROJECT)).await;
    let foreign = other.resolve(&sandbox(5), &probe_entry(hash)).err();
    assert_eq!(foreign, Some(codes::DENY_SANDBOX_UNKNOWN));
    // No slot at all: the same.
    let (none, hash) = probe_world(None).await;
    let absent = none.resolve(&sandbox(5), &probe_entry(hash)).err();
    assert_eq!(absent, Some(codes::DENY_SANDBOX_UNKNOWN));
    // An agent outside fort-probe never gets the slot.
    let (g, _) = probe_world(Some(PROBE_PROJECT_ID)).await;
    let active = example_ir().bundle_hash;
    g.stage_deployment(&sre(), generation(1), active, None)
        .await
        .unwrap();
    let r = g.resolve(&sandbox(1), &entry(1, active)).unwrap();
    assert!(matches!(r.snapshot, Snapshot::Active(_)));
    assert!(r.snapshot.tap().is_none());
}

#[tokio::test]
async fn current_ask_answers() {
    let ir = example_ir();
    let engine = fort_warden_policy::ReferenceEngine;
    let bundle = LoadedBundle::build(&engine, ir.bundle_hash, None, ir, &ids_of(&sre())).unwrap();
    let views = [sre(), probe_ref()]
        .iter()
        .map(|r| (r.id, crate::state::AgentView::new(r)))
        .collect();
    let ask = GateAsk {
        bundle: Arc::new(bundle),
        engine: Arc::new(fort_warden_policy::ReferenceEngine),
        agents: Arc::new(views),
    };
    let g1 = generation(1);
    assert!(matches!(
        ask.ask_options(agent(), g1, &restart("checkout")),
        CurrentAskResult::Ask(_)
    ));
    // A system namespace is denied now: no ask.
    assert_eq!(
        ask.ask_options(agent(), g1, &restart("kube-system")),
        CurrentAskResult::NoAsk
    );
    let probe: AgentId = PROBE_AGENT.parse().unwrap();
    assert_eq!(
        ask.ask_options(probe, g1, &restart("checkout")),
        CurrentAskResult::NotGoverned
    );
    let stranger: AgentId = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGK".parse().unwrap();
    assert_eq!(
        ask.ask_options(stranger, g1, &restart("checkout")),
        CurrentAskResult::NoAsk
    );
}

// contract: ENF-011 (the one rebase failure the gate lets through: the book is not rebuilt)
#[tokio::test]
async fn load_bundle_before_rebuild() {
    // The book has not been rebuilt (start-up): the load still succeeds and is active.
    let g = gate();
    let ir = example_ir();
    let hash = ir.bundle_hash;
    assert_eq!(
        g.load_bundle(hash, apply_id(), Arc::clone(&ir), ids_of(&sre()))
            .await,
        Ok(())
    );
    assert_eq!(g.active().map(|a| a.0), Some(hash));
    // Once the book is rebuilt, a load rebases it for real and is still `Ok`.
    let deps = g.deps();
    deps.book.rebuild(deps.clock.now()).await.unwrap();
    assert_eq!(
        g.load_bundle(hash, apply_id(), ir, ids_of(&sre())).await,
        Ok(())
    );
}
