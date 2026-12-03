//! The adoption world: a labelled sandbox, its phase, and the state a restore leaves, for
//! `tests/adopt_retry.rs` and `tests/adopt_recovery.rs`.

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::runtime::{
    OpId, SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::{AgentId, SandboxId};
use fort_store::repos::{AgentRepo as _, RuntimeOpRepo as _};
use fort_store::types::{BeginGeneration, OpOutcome};

use super::harness::World;
use super::{at, image};

pub const RESYNC: Duration = Duration::from_mins(2);

pub fn sandbox(agent: AgentId, annotations: &[(&str, String)]) -> SandboxObservation {
    sandbox_n(1, agent, annotations)
}

/// The `n`-th labelled sandbox: `orphan<n>` with id `sbx-o<n>`.
pub fn sandbox_n(n: u32, agent: AgentId, annotations: &[(&str, String)]) -> SandboxObservation {
    SandboxObservation {
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new(format!("orphan{n}")).unwrap(),
            id: Some(SandboxId::new(format!("sbx-o{n}")).unwrap()),
        },
        phase: SandboxPhase::Ready,
        labels: BTreeMap::from([
            ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
            ("fort.io/agent".to_owned(), agent.to_string()),
            ("fort.io/generation".to_owned(), "1".to_owned()),
            // Created under the pinned OpenShell (M26a's upgrade rule stays out of these cases).
            ("fort.io/openshell".to_owned(), "0.1.9".to_owned()),
        ]),
        annotations: annotations
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
        image: image(),
        // The desired agent's (no providers drift once adopted).
        providers: vec!["anthropic".to_owned()],
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 1,
    }
}

pub fn phase(rt: &fort_testkit::FakeRuntime) -> Option<SandboxPhase> {
    rt.sandboxes()
        .into_iter()
        .find(|s| s.sandbox.name.as_str() == "orphan1")
        .map(|s| s.phase)
}

/// Generation 1 of `agent` begun under `op` with target `orphan1`.
pub async fn begin(store: &fort_testkit::repos::FakeStore, agent: AgentId, op: OpId) {
    let rec = fort_store::repos::AgentRepo::get(store, agent)
        .await
        .unwrap()
        .unwrap();
    let begin = BeginGeneration {
        id: agent,
        expected_status: rec.status,
        expected_generation: None,
        op,
        target: SandboxName::new("orphan1").unwrap(),
        payload_digest: [0; 32],
        now: at(0),
    };
    store.begin_generation(begin).await.unwrap();
}

/// The state a restore leaves: generation 1 begun, its op spent, no sandbox row; returns the
/// annotations of the sandbox that create made.
pub async fn restored(w: &World, agent: AgentId) -> Vec<(&'static str, String)> {
    let spent = OpId::from_random([5; 16]);
    begin(&w.store, agent, spent).await;
    w.store
        .finish(spent, OpOutcome::Abandoned, at(0))
        .await
        .unwrap();
    let rec = fort_store::repos::AgentRepo::get(&*w.store, agent)
        .await
        .unwrap()
        .unwrap();
    let fingerprint = rec
        .hashes
        .intent_hash
        .iter()
        .fold(String::from("sha256:"), |mut s, b| {
            let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
            s
        });
    vec![
        ("fort.io/op-id", OpId::from_random([6; 16]).to_string()),
        ("fort.io/bundle-hash", rec.bundle_hash.prefixed()),
        ("fort.io/intent-hash", fingerprint),
    ]
}
