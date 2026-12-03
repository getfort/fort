use std::collections::HashMap;
use std::sync::Arc;

use fort_core::BundleHash;
use fort_core::gate::{DeploymentState, GateError, GateRegistry};
use fort_core::reason::codes;

use crate::state::{Gate, SandboxBinding};
use crate::test_support::{apply_id, entry, example_ir, gate, generation, ids_of, sandbox, sre};

const OLD: BundleHash = BundleHash::from_bytes([3; 32]);

/// A gate with example-a active and the agent known.
async fn loaded() -> (Gate, BundleHash) {
    let g = gate();
    let ir = example_ir();
    let hash = ir.bundle_hash;
    g.load_bundle(hash, apply_id(), ir, ids_of(&sre()))
        .await
        .unwrap();
    (g, hash)
}

fn code<T>(r: Result<T, fort_core::ReasonCode>) -> String {
    r.err().map(|c| c.as_str().to_owned()).unwrap_or_default()
}

// contract: ENF-001 (an unbound sandbox with nothing staged is unknown)
#[tokio::test]
async fn enf_001_unknown_sandbox() {
    let (g, hash) = loaded().await;
    let got = g.resolve(&sandbox(1), &entry(1, hash));
    assert_eq!(code(got), codes::DENY_SANDBOX_UNKNOWN.as_str());
}

// contract: ENF-001 (an entry naming an older generation than the binding is a mismatch)
#[tokio::test]
async fn enf_001_stale_generation() {
    let (g, hash) = loaded().await;
    let a = sre();
    g.bind_sandbox(sandbox(1), a.id, generation(4), OLD)
        .await
        .unwrap();
    assert!(g.resolve(&sandbox(1), &entry(4, OLD)).is_ok());
    let stale = g.resolve(&sandbox(1), &entry(3, OLD));
    assert_eq!(code(stale), codes::DENY_SANDBOX_MISMATCH.as_str());
    let other_bundle = g.resolve(&sandbox(1), &entry(4, hash));
    assert_eq!(code(other_bundle), codes::DENY_SANDBOX_MISMATCH.as_str());
}

// contract: ENF-001 (during an update both the live and the staged deployment pass; after the
// commit only the new one)
#[tokio::test]
async fn enf_001_staged_update_accepted() {
    let (g, hash) = loaded().await;
    let a = sre();
    g.bind_sandbox(sandbox(1), a.id, generation(4), OLD)
        .await
        .unwrap();
    g.stage_deployment(&a, generation(5), hash, Some(sandbox(1)))
        .await
        .unwrap();
    assert!(g.resolve(&sandbox(1), &entry(4, OLD)).is_ok());
    let staged = g.resolve(&sandbox(1), &entry(5, hash)).unwrap();
    assert_eq!(staged.binding.staged, Some((generation(5), hash)));
    g.commit_deployment(a.id, generation(5), hash).await;
    assert!(g.resolve(&sandbox(1), &entry(5, hash)).is_ok());
    let old = g.resolve(&sandbox(1), &entry(4, OLD));
    assert_eq!(code(old), codes::DENY_SANDBOX_MISMATCH.as_str());
    // Staging an update for a sandbox of another agent, or an unknown one, is refused.
    let unknown = g
        .stage_deployment(&a, generation(6), hash, Some(sandbox(9)))
        .await;
    assert_eq!(unknown, Err(fort_core::gate::GateError::UnknownAgent));
}

// contract: ENF-001 (the first request of a staged create can arrive before CreateSandbox
// returns: it binds, and the later bind_sandbox must agree)
#[tokio::test]
async fn enf_001_request_before_create_returns() {
    let (g, hash) = loaded().await;
    let a = sre();
    g.stage_deployment(&a, generation(1), hash, None)
        .await
        .unwrap();
    let first = g.resolve(&sandbox(1), &entry(1, hash)).unwrap();
    assert_eq!(
        (first.binding.agent_id, first.binding.generation),
        (a.id, generation(1))
    );
    assert_eq!(first.snapshot.bundle().hash, hash);
    g.bind_sandbox(sandbox(1), a.id, generation(1), hash)
        .await
        .unwrap();
    assert!(g.resolve(&sandbox(1), &entry(1, hash)).is_ok());
}

// contract: ENF-001 (only one sandbox binds to a staged create, and only for exactly what was
// staged)
#[tokio::test]
async fn enf_001_staged_create_first_wins() {
    let (g, hash) = loaded().await;
    let a = sre();
    g.stage_deployment(&a, generation(2), hash, None)
        .await
        .unwrap();
    let wrong_gen = g.resolve(&sandbox(1), &entry(3, hash));
    assert_eq!(code(wrong_gen), codes::DENY_SANDBOX_UNKNOWN.as_str());
    let wrong_bundle = g.resolve(&sandbox(1), &entry(2, OLD));
    assert_eq!(code(wrong_bundle), codes::DENY_SANDBOX_UNKNOWN.as_str());
    assert!(g.resolve(&sandbox(1), &entry(2, hash)).is_ok());
    let second = g.resolve(&sandbox(2), &entry(2, hash));
    assert_eq!(code(second), codes::DENY_SANDBOX_UNKNOWN.as_str());
    // Ended, the create is over: neither the ended sandbox nor a newcomer binds to it again
    // (generations are never reused), and it is no longer staged.
    g.end_sandbox(sandbox(1)).await;
    for s in [sandbox(1), sandbox(2)] {
        let again = g.resolve(&s, &entry(2, hash));
        assert_eq!(code(again), codes::DENY_SANDBOX_UNKNOWN.as_str());
    }
    assert_ne!(
        g.deployment(a.id, generation(2), hash),
        DeploymentState::Staged
    );
}

// contract: ENF-001 (a later bind that names another sandbox ends both: the first-request binder
// is unbound and the create is no longer staged, so neither is served)
#[tokio::test]
async fn enf_001_disagreeing_bind_ends_both() {
    let (g, hash) = loaded().await;
    g.stage_deployment(&sre(), generation(1), hash, None)
        .await
        .unwrap();
    assert!(g.resolve(&sandbox(7), &entry(1, hash)).is_ok());
    let bind = g
        .bind_sandbox(sandbox(1), sre().id, generation(1), hash)
        .await;
    assert!(matches!(bind, Err(GateError::Internal)));
    // A repeated bind of either (the reconciler and the post-commit both bind) stays refused.
    for s in [sandbox(1), sandbox(7)] {
        let again = g.bind_sandbox(s, sre().id, generation(1), hash).await;
        assert!(matches!(again, Err(GateError::Internal)));
    }
    for s in [sandbox(7), sandbox(1)] {
        let got = g.resolve(&s, &entry(1, hash));
        assert_eq!(code(got), codes::DENY_SANDBOX_UNKNOWN.as_str());
    }
    assert_eq!(
        g.deployment(sre().id, generation(1), hash),
        DeploymentState::NotStaged
    );
}

// contract: ENF-001 (an ended sandbox stays ended: a late bind of its id, such as a delayed
// post-commit, is refused)
#[tokio::test]
async fn enf_001_ended_sandbox_never_rebinds() {
    let (g, hash) = loaded().await;
    g.stage_deployment(&sre(), generation(1), hash, None)
        .await
        .unwrap();
    g.bind_sandbox(sandbox(1), sre().id, generation(1), hash)
        .await
        .unwrap();
    g.commit_deployment(sre().id, generation(1), hash).await;
    g.end_sandbox(sandbox(1)).await;
    let late = g
        .bind_sandbox(sandbox(1), sre().id, generation(1), hash)
        .await;
    assert!(matches!(late, Err(GateError::Internal)));
    let got = g.resolve(&sandbox(1), &entry(1, hash));
    assert_eq!(code(got), codes::DENY_SANDBOX_UNKNOWN.as_str());
}

#[tokio::test]
async fn no_active_bundle_is_unloaded() {
    let g = gate();
    let a = sre();
    g.stage_deployment(&a, generation(1), OLD, None)
        .await
        .unwrap();
    let got = g.resolve(&sandbox(1), &entry(1, OLD));
    assert_eq!(code(got), codes::FAIL_POLICY_UNLOADED.as_str());
}

// contract: ENF-001 (a first request binds under the registry's write lock: a deployment change
// that lands while it waits is seen, and an ended create is never re-bound)
#[tokio::test]
async fn enf_001_first_bind_waits_for_deployment_changes() {
    let (g, hash) = loaded().await;
    g.stage_deployment(&sre(), generation(2), hash, None)
        .await
        .unwrap();
    let got = std::thread::scope(|s| {
        let guard = g.state.write();
        let first = s.spawn(|| g.resolve(&sandbox(1), &entry(2, hash)).map(|_| ()));
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Meanwhile the reconciler gives the create up (as `end_sandbox` does).
        g.state.agents.rcu(|map| {
            let mut map = HashMap::clone(map);
            if let Some(v) = map.get_mut(&sre().id) {
                v.staged = None;
            }
            map
        });
        drop(guard);
        first.join().unwrap()
    });
    assert_eq!(code(got), codes::DENY_SANDBOX_UNKNOWN.as_str());
    assert!(g.state.sandboxes.load().is_empty());
}

// contract: ENF-001 (a first request that waited while the reconciler bound and committed its
// sandbox takes that binding, not the now-cleared staged create)
#[tokio::test]
async fn enf_001_first_bind_sees_a_binding_made_while_waiting() {
    let (g, hash) = loaded().await;
    g.stage_deployment(&sre(), generation(2), hash, None)
        .await
        .unwrap();
    let got = std::thread::scope(|s| {
        let guard = g.state.write();
        let first = s.spawn(|| g.resolve(&sandbox(1), &entry(2, hash)).map(|r| r.binding));
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Meanwhile `bind_sandbox` and `commit_deployment` run (their effect, under the lock).
        let bound = SandboxBinding {
            agent_id: sre().id,
            generation: generation(2),
            bundle_hash: hash,
            staged: None,
        };
        g.state
            .sandboxes
            .store(Arc::new(HashMap::from([(sandbox(1), bound)])));
        g.state.agents.rcu(|map| {
            let mut map = HashMap::clone(map);
            if let Some(v) = map.get_mut(&sre().id) {
                (v.current_generation, v.staged) = (Some(generation(2)), None);
            }
            map
        });
        drop(guard);
        first.join().unwrap()
    });
    assert_eq!(got.map(|b| b.generation), Ok(generation(2)));
}

// contract: ENF-019 (the deployment lookup reads under the registry's write lock, so a change in
// progress is seen whole)
#[tokio::test]
async fn enf_019_deployment_waits_for_writes() {
    let (g, hash) = loaded().await;
    g.stage_deployment(&sre(), generation(2), hash, None)
        .await
        .unwrap();
    let got = std::thread::scope(|s| {
        let guard = g.state.write();
        let lookup = s.spawn(|| g.deployment(sre().id, generation(2), hash));
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Meanwhile `remove_agent` runs (its effect, under the lock).
        g.state.agents.store(Arc::new(HashMap::new()));
        drop(guard);
        lookup.join().unwrap()
    });
    assert_ne!(got, DeploymentState::Staged);
}
