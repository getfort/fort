//! Post-commit observations → ledger (design/07 §3.6, vectors I30–I33).

use std::collections::BTreeMap;

use fort_core::control_plane::{CommittedOp, GuardDecision};
use fort_core::ledger::StreamRef;
use fort_core::ledger_payload::{EntryBody, RuntimeUnattributedCommit};
use fort_core::write_intent::WriteKind;
use fort_store::types::OpKind;

use crate::support::{
    Env, NAME, PINNED, WS, agent, delete, env, op_id, operator, policy_committed,
};

fn created(op: Option<fort_core::runtime::OpId>) -> CommittedOp {
    let mut annotations = BTreeMap::new();
    if let Some(op) = op {
        annotations.insert("fort.io/op-id".to_owned(), op.to_string());
    }
    CommittedOp::SandboxCreated {
        sandbox_id: "sb-1".into(),
        name: NAME.into(),
        workspace: WS.into(),
        labels: BTreeMap::from([
            ("fort.io/agent".to_owned(), agent(1).to_string()),
            ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
            ("team".to_owned(), "payments".to_owned()),
        ]),
        annotations,
    }
}

fn deleted(id: &str) -> CommittedOp {
    CommittedOp::SandboxDeleted {
        sandbox_id: id.into(),
        outcome: "deleted".into(),
    }
}

fn unattributed(e: &Env) -> Vec<RuntimeUnattributedCommit> {
    e.entries()
        .into_iter()
        .filter_map(|(s, b)| match b {
            EntryBody::RuntimeUnattributedCommit(u) => {
                assert_eq!(s, StreamRef::System);
                Some(u)
            }
            _ => None,
        })
        .collect()
}

/// Has the guard allow `DeleteSandbox` of `name` with op `n`, as fortd's adapter would.
async fn allow_delete(e: &Env, n: u8, name: &str) {
    e.intent(WriteKind::DeleteSandbox, op_id(n), WS, name, "");
    let got = e.check(delete(op_id(n), name), operator()).await;
    assert_eq!(got, GuardDecision::Allow);
}

#[tokio::test]
async fn icp_008_unattributed_commit() {
    // contract: ICP-008
    // I33: an op id `runtime_ops` never issued.
    let e = env();
    e.committed(created(Some(op_id(1))), operator()).await;
    let u = unattributed(&e);
    assert_eq!(u.len(), 1);
    assert_eq!(
        (u[0].rpc.as_str(), u[0].sandbox_id.as_str()),
        ("CreateSandbox", "sb-1")
    );
    // No op id at all.
    let e = env();
    e.committed(created(None), operator()).await;
    assert_eq!(unattributed(&e).len(), 1);
    // Fort's op, still in flight or already succeeded (`link` ran first): attributed.
    for done in [false, true] {
        let e = env();
        e.issue(op_id(1), OpKind::CreateSandbox, NAME, done).await;
        e.committed(created(Some(op_id(1))), operator()).await;
        assert!(unattributed(&e).is_empty(), "done = {done}");
    }
    // A copied op id proves nothing: Fort's op must be of the commit's kind, on its sandbox.
    for (kind, target) in [
        (OpKind::RegisterProvider, NAME),
        (OpKind::DeleteSandbox, NAME),
        (OpKind::CreateSandbox, "other"),
    ] {
        let e = env();
        e.issue(op_id(1), kind, target, true).await;
        e.committed(created(Some(op_id(1))), operator()).await;
        assert_eq!(unattributed(&e).len(), 1, "{kind:?} on {target}");
    }
    let e = env();
    e.sandboxes.add("sb-1", NAME, agent(1), false);
    e.intent(
        WriteKind::UpdatePolicy,
        op_id(2),
        WS,
        NAME,
        crate::support::HASH,
    );
    let update = crate::support::config(
        Some(op_id(2)),
        fort_core::control_plane::ConfigWriteShape::SandboxPolicy(crate::support::shape()),
    );
    assert_eq!(e.check(update, operator()).await, GuardDecision::Allow);
    e.issue(op_id(2), OpKind::UpdatePolicy, "other", true).await;
    e.committed(policy_committed(op_id(2), agent(1)), operator())
        .await;
    assert_eq!(unattributed(&e).len(), 1);
    // A policy commit the guard never allowed has no sandbox to check its op against: an
    // in-flight policy update of another sandbox does not vouch for it.
    let e = env();
    e.issue(op_id(3), OpKind::UpdatePolicy, "other", false)
        .await;
    e.committed(policy_committed(op_id(3), agent(1)), operator())
        .await;
    assert_eq!(unattributed(&e).len(), 1);
    // A failed op vouches for nothing: Fort's write never happened.
    let e = env();
    e.issue(op_id(1), OpKind::CreateSandbox, NAME, false).await;
    e.fail(op_id(1)).await;
    e.committed(created(Some(op_id(1))), operator()).await;
    assert_eq!(unattributed(&e).len(), 1);
    // Nor does a Fort delete of the same sandbox that failed, inside the memo's window: a delete
    // that bypassed validate is still reported.
    let e = env();
    e.sandboxes.add("sb-1", NAME, agent(1), true);
    allow_delete(&e, 6, NAME).await;
    e.issue(op_id(6), OpKind::DeleteSandbox, NAME, false).await;
    e.fail(op_id(6)).await;
    e.committed(deleted("sb-1"), operator()).await;
    assert_eq!(unattributed(&e).len(), 1);
    // A delete the guard allowed is attributed through the guard's own memo.
    let e = env();
    e.sandboxes.add("sb-1", NAME, agent(1), true);
    allow_delete(&e, 2, NAME).await;
    e.issue(op_id(2), OpKind::DeleteSandbox, NAME, true).await;
    e.committed(deleted("sb-1"), operator()).await;
    assert!(unattributed(&e).is_empty());
    // A delete it never allowed is not.
    let e = env();
    e.sandboxes.add("sb-1", NAME, agent(1), true);
    e.committed(deleted("sb-1"), operator()).await;
    assert_eq!(unattributed(&e).len(), 1);
    // Nor is one it allowed long ago, whose write failed: an expired memo entry never vouches
    // for a later delete, even with no other write in between.
    let e = env();
    e.sandboxes.add("sb-1", NAME, agent(1), true);
    allow_delete(&e, 4, NAME).await;
    e.issue(op_id(4), OpKind::DeleteSandbox, NAME, false).await;
    e.clock.advance(std::time::Duration::from_secs(91));
    e.committed(deleted("sb-1"), operator()).await;
    assert_eq!(unattributed(&e).len(), 1);
    // The same holds for a policy update's memo.
    let e = env();
    e.sandboxes.add("sb-1", NAME, agent(1), false);
    e.intent(
        WriteKind::UpdatePolicy,
        op_id(5),
        WS,
        NAME,
        crate::support::HASH,
    );
    let update = crate::support::config(
        Some(op_id(5)),
        fort_core::control_plane::ConfigWriteShape::SandboxPolicy(crate::support::shape()),
    );
    assert_eq!(e.check(update, operator()).await, GuardDecision::Allow);
    e.clock.advance(std::time::Duration::from_secs(91));
    e.committed(policy_committed(op_id(5), agent(1)), operator())
        .await;
    let named: Vec<String> = e
        .entries()
        .into_iter()
        .filter_map(|(_, b)| match b {
            EntryBody::RuntimePolicyCommitted(p) => Some(p.sandbox_id),
            _ => None,
        })
        .collect();
    assert_eq!(named, [""]);
    // A policy update the guard allowed, of a sandbox the map does not have: even Fort's own
    // in-flight op on that name does not vouch for it.
    let e = env();
    e.intent(
        WriteKind::UpdatePolicy,
        op_id(6),
        WS,
        NAME,
        crate::support::HASH,
    );
    let update = crate::support::config(
        Some(op_id(6)),
        fort_core::control_plane::ConfigWriteShape::SandboxPolicy(crate::support::shape()),
    );
    assert_eq!(e.check(update, operator()).await, GuardDecision::Allow);
    e.issue(op_id(6), OpKind::UpdatePolicy, NAME, false).await;
    e.committed(policy_committed(op_id(6), agent(1)), operator())
        .await;
    assert_eq!(unattributed(&e).len(), 1);
    // An already-absent delete is recorded as received, with nothing to attribute.
    let e = env();
    e.committed(deleted(""), operator()).await;
    let entries = e.entries();
    assert_eq!(entries.len(), 1);
    match &entries[0] {
        (StreamRef::System, EntryBody::RuntimeSandboxDeleteCommitted(d)) => {
            assert_eq!((d.sandbox_id.as_str(), d.workspace.as_str()), ("", ""));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn committed_entries() {
    let e = env();
    // I30: the create lands on its agent's stream with Fort's labels only.
    e.issue(op_id(1), OpKind::CreateSandbox, NAME, true).await;
    e.committed(created(Some(op_id(1))), operator()).await;
    // I31: a policy commit lands on the agent stream named by its annotations.
    e.sandboxes.add("sb-1", NAME, agent(1), false);
    e.intent(
        WriteKind::UpdatePolicy,
        op_id(2),
        WS,
        NAME,
        crate::support::HASH,
    );
    let update = crate::support::config(
        Some(op_id(2)),
        fort_core::control_plane::ConfigWriteShape::SandboxPolicy(crate::support::shape()),
    );
    assert_eq!(e.check(update, operator()).await, GuardDecision::Allow);
    e.issue(op_id(2), OpKind::UpdatePolicy, NAME, true).await;
    e.committed(policy_committed(op_id(2), agent(1)), operator())
        .await;
    // A delete, a provider write and a profile write.
    allow_delete(&e, 3, NAME).await;
    e.issue(op_id(3), OpKind::DeleteSandbox, NAME, true).await;
    e.committed(deleted("sb-1"), operator()).await;
    let provider = CommittedOp::ProviderCommitted {
        kind: WriteKind::CreateProvider,
        workspace: WS.into(),
        name: "github".into(),
        provider_type: "github".into(),
        mutation_id: "m-1".into(),
    };
    e.committed(provider, operator()).await;
    let profiles = CommittedOp::ProfilesCommitted {
        kind: WriteKind::ImportProviderProfiles,
        ids: vec!["p1".into()],
    };
    e.committed(profiles, operator()).await;
    e.committed(
        CommittedOp::Unknown {
            method: "Nope".into(),
        },
        operator(),
    )
    .await;

    let entries = e.entries();
    assert_eq!(entries.len(), 5, "{entries:#?}");
    let a1 = StreamRef::Agent(agent(1));
    match &entries[0] {
        (s, EntryBody::RuntimeSandboxCommitted(c)) if *s == a1 => {
            assert_eq!(c.sandbox_id, "sb-1");
            assert_eq!(c.op_id.as_deref(), Some(op_id(1).to_string().as_str()));
            assert_eq!(
                (c.caller.kind.as_str(), c.caller.fingerprint.as_str()),
                ("operator", PINNED)
            );
            assert!(c.labels.keys().all(|k| k.starts_with("fort.io/")));
            assert_eq!(c.labels.len(), 2);
        }
        other => panic!("unexpected {other:?}"),
    }
    match &entries[1] {
        (s, EntryBody::RuntimePolicyCommitted(p)) if *s == a1 => {
            assert_eq!(p.sandbox_id, "sb-1");
            assert_eq!(p.policy_version.map(fort_core::ledger::U53::get), Some(3));
            assert_eq!(
                p.settings_revision.map(fort_core::ledger::U53::get),
                Some(7)
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    match &entries[2] {
        (s, EntryBody::RuntimeSandboxDeleteCommitted(d)) if *s == a1 => {
            assert_eq!(d.op_id.as_deref(), Some(op_id(3).to_string().as_str()));
            assert_eq!(d.sandbox_name.as_deref(), Some(NAME));
        }
        other => panic!("unexpected {other:?}"),
    }
    match &entries[3] {
        (StreamRef::System, EntryBody::RuntimeProviderCommitted(p)) => {
            assert_eq!(p.rpc, "CreateProvider");
            assert_eq!(p.provider_name.as_deref(), Some("github"));
        }
        other => panic!("unexpected {other:?}"),
    }
    match &entries[4] {
        (StreamRef::System, EntryBody::RuntimeProfilesCommitted(p)) => {
            assert_eq!(p.rpc, "ImportProviderProfiles");
            assert_eq!(p.caller.fingerprint, PINNED);
        }
        other => panic!("unexpected {other:?}"),
    }

    // I32: a full ledger loses the observation, counted and written by the next flush.
    let e = env();
    e.ledger.fail_next_append(1);
    let provider = CommittedOp::ProviderCommitted {
        kind: WriteKind::DeleteProvider,
        workspace: WS.into(),
        name: "github".into(),
        provider_type: String::new(),
        mutation_id: String::new(),
    };
    e.committed(provider, operator()).await;
    assert!(e.entries().is_empty());
    e.guard.flush();
    match e.entries().as_slice() {
        [(StreamRef::System, EntryBody::InterceptorObservationLost(l))] => {
            assert_eq!(l.count.get(), 1);
        }
        other => panic!("unexpected {other:?}"),
    }
    e.guard.flush();
    assert_eq!(e.entries().len(), 1);
}

#[tokio::test]
async fn committed_policy_after_replacement() {
    // Gen 1's policy update is observed late: gen 2's sandbox is live, then gen 1's has ended.
    let e = env();
    e.sandboxes.add("sb-1", "gen1", agent(1), true);
    e.sandboxes.add("sb-2", "gen2", agent(1), false);
    e.intent(
        WriteKind::UpdatePolicy,
        op_id(1),
        WS,
        "gen1",
        crate::support::HASH,
    );
    let update = fort_core::control_plane::ControlPlaneOp::UpdateConfig(
        fort_core::control_plane::ConfigWriteView {
            request_id: Some(op_id(1)),
            workspace: WS.into(),
            sandbox: "gen1".into(),
            annotations: BTreeMap::from([(
                "fort.io/intent-hash".to_owned(),
                crate::support::HASH.to_owned(),
            )]),
            shape: fort_core::control_plane::ConfigWriteShape::SandboxPolicy(
                crate::support::shape(),
            ),
        },
    );
    assert_eq!(e.check(update, operator()).await, GuardDecision::Allow);
    e.issue(op_id(1), OpKind::UpdatePolicy, "gen1", true).await;
    e.committed(policy_committed(op_id(1), agent(1)), operator())
        .await;
    // A commit the guard never allowed names no sandbox.
    e.committed(policy_committed(op_id(9), agent(1)), operator())
        .await;
    let ids: Vec<String> = e
        .entries()
        .into_iter()
        .filter_map(|(_, b)| match b {
            EntryBody::RuntimePolicyCommitted(p) => Some(p.sandbox_id),
            _ => None,
        })
        .collect();
    assert_eq!(ids, ["sb-1", ""]);
}
