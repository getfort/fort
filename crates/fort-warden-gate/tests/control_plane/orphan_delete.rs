//! A committed Delete whose sandbox the map does not know (an orphan, SPA-619): the post-commit
//! carries only the gateway's sandbox id, so the delete is attributed through the sandbox id its
//! write intent named. A delete nobody accounted for still alarms (ICP-008).

use fort_core::control_plane::{CommittedOp, GuardDecision};
use fort_core::ledger::StreamRef;
use fort_core::ledger_payload::{EntryBody, RuntimeSandboxDeleteCommitted};
use fort_store::types::OpKind;

use crate::support::{Env, WS, delete, env, op_id, operator};

const ORPHAN: &str = "orphansbxname";

fn deleted(id: &str) -> CommittedOp {
    CommittedOp::SandboxDeleted {
        sandbox_id: id.into(),
        outcome: "deleted".into(),
    }
}

fn alarms(e: &Env) -> usize {
    e.entries()
        .iter()
        .filter(|(_, b)| matches!(b, EntryBody::RuntimeUnattributedCommit(_)))
        .count()
}

fn delete_commits(e: &Env) -> Vec<(StreamRef, RuntimeSandboxDeleteCommitted)> {
    e.entries()
        .into_iter()
        .filter_map(|(s, b)| match b {
            EntryBody::RuntimeSandboxDeleteCommitted(d) => Some((s, d)),
            _ => None,
        })
        .collect()
}

/// fortd's orphan delete of `name` as op `n`, whose adapter knew the sandbox as `sandbox_id`:
/// the intent, the guard's allow, and the op in flight in the journal.
async fn orphan_delete(e: &Env, n: u8, name: &str, sandbox_id: &str) {
    e.delete_intent_for(op_id(n), WS, name, sandbox_id);
    let got = e.check(delete(op_id(n), name), operator()).await;
    assert_eq!(got, GuardDecision::Allow);
    e.issue(op_id(n), OpKind::DeleteSandbox, name, false).await;
}

#[tokio::test]
async fn icp_008_an_orphan_delete_is_attributed_through_its_intent() {
    // contract: ICP-008 (an accounted write does not alarm)
    let e = env();
    orphan_delete(&e, 7, ORPHAN, "sb-orphan").await;
    e.committed(deleted("sb-orphan"), operator()).await;
    assert_eq!(alarms(&e), 0, "Fort's own orphan delete is not an alarm");
    let commits = delete_commits(&e);
    assert_eq!(commits.len(), 1);
    let (stream, d) = &commits[0];
    assert_eq!(*stream, StreamRef::System);
    assert_eq!(
        (
            d.sandbox_id.as_str(),
            d.sandbox_name.as_deref(),
            d.workspace.as_str()
        ),
        ("sb-orphan", Some(ORPHAN), WS)
    );
    assert_eq!(d.op_id.as_deref(), Some(op_id(7).to_string().as_str()));
}

#[tokio::test]
async fn icp_008_an_unaccounted_delete_of_an_unmapped_sandbox_still_alarms() {
    // contract: ICP-008 (a write nobody accounted for is still reported)
    let e = env();
    e.committed(deleted("sb-ghost"), operator()).await;
    assert_eq!(alarms(&e), 1);
    // With an allowed delete of another sandbox pending, a commit of a third is still reported.
    let e = env();
    orphan_delete(&e, 8, ORPHAN, "sb-orphan").await;
    e.committed(deleted("sb-ghost"), operator()).await;
    assert_eq!(
        alarms(&e),
        1,
        "another sandbox's allowed delete vouches for nothing"
    );
}

#[tokio::test]
async fn icp_008_a_commit_of_another_sandbox_id_leaves_the_allowed_delete_for_its_own() {
    // contract: ICP-008 (the commit's own sandbox id selects the entry, never a guess)
    let e = env();
    orphan_delete(&e, 9, ORPHAN, "sb-a").await;
    e.committed(deleted("sb-b"), operator()).await;
    assert_eq!(alarms(&e), 1, "sb-b was not what fortd deleted");
    e.committed(deleted("sb-a"), operator()).await;
    assert_eq!(
        alarms(&e),
        1,
        "sb-a still finds its own entry: no second alarm"
    );
}

#[tokio::test]
async fn icp_008_a_delete_whose_intent_named_no_sandbox_id_is_reported_when_unmapped() {
    // contract: ICP-008 (an adapter that did not know the id attributes nothing by guesswork)
    let e = env();
    orphan_delete(&e, 10, ORPHAN, "").await;
    e.committed(deleted("sb-9"), operator()).await;
    assert_eq!(alarms(&e), 1);
}

#[tokio::test]
async fn icp_008_an_allowed_orphan_delete_is_used_once() {
    // contract: ICP-008 (single use: a second commit of the same id is not vouched for)
    let e = env();
    orphan_delete(&e, 11, ORPHAN, "sb-once").await;
    e.committed(deleted("sb-once"), operator()).await;
    e.committed(deleted("sb-once"), operator()).await;
    assert_eq!(alarms(&e), 1);
}

#[tokio::test]
async fn icp_008_a_later_delete_under_the_same_name_keeps_its_own_entry() {
    // contract: ICP-008 (an orphan's commit takes only its own memo entry)
    let e = env();
    // Orphan X is allowed; then another sandbox Y, which the map knows, is allowed under the same
    // name before X's commit arrives.
    orphan_delete(&e, 12, ORPHAN, "sb-x").await;
    e.sandboxes
        .add("sb-y", ORPHAN, crate::support::agent(1), false);
    orphan_delete(&e, 13, ORPHAN, "sb-y").await;
    e.committed(deleted("sb-x"), operator()).await;
    e.committed(deleted("sb-y"), operator()).await;
    assert_eq!(alarms(&e), 0, "each commit finds its own allowed delete");
    let ops: Vec<_> = delete_commits(&e)
        .into_iter()
        .map(|(_, d)| d.op_id)
        .collect();
    assert_eq!(
        ops,
        [Some(op_id(12).to_string()), Some(op_id(13).to_string())]
    );
}

#[tokio::test]
async fn icp_008_an_expired_allowed_delete_vouches_for_nothing() {
    // contract: ICP-008 (the memo keeps an allowed delete for the intent TTL plus a minute)
    let e = env();
    orphan_delete(&e, 14, ORPHAN, "sb-late").await;
    e.clock.advance(std::time::Duration::from_secs(91));
    e.committed(deleted("sb-late"), operator()).await;
    assert_eq!(alarms(&e), 1, "a commit past the window is reported");
    // Inside the window the same commit is attributed.
    let e = env();
    orphan_delete(&e, 15, ORPHAN, "sb-soon").await;
    e.clock.advance(std::time::Duration::from_secs(30));
    e.committed(deleted("sb-soon"), operator()).await;
    assert_eq!(alarms(&e), 0);
}
