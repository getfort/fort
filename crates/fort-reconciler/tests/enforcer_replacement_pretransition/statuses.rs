use super::*;
use fort_store::types::AgentRecord;

#[tokio::test]
async fn rtm_011_all_pretransition_statuses_keep_stop_before_delete() {
    // contract: RTM-003
    // contract: RTM-006
    // contract: RTM-011
    cases(
        &[
            Entry::PresentStatus(S::Updating),
            Entry::PresentStatus(S::Restarting),
            Entry::RemovedStatus(S::Creating),
            Entry::RemovedStatus(S::Restarting),
        ],
        false,
    )
    .await
    .unwrap();
}
pub(super) async fn trigger(x: &ExecWorld, mapped: &SandboxRecord, entry: Entry) -> Result {
    let (Entry::PresentStatus(status) | Entry::RemovedStatus(status)) = entry else {
        return Err("invalid status case".into());
    };
    // Seed only the persisted lifecycle snapshot; actual workers must issue every Stop/context.
    x.force(mapped.agent_id, status, "", None).await;
    if matches!(entry, Entry::RemovedStatus(_)) {
        x.apply(2, mapped.hashes, AgentChange::Removed, vec![])
            .await;
    } else {
        cross::request(x, mapped, RestartMode::Recreate).await?;
    }
    Ok(())
}
pub(super) fn kind(entry: Entry) -> &'static str {
    match entry {
        Entry::Leftover | Entry::InPlaceToRecreate => "runtime_write_requested",
        Entry::RemovedStatus(_) => "agent_removal_requested",
        _ => "redeploy_requested",
    }
}
pub(super) async fn witness(r: &Rig) -> Result {
    if matches!(r.entry, Entry::PresentStatus(_) | Entry::RemovedStatus(_)) {
        cross::witness(r).await?;
    }
    Ok(())
}
pub(super) fn initial(r: &Rig, entry: Entry, row: &AgentRecord) -> Result {
    let recreate = row
        .restart_request
        .as_ref()
        .is_some_and(|q| q.mode == RestartMode::Recreate);
    let (status, desired, purpose) = match entry {
        Entry::Recreate => (S::Running, Desired::Present, recreate),
        Entry::Static | Entry::StaticToInPlace => (
            S::Running,
            Desired::Present,
            row.hashes.static_hash != r.mapped.hashes.static_hash,
        ),
        Entry::InPlaceToRecreate => (
            S::Running,
            Desired::Present,
            row.restart_request
                .as_ref()
                .is_some_and(|q| q.mode == RestartMode::InPlace),
        ),
        Entry::Leftover => (S::Pending, Desired::Present, true),
        Entry::PresentStatus(s) => (s, Desired::Present, recreate),
        Entry::RemovedStatus(s) => (s, Desired::Absent, true),
    };
    check(
        row.status == status && row.desired == desired && purpose,
        "real pre-Deleting status and current purpose",
    )
}
