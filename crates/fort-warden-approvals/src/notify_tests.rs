use fort_core::notify::ApprovalEvent;

use crate::book::ApprovalBook;
use crate::book::test_store::Rig;

#[tokio::test]
async fn a_lagging_subscriber_gets_resync_then_live_events() {
    let rig = Rig::new(fort_config::approvals::ApprovalsConfig::default());
    let mut rx = rig.book.subscribe();
    // More than the channel holds: the oldest are lost.
    for _ in 0..1100 {
        rig.book.publisher.publish(ApprovalEvent::Resync, false);
    }
    assert_eq!(
        ApprovalBook::next_event(&mut rx).await,
        Some(ApprovalEvent::Resync)
    );
    let live = ApprovalEvent::Expired(fort_core::ApprovalId::from_ulid(ulid::Ulid::nil()));
    let mut fresh = rig.book.subscribe();
    rig.book.publisher.publish(live.clone(), false);
    assert_eq!(ApprovalBook::next_event(&mut fresh).await, Some(live));
    // The notifier was skipped (`notify = false`).
    assert!(rig.notes.0.lock().unwrap().is_empty());
    drop(rig);
    assert_eq!(ApprovalBook::next_event(&mut fresh).await, None);
}
