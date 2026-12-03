use super::*;

#[tokio::test]
async fn rtm_011_stop_transfer_is_bound_to_the_real_lease_and_cancellation_order() {
    // contract: RTM-011
    let queue = KeyedQueue::default();
    let key = QueueKey::Agent(fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    let old = queue.lease_now(key).await.unwrap();
    let pass = queue.stop_pass(&old).unwrap();
    let serial = pass.next_offer().unwrap();
    let pending = AtomicU8::new(0);
    queue.cancel(key);
    assert!(
        !queue.transfer_stop(&pass, serial, &pending),
        "cancel before transfer wins"
    );
    queue.finish(old, None);
    let current = queue.lease_now(key).await.unwrap();
    let current_pass = queue.stop_pass(&current).unwrap();
    assert!(
        !queue.transfer_stop(&pass, serial, &AtomicU8::new(0)),
        "old lease cannot borrow a new token"
    );
    let offered = AtomicU8::new(0);
    let serial = current_pass.next_offer().unwrap();
    assert!(queue.transfer_stop(&current_pass, serial, &offered));
    queue.cancel(key);
    assert_eq!(
        offered.load(Ordering::Acquire),
        2,
        "issued call has transferred to service lifetime"
    );
    assert!(current_pass.cancelled());
    assert!(
        offered
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err(),
        "dropping the old worker guard cannot revoke transferred authority"
    );
    assert!(
        !queue.transfer_stop(&current_pass, serial, &offered),
        "authority transfers only once"
    );
    queue.finish(current, None);
}
