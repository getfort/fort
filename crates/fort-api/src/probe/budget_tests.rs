use super::*;

/// fortd's ledger write timeout (`bins/fortd`'s `DURABLE`), which the runner gets as
/// `durable_timeout`.
const FORTD_DURABLE: Duration = Duration::from_secs(10);

// contract: TRU-003
#[test]
fn the_attempts_end_before_the_whole_bounded_tail() {
    // 0.5 s decision + 20 s cleanup + 2 x 10 s ledger + 1 s slack = 41.5 s before the deadline:
    // a tail cut back to 5 s fails here.
    let t0 = Instant::now();
    let end = attempts_deadline(t0, Duration::from_mins(4), CLEANUP_TIMEOUT, FORTD_DURABLE);
    assert_eq!(end - t0, Duration::from_millis(240_000 - 41_500));
    // At the configuration floor (`ready_timeout + 120`, ready 30), the attempts outlast the
    // sandboxes' ready deadline by 78.5 s: P12b's fixed 60 s replay window, and 18.5 s for the
    // agent's start-up and P01 to P08.
    let end = attempts_deadline(t0, Duration::from_secs(150), CLEANUP_TIMEOUT, FORTD_DURABLE);
    assert_eq!(end - t0, Duration::from_millis(108_500));
    // A tail longer than the run saturates: no attempt time, never a deadline past the RPC's.
    assert_eq!(
        attempts_deadline(t0, Duration::from_secs(10), CLEANUP_TIMEOUT, FORTD_DURABLE),
        t0
    );
}

#[test]
fn the_deploy_wait_adds_the_tool_servers_to_the_sandboxes() {
    // SPA-691: the tool server's wait does not eat into the sandboxes' `ready_timeout_secs`.
    assert_eq!(ready_wait(120), TOOL_HEALTHY_WAIT + Duration::from_mins(2));
    assert_eq!(TOOL_HEALTHY_WAIT, Duration::from_mins(1));
}
