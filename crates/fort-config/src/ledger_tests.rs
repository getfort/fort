use std::time::Duration;

use super::tests::{MINIMAL, load_ok};

// contract: LED-005 (the default does not wait), ENF-011 (the wait is the configured one)
#[test]
fn ledger_config_maps_gate_durable_wait() {
    // Off by default: the gate answers once the record is queued.
    assert_eq!(load_ok(MINIMAL).ledger.gate_durable_wait(), None);
    // The timeout alone changes nothing while the switch is off.
    let off = format!("{MINIMAL}[ledger]\ngate_durable_timeout_ms = 40\n");
    assert_eq!(load_ok(&off).ledger.gate_durable_wait(), None);
    // On: the configured timeout, the default's 15 ms or the operator's.
    let on = format!("{MINIMAL}[ledger]\ngate_wait_durable = true\n");
    let wait = load_ok(&on).ledger.gate_durable_wait();
    assert_eq!(wait, Some(Duration::from_millis(15)));
    let on = format!("{on}gate_durable_timeout_ms = 40\n");
    let wait = load_ok(&on).ledger.gate_durable_wait();
    assert_eq!(wait, Some(Duration::from_millis(40)));
}
