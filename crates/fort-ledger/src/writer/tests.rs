use fort_core::TimestampMs;
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, StreamRef};

use super::*;

#[test]
fn stopped_writer_refuses_every_record() {
    // LED-005: a sink that cannot record makes every caller deny.
    let w = LedgerWriter::stopped();
    assert!(matches!(w.try_reserve(), Err(LedgerUnavailable::Stopped)));
    let rec = LedgerRecord::new(
        StreamRef::System,
        TimestampMs::EPOCH,
        Actor::System {},
        None,
        EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {}),
        None,
    )
    .unwrap();
    assert!(matches!(w.try_record(rec), Err(LedgerUnavailable::Stopped)));
    assert_eq!(
        LedgerUnavailable::Stopped.reason_code().as_str(),
        "arc_fail_ledger_unavailable"
    );
    let sink: &dyn DecisionSink = &w;
    assert!(sink.try_reserve().is_err());
    assert!(format!("{w:?}").starts_with("LedgerWriter"));
}
