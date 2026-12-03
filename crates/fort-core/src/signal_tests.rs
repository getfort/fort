use super::{SignalId, SignalOutcome};
use crate::limiter::{LimitOutcome, LimitReason, Limiter, NoopLimiter, Reservation};

/// The exhaustive match (no wildcard) fails to compile if a variant such as `Allow` is added.
// contract: ENF-004
#[test]
fn enf_004_signal_outcomes_only_keep_or_raise() {
    for outcome in [
        SignalOutcome::None,
        SignalOutcome::Ask { reason: "r".into() },
        SignalOutcome::Stop {
            reason: crate::approval::StopReason::sanitized("r"),
        },
        SignalOutcome::Error,
    ] {
        let raises_or_keeps = match outcome {
            SignalOutcome::None
            | SignalOutcome::Ask { .. }
            | SignalOutcome::Stop { .. }
            | SignalOutcome::Error => true,
        };
        assert!(raises_or_keeps);
    }
}

#[test]
fn signal_ids_validate() {
    assert!(SignalId::new("canary_hit").is_ok());
    assert!(SignalId::new("a".repeat(40)).is_ok());
    for bad in ["", "Canary", "canary-hit", &"a".repeat(41)] {
        assert!(SignalId::new(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn noop_limiter_is_always_within() {
    let ctx = crate::signal::DecisionContext {
        agent: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
        generation: crate::ids::Generation::FIRST,
        bundle_hash: crate::ids::BundleHash::NONE,
        server: crate::mcp::ServerRef {
            scheme: "http".into(),
            host: "host.openshell.internal".into(),
            port: 7450,
            path: "/tools/ops/mcp".into(),
        },
        calls: vec![],
        chain: vec![],
    };
    let LimitOutcome::Within(r) = NoopLimiter.check_and_reserve(&ctx) else {
        panic!("noop limiter refused");
    };
    NoopLimiter.release(r);
}

#[test]
fn limit_reasons_validate() {
    assert!(LimitReason::new("rate_1").is_ok());
    assert!(LimitReason::new("a".repeat(40)).is_ok());
    for bad in ["", "Rate", "rate-1", "rate 1", &"a".repeat(41)] {
        assert!(LimitReason::new(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn reservation_keeps_its_handle() {
    assert_eq!(Reservation::new(7).id(), 7);
}
