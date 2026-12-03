use fort_core::approval::StopScope;
use fort_core::limiter::LimitReason;
use fort_core::policy_ir::ReasonSlug;
use fort_core::reason::ReasonCode;
use fort_core::signal::SignalId;
use fort_core::{AgentId, ApprovalId};
use fort_warden_policy::EngineFailure;
use proptest::prelude::*;

use super::*;

/// `^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$`, at most 64 bytes (design/02 §8.1).
fn valid(c: &ReasonCode) -> bool {
    let s = c.as_str();
    let rest = ["arc_deny_", "arc_ask_", "arc_stop_", "arc_fail_"]
        .iter()
        .find_map(|p| s.strip_prefix(p));
    s.len() <= 64
        && rest.is_some_and(|r| {
            (1..=55).contains(&r.len())
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn ulid() -> impl Strategy<Value = String> {
    "[0-7][0-9A-HJKMNP-TV-Z]{25}"
}

proptest! {
    // contract: ENF-010 (every constructor, over any input it accepts, yields a code matching
    // the pattern; a reserved or overlong reason becomes arc_fail_internal, never an invalid code)
    #[test]
    fn enf_010_codes_property(
        reason in "[a-z0-9_]{1,64}|.{0,70}",
        short in "[a-z0-9_]{1,40}",
        id in ulid(),
        failure in prop::sample::select(vec![
            EngineFailure::Eval,
            EngineFailure::Request,
            EngineFailure::Internal,
            EngineFailure::Unsupported,
        ]),
        global in any::<bool>(),
    ) {
        if let Ok(slug) = ReasonSlug::new(reason.clone()) {
            prop_assert!(valid(&policy_deny(&slug)), "{reason:?}");
        }
        let approval: ApprovalId = id.parse().unwrap();
        prop_assert!(valid(&ask(approval)));
        prop_assert!(valid(&declined(approval)));
        prop_assert!(valid(&engine_failure(failure)));
        if let Ok(l) = LimitReason::new(short.clone()) {
            prop_assert!(valid(&limit(&l)));
        }
        if let Ok(s) = SignalId::new(short.clone()) {
            prop_assert!(valid(&stop_signal(&s)));
        }
        let agent: AgentId = id.parse().unwrap();
        let scope = if global { StopScope::All } else { StopScope::Agent(agent) };
        prop_assert!(valid(&stop(scope)));
    }
}

#[test]
fn codes_are_the_named_ones() {
    use fort_core::reason::codes;
    let agent: AgentId = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap();
    assert_eq!(stop(StopScope::Agent(agent)), codes::STOP_AGENT);
    assert_eq!(stop(StopScope::All), codes::STOP_ALL);
    assert_eq!(engine_failure(EngineFailure::Eval), codes::FAIL_POLICY_EVAL);
    assert_eq!(
        engine_failure(EngineFailure::Unsupported),
        codes::FAIL_POLICY_UNSUPPORTED
    );
    let slug = ReasonSlug::new("protected_namespace").unwrap();
    assert_eq!(policy_deny(&slug).as_str(), "arc_deny_protected_namespace");
    // A rule reason under a reserved prefix never names a gate code (R33).
    let reserved = ReasonSlug::new("declined_x").unwrap();
    assert_eq!(policy_deny(&reserved), codes::FAIL_INTERNAL);
}
