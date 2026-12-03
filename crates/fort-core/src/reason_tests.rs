use proptest::prelude::*;
use ulid::Ulid;

use super::{ReasonClass, ReasonCode, codes};
use crate::ids::ApprovalId;
use crate::policy_ir::ReasonSlug;

/// An implementation of `^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$` independent of the one
/// under test.
fn matches_enf_010(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("arc_") else {
        return false;
    };
    let Some((class, suffix)) = rest.split_once('_') else {
        return false;
    };
    ["deny", "ask", "stop", "fail"].contains(&class)
        && (1..=55).contains(&suffix.chars().count())
        && suffix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

proptest! {
    // contract: ENF-010
    #[test]
    fn enf_010_reason_code_pattern(s in "\\PC{0,70}") {
        let accepted = ReasonCode::new(s.clone());
        prop_assert_eq!(accepted.is_ok(), matches_enf_010(&s));
        if let Ok(code) = accepted {
            prop_assert!(code.as_str().len() <= 64);
        }
    }

    // contract: ENF-010
    #[test]
    fn enf_010_reason_code_pattern_near_misses(
        s in "arc_(deny|ask|stop|fail|allow|Deny)_[a-z0-9_A-Z\\-]{0,58}"
    ) {
        prop_assert_eq!(ReasonCode::new(s.clone()).is_ok(), matches_enf_010(&s));
    }

    // contract: ENF-010
    #[test]
    fn enf_010_composed_codes_always_match(suffix in "\\PC{0,70}") {
        for class in [ReasonClass::Deny, ReasonClass::Ask, ReasonClass::Stop, ReasonClass::Fail] {
            let code = ReasonCode::compose(class, &suffix);
            prop_assert!(matches_enf_010(code.as_str()));
        }
        if let Ok(reason) = crate::limiter::LimitReason::new(suffix.clone()) {
            prop_assert!(matches_enf_010(ReasonCode::limit(&reason).as_str()));
        }
        if let Ok(id) = crate::signal::SignalId::new(suffix.clone()) {
            prop_assert!(matches_enf_010(ReasonCode::stop_signal(&id).as_str()));
        }
    }

    // contract: ENF-010
    #[test]
    fn enf_010_approval_codes_round_trip(ms in 0u64..(1 << 48), rand: u128) {
        let id = ApprovalId::from_ulid(Ulid::from_parts(ms, rand));
        let ask = ReasonCode::ask(id);
        prop_assert!(matches_enf_010(ask.as_str()));
        prop_assert_eq!(ask.approval_id(), Some(id));
        let declined = ReasonCode::declined(id);
        prop_assert!(matches_enf_010(declined.as_str()));
        prop_assert_eq!(declined.approval_id(), Some(id));
    }
}

// contract: ENF-010
#[test]
fn enf_010_every_fixed_code_is_accepted() {
    for code in codes::ALL {
        assert!(matches_enf_010(code.as_str()), "{code}");
        assert_eq!(&ReasonCode::new(code.as_str()).unwrap(), code);
    }
    let mut unique: Vec<&str> = codes::ALL.iter().map(ReasonCode::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), codes::ALL.len());
}

#[test]
fn invalid_composition_falls_back_to_fail_internal() {
    assert_eq!(
        ReasonCode::compose(ReasonClass::Deny, ""),
        codes::FAIL_INTERNAL
    );
    assert_eq!(
        ReasonCode::compose(ReasonClass::Deny, "Bad"),
        codes::FAIL_INTERNAL
    );
    assert_eq!(
        ReasonCode::compose(ReasonClass::Ask, &"x".repeat(56)),
        codes::FAIL_INTERNAL
    );
}

#[test]
fn ask_code_uses_lowercase_ulid() {
    let id: ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    let code = ReasonCode::ask(id);
    assert_eq!(code.as_str(), "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3");
    assert_eq!(code.class(), ReasonClass::Ask);
    let parsed = ReasonCode::new("arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3").unwrap();
    assert_eq!(parsed.approval_id(), Some(id));
}

#[test]
fn deny_rule_reason_and_classes() {
    let slug = ReasonSlug::new("protected_namespace").unwrap();
    let code = ReasonCode::deny(&slug);
    assert_eq!(code.as_str(), "arc_deny_protected_namespace");
    assert_eq!(code.class(), ReasonClass::Deny);
    assert_eq!(code.approval_id(), None);
    assert_eq!(codes::STOP_TREE.class(), ReasonClass::Stop);
    assert_eq!(codes::FAIL_STORE.class(), ReasonClass::Fail);
    assert_eq!(
        ReasonCode::limit(&"tokens".parse().unwrap()).as_str(),
        "arc_deny_limit_tokens"
    );
    assert_eq!(
        ReasonCode::stop_signal(&"drift".parse().unwrap()).as_str(),
        "arc_stop_signal_drift"
    );
}

#[test]
fn serde_validates() {
    let c: ReasonCode = serde_json::from_str("\"arc_stop_all\"").unwrap();
    assert_eq!(c, codes::STOP_ALL);
    assert_eq!(serde_json::to_string(&c).unwrap(), "\"arc_stop_all\"");
    assert!(serde_json::from_str::<ReasonCode>("\"arc_allow_x\"").is_err());
}

// A rule reason may not borrow a gate prefix (E0505); if one gets this far anyway, the code is
// `arc_fail_internal`, so `arc_deny_declined_<id>` always names a human denial.
// contract: ENF-018
#[test]
fn deny_refuses_reserved_prefixes() {
    let id: ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    let declined = format!("declined_{}", id.to_lowercase());
    for slug in [declined.as_str(), "mcp_json", "a2a_cycle", "limit_tokens"] {
        let code = ReasonCode::deny(&ReasonSlug::new(slug).unwrap());
        assert_eq!(code, codes::FAIL_INTERNAL, "{slug}");
        assert_eq!(code.approval_id(), None, "{slug}");
    }
    // The engine's fixed reasons are reserved suffixes, not prefixes, and still compose.
    for suffix in crate::policy_ir::RESERVED_REASON_SUFFIXES {
        let code = ReasonCode::deny(&ReasonSlug::new(*suffix).unwrap());
        assert_eq!(code.as_str(), format!("arc_deny_{suffix}"));
    }
    // A prefix inside a word is not a prefix.
    let code = ReasonCode::deny(&ReasonSlug::new("not_declined_here").unwrap());
    assert_eq!(code.as_str(), "arc_deny_not_declined_here");
}

#[test]
fn suffix_length_edge_and_display() {
    let longest = format!("arc_deny_{}", "a".repeat(super::MAX_SUFFIX_LEN));
    let code = ReasonCode::new(longest.clone()).unwrap();
    assert_eq!(code.to_string(), longest);
    assert!(ReasonCode::new(format!("{longest}a")).is_err());
}

// contract: ENF-018
// `compose` is public, so it carries the same guard: only the named constructors (`ask`,
// `declined`, `limit`, `stop_signal`) and the constants build the reserved forms. `new` stays open because it reads codes back (store, ledger, wire), real ones included.
#[test]
fn compose_refuses_reserved_forms() {
    for suffix in [
        "declined_01jbb3x7k2m9q4r8s6t0v1w2y3",
        "mcp_json",
        "a2a_cycle",
        "limit_x",
    ] {
        assert_eq!(
            ReasonCode::compose(ReasonClass::Deny, suffix),
            codes::FAIL_INTERNAL,
            "{suffix}"
        );
    }
    assert_eq!(
        ReasonCode::compose(ReasonClass::Deny, "no_matching_rule"),
        codes::DENY_NO_MATCHING_RULE
    );
    // Every class: only the named constructors and constants build the reserved forms.
    for (class, suffix) in [
        (ReasonClass::Ask, "01jbb3x7k2m9q4r8s6t0v1w2y3"),
        (ReasonClass::Ask, "anything"),
        (ReasonClass::Stop, "signal_canary"),
        (ReasonClass::Fail, "a2a_depth"),
        (ReasonClass::Fail, "policy_eval"),
    ] {
        assert_eq!(
            ReasonCode::compose(class, suffix),
            codes::FAIL_INTERNAL,
            "{suffix}"
        );
    }
    assert_eq!(
        ReasonCode::compose(ReasonClass::Fail, "timeout"),
        codes::FAIL_TIMEOUT
    );
    assert_eq!(
        ReasonCode::compose(ReasonClass::Stop, "agent"),
        codes::STOP_AGENT
    );
    assert_eq!(
        ReasonCode::ask(id_for_compose()).approval_id(),
        Some(id_for_compose())
    );
    assert_eq!(
        ReasonCode::stop_signal(&"canary".parse().unwrap()).as_str(),
        "arc_stop_signal_canary"
    );
    let id: ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    assert_eq!(ReasonCode::declined(id).approval_id(), Some(id));
    let stored = ReasonCode::new(ReasonCode::declined(id).as_str()).unwrap();
    assert_eq!(stored, ReasonCode::declined(id));
}

fn id_for_compose() -> ApprovalId {
    "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap()
}
