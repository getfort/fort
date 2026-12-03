//! `[step_up.apply]` (SPA-545, AUTH-019): the proof and pre-approval lifetimes.

use std::time::Duration;

use crate::load::{Env, load_str};
use crate::tests::{MINIMAL, invalid_keys, load_ok};

fn with(extra: &str) -> String {
    format!("{MINIMAL}{extra}")
}

#[test]
fn defaults_are_five_minutes_and_a_day() {
    let c = load_ok(MINIMAL);
    assert_eq!(c.step_up.apply.proof_ttl.get(), Duration::from_mins(5));
    assert_eq!(
        c.step_up.apply.preapproval_ttl.get(),
        Duration::from_hours(24)
    );
}

#[test]
fn proof_ttl_accepts_30s_to_15m_only() {
    for ok in ["30s", "5m", "15m"] {
        load_ok(&with(&format!("[step_up.apply]\nproof_ttl = \"{ok}\"\n")));
    }
    for bad in ["29s", "16m", "1h"] {
        let text = with(&format!("[step_up.apply]\nproof_ttl = \"{bad}\"\n"));
        assert_eq!(
            invalid_keys(&text, &Env::new()),
            ["step_up.apply.proof_ttl"],
            "{bad}"
        );
    }
}

#[test]
fn preapproval_ttl_accepts_1h_to_7d_only() {
    for ok in ["1h", "24h", "7d"] {
        load_ok(&with(&format!(
            "[step_up.apply]\npreapproval_ttl = \"{ok}\"\n"
        )));
    }
    for bad in ["59m", "169h", "8d"] {
        let text = with(&format!("[step_up.apply]\npreapproval_ttl = \"{bad}\"\n"));
        assert_eq!(
            invalid_keys(&text, &Env::new()),
            ["step_up.apply.preapproval_ttl"],
            "{bad}"
        );
    }
}

#[test]
fn an_unknown_key_in_the_section_is_refused() {
    let text = with("[step_up.apply]\nproof_ttl_secs = 60\n");
    assert!(load_str(&text, "test.toml", &Env::new()).is_err());
}
