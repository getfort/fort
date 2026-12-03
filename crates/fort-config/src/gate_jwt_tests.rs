//! `gate.jwt.jwks_check_timeout_ms` (design/02 §9, SPA-339): the one deadline of a gateway JWKS
//! fetch.

use super::Env;
use super::tests::{MINIMAL, invalid_keys, load_ok};

const KEY: &str = "gate.jwt.jwks_check_timeout_ms";

// contract: ENF-014 (the cross-check's deadline is configured, bounded and refused at load when
// out of range)
#[test]
fn jwks_check_timeout_ms_default_and_range() {
    assert_eq!(load_ok(MINIMAL).gate.jwt.jwks_check_timeout_ms, 10_000);
    for ms in [1_000, 30_000, 60_000] {
        let cfg = load_ok(&format!(
            "{MINIMAL}[gate.jwt]\njwks_check_timeout_ms = {ms}\n"
        ));
        assert_eq!(cfg.gate.jwt.jwks_check_timeout_ms, ms);
    }
    for ms in [0, 999, 60_001] {
        let keys = invalid_keys(
            &format!("{MINIMAL}[gate.jwt]\njwks_check_timeout_ms = {ms}\n"),
            &Env::new(),
        );
        assert!(keys.iter().any(|k| k == KEY), "{ms}: {keys:?}");
    }
}
