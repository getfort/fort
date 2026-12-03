//! The JWKS check's metric source (design/02 §2.4; SPA-467). The check, its start and its
//! cadence are tested with the start-up harness in `startup/tests/jwks.rs`.

use fort_api::MetricsSource;

use super::*;

// contract: ENF-014 (the four lines are there from the start; 0 never reads as "verified")
#[test]
fn jwks_metric_renders_zeros_before_the_monitor_exists() {
    let text = JwksMetric::default().render();
    for line in [
        "fort_gate_jwks_mismatch_total 0",
        "fort_gate_jwks_check_failed_total 0",
        "fort_gate_jwks_last_compared_timestamp_seconds 0",
        "fort_degraded{reason=\"gate_jwks_mismatch\"} 0",
    ] {
        assert!(
            text.lines().any(|l| l == line),
            "{line} missing from {text}"
        );
    }
}
