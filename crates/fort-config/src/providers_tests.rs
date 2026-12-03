//! `[providers]` defaults against OpenShell's refresh sweep (SPA-625).

use super::{ProvidersConfig, REFRESH_SWEEP_FLOOR_SECS};

/// The default refresh wait outlasts OpenShell's 60 s refresh sweep, so a registration
/// configured just after a sweep still sees the next one (lane F's runs: every gap over 30 s
/// was undone under the old 30 s default).
#[test]
fn refresh_ready_default_outlasts_the_gateway_sweep() {
    const { assert!(REFRESH_SWEEP_FLOOR_SECS > 60, "the floor is past the sweep") };
    let d = ProvidersConfig::default().refresh_ready_timeout_secs;
    assert!(d >= REFRESH_SWEEP_FLOOR_SECS, "default {d} s");
    assert_eq!(d, 90);
}
