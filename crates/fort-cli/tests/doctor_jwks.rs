//! D20's JWKS part (SPA-476, OPS-011): the gate's cross-check of the gateway's JWKS, from
//! fortd's metrics. A mismatch fails; so does a check that has stopped.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use doctor_host::{
    FAILED, FakeDoctorApi, Installed, LAST, MISMATCH, Metrics, STARTED, check, healthy_metrics, ok,
    render_metrics, with, without,
};
use fort_cli::ops::doctor::fortd::METRICS_ARGS;
use fort_cli::ops::doctor::{DoctorApi, Level};
use fort_cli::ops::sys::{Sys as _, bin};

/// An install whose metrics endpoint answers as a healthy fortd.
fn installed() -> Installed {
    Installed::new()
}

fn run(host: &Installed, api: &FakeDoctorApi) -> fort_cli::ops::doctor::Report {
    host.doctor(Ok(api as &dyn DoctorApi), Err("no store".into()), false)
}

/// D20 over `m` as fortd's metrics page.
fn d20(host: &Installed, m: &Metrics) -> fort_cli::ops::doctor::Check {
    host.answer(bin::CURL, &METRICS_ARGS, ok(&render_metrics(m)));
    check(&run(host, &FakeDoctorApi::default()), "D20")
}

fn now_secs(host: &Installed) -> i64 {
    host.now().as_millis() / 1000
}

/// `m` with `name` set to a time `age` seconds before the host's clock.
fn aged(host: &Installed, m: &Metrics, name: &str, age: i64) -> Metrics {
    with(m, name, &(now_secs(host) - age).to_string())
}

/// Sets `[gate.jwt] jwks_check_interval` in the `fortd.toml` `fort up` rendered (it holds the
/// whole config, so the key is there already).
fn set_interval(host: &Installed, interval: &str) {
    let path = host.root.0.path("/etc/fort/fortd.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let old = "jwks_check_interval = \"10m\"";
    assert!(
        text.contains(old),
        "the rendered config has the default interval"
    );
    let new = format!("jwks_check_interval = \"{interval}\"");
    std::fs::write(&path, text.replace(old, &new)).unwrap();
}

// contract: OPS-011
#[test]
fn d20_fails_on_jwks_mismatch() {
    let host = installed();
    let m = with(&healthy_metrics(host.now()), MISMATCH, "1");
    let got = d20(&host, &m);
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(got.detail.contains("JWKS mismatch"), "{got:?}");
    assert!(got.fix.contains("fort up"), "{got:?}");
}

// contract: OPS-011
#[test]
fn d20_warns_when_never_compared_right_after_start() {
    let host = installed();
    let healthy = healthy_metrics(host.now());
    let never = with(&healthy, LAST, "0");
    let got = d20(&host, &aged(&host, &never, STARTED, 60));
    assert_eq!(got.result, Level::Warn, "{got:?}");
    assert!(got.detail.contains("not yet compared"), "{got:?}");
    // No start time to judge by: still a warn, and it says so.
    let got = d20(&host, &without(&never, STARTED));
    assert_eq!(got.result, Level::Warn, "{got:?}");
    assert!(got.detail.contains("cannot tell"), "{got:?}");
}

// contract: OPS-011
#[test]
fn d20_fails_when_never_compared_and_started_long_ago() {
    let host = installed();
    let never = with(&healthy_metrics(host.now()), LAST, "0");
    // The default interval is 10 minutes: three of them is 1,800 seconds.
    let got = d20(&host, &aged(&host, &never, STARTED, 1800));
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(got.detail.contains("never compared"), "{got:?}");
    let got = d20(&host, &aged(&host, &never, STARTED, 1799));
    assert_eq!(got.result, Level::Warn, "{got:?}");
}

// contract: OPS-011
#[test]
fn d20_fails_when_comparison_is_stale_at_three_intervals() {
    let host = installed();
    set_interval(&host, "2m");
    let healthy = healthy_metrics(host.now());
    let got = d20(&host, &aged(&host, &healthy, LAST, 360));
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(got.detail.contains("6 min ago"), "{got:?}");
    assert!(got.detail.contains("every 2 min"), "{got:?}");
}

// contract: OPS-011
#[test]
fn d20_passes_just_under_three_intervals() {
    let host = installed();
    set_interval(&host, "2m");
    let healthy = healthy_metrics(host.now());
    let got = d20(&host, &aged(&host, &healthy, LAST, 359));
    assert_eq!(got.result, Level::Ok, "{got:?}");
}

// contract: OPS-011
#[test]
fn d20_unreadable_config_uses_the_default_interval() {
    let host = installed();
    std::fs::write(host.root.0.path("/etc/fort/fortd.toml"), "not = [valid").unwrap();
    let healthy = healthy_metrics(host.now());
    let got = d20(&host, &aged(&host, &healthy, LAST, 31 * 60));
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(got.detail.contains("default 10 min"), "{got:?}");
    let got = d20(&host, &aged(&host, &healthy, LAST, 29 * 60));
    assert_eq!(got.result, Level::Ok, "{got:?}");
    assert!(got.detail.contains("default 10 min"), "{got:?}");
}

// contract: OPS-011
#[test]
fn d20_fails_on_malformed_jwks_metric_values() {
    let host = installed();
    let healthy = healthy_metrics(host.now());
    for name in [MISMATCH, LAST, FAILED, STARTED] {
        for bad in ["fast", "NaN", "+Inf", "-Inf"] {
            let got = d20(&host, &with(&healthy, name, bad));
            assert_eq!(got.result, Level::Fail, "{name} = {bad}: {got:?}");
            assert!(got.detail.contains("unreadable"), "{name} = {bad}: {got:?}");
        }
    }
    for name in [LAST, FAILED, STARTED] {
        let got = d20(&host, &with(&healthy, name, "-1"));
        assert_eq!(got.result, Level::Fail, "{name} = -1: {got:?}");
        assert!(got.detail.contains("unreadable"), "{name} = -1: {got:?}");
    }
}

// contract: OPS-011
#[test]
fn d20_warns_when_jwks_lines_missing() {
    let host = installed();
    // An older fortd: extension auth is reported, the JWKS cross-check is not.
    let healthy = healthy_metrics(host.now());
    let old = without(&without(&without(&healthy, MISMATCH), LAST), FAILED);
    let got = d20(&host, &old);
    assert_eq!(got.result, Level::Warn, "{got:?}");
    assert!(got.detail.contains("does not report"), "{got:?}");
    // From a healthy page, each line removed on its own is an unknown state, never ok.
    for name in [MISMATCH, LAST, FAILED] {
        let got = d20(&host, &without(&healthy, name));
        assert_eq!(got.result, Level::Warn, "without {name}: {got:?}");
        assert!(
            got.detail.contains("does not report"),
            "without {name}: {got:?}"
        );
    }
}

// contract: OPS-011
#[test]
fn d20_healthy_reports_last_compared_and_failed_checks() {
    let host = installed();
    let healthy = healthy_metrics(host.now());
    let got = d20(&host, &aged(&host, &healthy, LAST, 240));
    assert_eq!(got.result, Level::Ok, "{got:?}");
    assert!(got.detail.contains("last compared 4 min ago"), "{got:?}");
    let m = with(&aged(&host, &healthy, LAST, 240), FAILED, "2");
    let got = d20(&host, &m);
    assert_eq!(got.result, Level::Ok, "{got:?}");
    assert!(
        got.detail
            .contains("2 check(s) could not reach the gateway"),
        "{got:?}"
    );
}

// contract: OPS-011
#[test]
fn d20_mismatch_outranks_a_stale_failure() {
    let host = installed();
    let healthy = healthy_metrics(host.now());
    let m = with(&aged(&host, &healthy, LAST, 3 * 3600), MISMATCH, "1");
    let got = d20(&host, &m);
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(got.detail.contains("JWKS mismatch"), "{got:?}");
    assert!(!got.detail.contains("min ago"), "{got:?}");
}
