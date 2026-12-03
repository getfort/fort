use super::*;
use crate::error::{ConfigError, Violation};
use crate::load::{Env, load_str};
use crate::tests::{MINIMAL, load_ok};

/// The `probe.*` violations of `MINIMAL` + `[probe]` with `body`.
fn violations(body: &str) -> Vec<Violation> {
    let text = format!("{MINIMAL}[probe]\n{body}");
    match load_str(&text, "t.toml", &Env::new()) {
        Ok(_) => Vec::new(),
        Err(ConfigError::Invalid(v)) => v
            .into_iter()
            .filter(|x| x.key.starts_with("probe."))
            .collect(),
        Err(e) => panic!("{text}: {e}"),
    }
}

fn keys(body: &str) -> Vec<String> {
    violations(body).into_iter().map(|v| v.key).collect()
}

#[test]
fn defaults_are_the_design_16_values() {
    let cfg = load_ok(MINIMAL);
    assert_eq!(cfg.probe, ProbeConfig::default());
    assert_eq!(
        (
            cfg.probe.ready_timeout_secs,
            cfg.probe.run_timeout_secs,
            cfg.probe.max_targets
        ),
        (120, 240, 8)
    );
}

#[test]
fn each_bound_is_checked_and_named() {
    assert!(keys("").is_empty());
    assert_eq!(
        keys("ready_timeout_secs = 29"),
        ["probe.ready_timeout_secs"]
    );
    assert_eq!(
        keys("ready_timeout_secs = 601"),
        ["probe.ready_timeout_secs", "probe.run_timeout_secs"]
    );
    assert!(keys("ready_timeout_secs = 600\nrun_timeout_secs = 720").is_empty());
    assert_eq!(
        keys("run_timeout_secs = 239"),
        ["probe.run_timeout_secs"],
        "ready_timeout_secs + 120 is the floor"
    );
    assert_eq!(keys("run_timeout_secs = 901"), ["probe.run_timeout_secs"]);
    assert_eq!(keys("max_targets = 0"), ["probe.max_targets"]);
    assert_eq!(keys("max_targets = 17"), ["probe.max_targets"]);
    assert!(keys("max_targets = 16").is_empty());
}

#[test]
fn an_unknown_key_is_refused() {
    let text = format!("{MINIMAL}[probe]\nmax_target = 3\n");
    assert!(load_str(&text, "t.toml", &Env::new()).is_err());
}
