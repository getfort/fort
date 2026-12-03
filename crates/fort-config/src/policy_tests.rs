use crate::tests::{MINIMAL, env, invalid_keys, load_ok};
use crate::{ConfigDuration, ConfigError, load_str};

fn policy(timeout: &str) -> String {
    format!("{MINIMAL}[policy]\ndns_timeout = \"{timeout}\"\n")
}

#[test]
fn policy_dns_timeout_range() {
    // design/01 §5: 100 ms – 10 s, both ends included.
    for ok in ["100ms", "2s", "10s", "10000ms"] {
        let cfg = load_ok(&policy(ok));
        assert_eq!(cfg.policy.dns_timeout, ok.parse().unwrap(), "{ok}");
    }
    for bad in ["0s", "50ms", "99ms", "10001ms", "11s", "1m"] {
        assert_eq!(
            invalid_keys(&policy(bad), &crate::Env::new()),
            ["policy.dns_timeout"],
            "{bad}"
        );
    }
}

#[test]
fn policy_dns_timeout_loads_and_overrides() {
    // The default is design/01 §5's 2 s.
    assert_eq!(
        load_ok(MINIMAL).policy.dns_timeout,
        ConfigDuration::from_secs(2)
    );
    assert_eq!(
        load_ok(&policy("5s")).policy.dns_timeout,
        ConfigDuration::from_secs(5)
    );
    // The environment beats the file.
    let e = env(&[("FORT_POLICY_DNS_TIMEOUT", "300ms")]);
    let cfg = load_str(&policy("5s"), "t", &e).unwrap();
    assert_eq!(cfg.policy.dns_timeout, ConfigDuration::from_millis(300));
    // A value that is not a duration is a parse error naming the override; an out-of-range one
    // is invalid.
    let e = env(&[("FORT_POLICY_DNS_TIMEOUT", "soon")]);
    assert!(matches!(
        load_str(MINIMAL, "t", &e),
        Err(ConfigError::Parse { origin, .. }) if origin.contains("FORT_POLICY_DNS_TIMEOUT")
    ));
    let e = env(&[("FORT_POLICY_DNS_TIMEOUT", "11s")]);
    assert_eq!(invalid_keys(MINIMAL, &e), ["policy.dns_timeout"]);
    // No other `[policy]` key exists yet.
    assert!(
        load_str(
            &format!("{MINIMAL}[policy]\ndns_check = true\n"),
            "t",
            &crate::Env::new()
        )
        .is_err()
    );
}
