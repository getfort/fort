//! SPA-496: nextest profiles bound the runtime of every test.

use std::{fs, path::Path};

#[test]
fn nextest_profiles_bound_every_test() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.config/nextest.toml");
    let source = fs::read_to_string(path).expect("nextest config must exist");
    let config: toml::Table = source.parse().expect("nextest config must be valid TOML");
    let profiles = config
        .get("profile")
        .and_then(toml::Value::as_table)
        .expect("nextest profiles must exist");

    let kill_limit = |name: &str| {
        let timeout = profiles
            .get(name)
            .and_then(toml::Value::as_table)
            .and_then(|profile| profile.get("slow-timeout"))
            .and_then(toml::Value::as_table)
            .expect("each profile must have its own slow-timeout table");
        let period = timeout
            .get("period")
            .and_then(toml::Value::as_str)
            .and_then(|period| period.strip_suffix('s'))
            .and_then(|seconds| seconds.parse::<u64>().ok())
            .expect("period must be a duration in the form <n>s");
        let terminate_after = timeout
            .get("terminate-after")
            .and_then(toml::Value::as_integer)
            .and_then(|count| u64::try_from(count).ok())
            .expect("terminate-after must be a nonnegative integer");
        period
            .checked_mul(terminate_after)
            .expect("kill limit must fit in seconds")
    };

    let default_limit = kill_limit("default");
    let e2e_limit = kill_limit("e2e");
    assert!(default_limit <= 300, "default limit must be at most 300 s");
    assert!(e2e_limit > default_limit, "e2e must allow more time");
    assert!(e2e_limit <= 3600, "e2e limit must be at most 3600 s");
}
