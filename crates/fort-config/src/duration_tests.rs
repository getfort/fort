use super::*;

#[test]
fn parses_every_unit() {
    for (s, ms) in [
        ("0s", 0),
        ("400ms", 400),
        ("30s", 30_000),
        ("15m", 900_000),
        ("24h", 86_400_000),
        ("7d", 604_800_000),
    ] {
        assert_eq!(
            s.parse::<ConfigDuration>(),
            Ok(ConfigDuration::from_millis(ms)),
            "{s}"
        );
    }
}

#[test]
fn rejects_malformed() {
    for s in [
        "",
        "s",
        "10",
        "1.5s",
        "-1s",
        "01s",
        "10 s",
        "10sec",
        "1w",
        "99999999999999999999d",
    ] {
        assert!(s.parse::<ConfigDuration>().is_err(), "{s}");
    }
}

#[test]
fn prints_the_largest_exact_unit() {
    for (d, s) in [
        (ConfigDuration::from_millis(400), "400ms"),
        (ConfigDuration::from_millis(1500), "1500ms"),
        (ConfigDuration::from_secs(90), "90s"),
        (ConfigDuration::from_mins(15), "15m"),
        (ConfigDuration::from_days(7), "168h"),
    ] {
        assert_eq!(d.to_string(), s);
        assert_eq!(s.parse::<ConfigDuration>(), Ok(d));
    }
    assert_eq!(
        Duration::from(ConfigDuration::from_secs(2)),
        Duration::from_secs(2)
    );
    assert_eq!(ConfigDuration::from_secs(2).get(), Duration::from_secs(2));
}

#[test]
fn serde_round_trip() {
    #[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema, PartialEq, Debug)]
    struct T {
        d: ConfigDuration,
    }
    let t: T = toml::from_str("d = \"5m\"").unwrap_or(T {
        d: ConfigDuration::from_secs(0),
    });
    assert_eq!(t.d, ConfigDuration::from_mins(5));
    assert_eq!(toml::to_string(&t).unwrap_or_default(), "d = \"5m\"\n");
    assert!(toml::from_str::<T>("d = 5").is_err());
    let schema = schemars::schema_for!(T);
    assert!(schema.as_value().to_string().contains("ms|s|m|h|d"));
}
