use super::*;
use crate::{CliConfig, DaemonConfig};

#[test]
fn every_key_has_one_distinct_variable() {
    for schema in [
        schemars::schema_for!(DaemonConfig),
        schemars::schema_for!(CliConfig),
    ] {
        let list = leaf_list(&schema);
        let map = leaves(&schema);
        assert_eq!(list.len(), map.len(), "two keys share a FORT_* variable");
        for (var, (path, _)) in &map {
            assert_eq!(var, &var_name(path));
        }
    }
}

#[test]
fn kinds_follow_the_schema() {
    let map = leaves(&schemars::schema_for!(DaemonConfig));
    let kind = |v: &str| map.get(v).map(|(_, k)| *k);
    assert_eq!(kind("FORT_RECONCILER_WORKERS"), Some(Kind::Int));
    assert_eq!(kind("FORT_GATE_DEADLINE"), Some(Kind::Str));
    assert_eq!(kind("FORT_GATE_JWT_REQUIRED"), Some(Kind::Bool));
    assert_eq!(kind("FORT_RECONCILER_BACKOFF_JITTER"), Some(Kind::Float));
    assert_eq!(kind("FORT_OPENSHELL_REQUIRE_EXTENSIONS"), Some(Kind::List));
    assert_eq!(kind("FORT_SLACK_APP_ID"), Some(Kind::Str));
    assert_eq!(kind("FORT_LOG_LEVEL"), Some(Kind::Str));
    // Maps and arrays of tables are file-only.
    assert_eq!(kind("FORT_SLACK_CHANNELS"), None);
    assert_eq!(kind("FORT_AUTH_OIDC_ISSUERS"), None);
    assert_eq!(kind("FORT_LEDGER_TRANSPARENCY"), None);
    assert!(map.len() > 250, "{}", map.len());
}

#[test]
fn set_refuses_to_descend_into_a_value() {
    let mut t: toml::Table = toml::from_str("a = 1").unwrap_or_default();
    let path = ["a".to_owned(), "b".to_owned()];
    assert!(set(&mut t, &path, Value::Integer(2)).is_err());
    assert!(set(&mut t, &[], Value::Integer(2)).is_err());
    assert!(set(&mut t, &["c".to_owned(), "d".to_owned()], Value::Integer(3)).is_ok());
}
