use serde_json::json;

use super::*;
use crate::config::test_issuer;

fn groups(v: &serde_json::Value) -> Groups {
    extract(v.as_object().unwrap(), &test_issuer("https://idp.example"))
}

fn names(g: &Groups) -> Vec<String> {
    g.of_request().into_iter().map(|k| k.name).collect()
}

#[test]
fn shapes_of_the_groups_claim() {
    assert_eq!(groups(&json!({})), Groups::Absent);
    assert_eq!(groups(&json!({})).to_store(), None);
    assert_eq!(names(&groups(&json!({"groups": "sre"}))), ["sre"]);
    assert_eq!(
        names(&groups(&json!({"groups": ["b", "a", "b"]}))),
        ["a", "b"]
    );
    assert_eq!(groups(&json!({"groups": []})).to_store(), Some(vec![]));
    let at_limit: Vec<String> = (0..200).map(|i| format!("g{i}")).collect();
    assert_eq!(names(&groups(&json!({ "groups": at_limit }))).len(), 200);
    for ignored in [
        json!({"groups": ["ok", 7]}),
        json!({"groups": [""]}),
        json!({"groups": ["x".repeat(257)]}),
        json!({"groups": ["sre"], "_claim_names": {"groups": "src1"}}),
    ] {
        let g = groups(&ignored);
        assert_eq!((g.of_request(), g.to_store()), (vec![], Some(vec![])));
    }
    let keyed = groups(&json!({"groups": "sre"})).of_request();
    assert_eq!(keyed[0].issuer.as_str(), "https://idp.example");
}

#[test]
fn required_groups() {
    let mut s = test_issuer("https://idp.example");
    let sre = groups(&json!({"groups": ["sre"]})).of_request();
    assert_eq!(check_required(&sre, &s), Ok(()));
    s.required_groups = vec!["ops".into(), "sre".into()];
    assert_eq!(check_required(&sre, &s), Ok(()));
    s.required_groups = vec!["fort-users".into()];
    assert_eq!(check_required(&sre, &s), Err(AuthnError::GroupRequired));
}
