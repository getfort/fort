//! PRV-007's normaliser and expected profiles over served catalogues in grpcurl's proto JSON
//! form (defaults omitted, enums by name, server-set fields present).

use serde_json::{Value, json};

use crate::profiles::{Registered, differences, expected, normalise, sentinel};

fn registered(name: &str, kind: &str, provider_id: &str) -> Registered {
    let own = str::to_owned;
    Registered {
        name: own(name),
        kind: own(kind),
        provider_id: own(provider_id),
    }
}

fn claude() -> Registered {
    registered(
        "claude",
        "anthropic",
        "0b6f6b8e-6f0e-4c3c-9d7a-1f2e3d4c5b6a",
    )
}

/// What Fort renders with only `claude` registered.
fn rendered() -> Vec<Value> {
    vec![expected(&claude()).unwrap(), sentinel()]
}

/// `claude`'s profile as the gateway serves it: proto JSON, defaults omitted, server fields set.
fn served_claude() -> Value {
    json!({
        "id": "arc-e2e-claude", "displayName": "Anthropic (claude)",
        "description": "Anthropic inference API (Fort-managed)",
        "category": "PROVIDER_PROFILE_CATEGORY_INFERENCE", "inferenceCapable": true,
        "credentials": [{"name": "api_key", "description": "Anthropic API key",
                         "envVars": ["ANTHROPIC_API_KEY"], "required": true, "authStyle": "header",
                         "headerName": "x-api-key", "stablePlaceholder": true}],
        "endpoints": [{"host": "api.anthropic.com", "port": 443, "protocol": "rest",
                       "enforcement": "NETWORK_ENFORCEMENT_MODE_ENFORCE",
                       "access": "NETWORK_ACCESS_PRESET_READ_WRITE"}],
        "annotations": {"fort.io/provider-id": "0b6f6b8e-6f0e-4c3c-9d7a-1f2e3d4c5b6a",
                        "fort.io/template": "anthropic@1"},
        "source": "interceptor/fort", "scope": "platform", "resourceVersion": "0"
    })
}

fn served_sentinel() -> Value {
    json!({
        "id": "arc-fort-probe-sentinel", "displayName": "Fort placeholder",
        "description": "Keeps the Fort provider catalog non-empty; no credentials (Fort-managed)",
        "category": "PROVIDER_PROFILE_CATEGORY_OTHER",
        "endpoints": [{"host": "sentinel.invalid", "port": 443, "path": "/**", "protocol": "rest",
                       "access": "NETWORK_ACCESS_PRESET_READ_ONLY",
                       "enforcement": "NETWORK_ENFORCEMENT_MODE_ENFORCE"}],
        "annotations": {"fort.io/template": "sentinel@1"}, "source": "interceptor/fort"
    })
}

#[test]
fn normalising_drops_defaults_and_server_fields_and_keeps_annotation_names() {
    // contract: PRV-007
    let v = json!({"display_name": "x", "required": false, "port": 0, "path": "", "binaries": [],
                   "source": "interceptor/fort", "resourceVersion": "3",
                   "annotations": {"fort.io/template": "a@1", "source": "kept"},
                   "credentials": [{"name": "b", "token_grant_owners": ["h"]}, {"name": "a"}]});
    assert_eq!(
        normalise(&v),
        json!({"displayName": "x", "annotations": {"fort.io/template": "a@1", "source": "kept"},
               "credentials": [{"name": "a"}, {"name": "b"}]})
    );
    // Snake and camel spellings, and list order, are one form.
    assert_eq!(
        normalise(&json!({"env_vars": ["B", "A"]})),
        normalise(&json!({"envVars": ["A", "B"]}))
    );
}

#[test]
fn lists_of_equal_objects_normalise_equal_whatever_their_key_order() {
    // contract: PRV-007
    // grpcurl writes proto field order and `expected` writes `json!` order; with serde_json's
    // `preserve_order` (SPA-549) the list sort must not depend on either.
    let a = json!([{"host": "b", "path": "/x"}, {"host": "a", "path": "/y"}]);
    let b = json!([{"path": "/y", "host": "a"}, {"path": "/x", "host": "b"}]);
    assert_eq!(normalise(&a), normalise(&b));
}

#[test]
fn a_catalogue_equal_to_the_rendered_set_has_no_differences() {
    // contract: PRV-007
    let want = rendered();
    let served = [served_claude(), served_sentinel()];
    assert_eq!(differences(&served, &want), Vec::<String>::new());
}

#[test]
fn a_wrong_host_binding_or_extra_profile_is_reported_by_field() {
    // contract: PRV-007
    let want = rendered();
    let mut host = served_claude();
    host["endpoints"][0]["host"] = json!("api.evil.example");
    let d = differences(&[host, served_sentinel()], &want);
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("arc-e2e-claude.endpoints:"));
    let mut binding = served_claude();
    binding["credentials"][0]["headerName"] = json!("authorization");
    binding["annotations"]["fort.io/provider-id"] = json!("another");
    let d = differences(&[binding, served_sentinel()], &want);
    assert_eq!(d.len(), 2, "{d:?}");
    assert!(
        d.iter()
            .any(|l| l.starts_with("arc-e2e-claude.credentials:"))
    );
    assert!(
        d.iter()
            .any(|l| l.starts_with("arc-e2e-claude.annotations:"))
    );
    let mut binaries = served_claude();
    binaries["binaries"] = json!([{"path": "/usr/bin/curl"}]);
    assert_eq!(differences(&[binaries, served_sentinel()], &want).len(), 1);
    let extra = json!({"id": "arc-e2e-imported", "source": "interceptor/fort"});
    let d = differences(&[served_claude(), served_sentinel(), extra], &want);
    assert_eq!(d, ["arc-e2e-imported is served but not rendered"]);
    let d = differences(&[served_sentinel()], &want);
    assert_eq!(d, ["arc-e2e-claude is not served"]);
}

#[test]
fn the_vertex_profile_names_its_project_region_and_refresh() {
    // contract: PRV-007
    let vtx = registered("vtx", "vertex", "p");
    let p = expected(&vtx).unwrap();
    let paths: Vec<&str> = p["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            "/v1/projects/fort-e2e/locations/us-east5/**",
            "/v1beta1/projects/fort-e2e/locations/us-east5/**"
        ]
    );
    assert_eq!(
        p["endpoints"][0]["host"],
        "us-east5-aiplatform.googleapis.com"
    );
    let token = &p["credentials"][0];
    assert!(token.get("required").is_none(), "false is a default");
    assert_eq!(token["refresh"]["refreshBefore"], "300s");
    assert_eq!(token["refresh"]["material"].as_array().unwrap().len(), 3);
    assert!(expected(&registered("vtx", "bedrock", "p")).is_err());
}

fn lint(valid: bool, diagnostics: serde_json::Value) -> serde_json::Value {
    let mut out = serde_json::json!({ "valid": valid });
    out["diagnostics"] = diagnostics;
    out
}

fn managed(id: &str, source: &str) -> serde_json::Value {
    serde_json::json!({"profileId": id, "field": "id", "severity": "error",
        "message": format!("provider profile '{id}' is managed by source '{source}' and cannot be overwritten")})
}

#[test]
fn the_gateways_documented_managed_profile_answer_is_the_only_error_that_passes() {
    // contract: PRV-007
    use crate::steps::gateway::sentinel_lint_verdict as verdict;
    let sent = ["arc-fort-probe-sentinel"];
    let id = "arc-fort-probe-sentinel";
    // v0.1.5's real answer for a profile Fort serves: valid false, that one diagnostic.
    let documented = lint(false, serde_json::json!([managed(id, "interceptor/fort")]));
    assert!(verdict(&documented, &sent).is_ok());
    // A gateway that simply accepts it, and warnings, pass too.
    assert!(verdict(&lint(true, serde_json::json!([])), &sent).is_ok());
    let warned = lint(
        true,
        serde_json::json!([{"profileId": id, "field": "x", "severity": "warning", "message": "m"}]),
    );
    assert!(verdict(&warned, &sent).is_ok());
    // Any other error fails: another message, field, source, profile or severity word.
    let other = serde_json::json!({"profileId": id, "field": "endpoints", "severity": "error", "message": "bad endpoint"});
    assert!(verdict(&lint(false, serde_json::json!([other])), &sent).is_err());
    assert!(
        verdict(
            &lint(
                false,
                serde_json::json!([managed(id, "interceptor/fort"), other])
            ),
            &sent
        )
        .is_err()
    );
    assert!(
        verdict(
            &lint(false, serde_json::json!([managed(id, "other/source")])),
            &sent
        )
        .is_err()
    );
    assert!(
        verdict(
            &lint(
                false,
                serde_json::json!([managed("not-sent", "interceptor/fort")])
            ),
            &sent
        )
        .is_err()
    );
    let mut wrong_field = managed(id, "interceptor/fort");
    wrong_field["field"] = "name".into();
    assert!(verdict(&lint(false, serde_json::json!([wrong_field])), &sent).is_err());
    let mut unknown = managed(id, "interceptor/fort");
    unknown["severity"] = "fatal".into();
    assert!(verdict(&lint(false, serde_json::json!([unknown])), &sent).is_err());
    // `valid: false` with nothing to explain it fails, and so does an error that names no profile.
    assert!(verdict(&lint(false, serde_json::json!([])), &sent).is_err());
    let unnamed = serde_json::json!({"field": "id", "severity": "error", "message": "x"});
    assert!(verdict(&lint(true, serde_json::json!([unnamed])), &sent).is_err());
}
