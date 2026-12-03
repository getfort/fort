//! Each issuer's step-up client (design/03 §3.5, SPA-326, coordinator decision D1 a on #253):
//! its own `step_up_client_id`, else `step_up.oidc.client_id` for the default issuer only, else
//! its own `client_id`.

#![allow(clippy::unwrap_used, reason = "tests: a failed setup should panic")]

use std::sync::Arc;

use fort_config::approvals::StepUpConfig;
use fort_core::time::TimestampMs;
use fort_store::types::OrgId;
use fort_testkit::{FakeStore, TestClock};
use serde_json::{Value, json};

use super::*;
use crate::config::OidcSettings;

/// `corp` (default, client `fort`) and `partner` (client `partner-cli`), each patched.
fn issuers(corp: &Value, partner: &Value) -> AuthConfig {
    let mut a = json!({
        "name": "corp", "issuer": "http://127.0.0.1:9/corp", "client_id": "fort",
        "default": true, "allow_insecure_http": true,
    });
    let mut b = json!({
        "name": "partner", "issuer": "http://127.0.0.1:9/partner", "client_id": "partner-cli",
        "allow_insecure_http": true,
    });
    for (v, patch) in [(&mut a, corp), (&mut b, partner)] {
        for (k, x) in patch.as_object().unwrap() {
            v[k] = x.clone();
        }
    }
    serde_json::from_value(json!({ "oidc": { "issuers": [a, b] } })).unwrap()
}

/// Each issuer's step-up `client_id` and `audience`, by name.
fn clients(auth: &AuthConfig, global: Option<&str>) -> Vec<(String, String, String)> {
    let step_up: StepUpConfig = match global {
        Some(g) => serde_json::from_value(json!({ "oidc": { "client_id": g } })).unwrap(),
        None => serde_json::from_value(json!({ "oidc": {} })).unwrap(),
    };
    let settings = OidcSettings::from_config(auth).unwrap();
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    let authn = OidcAuthenticator::new(
        settings,
        Arc::new(FakeStore::new()),
        clock,
        OrgId::default(),
    )
    .unwrap();
    let flow = OidcDeviceFlow::new(&authn, auth, &step_up).unwrap();
    flow.issuers
        .iter()
        .map(|i| {
            let s = &i.settings;
            (
                i.name.as_str().to_owned(),
                s.client_id.clone(),
                s.audience.clone(),
            )
        })
        .collect()
}

fn pair(name: &str, client: &str) -> (String, String, String) {
    (name.to_owned(), client.to_owned(), client.to_owned())
}

#[test]
fn stepup_client_own_key_first() {
    let auth = issuers(
        &json!({"step_up_client_id": "corp-stepup"}),
        &json!({"step_up_client_id": "partner-stepup"}),
    );
    assert_eq!(
        clients(&auth, Some("global-stepup")),
        [
            pair("corp", "corp-stepup"),
            pair("partner", "partner-stepup")
        ]
    );
}

#[test]
fn stepup_client_global_for_default_only() {
    let auth = issuers(&json!({}), &json!({}));
    assert_eq!(
        clients(&auth, Some("global-stepup")),
        [
            pair("corp", "global-stepup"),
            pair("partner", "partner-cli")
        ]
    );
}

#[test]
fn stepup_client_falls_back_to_issuer_client() {
    let auth = issuers(&json!({}), &json!({}));
    assert_eq!(
        clients(&auth, None),
        [pair("corp", "fort"), pair("partner", "partner-cli")]
    );
}
