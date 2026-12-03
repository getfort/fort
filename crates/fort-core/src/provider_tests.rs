use serde_json::json;

use super::{
    AnthropicAuth, AwsRegion, CompatAuth, EndpointUrl, HeaderName, ProviderKind, ProviderParams,
    ProviderRegistration, ProviderRotation, ProviderSecret, ProviderStatus, RefreshConfig,
    RefreshStrategy, SecretString,
};

#[test]
fn provider_params_round_trip_and_omit_absent_options() {
    let all = [
        json!({"kind": "anthropic"}),
        json!({"kind": "openai"}),
        json!({"kind": "openai-compatible", "base_url": "https://llm.corp.example:8443/v1",
               "auth": {"type": "header", "name": "x-api-key"}, "key_env": "OPENAI_API_KEY",
               "base_url_env": "OPENAI_BASE_URL", "allowed_ips": ["10.1.0.0/16"]}),
        json!({"kind": "azure-openai", "endpoint": "https://acme.openai.azure.com"}),
        json!({"kind": "bedrock", "regions": ["us-east-1", "us-gov-west-1"], "fips": false,
               "role_arn": "arn:aws:iam::123456789012:role/fort"}),
        json!({"kind": "vertex", "project_id": "acme-ml", "regions": ["us-east5"],
               "client_email": "fort@acme-ml.iam.gserviceaccount.com"}),
    ];
    for value in all {
        let params: ProviderParams = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&params).unwrap(), value);
        let mut extra = value.clone();
        extra["surprise"] = json!(1);
        assert!(
            serde_json::from_value::<ProviderParams>(extra).is_err(),
            "{value}"
        );
    }
}

#[test]
fn provider_kind_text_is_kebab_case() {
    assert_eq!(
        serde_json::to_string(&ProviderKind::OpenaiCompatible).unwrap(),
        "\"openai-compatible\""
    );
    assert_eq!(
        serde_json::to_value(ProviderStatus::Degraded {
            recovery: "reauthorize".into()
        })
        .unwrap(),
        json!({"status": "degraded", "recovery": "reauthorize"})
    );
    assert_eq!(
        serde_json::to_value(CompatAuth::Bearer {}).unwrap(),
        json!({"type": "bearer"})
    );
    for bad in [
        json!({"type": "bearer", "x": 1}),
        json!({"type": "none", "x": 1}),
        json!({"type": "header", "name": "x-key", "x": 1}),
    ] {
        assert!(serde_json::from_value::<CompatAuth>(bad).is_err());
    }
    assert!(serde_json::from_value::<ProviderStatus>(json!({"status": "ready", "x": 1})).is_err());
}

#[test]
fn endpoint_urls_validate() {
    for good in [
        "https://api.example.com",
        "https://api.example.com/v1",
        "http://10.0.0.5:8000/v1",
        "https://[2001:db8::1]:443/x",
    ] {
        assert!(EndpointUrl::new(good).is_ok(), "{good}");
    }
    for bad in [
        "ftp://x.example",
        "https://",
        "https://user@x.example",
        "https://x.example/?q=1",
        "https://x.example#f",
        "https://*.example.com",
        "https://x.example:0",
        "https://x.example:99999",
        "https://X.example",
        "https://x.example/a b",
        "https://[2001:db8::1]evil.example/v1",
        "https://[::1]junk/v1",
        "https://[::1]:",
        "http://[127.0.0.1]/",
        "http://example.com:+443/",
    ] {
        assert!(EndpointUrl::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn regions_and_headers_validate() {
    for good in ["us-east-1", "eu-central-2", "us-gov-west-1"] {
        assert!(AwsRegion::new(good).is_ok(), "{good}");
    }
    for bad in [
        "us-east",
        "US-east-1",
        "us-east-12",
        "useast-1",
        "us-gov-1",
        "",
    ] {
        assert!(AwsRegion::new(bad).is_err(), "{bad}");
    }
    assert!(HeaderName::new("api-key").is_ok());
    assert!(HeaderName::new("Api-Key").is_err());
    assert!(HeaderName::new("a:b").is_err());
}

#[test]
fn secrets_never_print() {
    let s = ProviderSecret {
        api_key: Some(SecretString::new("sk-live-123".into())),
        ..ProviderSecret::default()
    };
    let shown = format!("{s:?}");
    assert!(!shown.contains("sk-live"), "{shown}");
    assert!(shown.contains("[redacted]"));
    assert_eq!(
        s.api_key.as_ref().map(SecretString::expose),
        Some("sk-live-123")
    );
}

#[test]
fn registration_and_rotation_never_print_secrets() {
    use std::collections::BTreeMap;

    use crate::policy_ir::EnvName;
    use crate::runtime::OpId;

    let key = EnvName::new("ANTHROPIC_API_KEY").unwrap();
    let refresh = || RefreshConfig {
        credential_key: key.clone(),
        strategy: RefreshStrategy::AwsStsAssumeRole,
        material: BTreeMap::new(),
        secret_material: [(
            "aws_secret_access_key".to_owned(),
            SecretString::new("sk-live-2".into()),
        )]
        .into_iter()
        .collect(),
    };
    let reg = ProviderRegistration {
        name: "anthropic".parse().unwrap(),
        profile_id: "p".into(),
        labels: BTreeMap::new(),
        credentials: [(key.clone(), SecretString::new("sk-live-1".into()))]
            .into_iter()
            .collect(),
        refresh: Some(refresh()),
        request_id: OpId::from_random([0; 16]),
    };
    let rot = ProviderRotation::RefreshReconfigure {
        name: "anthropic".parse().unwrap(),
        refresh: refresh(),
        request_id: OpId::from_random([1; 16]),
    };
    for shown in [format!("{reg:?}"), format!("{rot:?}")] {
        assert!(!shown.contains("sk-live"), "{shown}");
    }
}

#[test]
fn prv_anthropic_auth_parse() {
    // Owner decision `3B` on #442: the default is omitted, so a stored `{"kind":"anthropic"}`
    // parses to it and serializes back to the same bytes.
    let old: ProviderParams = serde_json::from_value(json!({"kind": "anthropic"})).unwrap();
    assert_eq!(
        old,
        ProviderParams::Anthropic {
            auth: AnthropicAuth::XApiKey
        }
    );
    assert_eq!(
        serde_json::to_value(&old).unwrap(),
        json!({"kind": "anthropic"})
    );
    let bearer: ProviderParams =
        serde_json::from_value(json!({"kind": "anthropic", "auth": "bearer"})).unwrap();
    assert_eq!(
        bearer,
        ProviderParams::Anthropic {
            auth: AnthropicAuth::Bearer
        }
    );
    assert_eq!(
        serde_json::to_value(&bearer).unwrap(),
        json!({"kind": "anthropic", "auth": "bearer"})
    );
    for bad in [
        json!({"kind": "anthropic", "auth": {"type": "header", "name": "x"}}),
        json!({"kind": "anthropic", "auth": "none"}),
        json!({"kind": "anthropic", "auth": null}),
        json!({"kind": "anthropic", "header": "x"}),
    ] {
        assert!(
            serde_json::from_value::<ProviderParams>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}
