//! Which `provider add` plans ask for the API key at the prompt, and which never do (SPA-501).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fort_core::SystemClock;
use fort_proto::v1::SecretField;

use super::{ProviderKind, ProviderSettings, Secret, build, read, rotation};
use crate::cmd::prompt::Terminal;
use crate::cmd::prompt::fake::{Fake, Read};
use crate::{CliError, Ctx};

const NO_FLAG: &str =
    "give the API key with --api-key-file PATH, --api-key-env VAR or --api-key-stdin";

fn ctx() -> Ctx {
    Ctx {
        config_dir: None,
        fort_token: None,
        stdin: Mutex::new(Box::new(std::io::empty())),
        out: Arc::new(Mutex::new(Vec::new())),
        err: Arc::new(Mutex::new(Vec::new())),
        is_tty: false,
        stdin_tty: false,
        clock: Arc::new(SystemClock),
        admin_socket: PathBuf::from("/nonexistent"),
        browser: false,
    }
}

/// Every kind that needs an API key, with the flags it also needs.
fn keyed() -> Vec<(ProviderKind, ProviderSettings)> {
    let url = Some("https://llm.internal".to_owned());
    vec![
        (ProviderKind::Anthropic, ProviderSettings::default()),
        (ProviderKind::Openai, ProviderSettings::default()),
        (
            ProviderKind::AzureOpenai,
            ProviderSettings {
                endpoint: Some("https://r.openai.azure.com".to_owned()),
                ..Default::default()
            },
        ),
        (
            ProviderKind::OpenaiCompatible,
            ProviderSettings {
                base_url: url.clone(),
                ..Default::default()
            },
        ),
        (
            ProviderKind::OpenaiCompatible,
            ProviderSettings {
                base_url: url,
                auth: Some("header:x-key".to_owned()),
                ..Default::default()
            },
        ),
    ]
}

fn hidden(plan: &super::Plan<'_>) -> bool {
    plan.secrets.iter().any(|s| matches!(s, Secret::Hidden(..)))
}

#[test]
fn add_without_key_flag_plans_a_prompt_on_a_terminal_for_every_keyed_kind() {
    for (kind, f) in keyed() {
        let plan = build(kind, &f, true).unwrap();
        assert!(hidden(&plan), "{kind:?}");
        assert_eq!(plan.secrets.len(), 1, "{kind:?}");
    }
}

#[tokio::test]
async fn add_without_key_flag_reads_the_typed_key_as_the_api_key() {
    let settings = ProviderSettings::default();
    let plan = build(ProviderKind::Anthropic, &settings, true).unwrap();
    let term: Arc<dyn Terminal> = Arc::new(Fake::new(Read::Bytes(b"sk-typed\n")));
    let (_, _, secrets) = read(&ctx(), plan, true, &term).await.unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].0, i32::from(SecretField::ApiKey));
    assert_eq!(secrets[0].1.as_slice(), b"sk-typed");
}

#[test]
fn add_without_key_flag_and_no_terminal_is_the_usage_error() {
    for (kind, f) in keyed() {
        match build(kind, &f, false) {
            Err(CliError::Usage(m)) => assert_eq!(m, NO_FLAG, "{kind:?}"),
            other => panic!(
                "{kind:?}: expected the usage error, got {:?}",
                other.map(|_| ())
            ),
        }
    }
}

#[test]
fn the_three_key_flags_never_prompt() {
    let flags = [
        ProviderSettings {
            api_key_file: Some(PathBuf::from("/k")),
            ..Default::default()
        },
        ProviderSettings {
            api_key_env: Some("KEY".to_owned()),
            ..Default::default()
        },
        ProviderSettings {
            api_key_stdin: true,
            ..Default::default()
        },
    ];
    for f in &flags {
        let plan = build(ProviderKind::Anthropic, f, true).unwrap();
        assert!(!hidden(&plan));
        assert!(matches!(
            plan.secrets[0],
            Secret::Value(SecretField::ApiKey, _)
        ));
    }
}

#[test]
fn kinds_that_take_no_key_never_prompt() {
    let none = ProviderSettings {
        base_url: Some("https://llm.internal".to_owned()),
        auth: Some("none".to_owned()),
        ..Default::default()
    };
    assert!(!hidden(
        &build(ProviderKind::OpenaiCompatible, &none, true).unwrap()
    ));
    let role = ProviderSettings {
        region: vec!["us-east-1".to_owned()],
        role_arn: Some("arn:aws:iam::1:role/r".to_owned()),
        ..Default::default()
    };
    assert!(!hidden(&build(ProviderKind::Bedrock, &role, true).unwrap()));
    let vertex = ProviderSettings {
        project_id: Some("g".to_owned()),
        region: vec!["us-east5".to_owned()],
        service_account_key_file: Some(PathBuf::from("/sa.json")),
        ..Default::default()
    };
    assert!(!hidden(
        &build(ProviderKind::Vertex, &vertex, true).unwrap()
    ));
    // Rotate with no key flag refreshes; it never asks.
    assert!(!hidden(&rotation(&ProviderSettings::default()).unwrap()));
}

#[test]
fn prv_anthropic_auth_flag() {
    // Owner decision `3B` on #442: an Anthropic provider places its key as `x-api-key` (the
    // default, no `auth` param sent, so the stored spec is unchanged) or `Authorization: Bearer`.
    let with = |auth: Option<&str>| ProviderSettings {
        api_key_env: Some("K".to_owned()),
        auth: auth.map(str::to_owned),
        ..Default::default()
    };
    let auth_of = |s: &ProviderSettings| {
        build(ProviderKind::Anthropic, s, false)
            .unwrap()
            .params
            .get("auth")
            .cloned()
    };
    assert_eq!(auth_of(&with(None)), None);
    assert_eq!(auth_of(&with(Some("x-api-key"))), None);
    assert_eq!(
        auth_of(&with(Some("bearer"))),
        Some(serde_json::json!("bearer"))
    );
    for bad in ["header:x-api-key", "none", "Bearer"] {
        assert!(
            build(ProviderKind::Anthropic, &with(Some(bad)), false).is_err(),
            "{bad}"
        );
    }
    // `openai` takes no --auth.
    assert!(build(ProviderKind::Openai, &with(Some("bearer")), false).is_err());
}
