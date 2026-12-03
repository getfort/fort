use std::collections::BTreeMap;

use fort_core::gate::DeploymentState;
use fort_testkit::supervisor::{Claims, Field, entry};

use crate::support::{AGENT, BUNDLE, Harness, NOW, Options};

/// `ValidateConfig` under registration `name` with `config`, the registry answering `state`.
async fn answer(
    state: DeploymentState,
    name: &str,
    config: &BTreeMap<String, Field>,
) -> (bool, String) {
    let mut h = Harness::start(Options {
        state,
        ..Options::default()
    })
    .await;
    let token = h.sup.token(&Claims::gateway(NOW)).unwrap();
    let v = h
        .sup
        .client
        .validate(Some(&token), name, config)
        .await
        .unwrap();
    h.shutdown.cancel();
    (v.valid, v.reason)
}

fn with(key: &str, value: Option<Field>) -> BTreeMap<String, Field> {
    let mut c = entry(AGENT, 3, BUNDLE);
    match value {
        Some(v) => c.insert(key.into(), v),
        None => c.remove(key),
    };
    c
}

/// Each refused entry config: the reason, the key changed, its new value (`None` removes it).
fn entry_cases() -> Vec<(&'static str, &'static str, Option<Field>)> {
    vec![
        ("entry config: agent_id missing", "agent_id", None),
        ("entry config: generation missing", "generation", None),
        ("entry config: bundle_hash missing", "bundle_hash", None),
        ("entry config: kind missing", "kind", None),
        (
            "entry config: unknown key",
            "extra",
            Some(Field::Bool(true)),
        ),
        (
            "entry config: agent_id invalid",
            "agent_id",
            Some(Field::Str(AGENT.to_lowercase())),
        ),
        (
            "entry config: agent_id has the wrong type",
            "agent_id",
            Some(Field::Num(1.0)),
        ),
        (
            "entry config: generation invalid",
            "generation",
            Some(Field::Num(3.5)),
        ),
        (
            "entry config: generation invalid",
            "generation",
            Some(Field::Num(0.0)),
        ),
        (
            "entry config: generation invalid",
            "generation",
            Some(Field::Num(9_007_199_254_740_992.0)),
        ),
        (
            "entry config: generation has the wrong type",
            "generation",
            Some(Field::Str("3".into())),
        ),
        (
            "entry config: bundle_hash invalid",
            "bundle_hash",
            Some(Field::Str(BUNDLE.to_uppercase())),
        ),
        (
            "entry config: kind invalid",
            "kind",
            Some(Field::Str("model".into())),
        ),
    ]
}

// contract: ENF-019 (only the exact four-key entry config is valid)
#[tokio::test]
async fn enf_019_validate_config() {
    let staged = DeploymentState::Staged;
    assert_eq!(
        answer(staged, "fort-mcp", &entry(AGENT, 3, BUNDLE)).await,
        (true, String::new())
    );
    for (reason, key, value) in entry_cases() {
        let got = answer(staged, "fort-mcp", &with(key, value)).await;
        assert_eq!(got, (false, reason.to_owned()), "{reason}");
    }
    let config = entry(AGENT, 3, BUNDLE);
    let fort_model = answer(staged, "fort-model", &config).await;
    assert_eq!(fort_model, (false, "model gate is not enabled".into()));
    let other = answer(staged, "other", &config).await;
    assert_eq!(other, (false, "unknown middleware registration".into()));
}

// contract: ENF-019 (valid only for a staged or live deployment of a stored bundle)
#[tokio::test]
async fn enf_019_validate_config_deployments() {
    let config = entry(AGENT, 3, BUNDLE);
    let cases = [
        (DeploymentState::Staged, (true, String::new())),
        (DeploymentState::Live, (true, String::new())),
        (
            DeploymentState::NotStaged,
            (false, "deployment not staged".into()),
        ),
        (
            DeploymentState::AgentNotInBundle,
            (false, "agent not in bundle".into()),
        ),
        (
            DeploymentState::BundleUnknown,
            (false, format!("bundle {} unknown", &BUNDLE[..12])),
        ),
    ];
    for (state, want) in cases {
        assert_eq!(answer(state, "fort-mcp", &config).await, want, "{state:?}");
    }
}
