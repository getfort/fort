use fort_core::provider::{ProviderKind as K, ProviderProfiles, RenderedProfile};

use super::tests::cases;
use super::{LintError, Templates, lint};

/// The rendered profile of case `name`.
fn profile(name: &str) -> (RenderedProfile, K) {
    let (_, r) = cases().into_iter().find(|(n, _)| *n == name).unwrap();
    (Templates::new().render(&r).unwrap(), r.kind)
}

/// `p` with `from` replaced by `to` (which must occur).
fn mutated(p: &RenderedProfile, from: &str, to: &str) -> RenderedProfile {
    assert!(p.yaml.contains(from), "{from}");
    RenderedProfile {
        yaml: p.yaml.replacen(from, to, 1),
        ..p.clone()
    }
}

fn rule(p: &RenderedProfile, kind: K) -> &'static str {
    lint(p, kind)
        .map_err(|LintError { rule }| rule)
        .err()
        .unwrap_or("passes")
}

#[test]
fn prv_001_profile_lint() {
    // contract: PRV-001
    // contract: PRV-003
    // contract: PRV-008
    for (name, r) in cases() {
        let p = Templates::new().render(&r).unwrap();
        assert_eq!(lint(&p, r.kind), Ok(()), "{name}");
    }
    // Both Bedrock assume-role modes pass: their minted credentials are refresh-managed.
    for name in ["bedrock_assume_role", "bedrock_source_keys"] {
        let (p, k) = profile(name);
        assert_eq!(rule(&p, k), "passes", "{name}");
    }
    let (a, ka) = profile("anthropic");
    let cases: [(&str, &str, &str); 7] = [
        ("binaries: []", "binaries: [/usr/bin/curl]", "binaries"),
        (
            "binaries: []",
            "binaries: []\ndiscovery: { enabled: true }",
            "discovery",
        ),
        (
            "host: api.anthropic.com",
            "host: \"*.anthropic.com\"",
            "wildcard host",
        ),
        (
            "host: api.anthropic.com",
            "host: statsig.anthropic.com",
            "deny-listed host",
        ),
        (
            "host: api.anthropic.com",
            "host: api.example.com",
            "host grammar",
        ),
        ("id: \"arc-acme-prod\"", "id: \"arc-Acme-prod\"", "id"),
        ("    stable_placeholder: true\n", "", "stable_placeholder"),
    ];
    for (from, to, want) in cases {
        assert_eq!(rule(&mutated(&a, from, to), ka), want, "{to}");
    }
}

#[test]
fn prv_001_profile_lint_credentials() {
    // contract: PRV-001
    // contract: PRV-008
    // Static Bedrock keys need the stable placeholder on every key.
    let (s, ks) = profile("bedrock_static_fips");
    let no_stable = "required: true, stable_placeholder: true }\n  - { name: session_token";
    assert_eq!(
        rule(
            &mutated(&s, no_stable, "required: true }\n  - { name: session_token"),
            ks
        ),
        "stable_placeholder"
    );
    // An additional output naming a credential that does not exist.
    let (b, kb) = profile("bedrock_assume_role");
    let extra = "- { output: session_token, credential: session_token }";
    let bad = mutated(
        &b,
        extra,
        &format!("{extra}\n        - {{ output: x, credential: ghost }}"),
    );
    assert_eq!(rule(&bad, kb), "additional_outputs");
    // PRV-008: no Vertex key material, under either spelling.
    let (v, kv) = profile("vertex");
    let env = "env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN]";
    let bad = mutated(
        &v,
        env,
        "env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN, GOOGLE_SERVICE_ACCOUNT_KEY]",
    );
    assert_eq!(rule(&bad, kv), "vertex key material");
    let bad = mutated(
        &v,
        "name: service_account_token",
        "name: service_account_key",
    );
    assert_eq!(rule(&bad, kv), "vertex key material");
}

#[test]
fn prv_lint_refuses_yaml_outside_the_subset() {
    let (a, k) = profile("anthropic");
    for (from, to) in [
        ("category: inference", "category: &c inference"),
        ("category: inference", "category: !!str inference"),
        ("binaries: []", "binaries: []\n---\nid: x"),
        (
            "category: inference",
            "category: inference\ncategory: other",
        ),
    ] {
        assert_eq!(rule(&mutated(&a, from, to), k), "yaml", "{to}");
    }
}
