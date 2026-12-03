//! M10c C3: every shipped template's render and the sentinel convert, key by key; an unknown
//! key is refused.

use fort_core::provider::{ProviderProfiles, RenderedProfile};

use super::Templates;
use super::lint::{Node, load};
use super::sentinel::sentinel;
use super::tests::cases;
use super::to_proto::{ConvertError, convert};
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;

fn s(n: &Node) -> &str {
    match n {
        Node::Str(s) => s,
        other => panic!("not a string: {other:?}"),
    }
}

fn map(n: &Node) -> &[(String, Node)] {
    match n {
        Node::Map(e) => e,
        other => panic!("not a map: {other:?}"),
    }
}

fn seq(n: &Node) -> &[Node] {
    match n {
        Node::Seq(v) => v,
        other => panic!("not a list: {other:?}"),
    }
}

fn strs(n: &Node) -> Vec<String> {
    seq(n).iter().map(|v| s(v).to_owned()).collect()
}

fn flag(n: &Node) -> bool {
    match s(n) {
        "true" => true,
        "false" => false,
        other => panic!("not a boolean: {other}"),
    }
}

fn secs(d: Option<&prost_types::Duration>) -> String {
    let d = d.expect("duration");
    assert_eq!(d.nanos, 0);
    d.seconds.to_string()
}

/// Every rendered case plus the sentinel.
fn every_profile() -> Vec<(String, RenderedProfile)> {
    let t = Templates::new();
    let mut all: Vec<_> = cases()
        .into_iter()
        .map(|(name, r)| (name.to_owned(), t.render(&r).unwrap()))
        .collect();
    all.push(("sentinel".to_owned(), sentinel()));
    all
}

/// The rendered case `name`.
fn named(name: &str) -> RenderedProfile {
    let (_, p) = every_profile()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap();
    p
}

fn check_profile(yaml: &Node, p: &v1::ProviderProfile) {
    for (k, v) in map(yaml) {
        match k.as_str() {
            "id" => assert_eq!(p.id, s(v)),
            "display_name" => assert_eq!(p.display_name, s(v)),
            "description" => assert_eq!(p.description, s(v)),
            "category" => {
                let want = match s(v) {
                    "inference" => v1::ProviderProfileCategory::Inference,
                    "other" => v1::ProviderProfileCategory::Other,
                    c => panic!("category {c}"),
                };
                assert_eq!(p.category, i32::from(want));
            }
            "inference_capable" => assert_eq!(p.inference_capable, flag(v)),
            "annotations" => {
                assert_eq!(p.annotations.len(), map(v).len());
                for (ak, av) in map(v) {
                    assert_eq!(p.annotations.get(ak).map(String::as_str), Some(s(av)));
                }
            }
            "credentials" => {
                assert_eq!(p.credentials.len(), seq(v).len());
                seq(v).iter().zip(&p.credentials).for_each(check_credential);
            }
            "endpoints" => {
                assert_eq!(p.endpoints.len(), seq(v).len());
                seq(v).iter().zip(&p.endpoints).for_each(check_endpoint);
            }
            "binaries" => assert_eq!(p.binaries.len(), seq(v).len()),
            other => panic!("profile key {other} is not mapped"),
        }
    }
}

fn check_credential((yaml, c): (&Node, &v1::ProviderProfileCredential)) {
    for (k, v) in map(yaml) {
        match k.as_str() {
            "name" => assert_eq!(c.name, s(v)),
            "description" => assert_eq!(c.description, s(v)),
            "env_vars" => assert_eq!(c.env_vars, strs(v)),
            "required" => assert_eq!(c.required, flag(v)),
            "auth_style" => assert_eq!(c.auth_style, s(v)),
            "header_name" => assert_eq!(c.header_name, s(v)),
            "query_param" => assert_eq!(c.query_param, s(v)),
            "stable_placeholder" => assert_eq!(c.stable_placeholder, flag(v)),
            "refresh" => check_refresh(v, c.refresh.as_ref().expect("refresh")),
            other => panic!("credential key {other} is not mapped"),
        }
    }
}

fn check_refresh(yaml: &Node, r: &v1::ProviderCredentialRefresh) {
    use v1::ProviderCredentialRefreshStrategy as S;
    for (k, v) in map(yaml) {
        match k.as_str() {
            "strategy" => {
                let want = match s(v) {
                    "aws_sts_assume_role" => S::AwsStsAssumeRole,
                    "google_service_account_jwt" => S::GoogleServiceAccountJwt,
                    other => panic!("strategy {other}"),
                };
                assert_eq!(r.strategy, i32::from(want));
            }
            "token_url" => assert_eq!(r.token_url, s(v)),
            "scopes" => assert_eq!(r.scopes, strs(v)),
            "refresh_before_seconds" => assert_eq!(secs(r.refresh_before.as_ref()), s(v)),
            "max_lifetime_seconds" => assert_eq!(secs(r.max_lifetime.as_ref()), s(v)),
            "material" => {
                assert_eq!(r.material.len(), seq(v).len());
                seq(v).iter().zip(&r.material).for_each(check_material);
            }
            "additional_outputs" => {
                assert_eq!(r.additional_outputs.len(), seq(v).len());
                seq(v)
                    .iter()
                    .zip(&r.additional_outputs)
                    .for_each(check_output);
            }
            other => panic!("refresh key {other} is not mapped"),
        }
    }
}

fn check_material((yaml, m): (&Node, &v1::ProviderCredentialRefreshMaterial)) {
    for (k, v) in map(yaml) {
        match k.as_str() {
            "name" => assert_eq!(m.name, s(v)),
            "required" => assert_eq!(m.required, flag(v)),
            "secret" => assert_eq!(m.secret, flag(v)),
            other => panic!("material key {other} is not mapped"),
        }
    }
}

fn check_output((yaml, o): (&Node, &v1::ProviderCredentialRefreshOutput)) {
    for (k, v) in map(yaml) {
        match k.as_str() {
            "output" => assert_eq!(o.output, s(v)),
            "credential" => assert_eq!(o.credential, s(v)),
            other => panic!("additional output key {other} is not mapped"),
        }
    }
}

fn check_endpoint((yaml, e): (&Node, &sb::NetworkEndpoint)) {
    for (k, v) in map(yaml) {
        match k.as_str() {
            "host" => assert_eq!(e.host, s(v)),
            "port" => assert_eq!(e.port.to_string(), s(v)),
            "path" => assert_eq!(e.path, s(v)),
            "protocol" => assert_eq!(e.protocol, s(v)),
            "access" => {
                let want = match s(v) {
                    "read-write" => sb::NetworkAccessPreset::ReadWrite,
                    "read-only" => sb::NetworkAccessPreset::ReadOnly,
                    other => panic!("access {other}"),
                };
                assert_eq!(e.access, i32::from(want));
            }
            "enforcement" => {
                assert_eq!(s(v), "enforce");
                assert_eq!(
                    e.enforcement,
                    i32::from(sb::NetworkEnforcementMode::Enforce)
                );
            }
            "allowed_ips" => assert_eq!(e.allowed_ips, strs(v)),
            other => panic!("endpoint key {other} is not mapped"),
        }
    }
}

#[test]
fn prv_convert_every_template() {
    let mut refreshes = 0;
    for (name, p) in every_profile() {
        let got = convert(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got.id, p.id, "{name}");
        check_profile(&load(&p.yaml).unwrap(), &got);
        refreshes += got
            .credentials
            .iter()
            .filter(|c| c.refresh.is_some())
            .count();
    }
    assert_eq!(refreshes, 3, "both Bedrock assume-role modes and Vertex");
    // Spot checks against the snapshots.
    let compat = named("compat_bearer");
    assert!(compat.yaml.contains("vllm.internal"));
    let e = &convert(&compat).unwrap().endpoints[0];
    assert_eq!(
        (e.port, e.allowed_ips.clone()),
        (8000, vec!["10.0.4.0/24".to_owned()])
    );
    let s = convert(&sentinel()).unwrap();
    assert_eq!(s.category, i32::from(v1::ProviderProfileCategory::Other));
    assert!(s.credentials.is_empty() && s.binaries.is_empty() && !s.inference_capable);
}

/// `p` with `from` replaced by `to` (which must occur).
fn mutated(p: &RenderedProfile, from: &str, to: &str) -> RenderedProfile {
    assert!(p.yaml.contains(from), "{from}");
    RenderedProfile {
        yaml: p.yaml.replacen(from, to, 1),
        ..p.clone()
    }
}

#[test]
fn prv_convert_unknown_key_refused() {
    let p = named("openai");
    assert!(convert(&p).is_ok());
    let cases = [
        (
            "binaries: []",
            "discovery: { credentials: [] }\nbinaries: []",
            "unknown profile key",
        ),
        (
            "enforcement: enforce }",
            "enforcement: enforce, tls: skip }",
            "unknown endpoint key",
        ),
        (
            "    stable_placeholder: true",
            "    path_template: x",
            "unknown credential key",
        ),
        ("category: inference", "category: unspecified", "category"),
        ("access: read-write", "access: write", "access"),
        ("port: 443", "port: 70000", "port"),
        ("id: \"arc-acme-prod\"", "id: \"arc-acme-other\"", "id"),
    ];
    for (from, to, what) in cases {
        let err = convert(&mutated(&p, from, to)).unwrap_err();
        assert_eq!(err, ConvertError { what }, "{to}");
        let text = err.to_string();
        assert!(!text.contains("skip") && !text.contains("arc-"), "{text}");
    }
    let v = named("vertex");
    let bad = mutated(
        &v,
        "      max_lifetime_seconds: 3600",
        "      lifetime: 3600",
    );
    assert_eq!(
        convert(&bad),
        Err(ConvertError {
            what: "unknown refresh key"
        })
    );
}
