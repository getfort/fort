use std::str::FromStr;

use fort_core::policy_ir::{HostPattern, IpNet};
use fort_core::provider::{CompatAuth, CredentialMode as M, ProviderKind as K, ProviderProfiles};
use fort_core::toolhost::HostOrNet;

use super::Templates;
use super::tests::{azure, compat, rec, vertex};

fn compat_ok(url: &str, ips: &[&str], insecure: bool) -> bool {
    // A URL core's `EndpointUrl` already refuses never reaches the renderer: refused too.
    if fort_core::provider::EndpointUrl::new(url).is_err() {
        return false;
    }
    let r = rec(
        K::OpenaiCompatible,
        M::ApiKey,
        compat(url, CompatAuth::Bearer {}, ips),
    );
    Templates::new_with(insecure).render(&r).is_ok()
}

fn endpoint_lines(yaml: &str) -> Vec<&str> {
    yaml.lines()
        .filter(|l| l.trim_start().starts_with("- { host:"))
        .collect()
}

/// design/08 §7.1's vectors and the gate findings' cases: `(url, allowed_ips, flag, accepted)`.
const COMPAT: &[(&str, &[&str], bool, bool)] = &[
    (
        "https://vllm.internal:8000/v1",
        &["10.0.4.0/24"],
        false,
        true,
    ),
    ("http://10.0.4.5", &["10.0.4.0/24"], false, false), // http needs the flag
    ("http://10.0.4.5", &["10.0.4.0/24"], true, true),
    ("http://10.0.4.5", &["8.8.8.0/24"], true, false), // public allowed_ips
    ("https://127.0.0.1", &[], false, false),
    ("https://localhost/v1", &[], false, false),
    ("https://[::1]", &[], false, false),
    ("https://169.254.169.254", &[], false, false),
    ("https://api.openai.com/v1", &[], false, false), // use kind openai
    ("https://api.anthropic.com", &[], false, false), // use kind anthropic
    ("https://llm.internal", &["127.0.0.0/8"], false, false),
    (
        "https://llm.internal",
        &["169.254.169.254/32"],
        false,
        false,
    ),
    ("https://llm.internal", &["fe80::/64"], false, false),
    ("https://llm.internal", &["0.0.0.0/0"], false, false),
    (
        "http://10.0.4.5",
        &["10.0.4.0/24", "fd00:ec2::254/128"],
        true,
        false,
    ),
    ("https://10.0.4.5", &["8.8.8.8/32"], false, false), // must cover the literal
    ("https://10.0.4.5", &["10.0.4.0/24"], false, true),
    ("https://10.0.4.5", &[], false, false), // a private literal needs allowed_ips
    ("https://[fd12::5]", &["fd12::/64"], false, true),
    ("https://[fd12::5]", &["fd34::/64"], false, false),
    ("https://llm.internal", &["64:ff9b::/32"], false, false), // NAT64 embeds IPv4
    ("https://llm.internal", &["2002::/15"], false, false),    // 6to4 embeds IPv4
    ("https://[64:ff9b::7f00:1]", &[], false, false),          // NAT64 of 127.0.0.1
    ("https://[2002:a9fe:a9fe::]", &[], false, false),         // 6to4 of 169.254.169.254
];

#[test]
fn prv_compat_validation() {
    // contract: PRV-005
    for (url, ips, insecure, want) in COMPAT {
        assert_eq!(compat_ok(url, ips, *insecure), *want, "{url} {ips:?}");
    }
}

#[test]
fn prv_compat_wildcard_refused() {
    // contract: PRV-005
    // `EndpointUrl` already refuses a wildcard host; the template check is a second guard.
    assert!(fort_core::provider::EndpointUrl::new("https://*.example.com").is_err());
}

#[test]
fn prv_azure_validation() {
    // contract: PRV-005
    let render = |u: &str| Templates::new().render(&rec(K::AzureOpenai, M::ApiKey, azure(u)));
    let p = render("https://contoso-ai.openai.azure.com").unwrap();
    assert_eq!(endpoint_lines(&p.yaml).len(), 1);
    assert!(p.yaml.contains("host: \"contoso-ai.openai.azure.com\""));
    let p = render("https://xyz.services.ai.azure.com").unwrap();
    assert_eq!(
        endpoint_lines(&p.yaml).len(),
        2,
        "/openai/** and /models/**"
    );
    for bad in [
        "https://evil.example.com",
        "https://x.services.ai.azure.com",
        "https://contoso.openai.azure.com:8443",
        "https://contoso.openai.azure.com/openai",
        "https://a.b.openai.azure.com",
        "http://contoso.openai.azure.com",
    ] {
        assert!(render(bad).is_err(), "{bad}");
    }
}

#[test]
fn prv_vertex_hosts() {
    let p = Templates::new()
        .render(&rec(
            K::Vertex,
            M::GcpServiceAccount,
            vertex(&["us-east5", "global", "eu"]),
        ))
        .unwrap();
    for host in [
        "us-east5-aiplatform.googleapis.com",
        "aiplatform.googleapis.com",
        "aiplatform.eu.rep.googleapis.com",
    ] {
        assert!(p.yaml.contains(&format!("host: \"{host}\"")), "{host}");
    }
    assert!(
        p.yaml
            .contains("path: \"/v1/projects/acme-prod-123/locations/us-east5/**\"")
    );
    assert!(
        p.yaml
            .contains("path: \"/v1beta1/projects/acme-prod-123/locations/global/**\"")
    );
    assert_eq!(endpoint_lines(&p.yaml).len(), 6);
    let bad = rec(K::Vertex, M::GcpServiceAccount, vertex(&["us east5"]));
    assert!(Templates::new().render(&bad).is_err());
}

#[test]
fn prv_endpoints_complete_on_invalid() {
    // PRV-010 needs every destination, even of a record `render` refuses.
    let t = Templates::new();
    let r = rec(
        K::OpenaiCompatible,
        M::ApiKey,
        compat(
            "https://127.0.0.1:8000",
            CompatAuth::Bearer {},
            &["169.254.0.0/16"],
        ),
    );
    assert!(t.render(&r).is_err());
    let d = t.endpoints(&r);
    assert!(d.contains(&HostOrNet::Ip("127.0.0.1".parse().unwrap())));
    assert!(d.contains(&HostOrNet::Net(IpNet::from_str("169.254.0.0/16").unwrap())));
    let r = rec(K::AzureOpenai, M::ApiKey, azure("https://evil.example.com"));
    assert!(t.render(&r).is_err());
    assert_eq!(
        t.endpoints(&r),
        [HostOrNet::Host(
            HostPattern::new("evil.example.com").unwrap()
        )]
    );
    let r = rec(
        K::Anthropic,
        M::ApiKey,
        fort_core::provider::ProviderParams::Anthropic {
            auth: fort_core::provider::AnthropicAuth::XApiKey,
        },
    );
    assert_eq!(
        t.endpoints(&r),
        [HostOrNet::Host(
            HostPattern::new("api.anthropic.com").unwrap()
        )]
    );
}
