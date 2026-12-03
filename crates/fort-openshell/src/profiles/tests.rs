use std::str::FromStr;

use fort_core::ProjectId;
use fort_core::policy_ir::{EnvName, IpNet};
use fort_core::provider::{
    AwsRegion, CompatAuth, CredentialMode as M, EndpointUrl, HeaderName, ProviderEnv, ProviderId,
    ProviderKind as K, ProviderName, ProviderParams as P, ProviderRecord, ProviderStatus,
};
use ulid::Ulid;

use super::*;

pub(super) fn rec(kind: K, mode: M, params: P) -> ProviderRecord {
    ProviderRecord {
        id: ProviderId::from_ulid(Ulid::from_parts(1, 7)),
        project_id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        name: ProviderName::new("prod").unwrap(),
        kind,
        mode,
        params,
        template_version: 1,
        profile_id: "arc-acme-prod".into(),
        profile_sha256: [0; 32],
        env: ProviderEnv::default(),
        status: ProviderStatus::Ready {},
    }
}

pub(super) fn compat(url: &str, auth: CompatAuth, ips: &[&str]) -> P {
    P::OpenaiCompatible {
        base_url: EndpointUrl::new(url).unwrap(),
        auth,
        key_env: EnvName::new("OPENAI_API_KEY").unwrap(),
        base_url_env: EnvName::new("OPENAI_BASE_URL").unwrap(),
        allowed_ips: ips.iter().map(|n| IpNet::from_str(n).unwrap()).collect(),
    }
}

pub(super) fn azure(url: &str) -> P {
    P::AzureOpenai {
        endpoint: EndpointUrl::new(url).unwrap(),
        api_version: None,
    }
}

fn bedrock(regions: &[&str], fips: bool) -> P {
    P::Bedrock {
        regions: regions
            .iter()
            .map(|r| AwsRegion::new(*r).unwrap())
            .collect(),
        fips,
        role_arn: Some("arn:aws:iam::123456789012:role/fort".into()),
        external_id: None,
        session_name: None,
    }
}

pub(super) fn vertex(regions: &[&str]) -> P {
    P::Vertex {
        project_id: "acme-prod-123".into(),
        regions: regions.iter().map(|r| (*r).to_owned()).collect(),
        client_email: "fort@acme-prod-123.iam.gserviceaccount.com".into(),
    }
}

/// The fixed-host and openai-compatible cases.
fn direct_cases() -> Vec<(&'static str, ProviderRecord)> {
    let header = CompatAuth::Header {
        name: HeaderName::new("x-api-key").unwrap(),
    };
    vec![
        (
            "anthropic",
            rec(
                K::Anthropic,
                M::ApiKey,
                P::Anthropic {
                    auth: fort_core::provider::AnthropicAuth::XApiKey,
                },
            ),
        ),
        // Owner decision `3B` on #442: the key as `Authorization: Bearer` (M0 L-I12).
        (
            "anthropic_bearer",
            rec(
                K::Anthropic,
                M::ApiKey,
                P::Anthropic {
                    auth: fort_core::provider::AnthropicAuth::Bearer,
                },
            ),
        ),
        ("openai", rec(K::Openai, M::ApiKey, P::Openai {})),
        (
            "compat_bearer",
            rec(
                K::OpenaiCompatible,
                M::ApiKey,
                compat(
                    "https://vllm.internal:8000/v1",
                    CompatAuth::Bearer {},
                    &["10.0.4.0/24"],
                ),
            ),
        ),
        (
            "compat_header",
            rec(
                K::OpenaiCompatible,
                M::ApiKey,
                compat("https://llm.example.com", header, &[]),
            ),
        ),
        (
            "compat_none",
            rec(
                K::OpenaiCompatible,
                M::None,
                compat(
                    "https://10.0.4.5/v1/",
                    CompatAuth::None {},
                    &["10.0.4.0/24", "fd12::/64"],
                ),
            ),
        ),
    ]
}

/// The cloud cases.
fn cloud_cases() -> Vec<(&'static str, ProviderRecord)> {
    vec![
        (
            "azure_openai",
            rec(
                K::AzureOpenai,
                M::ApiKey,
                azure("https://contoso-ai.openai.azure.com"),
            ),
        ),
        (
            "azure_services_ai",
            rec(
                K::AzureOpenai,
                M::ApiKey,
                azure("https://xyz.services.ai.azure.com"),
            ),
        ),
        (
            "bedrock_assume_role",
            rec(K::Bedrock, M::AwsAssumeRole, bedrock(&["us-east-1"], false)),
        ),
        (
            "bedrock_source_keys",
            rec(
                K::Bedrock,
                M::AwsAssumeRoleSourceKeys,
                bedrock(&["eu-west-1"], false),
            ),
        ),
        (
            "bedrock_static_fips",
            rec(
                K::Bedrock,
                M::AwsStaticKeys,
                bedrock(&["us-east-1", "us-west-2"], true),
            ),
        ),
        (
            "vertex",
            rec(
                K::Vertex,
                M::GcpServiceAccount,
                vertex(&["us-east5", "global", "eu"]),
            ),
        ),
    ]
}

/// Every kind × mode the snapshot covers.
pub(super) fn cases() -> Vec<(&'static str, ProviderRecord)> {
    let mut all = direct_cases();
    all.extend(cloud_cases());
    all
}

#[test]
fn prv_001_templates_snapshot() {
    // contract: PRV-001
    let t = Templates::new();
    for (name, r) in cases() {
        let p = t.render(&r).unwrap_or_else(|e| panic!("{name}: {e}"));
        insta::assert_snapshot!(name, p.yaml);
    }
}

#[test]
fn prv_render_deterministic() {
    let t = Templates::new();
    for (_, r) in cases() {
        let (a, b) = (t.render(&r).unwrap(), t.render(&r).unwrap());
        assert_eq!(a, b);
        assert_eq!(a.id, "arc-acme-prod");
        let digest: [u8; 32] = sha2::Sha256::digest(a.yaml.as_bytes()).into();
        assert_eq!(a.sha256, digest);
    }
}

#[test]
fn prv_profile_id_rule() {
    let t = Templates::new();
    let mut r = rec(K::Openai, M::ApiKey, P::Openai {});
    for bad in [
        "arc-Acme-prod",
        "arc-acme_x-prod",
        "acme-prod",
        "arc-acme-other",
    ] {
        r.profile_id = bad.into();
        assert!(t.render(&r).is_err(), "{bad}");
    }
    let long = format!("arc-{}-prod", "a".repeat(55));
    r.profile_id = long.clone();
    assert_eq!(long.len(), 64);
    assert!(t.render(&r).is_ok());
    r.profile_id = format!("arc-{}-prod", "a".repeat(56)); // 65: never truncated
    assert!(t.render(&r).is_err());
}

#[test]
fn prv_mode_must_fit_kind() {
    let t = Templates::new();
    let r = rec(K::Vertex, M::ApiKey, vertex(&["global"]));
    assert_eq!(t.render(&r), Err(ProfileError::TemplateMissing));
    let r = rec(
        K::Openai,
        M::ApiKey,
        P::Anthropic {
            auth: fort_core::provider::AnthropicAuth::XApiKey,
        },
    );
    assert!(matches!(t.render(&r), Err(ProfileError::InvalidParams(_))));
    let r = rec(
        K::OpenaiCompatible,
        M::ApiKey,
        compat("https://llm.example.com", CompatAuth::None {}, &[]),
    );
    assert!(matches!(t.render(&r), Err(ProfileError::InvalidParams(_))));
}

#[test]
fn prv_shipped_hosts_and_env() {
    let t = Templates::new();
    let hosts: Vec<(K, String)> = t
        .shipped_hosts()
        .into_iter()
        .map(|(k, h)| (k, h.as_str().to_owned()))
        .collect();
    let want: Vec<(K, String)> = SHIPPED_HOSTS
        .iter()
        .map(|(k, h)| (*k, (*h).to_owned()))
        .collect();
    assert_eq!(hosts, want, "every pattern is a valid HostPattern");
    let env: Vec<String> = t
        .shipped_env_names()
        .into_iter()
        .map(|e| e.as_str().to_owned())
        .collect();
    assert_eq!(env.len(), SHIPPED_ENV.len());
    assert!(env.iter().all(|e| SHIPPED_ENV.contains(&e.as_str())));
}

#[test]
fn prv_manifest_hashes_match() {
    let m = fort_config::manifest::Manifest::embedded().unwrap();
    for (key, kind) in [
        ("anthropic", K::Anthropic),
        ("openai", K::Openai),
        ("openai-compatible", K::OpenaiCompatible),
        ("azure-openai", K::AzureOpenai),
        ("bedrock", K::Bedrock),
        ("vertex", K::Vertex),
    ] {
        assert_eq!(m.profiles[key].as_bytes(), &template_sha256(kind), "{key}");
    }
}

#[test]
fn prv_secret_free_errors() {
    let t = Templates::new();
    let r = rec(
        K::OpenaiCompatible,
        M::ApiKey,
        compat(
            "https://secret-host.internal:9/",
            CompatAuth::Bearer {},
            &["127.0.0.0/8"],
        ),
    );
    let ProfileError::InvalidParams(msg) = t.render(&r).unwrap_err() else {
        panic!("invalid params");
    };
    assert!(!msg.contains("secret-host"));
}

use sha2::Digest as _;

#[test]
fn prv_anthropic_existing_profile_unchanged() {
    // design/08 §6.2: `Catalog::build` refuses to start when a stored provider re-renders to
    // another hash. An Anthropic provider registered before the `auth` field (its stored spec is
    // `{"kind":"anthropic"}`) renders exactly the profile it was registered with, so an upgraded
    // install needs no migration (owner decision `3B` on #442).
    let params: P = serde_json::from_value(serde_json::json!({"kind": "anthropic"})).unwrap();
    assert_eq!(
        serde_json::to_value(&params).unwrap(),
        serde_json::json!({"kind": "anthropic"}),
        "the default is not written back"
    );
    let r = rec(K::Anthropic, M::ApiKey, params);
    let p = Templates::new().render(&r).unwrap();
    assert!(
        p.yaml.contains(
            "credentials:\n  - name: api_key\n    description: \"Anthropic API key\"\n    \
             env_vars: [ANTHROPIC_API_KEY]\n    required: true\n    auth_style: header\n    \
             header_name: x-api-key\n    stable_placeholder: true\nendpoints:"
        ),
        "{}",
        p.yaml
    );
    assert_eq!(hex(&p.sha256), ANTHROPIC_V0_0_0_PROFILE_SHA256);
}

/// The default Anthropic profile's hash for [`rec`]'s record as v0.0.0 renders it (main at
/// `4bbf533`, before the `auth` field), pinned so the template can never drift under it.
const ANTHROPIC_V0_0_0_PROFILE_SHA256: &str =
    "3fd6af53a91f7a952a8ed59230fdb1171f0b07d68f63247830b3760332bf07d7";

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}
