use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;

use fort_core::ProjectId;
use fort_core::policy_ir::{BinaryPattern, EnvName, HostPattern, IpNet, RuntimeIntent};
use fort_core::provider::{
    AwsRegion, CompatAuth, CredentialMode as M, EndpointUrl, ProviderEnv, ProviderId,
    ProviderKind as K, ProviderName, ProviderParams as P, ProviderRecord, ProviderStatus,
};
use fort_core::toolhost::{BackendHost, ToolServerName as ServerName};
use ulid::Ulid;

use super::tests::{ctx, policy, sre};
use super::{CompileError, CompiledSandbox, DeployContext, compile_runtime_policy};
use crate::pb::openshell::sandbox::v1::{
    NetworkAccessPreset, NetworkEndpoint, NetworkEnforcementMode, NetworkTlsMode,
};

fn env_names(v: &[&str]) -> Vec<EnvName> {
    v.iter().map(|n| EnvName::new(*n).unwrap()).collect()
}

pub(super) fn record(
    name: &str,
    kind: K,
    mode: M,
    params: P,
    credential: &[&str],
) -> ProviderRecord {
    ProviderRecord {
        id: ProviderId::from_ulid(Ulid::from_parts(2, 1)),
        project_id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        name: ProviderName::new(name).unwrap(),
        kind,
        mode,
        params,
        template_version: 1,
        profile_id: format!("arc-acme-{name}"),
        profile_sha256: [0; 32],
        env: ProviderEnv {
            credential: env_names(credential),
            plain: Vec::new(),
        },
        status: ProviderStatus::Ready {},
    }
}

pub(super) fn anthropic(name: &str) -> ProviderRecord {
    record(
        name,
        K::Anthropic,
        M::ApiKey,
        P::Anthropic {
            auth: fort_core::provider::AnthropicAuth::XApiKey,
        },
        &["ANTHROPIC_API_KEY"],
    )
}

/// A Ready openai provider with no env names, for tests that need many providers.
pub(super) fn bare(name: &str) -> ProviderRecord {
    record(name, K::Openai, M::ApiKey, P::Openai {}, &[])
}

fn openai(name: &str) -> ProviderRecord {
    record(
        name,
        K::Openai,
        M::ApiKey,
        P::Openai {},
        &["OPENAI_API_KEY"],
    )
}

pub(super) fn compat(name: &str, url: &str, ips: &[&str]) -> ProviderRecord {
    let params = P::OpenaiCompatible {
        base_url: EndpointUrl::new(url).unwrap(),
        auth: CompatAuth::Bearer {},
        key_env: EnvName::new("OPENAI_API_KEY").unwrap(),
        base_url_env: EnvName::new("OPENAI_BASE_URL").unwrap(),
        allowed_ips: ips.iter().map(|n| IpNet::from_str(n).unwrap()).collect(),
    };
    record(
        name,
        K::OpenaiCompatible,
        M::ApiKey,
        params,
        &["OPENAI_API_KEY"],
    )
}

fn bedrock(name: &str, regions: &[&str], fips: bool) -> ProviderRecord {
    let params = P::Bedrock {
        regions: regions
            .iter()
            .map(|r| AwsRegion::new(*r).unwrap())
            .collect(),
        fips,
        role_arn: Some("arn:aws:iam::123456789012:role/fort".into()),
        external_id: None,
        session_name: None,
    };
    record(name, K::Bedrock, M::AwsAssumeRole, params, &[])
}

fn vertex(name: &str, regions: &[&str]) -> ProviderRecord {
    let params = P::Vertex {
        project_id: "acme-prod-123".into(),
        regions: regions.iter().map(|r| (*r).to_owned()).collect(),
        client_email: "fort@acme-prod-123.iam.gserviceaccount.com".into(),
    };
    record(
        name,
        K::Vertex,
        M::GcpServiceAccount,
        params,
        &["GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN"],
    )
}

fn with(records: Vec<ProviderRecord>) -> DeployContext {
    let mut c = ctx();
    c.providers = records.into_iter().map(|r| (r.name.clone(), r)).collect();
    c
}

fn declaring(names: &[&str]) -> RuntimeIntent {
    let mut i = sre();
    i.providers = names
        .iter()
        .map(|n| ProviderName::new(*n).unwrap())
        .collect();
    i
}

fn compile(names: &[&str], records: Vec<ProviderRecord>) -> Result<CompiledSandbox, CompileError> {
    compile_runtime_policy(&declaring(names), &with(records))
}

fn llm<'a>(out: &'a CompiledSandbox, key: &str) -> &'a [NetworkEndpoint] {
    &policy(out).network_policies[&format!("arc_llm_{key}")].endpoints
}

fn env(out: &CompiledSandbox) -> &HashMap<String, String> {
    &out.spec().environment
}

fn var<'a>(out: &'a CompiledSandbox, k: &str) -> Option<&'a str> {
    env(out).get(k).map(String::as_str)
}

fn rules(ep: &NetworkEndpoint) -> Vec<(&str, &str)> {
    ep.rules
        .iter()
        .map(|r| {
            let a = r.allow.as_ref().unwrap();
            (a.method.as_str(), a.path.as_str())
        })
        .collect()
}

fn fail_closed(ep: &NetworkEndpoint) {
    assert_eq!(ep.protocol, "rest");
    assert_eq!(ep.enforcement, NetworkEnforcementMode::Enforce as i32);
    assert_eq!(ep.tls, NetworkTlsMode::Unspecified as i32);
}

#[test]
fn prv_001_anthropic_env_and_rules() {
    // contract: PRV-001
    let out = compile(&["anthropic"], vec![anthropic("anthropic")]).unwrap();
    assert_eq!(
        var(&out, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"),
        Some("1")
    );
    assert_eq!(var(&out, "DISABLE_TELEMETRY"), Some("1"));
    let [ep] = llm(&out, "anthropic") else {
        panic!("one endpoint")
    };
    fail_closed(ep);
    assert_eq!(
        (ep.host.as_str(), ep.ports.as_slice()),
        ("api.anthropic.com", &[443][..])
    );
    assert_eq!(ep.access, NetworkAccessPreset::Unspecified as i32);
    assert_eq!(
        rules(ep),
        [
            ("POST", "/v1/messages"),
            ("GET", "/api/claude_code/settings"),
            ("GET", "/api/claude_code/policy_limits"),
        ]
    );
}

#[test]
fn pol_004_provider_attach() {
    // contract: POL-004
    let out = compile(
        &["anthropic-prod"],
        vec![anthropic("anthropic-prod"), openai("openai")],
    )
    .unwrap();
    let keys: Vec<&String> = policy(&out)
        .network_policies
        .keys()
        .filter(|k| k.starts_with("arc_llm_"))
        .collect();
    assert_eq!(keys, ["arc_llm_anthropic_prod"]);
    assert_eq!(out.spec().providers, ["anthropic-prod"]);
}

#[test]
fn prv_binaries_subset() {
    // contract: PRV-002
    let mut i = declaring(&["anthropic", "openai"]);
    i.binaries
        .push(BinaryPattern::new("/usr/bin/node").unwrap());
    let out =
        compile_runtime_policy(&i, &with(vec![anthropic("anthropic"), openai("openai")])).unwrap();
    let want: Vec<&str> = i.binaries.iter().map(BinaryPattern::as_str).collect();
    for key in ["arc_llm_anthropic", "arc_llm_openai"] {
        let rule = &policy(&out).network_policies[key];
        let got: Vec<&str> = rule.binaries.iter().map(|b| b.path.as_str()).collect();
        assert_eq!(got, want, "{key}");
        assert_eq!(rule.name, key);
    }
}

#[test]
fn prv_vertex_hosts() {
    // contract: PRV-002
    let out = compile(&["gcp"], vec![vertex("gcp", &["us-east5", "global"])]).unwrap();
    let eps = llm(&out, "gcp");
    let mut seen = Vec::new();
    for ep in eps {
        fail_closed(ep);
        assert!(ep.path.is_empty() && ep.access == NetworkAccessPreset::Unspecified as i32);
        let [(post, path), (get, same)] = rules(ep)[..] else {
            panic!("two rules")
        };
        assert_eq!((post, get, path), ("POST", "GET", same));
        seen.push((ep.host.clone(), path.to_owned()));
    }
    seen.sort();
    let want = |h: &str, v: &str, l: &str| {
        (
            h.to_owned(),
            format!("/{v}/projects/acme-prod-123/locations/{l}/**"),
        )
    };
    let mut expected = vec![
        want("us-east5-aiplatform.googleapis.com", "v1", "us-east5"),
        want("us-east5-aiplatform.googleapis.com", "v1beta1", "us-east5"),
        want("aiplatform.googleapis.com", "v1", "global"),
        want("aiplatform.googleapis.com", "v1beta1", "global"),
    ];
    expected.sort();
    assert_eq!(seen, expected);
    assert_eq!(var(&out, "GOOGLE_CLOUD_PROJECT"), Some("acme-prod-123"));
    assert_eq!(
        var(&out, "ANTHROPIC_VERTEX_PROJECT_ID"),
        Some("acme-prod-123")
    );
    assert_eq!(var(&out, "CLOUD_ML_REGION"), Some("us-east5"));
    assert_eq!(var(&out, "VERTEX_LOCATION"), Some("us-east5"));
}

fn collision(r: Result<CompiledSandbox, CompileError>) -> (String, String, String) {
    match r {
        Err(CompileError::ProviderEnvCollision { env, first, second }) => (env, first, second),
        other => panic!("{other:?}"),
    }
}

#[test]
fn prv_006_env_collision() {
    // contract: PRV-006
    let both = vec![
        openai("openai"),
        compat("local", "https://llm.acme.com/v1", &[]),
    ];
    assert_eq!(
        collision(compile(&["local", "openai"], both)),
        ("OPENAI_API_KEY".into(), "local".into(), "openai".into())
    );
    let two = vec![
        bedrock("aws-a", &["us-east-1"], false),
        bedrock("aws-b", &["eu-west-1"], false),
    ];
    let (env, ..) = collision(compile(&["aws-a", "aws-b"], two));
    assert!(
        ["AWS_CA_BUNDLE", "AWS_DEFAULT_REGION", "AWS_REGION"].contains(&env.as_str()),
        "{env}"
    );
    // The agent's own env collides with a name the compiler sets.
    let mut i = declaring(&["local"]);
    i.env
        .insert(EnvName::new("OPENAI_BASE_URL").unwrap(), "x".into());
    let local = || with(vec![compat("local", "https://llm.acme.com/v1", &[])]);
    let (env, first, _) = collision(compile_runtime_policy(&i, &local()));
    assert_eq!(
        (env.as_str(), first.as_str()),
        ("OPENAI_BASE_URL", "agent env")
    );
    let mut i = declaring(&["anthropic"]);
    i.env
        .insert(EnvName::new("DISABLE_TELEMETRY").unwrap(), "0".into());
    let (env, ..) = collision(compile_runtime_policy(
        &i,
        &with(vec![anthropic("anthropic")]),
    ));
    assert_eq!(env, "DISABLE_TELEMETRY");
    // The key variable counts from the parameters even when the stored list omits it.
    let mut bare_compat = compat("local", "https://llm.acme.com/v1", &[]);
    bare_compat.env.credential.clear();
    let (env, ..) = collision(compile(
        &["local", "openai"],
        vec![openai("openai"), bare_compat],
    ));
    assert_eq!(env, "OPENAI_API_KEY");
    // One provider naming the variable it is also given is not a collision.
    let mut own = compat("local", "https://llm.acme.com/v1", &[]);
    own.env.plain = env_names(&["OPENAI_BASE_URL"]);
    let out = compile(&["local"], vec![own]).unwrap();
    assert_eq!(
        var(&out, "OPENAI_BASE_URL"),
        Some("https://llm.acme.com/v1")
    );
}

fn forbidden_name(r: Result<CompiledSandbox, CompileError>) -> String {
    match r {
        Err(CompileError::ProviderEndpointForbidden { name }) => name,
        other => panic!("{other:?}"),
    }
}

#[test]
fn prv_010_forbidden_implicit() {
    // contract: PRV-010
    let mut c = with(vec![
        compat("subnet", "https://172.30.0.5/v1", &[]),
        compat("bridge", "https://llm.acme.com/v1", &["172.17.0.0/16"]),
    ]);
    let net = |n: &str| BackendHost::Cidr {
        net: IpNet::from_str(n).unwrap(),
        ports: None,
    };
    c.forbidden = std::sync::Arc::new(fort_core::toolhost::ForbiddenDestinations {
        tool_backends: Vec::new(),
        implicit: vec![net("172.30.0.0/24"), net("172.17.0.1/32")],
    });
    for name in ["subnet", "bridge"] {
        assert_eq!(
            forbidden_name(compile_runtime_policy(&declaring(&[name]), &c)),
            name
        );
    }
}

#[test]
fn prv_010_backend_overlap() {
    // contract: PRV-010
    let mut c = with(vec![compat("local", "https://llm.acme.com/v1", &[])]);
    c.forbidden = std::sync::Arc::new(fort_core::toolhost::ForbiddenDestinations {
        tool_backends: vec![(
            ServerName::new("ops").unwrap(),
            BackendHost::Host {
                host: HostPattern::new("llm.acme.com").unwrap(),
                ports: None,
            },
        )],
        implicit: Vec::new(),
    });
    assert_eq!(
        forbidden_name(compile_runtime_policy(&declaring(&["local"]), &c)),
        "local"
    );
}

#[test]
fn prv_unknown_and_not_ready() {
    assert!(matches!(
        compile(&["ghost"], Vec::new()),
        Err(CompileError::ProviderUnknown { name }) if name == "ghost"
    ));
    let mut degraded = anthropic("anthropic");
    degraded.status = ProviderStatus::Degraded {
        recovery: "reauthorize".into(),
    };
    assert!(matches!(
        compile(&["anthropic"], vec![degraded]),
        Err(CompileError::ProviderNotReady { name }) if name == "anthropic"
    ));
}

#[test]
fn prv_bedrock_signing_endpoints() {
    let hosts = |fips: bool| {
        let out = compile(
            &["aws"],
            vec![bedrock("aws", &["us-east-1", "eu-west-1"], fips)],
        )
        .unwrap();
        for ep in llm(&out, "aws") {
            fail_closed(ep);
            assert_eq!(
                (ep.credential_signing.as_str(), ep.signing_service.as_str()),
                ("sigv4:body", "bedrock")
            );
            assert_eq!(rules(ep), [("POST", "/model/**")]);
            assert_eq!(ep.access, NetworkAccessPreset::Unspecified as i32);
        }
        assert_eq!(var(&out, "AWS_REGION"), Some("us-east-1"));
        assert_eq!(var(&out, "AWS_DEFAULT_REGION"), Some("us-east-1"));
        assert_eq!(
            var(&out, "AWS_CA_BUNDLE"),
            Some("/run/openshell-supervisor-ca/material/ca-bundle.crt")
        );
        llm(&out, "aws")
            .iter()
            .map(|e| e.host.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        hosts(false),
        [
            "bedrock-runtime.us-east-1.amazonaws.com",
            "bedrock-runtime.eu-west-1.amazonaws.com"
        ]
    );
    assert_eq!(hosts(true).len(), 4);
    assert!(hosts(true).contains(&"bedrock-runtime-fips.eu-west-1.amazonaws.com".to_owned()));
}

#[test]
fn prv_read_write_kinds_and_plain_env() {
    let mut az = record(
        "az",
        K::AzureOpenai,
        M::ApiKey,
        P::AzureOpenai {
            endpoint: EndpointUrl::new("https://acme.services.ai.azure.com").unwrap(),
            api_version: Some("2025-04-01".into()),
        },
        &["AZURE_OPENAI_API_KEY"],
    );
    az.env.plain = env_names(&["AZURE_OPENAI_ENDPOINT", "OPENAI_API_VERSION"]);
    let local = compat(
        "local",
        "https://llm.acme.com:8443/v1/",
        &["203.0.113.0/24"],
    );
    let out = compile(
        &["az", "local", "openai"],
        vec![
            az,
            local,
            record(
                "openai",
                K::Openai,
                M::ApiKey,
                P::Openai {},
                &["OPENAI_ORG_KEY"],
            ),
        ],
    );
    let out = out.unwrap();
    let rw = NetworkAccessPreset::ReadWrite as i32;
    let paths: Vec<&str> = llm(&out, "az").iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/openai/**", "/models/**"]);
    assert!(
        llm(&out, "az")
            .iter()
            .all(|e| e.access == rw && e.ports == [443])
    );
    let [ep] = llm(&out, "local") else {
        panic!("one endpoint")
    };
    fail_closed(ep);
    assert_eq!(
        (ep.host.as_str(), ep.ports.as_slice(), ep.path.as_str()),
        ("llm.acme.com", &[8443][..], "/v1/**")
    );
    assert_eq!(
        (ep.access, ep.allowed_ips.as_slice()),
        (rw, &["203.0.113.0/24".to_owned()][..])
    );
    let [ep] = llm(&out, "openai") else {
        panic!("one endpoint")
    };
    assert_eq!(
        (ep.host.as_str(), ep.access, ep.rules.len()),
        ("api.openai.com", rw, 0)
    );
    let want = BTreeMap::from([
        (
            "AZURE_OPENAI_ENDPOINT",
            "https://acme.services.ai.azure.com",
        ),
        ("OPENAI_API_VERSION", "2025-04-01"),
        ("OPENAI_BASE_URL", "https://llm.acme.com:8443/v1/"),
    ]);
    for (k, v) in want {
        assert_eq!(var(&out, k), Some(v), "{k}");
    }
}
