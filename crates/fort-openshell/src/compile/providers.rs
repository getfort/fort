//! `arc_llm_<name>` provider rules (design/08 §3.5–§3.7). Each provider the agent declares must
//! be known and Ready, must share no env name with another (PRV-006) and must name no forbidden
//! destination (PRV-010). It then reaches exactly its profile's hosts, from the agent's binaries
//! (POL-004, PRV-002), and the agent gets its non-secret env.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{EnvName, RuntimeIntent, reserved_env};
use fort_core::provider::{
    CompatAuth, ProviderName, ProviderParams, ProviderRecord, ProviderStatus,
};

use super::network::{binaries, nets};
use super::{CompileError, DeployContext};
use crate::pb::openshell::sandbox::v1::{
    L7Allow, L7Rule, NetworkAccessPreset, NetworkEndpoint, NetworkEnforcementMode,
    NetworkPolicyRule, NetworkTlsMode,
};
use crate::profiles::hosts::{self, Endpoint};

/// The bundle OpenShell sets for `SSL_CERT_FILE`; botocore reads only `AWS_CA_BUNDLE` (M0 L-I8).
const CA_BUNDLE: &str = "/run/openshell-supervisor-ca/material/ca-bundle.crt";
/// The owner named when an agent's own env name collides with a provider's (PRV-006).
const AGENT_ENV: &str = "agent env";
/// The only Anthropic paths an agent reaches; telemetry paths stay denied (PRV-001, M0 L-I11).
const ANTHROPIC_RULES: [(&str, &str); 3] = [
    ("POST", "/v1/messages"),
    ("GET", "/api/claude_code/settings"),
    ("GET", "/api/claude_code/policy_limits"),
];

/// The provider part of the compiled sandbox.
pub(crate) struct Compiled {
    /// `arc_llm_<name>` rules, by key.
    pub rules: Vec<(String, NetworkPolicyRule)>,
    /// The plain env of design/08 §3.7.
    pub env: BTreeMap<String, String>,
}

fn rule(method: &str, path: &str) -> L7Rule {
    L7Rule {
        allow: Some(L7Allow {
            method: method.to_owned(),
            path: path.to_owned(),
            ..L7Allow::default()
        }),
    }
}

fn base(host: &str, port: u16) -> NetworkEndpoint {
    NetworkEndpoint {
        host: host.to_owned(),
        ports: vec![u32::from(port)],
        protocol: "rest".to_owned(),
        tls: NetworkTlsMode::Unspecified as i32,
        enforcement: NetworkEnforcementMode::Enforce as i32,
        ..NetworkEndpoint::default()
    }
}

fn not_ready(p: &ProviderRecord) -> CompileError {
    CompileError::ProviderNotReady {
        name: p.name.as_str().to_owned(),
    }
}

/// An endpoint's path; every derived endpoint of the path-scoped kinds has one.
fn path<'a>(p: &ProviderRecord, e: &'a Endpoint) -> Result<&'a str, CompileError> {
    e.path.as_deref().ok_or_else(|| not_ready(p))
}

/// A path prefix with `access: read-write` (openai-compatible, azure-openai).
fn read_write(p: &ProviderRecord, e: &Endpoint) -> Result<NetworkEndpoint, CompileError> {
    Ok(NetworkEndpoint {
        path: path(p, e)?.to_owned(),
        access: NetworkAccessPreset::ReadWrite as i32,
        allowed_ips: nets(&e.allowed_ips),
        ..base(&e.host, e.port)
    })
}

/// design/08 §3.6. The derived kinds reuse M10a's derivation, so registration and the rule
/// agree; parameters that no longer derive fail closed as not Ready. A plain-HTTP base URL
/// derives only while `allow_insecure_http` is on now, whatever it was at registration.
fn endpoints(
    p: &ProviderRecord,
    allow_insecure_http: bool,
) -> Result<Vec<NetworkEndpoint>, CompileError> {
    let derived = |r: Result<Vec<Endpoint>, _>| r.map_err(|_| not_ready(p));
    match &p.params {
        ProviderParams::Anthropic { .. } => Ok(vec![NetworkEndpoint {
            rules: ANTHROPIC_RULES
                .iter()
                .map(|(m, path)| rule(m, path))
                .collect(),
            ..base("api.anthropic.com", 443)
        }]),
        ProviderParams::Openai {} => Ok(vec![NetworkEndpoint {
            access: NetworkAccessPreset::ReadWrite as i32,
            ..base("api.openai.com", 443)
        }]),
        // The rule is the same for http and https (`tls` unspecified).
        ProviderParams::OpenaiCompatible { base_url, .. } => {
            let plain = hosts::parse_url(base_url.as_str()).is_some_and(|u| !u.https);
            if plain && !allow_insecure_http {
                return Err(CompileError::ProviderInsecureHttp {
                    name: p.name.as_str().to_owned(),
                });
            }
            derived(hosts::compat(&p.params, allow_insecure_http))?
                .iter()
                .map(|e| read_write(p, e))
                .collect()
        }
        ProviderParams::AzureOpenai { .. } => derived(hosts::azure(&p.params))?
            .iter()
            .map(|e| read_write(p, e))
            .collect(),
        ProviderParams::Bedrock { .. } => derived(hosts::bedrock(&p.params))?
            .iter()
            .map(|e| {
                Ok(NetworkEndpoint {
                    credential_signing: "sigv4:body".to_owned(),
                    signing_service: "bedrock".to_owned(),
                    rules: vec![rule("POST", path(p, e)?)],
                    ..base(&e.host, e.port)
                })
            })
            .collect(),
        ProviderParams::Vertex { .. } => derived(hosts::vertex(&p.params))?
            .iter()
            .map(|e| {
                let at = path(p, e)?;
                Ok(NetworkEndpoint {
                    rules: vec![rule("POST", at), rule("GET", at)],
                    ..base(&e.host, e.port)
                })
            })
            .collect(),
    }
}

/// design/08 §3.7: what the compiler sets in the agent's env for `p`.
fn plain_env(p: &ProviderRecord) -> Result<Vec<(String, String)>, CompileError> {
    let one = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    Ok(match &p.params {
        ProviderParams::Anthropic { .. } => vec![
            one("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
            one("DISABLE_TELEMETRY", "1"),
        ],
        ProviderParams::Openai {} => Vec::new(),
        ProviderParams::OpenaiCompatible {
            base_url,
            base_url_env,
            ..
        } => vec![one(base_url_env.as_str(), base_url.as_str())],
        ProviderParams::AzureOpenai {
            endpoint,
            api_version,
        } => {
            let url = hosts::parse_url(endpoint.as_str()).ok_or_else(|| not_ready(p))?;
            let mut v = vec![one(
                "AZURE_OPENAI_ENDPOINT",
                &format!("https://{}", url.host),
            )];
            v.extend(api_version.iter().map(|a| one("OPENAI_API_VERSION", a)));
            v
        }
        ProviderParams::Bedrock { regions, .. } => {
            let r = regions.first().ok_or_else(|| not_ready(p))?.as_str();
            vec![
                one("AWS_REGION", r),
                one("AWS_DEFAULT_REGION", r),
                one("AWS_CA_BUNDLE", CA_BUNDLE),
            ]
        }
        ProviderParams::Vertex {
            project_id,
            regions,
            ..
        } => {
            let l = regions.first().ok_or_else(|| not_ready(p))?;
            vec![
                one("GOOGLE_CLOUD_PROJECT", project_id),
                one("ANTHROPIC_VERTEX_PROJECT_ID", project_id),
                one("CLOUD_ML_REGION", l),
                one("VERTEX_LOCATION", l),
            ]
        }
    })
}

/// An openai-compatible key's variable, from the parameters: counted even when the stored
/// credential list omits it (defence in depth for PRV-006).
fn key_env(params: &ProviderParams) -> Option<&EnvName> {
    match params {
        ProviderParams::OpenaiCompatible { auth, key_env, .. }
            if !matches!(auth, CompatAuth::None {}) =>
        {
            Some(key_env)
        }
        _ => None,
    }
}

/// design/01 §2.4.3: a provider sets no reserved env name, whatever was stored (SPA-346).
fn unreserved(name: &ProviderName, names: &BTreeSet<&str>) -> Result<(), CompileError> {
    match names
        .iter()
        .find_map(|n| reserved_env(n).map(|why| (n, why)))
    {
        Some((env, why)) => Err(CompileError::ProviderEnvReserved {
            name: name.as_str().to_owned(),
            env: (*env).to_owned(),
            why,
        }),
        None => Ok(()),
    }
}

/// The `arc_llm_*` rules and plain env for every provider `intent` declares, in name order.
pub(crate) fn compile(
    intent: &RuntimeIntent,
    ctx: &DeployContext,
) -> Result<Compiled, CompileError> {
    let mut seen: BTreeMap<String, String> = intent
        .env
        .keys()
        .map(|k| (k.as_str().to_owned(), AGENT_ENV.to_owned()))
        .collect();
    let mut out = Compiled {
        rules: Vec::new(),
        env: BTreeMap::new(),
    };
    for name in &intent.providers {
        let p = ctx
            .providers
            .get(name)
            .ok_or_else(|| CompileError::ProviderUnknown {
                name: name.as_str().to_owned(),
            })?;
        if !matches!(p.status, ProviderStatus::Ready {}) {
            return Err(not_ready(p));
        }
        // Extraction never validates, so even an invalid record is checked in full.
        if hosts::destinations(&p.params)
            .iter()
            .any(|d| ctx.forbidden.matches_any(d))
        {
            return Err(CompileError::ProviderEndpointForbidden {
                name: name.as_str().to_owned(),
            });
        }
        let plain = plain_env(p)?;
        let names: BTreeSet<&str> = p
            .env
            .credential
            .iter()
            .chain(&p.env.plain)
            .chain(key_env(&p.params))
            .map(EnvName::as_str)
            .chain(plain.iter().map(|(k, _)| k.as_str()))
            .collect();
        unreserved(name, &names)?;
        for env in names {
            if let Some(first) = seen.insert(env.to_owned(), name.as_str().to_owned()) {
                return Err(CompileError::ProviderEnvCollision {
                    env: env.to_owned(),
                    first,
                    second: name.as_str().to_owned(),
                });
            }
        }
        // Provider names have no `_`, so the keys are distinct.
        let key = format!("arc_llm_{}", name.as_str().replace('-', "_"));
        let rule = NetworkPolicyRule {
            name: key.clone(),
            endpoints: endpoints(p, ctx.host.allow_insecure_http)?,
            binaries: binaries(&intent.binaries),
        };
        out.rules.push((key, rule));
        out.env.extend(plain);
    }
    Ok(out)
}
