//! Rendering one provider's profile from its template (design/08 §2.6): deterministic, and
//! linted before it is returned, so no profile that fails the lint ever leaves (fail closed).

use std::fmt::Write as _;

use fort_core::provider::{
    AnthropicAuth, CredentialMode as M, ProfileError, ProviderKind as K, ProviderParams as P,
    ProviderRecord, RenderedProfile,
};
use sha2::{Digest, Sha256};

use super::hosts::{self, Endpoint};
use super::lint::{id_ok, lint};
use super::templates::{self, BEDROCK_ASSUME_ROLE, BEDROCK_STATIC};

fn bad(why: &str) -> ProfileError {
    ProfileError::InvalidParams(why.to_owned())
}

/// A YAML double-quoted scalar; values are Fort's own (names, hosts), so a control character
/// is refused rather than escaped.
fn quote(s: &str) -> Result<String, ProfileError> {
    if s.chars().any(char::is_control) {
        return Err(bad("a profile value contains a control character"));
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// The template, mode and endpoints of `p`, or why it cannot be rendered.
fn plan(p: &ProviderRecord, allow_insecure_http: bool) -> Result<Vec<Endpoint>, ProfileError> {
    let fits = matches!(
        (p.kind, &p.params),
        (K::Anthropic, P::Anthropic { .. })
            | (K::Openai, P::Openai {})
            | (K::OpenaiCompatible, P::OpenaiCompatible { .. })
            | (K::AzureOpenai, P::AzureOpenai { .. })
            | (K::Bedrock, P::Bedrock { .. })
            | (K::Vertex, P::Vertex { .. })
    );
    if !fits {
        return Err(bad("parameters do not match the provider kind"));
    }
    let mode_ok = match p.kind {
        K::Anthropic | K::Openai | K::AzureOpenai => p.mode == M::ApiKey,
        K::OpenaiCompatible => matches!(p.mode, M::ApiKey | M::None),
        K::Bedrock => matches!(
            p.mode,
            M::AwsAssumeRole | M::AwsAssumeRoleSourceKeys | M::AwsStaticKeys
        ),
        K::Vertex => p.mode == M::GcpServiceAccount,
    };
    if !mode_ok {
        return Err(ProfileError::TemplateMissing);
    }
    if let P::OpenaiCompatible { auth, .. } = &p.params {
        // No credential exactly when there is no key to send.
        let keyless = matches!(auth, fort_core::provider::CompatAuth::None {});
        if keyless != (p.mode == M::None) {
            return Err(bad("openai-compatible auth none goes with mode none"));
        }
    }
    match p.kind {
        K::Anthropic | K::Openai => Ok(Vec::new()),
        K::OpenaiCompatible => hosts::compat(&p.params, allow_insecure_http),
        K::AzureOpenai => hosts::azure(&p.params),
        K::Bedrock => hosts::bedrock(&p.params),
        K::Vertex => hosts::vertex(&p.params),
    }
}

fn endpoint_line(e: &Endpoint) -> Result<String, ProfileError> {
    let mut line = format!("  - {{ host: {}, port: {}", quote(&e.host)?, e.port);
    if let Some(path) = &e.path {
        let _ = write!(line, ", path: {}", quote(path)?);
    }
    line.push_str(", protocol: rest, access: read-write, enforcement: enforce");
    if !e.allowed_ips.is_empty() {
        let ips: Result<Vec<String>, _> = e
            .allowed_ips
            .iter()
            .map(|n| quote(&format!("{}/{}", n.addr(), n.prefix())))
            .collect();
        let _ = write!(line, ", allowed_ips: [{}]", ips?.join(", "));
    }
    line.push_str(" }");
    Ok(line)
}

/// The `credentials` block of the kinds whose credentials vary (empty: no credentials).
fn credentials(p: &ProviderRecord) -> Result<String, ProfileError> {
    match &p.params {
        P::OpenaiCompatible {
            base_url,
            auth,
            key_env,
            ..
        } => {
            let Some((style, header)) = hosts::compat_auth(auth) else {
                return Ok(String::new()); // no credential: the section is omitted
            };
            let host = hosts::parse_url(base_url.as_str()).map_or("", |u| u.host);
            Ok(format!(
                "credentials:\n  - name: api_key\n    description: {}\n    env_vars: [{}]\n    \
                 required: true\n    auth_style: {style}\n    header_name: {}\n    \
                 stable_placeholder: true",
                quote(&format!("API key for {host}"))?,
                key_env.as_str(),
                quote(&header)?,
            ))
        }
        // The default renders exactly the block the template held before `auth` existed, so a
        // provider registered then keeps its profile hash (design/08 §6.2: no migration).
        P::Anthropic { auth } => {
            let (style, header) = match auth {
                AnthropicAuth::XApiKey => ("header", "x-api-key"),
                AnthropicAuth::Bearer => ("bearer", "authorization"),
            };
            Ok(format!(
                "credentials:\n  - name: api_key\n    description: \"Anthropic API key\"\n    \
                 env_vars: [ANTHROPIC_API_KEY]\n    required: true\n    auth_style: {style}\n    \
                 header_name: {header}\n    stable_placeholder: true"
            ))
        }
        P::Bedrock { .. } if p.mode == M::AwsStaticKeys => Ok(BEDROCK_STATIC.to_owned()),
        P::Bedrock { .. } => Ok(BEDROCK_ASSUME_ROLE.to_owned()),
        _ => Ok(String::new()),
    }
}

fn description(p: &ProviderRecord) -> String {
    match &p.params {
        P::OpenaiCompatible { base_url, .. } => {
            let u = hosts::parse_url(base_url.as_str());
            let (h, port) = u.map_or((String::new(), 0), |u| {
                (
                    u.host.to_owned(),
                    u.port.unwrap_or(if u.https { 443 } else { 80 }),
                )
            });
            format!("OpenAI-compatible endpoint {h}:{port} (Fort-managed)")
        }
        P::AzureOpenai { endpoint, .. } => {
            let h = hosts::parse_url(endpoint.as_str()).map_or("", |u| u.host);
            format!("Azure OpenAI resource {h} (Fort-managed)")
        }
        P::Bedrock { regions, .. } => {
            let r: Vec<&str> = regions
                .iter()
                .map(fort_core::provider::AwsRegion::as_str)
                .collect();
            format!(
                "Bedrock runtime in {} via proxy-side SigV4 (Fort-managed)",
                r.join(", ")
            )
        }
        P::Vertex {
            project_id,
            regions,
            ..
        } => format!(
            "Vertex AI project {project_id} in {} (Fort-managed)",
            regions.join(", ")
        ),
        P::Anthropic { .. } | P::Openai {} => String::new(),
    }
}

fn display_name(p: &ProviderRecord) -> String {
    let label = match p.kind {
        K::Anthropic => "Anthropic",
        K::Openai => "OpenAI",
        K::OpenaiCompatible => "OpenAI-compatible",
        K::AzureOpenai => "Azure OpenAI",
        K::Bedrock => "AWS Bedrock",
        K::Vertex => "Vertex AI",
    };
    format!("{label} ({})", p.name.as_str())
}

/// The profile of `p` (design/08 §2.6); see the module doc.
pub(crate) fn render(
    p: &ProviderRecord,
    allow_insecure_http: bool,
) -> Result<RenderedProfile, ProfileError> {
    let suffix = format!("-{}", p.name.as_str());
    if !id_ok(&p.profile_id) || !p.profile_id.ends_with(&suffix) {
        return Err(bad(
            "profile id must be arc-<project>-<name>, at most 64 of a-z 0-9 -",
        ));
    }
    if p.template_version != templates::VERSION {
        return Err(ProfileError::TemplateMissing); // rendered from a template this build lacks
    }
    let endpoints = plan(p, allow_insecure_http)?;
    let lines: Result<Vec<String>, _> = endpoints.iter().map(endpoint_line).collect();
    let blocks = [
        ("{{credentials}}", credentials(p)?),
        ("{{endpoints}}", lines?.join("\n")),
    ];
    let scalars = [
        ("{{id}}", quote(&p.profile_id)?),
        ("{{display_name}}", quote(&display_name(p))?),
        ("{{description}}", quote(&description(p))?),
        ("{{provider_id}}", quote(&p.id.to_string())?),
    ];
    let mut yaml = String::new();
    for line in templates::text(p.kind).lines() {
        if let Some((_, block)) = blocks.iter().find(|(k, _)| *k == line) {
            if !block.is_empty() {
                yaml.push_str(block);
                yaml.push('\n');
            }
            continue;
        }
        let mut l = line.to_owned();
        for (k, v) in &scalars {
            l = l.replace(k, v);
        }
        yaml.push_str(&l);
        yaml.push('\n');
    }
    let profile = RenderedProfile {
        id: p.profile_id.clone(),
        sha256: Sha256::digest(yaml.as_bytes()).into(),
        yaml,
    };
    lint(&profile, p.kind).map_err(|_| bad("rendered profile failed lint"))?;
    Ok(profile)
}
