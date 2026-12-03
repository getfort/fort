//! A registration's checks before anything is written (design/08 §2.1, §3.1, §3.2; M10c C2,
//! C5, PRV-010), and what it sends: the provider's env names, its static credentials and its
//! refresh configuration (§3.1's table). Every refusal is a fixed text that echoes no value.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use fort_config::providers::ProvidersConfig;
use fort_core::policy_ir::{EnvName, IpNet, reserved_env};
use fort_core::provider::{
    CredentialMode as M, ProviderEnv, ProviderKind as K, ProviderParams as P, ProviderRecord,
    RefreshConfig, RefreshStrategy, SecretString,
};
use fort_core::toolhost::{ForbiddenDestinations, HostOrNet};
use fort_proto::v1::RegisterHeader;
use fort_warden_policy::DnsCheck;

use super::provider::LintState;
use super::provider_collect::{Field, Secrets};
use crate::convert::provider::{kind_from, mode_from, struct_json};
use crate::error::ApiError;

fn bad(field: &str, description: &str) -> ApiError {
    ApiError::invalid(field, description)
}

/// Kind, mode and parameters of `h`: unknown fields refused, the parameters' kind the header's.
pub(super) fn params_of(h: &RegisterHeader) -> Result<(K, M, P), ApiError> {
    let kind = kind_from(h.kind).ok_or_else(|| bad("header.kind", "unknown provider kind"))?;
    let mode = mode_from(h.mode).ok_or_else(|| bad("header.mode", "unknown credential mode"))?;
    let raw = h
        .params
        .as_ref()
        .ok_or_else(|| bad("header.params", "required"))?;
    Ok((kind, mode, parse_params(kind, raw)?))
}

/// `raw` as `kind`'s parameters (unknown fields refused).
pub(super) fn parse_params(kind: K, raw: &prost_types::Struct) -> Result<P, ApiError> {
    let params: P = serde_json::from_value(struct_json(raw)).map_err(|_| {
        bad(
            "header.params",
            "not valid parameters for the kind (unknown fields are refused)",
        )
    })?;
    let fits = matches!(
        (kind, &params),
        (K::Anthropic, P::Anthropic { .. })
            | (K::Openai, P::Openai {})
            | (K::OpenaiCompatible, P::OpenaiCompatible { .. })
            | (K::AzureOpenai, P::AzureOpenai { .. })
            | (K::Bedrock, P::Bedrock { .. })
            | (K::Vertex, P::Vertex { .. })
    );
    if !fits {
        return Err(bad("header.params", "the parameters are of another kind"));
    }
    Ok(params)
}

/// The mode is one the kind takes (§3.2); static AWS keys only with `allow_static_aws_keys`.
pub(super) fn mode_allowed(kind: K, mode: M, cfg: &ProvidersConfig) -> Result<(), ApiError> {
    let ok = match kind {
        K::Anthropic | K::Openai | K::AzureOpenai => mode == M::ApiKey,
        K::OpenaiCompatible => matches!(mode, M::ApiKey | M::None),
        K::Bedrock => matches!(
            mode,
            M::AwsAssumeRole | M::AwsAssumeRoleSourceKeys | M::AwsStaticKeys
        ),
        K::Vertex => mode == M::GcpServiceAccount,
    };
    if !ok {
        return Err(bad(
            "header.mode",
            "the kind does not take this credential mode",
        ));
    }
    if mode == M::AwsStaticKeys && !cfg.allow_static_aws_keys {
        return Err(ApiError::Precondition {
            reason: "static_aws_keys_disabled",
            message: "static AWS keys are disabled (providers.allow_static_aws_keys)",
        });
    }
    Ok(())
}

/// The secret fields sent are exactly the mode's (the session token is optional).
pub(super) fn secrets_match(mode: M, s: &Secrets) -> Result<(), ApiError> {
    let aws = [Field::AwsAccessKeyId, Field::AwsSecretAccessKey];
    let (required, optional): (&[Field], &[Field]) = match mode {
        M::ApiKey => (&[Field::ApiKey], &[]),
        M::None | M::AwsAssumeRole => (&[], &[]),
        M::AwsAssumeRoleSourceKeys | M::AwsStaticKeys => (&aws, &[Field::AwsSessionToken]),
        M::GcpServiceAccount => (&[Field::GcpPrivateKey], &[]),
    };
    let sent = s.fields();
    let need: BTreeSet<Field> = required.iter().copied().collect();
    let allowed: BTreeSet<Field> = need.iter().chain(optional).copied().collect();
    if !need.is_subset(&sent) || !sent.is_subset(&allowed) {
        return Err(bad(
            "secret.field",
            "the secret fields do not match the credential mode",
        ));
    }
    Ok(())
}

/// An openai-compatible provider's `key_env` and `base_url_env` are not design/01 §2.4.3
/// reserved names (SPA-346); the other kinds' names are fixed. The value is never echoed.
pub(super) fn env_names_allowed(p: &P) -> Result<(), ApiError> {
    let P::OpenaiCompatible {
        key_env,
        base_url_env,
        ..
    } = p
    else {
        return Ok(());
    };
    for (field, name) in [
        ("header.params.key_env", key_env),
        ("header.params.base_url_env", base_url_env),
    ] {
        if let Some(why) = reserved_env(name.as_str()) {
            return Err(bad(
                field,
                &format!("the name {why}; choose another variable name"),
            ));
        }
    }
    Ok(())
}

/// `^arn:aws(-us-gov|-cn)?:iam::\d{12}:role/.+$`.
fn role_arn_ok(s: &str) -> bool {
    let rest = ["arn:aws:iam::", "arn:aws-us-gov:iam::", "arn:aws-cn:iam::"]
        .iter()
        .find_map(|p| s.strip_prefix(p));
    rest.and_then(|r| r.split_at_checked(12))
        .is_some_and(|(acct, role)| {
            acct.bytes().all(|c| c.is_ascii_digit())
                && role.strip_prefix(":role/").is_some_and(|n| !n.is_empty())
                && s.bytes().all(|c| c.is_ascii_graphic())
        })
}

/// `^[a-z][a-z0-9-]{4,28}[a-z0-9]$`.
fn gcp_project_ok(s: &str) -> bool {
    let b = s.as_bytes();
    (6..=30).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.last()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The identity rules core leaves to registration (§2.1): the role ARN, 1–8 regions, the Google
/// project id and a service-account e-mail.
pub(super) fn identity_rules(mode: M, p: &P) -> Result<(), ApiError> {
    match p {
        P::Bedrock {
            regions, role_arn, ..
        } => {
            if !(1..=8).contains(&regions.len()) {
                return Err(bad("header.params.regions", "1 to 8 regions"));
            }
            let assume = matches!(mode, M::AwsAssumeRole | M::AwsAssumeRoleSourceKeys);
            match (assume, role_arn.as_deref()) {
                (true, Some(a)) if role_arn_ok(a) => Ok(()),
                (true, _) => Err(bad(
                    "header.params.role_arn",
                    "a valid IAM role ARN is required",
                )),
                (false, Some(_)) => Err(bad("header.params.role_arn", "static keys take no role")),
                (false, None) => Ok(()),
            }
        }
        P::Vertex {
            project_id,
            regions,
            client_email,
        } => {
            if !(1..=8).contains(&regions.len()) {
                return Err(bad("header.params.regions", "1 to 8 regions"));
            }
            if !gcp_project_ok(project_id) {
                return Err(bad(
                    "header.params.project_id",
                    "not a Google Cloud project id",
                ));
            }
            if !client_email.contains('@') || client_email.bytes().any(|c| !c.is_ascii_graphic()) {
                return Err(bad(
                    "header.params.client_email",
                    "not a service-account e-mail",
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// C5: an unknown verdict is `UNAVAILABLE`, a rejected catalogue `FAILED_PRECONDITION`, and
/// without stable placeholders API-key modes are refused.
pub(super) fn lint_gate(state: &LintState, mode: M) -> Result<(), ApiError> {
    match state {
        LintState::Unknown => Err(ApiError::Unavailable {
            reason: "provider_lint_pending",
            message: "the gateway has not checked the provider profiles yet; try again",
        }),
        LintState::Rejected { .. } => Err(ApiError::Precondition {
            reason: "provider_profiles_rejected",
            message: "the gateway rejected a served provider profile",
        }),
        LintState::Ready {
            stable_placeholder: false,
        } if matches!(mode, M::ApiKey | M::AwsStaticKeys) => Err(ApiError::Precondition {
            reason: "stable_placeholder_unsupported",
            message: "the gateway lacks stable placeholders, which static-key providers need",
        }),
        LintState::Ready { .. } => Ok(()),
    }
}

/// PRV-010: no endpoint (host, IP literal or `allowed_ips` entry) may be forbidden.
pub(super) fn endpoints_allowed(
    endpoints: &[HostOrNet],
    set: &ForbiddenDestinations,
) -> Result<(), ApiError> {
    if endpoints.iter().any(|e| set.matches_any(e)) {
        return Err(ApiError::Refused {
            field: "header.params",
            reason: "provider_endpoint_forbidden",
            message: "an endpoint of the provider is a forbidden destination",
        });
    }
    Ok(())
}

/// The host of an `http(s)://host[:port][/path]` URL (brackets dropped).
fn url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map(|(h, _)| h),
        None => authority.split(':').next(),
    }
}

fn mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn covers(n: &IpNet, ip: IpAddr) -> bool {
    let (bits, ipbits, len) = match (n.addr(), ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(a.to_bits()), u128::from(b.to_bits()), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
        _ => return false,
    };
    let shift = len - u32::from(n.prefix());
    bits.checked_shr(shift).unwrap_or(0) == ipbits.checked_shr(shift).unwrap_or(0)
}

/// RFC 1918 or ULA.
fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private(),
        IpAddr::V6(a) => a.segments().first().is_some_and(|s| s & 0xfe00 == 0xfc00),
    }
}

/// Never a provider address, whatever `allowed_ips` says.
fn never(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_unspecified(),
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80)
        }
    }
}

/// C2 (PRV-005, owner decision 1(a) on #118): an openai-compatible host name is resolved and
/// every private address must lie in an `allowed_ips` entry; a lookup that fails or finds
/// nothing is `UNAVAILABLE dns_unavailable`, never a pass. IP literals are the template's rule.
pub(super) async fn addresses_allowed(dns: &Arc<dyn DnsCheck>, p: &P) -> Result<(), ApiError> {
    let P::OpenaiCompatible {
        base_url,
        allowed_ips,
        ..
    } = p
    else {
        return Ok(());
    };
    let host =
        url_host(base_url.as_str()).ok_or_else(|| bad("header.params.base_url", "no host"))?;
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let (dns, name) = (dns.clone(), host.to_owned());
    let found = tokio::task::spawn_blocking(move || dns.resolve(&name)).await;
    let unavailable = ApiError::Unavailable {
        reason: "dns_unavailable",
        message: "the base_url host could not be resolved; try again",
    };
    let addrs = match found {
        Ok(Ok(a)) if !a.is_empty() => a,
        _ => return Err(unavailable),
    };
    let refused = addrs
        .into_iter()
        .map(mapped)
        .any(|ip| never(ip) || (private(ip) && !allowed_ips.iter().any(|n| covers(n, ip))));
    if refused {
        return Err(ApiError::Refused {
            field: "header.params.base_url",
            reason: "provider_address_private",
            message: "the base_url host resolves to a private address outside allowed_ips",
        });
    }
    Ok(())
}

fn env(names: &[&str]) -> Result<Vec<EnvName>, ApiError> {
    names
        .iter()
        .map(|n| EnvName::new(*n).map_err(|_| ApiError::Internal))
        .collect()
}

const AWS_KEYS: [&str; 3] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// The variable names the provider gives its agents (§3.2 credentials, §3.7 plain env; the
/// anthropic opt-outs are the compiler's own).
pub(super) fn env_of(mode: M, p: &P) -> Result<ProviderEnv, ApiError> {
    let (credential, plain) = match p {
        P::Anthropic { .. } => (env(&["ANTHROPIC_API_KEY"])?, Vec::new()),
        P::Openai {} => (env(&["OPENAI_API_KEY"])?, Vec::new()),
        P::OpenaiCompatible {
            key_env,
            base_url_env,
            ..
        } => {
            let key = if mode == M::ApiKey {
                vec![key_env.clone()]
            } else {
                Vec::new()
            };
            (key, vec![base_url_env.clone()])
        }
        P::AzureOpenai { api_version, .. } => {
            let mut plain = env(&["AZURE_OPENAI_ENDPOINT"])?;
            if api_version.is_some() {
                plain.extend(env(&["OPENAI_API_VERSION"])?);
            }
            (env(&["AZURE_OPENAI_API_KEY"])?, plain)
        }
        P::Bedrock { .. } => (
            env(&AWS_KEYS)?,
            env(&["AWS_REGION", "AWS_DEFAULT_REGION", "AWS_CA_BUNDLE"])?,
        ),
        P::Vertex { .. } => (
            env(&["GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN"])?,
            env(&[
                "GOOGLE_CLOUD_PROJECT",
                "ANTHROPIC_VERTEX_PROJECT_ID",
                "CLOUD_ML_REGION",
                "VERTEX_LOCATION",
            ])?,
        ),
    };
    Ok(ProviderEnv { credential, plain })
}

fn put(
    out: &mut BTreeMap<EnvName, SecretString>,
    name: &str,
    v: Option<SecretString>,
) -> Result<(), ApiError> {
    if let Some(v) = v {
        out.insert(EnvName::new(name).map_err(|_| ApiError::Internal)?, v);
    }
    Ok(())
}

/// `CreateProvider.credentials` (§3.1): the API key under its variable, or the static AWS keys.
pub(super) fn static_credentials(
    r: &ProviderRecord,
    s: &mut Secrets,
) -> Result<BTreeMap<EnvName, SecretString>, ApiError> {
    let mut out = BTreeMap::new();
    match r.mode {
        M::ApiKey => {
            let var = r.env.credential.first().ok_or(ApiError::Internal)?;
            put(&mut out, var.as_str(), s.take(Field::ApiKey))?;
        }
        M::AwsStaticKeys => {
            let fields = [
                Field::AwsAccessKeyId,
                Field::AwsSecretAccessKey,
                Field::AwsSessionToken,
            ];
            for (name, f) in AWS_KEYS.iter().zip(fields) {
                put(&mut out, name, s.take(f))?;
            }
        }
        _ => {}
    }
    Ok(out)
}

/// `ConfigureProviderRefresh` of the refresh modes (§3.1), `None` for the others.
pub(super) fn refresh_config(
    r: &ProviderRecord,
    s: &mut Secrets,
) -> Result<Option<RefreshConfig>, ApiError> {
    let (mut material, mut secret) = (BTreeMap::new(), BTreeMap::new());
    let (key, strategy) = match (&r.params, r.mode) {
        (
            P::Bedrock {
                regions,
                role_arn,
                external_id,
                session_name,
                ..
            },
            M::AwsAssumeRole | M::AwsAssumeRoleSourceKeys,
        ) => {
            let session = session_name
                .clone()
                .unwrap_or_else(|| format!("fort-{}", r.name.as_str()));
            material.insert(
                "role_arn".to_owned(),
                role_arn.clone().ok_or(ApiError::Internal)?,
            );
            material.insert("session_name".to_owned(), session);
            if let Some(x) = external_id {
                material.insert("external_id".to_owned(), x.clone());
            }
            let region = regions.first().ok_or(ApiError::Internal)?;
            material.insert("aws_region".to_owned(), region.as_str().to_owned());
            if r.mode == M::AwsAssumeRoleSourceKeys {
                let id = s.take(Field::AwsAccessKeyId).ok_or(ApiError::Internal)?;
                material.insert("aws_access_key_id".to_owned(), id.expose().to_owned());
                let key = s
                    .take(Field::AwsSecretAccessKey)
                    .ok_or(ApiError::Internal)?;
                secret.insert("aws_secret_access_key".to_owned(), key);
                if let Some(t) = s.take(Field::AwsSessionToken) {
                    secret.insert("aws_session_token".to_owned(), t);
                }
            }
            ("AWS_ACCESS_KEY_ID", RefreshStrategy::AwsStsAssumeRole)
        }
        (P::Vertex { client_email, .. }, M::GcpServiceAccount) => {
            material.insert("client_email".to_owned(), client_email.clone());
            let key = s.take(Field::GcpPrivateKey).ok_or(ApiError::Internal)?;
            secret.insert("private_key".to_owned(), key);
            (
                "GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
                RefreshStrategy::GoogleServiceAccountJwt,
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(RefreshConfig {
        credential_key: EnvName::new(key).map_err(|_| ApiError::Internal)?,
        strategy,
        material,
        secret_material: secret,
    }))
}
