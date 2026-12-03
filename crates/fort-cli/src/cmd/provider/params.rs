//! `provider add` and `rotate` flags (design/08 §2.2) to registration parameters, a credential
//! mode and the secret sources. Each kind takes only its own flags (others are exit 2). Secrets
//! come from a file, the CLI's environment or a pipe, never an argument (PRV-004), and are read
//! into buffers wiped on drop.

use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use fort_core::provider::ProviderParams;
use fort_proto::v1::{CredentialMode, SecretField};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{ProviderKind, ProviderSettings};
use crate::cmd::bundle::failed;
use crate::cmd::prompt::{self, Terminal};
use crate::cmd::secret::{Source, read_value, trim_newline};
use crate::{CliError, Ctx, exit};

/// The largest service-account key file, and the largest optional variable.
const MAX_KEY_FILE: u64 = 64 * 1024;

/// What `add` or `rotate` will send: parameters (missing `client_email` until the Vertex key
/// file is read), the mode and where each secret comes from.
pub(super) struct Plan<'a> {
    pub(super) params: Map<String, Value>,
    pub(super) mode: CredentialMode,
    pub(super) secrets: Vec<Secret<'a>>,
}

/// One secret to read.
pub(super) enum Secret<'a> {
    /// A field's value from one source.
    Value(SecretField, Source<'a>),
    /// A Vertex service-account key file: its `private_key` is the secret, its `client_email`
    /// a parameter.
    VertexKey(&'a Path),
    /// A field from a variable of the CLI's environment, left out when it is unset or empty.
    OptionalEnv(SecretField, &'a str),
    /// A field asked for at a hidden prompt on the terminal (the label is what it prints).
    Hidden(SecretField, &'static str),
}

fn usage(m: impl Into<String>) -> CliError {
    CliError::Usage(m.into())
}

/// The flags given, by name, that `allowed` does not list.
fn refuse(f: &ProviderSettings, allowed: &[&str], what: &str) -> Result<(), CliError> {
    let given = [
        ("--api-key-file", f.api_key_file.is_some()),
        ("--api-key-env", f.api_key_env.is_some()),
        ("--api-key-stdin", f.api_key_stdin),
        ("--base-url", f.base_url.is_some()),
        ("--auth", f.auth.is_some()),
        ("--key-env", f.key_env.is_some()),
        ("--base-url-env", f.base_url_env.is_some()),
        ("--allowed-ip", !f.allowed_ip.is_empty()),
        ("--endpoint", f.endpoint.is_some()),
        ("--api-version", f.api_version.is_some()),
        ("--region", !f.region.is_empty()),
        ("--fips", f.fips),
        ("--role-arn", f.role_arn.is_some()),
        ("--external-id", f.external_id.is_some()),
        ("--session-name", f.session_name.is_some()),
        ("--source-keys-env", f.source_keys_env),
        ("--static-keys", f.static_keys),
        ("--project-id", f.project_id.is_some()),
        (
            "--service-account-key-file",
            f.service_account_key_file.is_some(),
        ),
    ];
    match given.iter().find(|(n, on)| *on && !allowed.contains(n)) {
        Some((n, _)) => Err(usage(format!("{n} does not apply to {what}"))),
        None => Ok(()),
    }
}

const KEY: [&str; 3] = ["--api-key-file", "--api-key-env", "--api-key-stdin"];

/// The API key's one source; `None` when no flag gives one.
fn key_source(f: &ProviderSettings) -> Result<Option<Source<'_>>, CliError> {
    let n = usize::from(f.api_key_file.is_some())
        + usize::from(f.api_key_env.is_some())
        + usize::from(f.api_key_stdin);
    if n > 1 {
        return Err(usage(
            "give the API key once: --api-key-file, --api-key-env or --api-key-stdin",
        ));
    }
    let s = Source::of(
        f.api_key_file.as_deref(),
        f.api_key_stdin,
        f.api_key_env.as_deref(),
    );
    Ok((n == 1).then_some(s))
}

/// The API key's source, required: a flag, else a hidden prompt when `may_prompt` (both stdin
/// and stderr are terminals; design/08 §2.2), else the usage error.
fn need_key(f: &ProviderSettings, may_prompt: bool) -> Result<Secret<'_>, CliError> {
    match key_source(f)? {
        Some(s) => Ok(Secret::Value(SecretField::ApiKey, s)),
        None if may_prompt => Ok(Secret::Hidden(SecretField::ApiKey, "API key: ")),
        None => Err(usage(
            "give the API key with --api-key-file PATH, --api-key-env VAR or --api-key-stdin",
        )),
    }
}

/// `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and, when set, `AWS_SESSION_TOKEN`.
fn aws_keys() -> Vec<Secret<'static>> {
    let mut keys = vec![
        Secret::Value(
            SecretField::AwsAccessKeyId,
            Source::Env("AWS_ACCESS_KEY_ID"),
        ),
        Secret::Value(
            SecretField::AwsSecretAccessKey,
            Source::Env("AWS_SECRET_ACCESS_KEY"),
        ),
    ];
    // Read once, when the secrets are read: a presence check would copy it unwiped.
    keys.push(Secret::OptionalEnv(
        SecretField::AwsSessionToken,
        "AWS_SESSION_TOKEN",
    ));
    keys
}

fn opt(m: &mut Map<String, Value>, key: &str, v: Option<&String>) {
    if let Some(v) = v {
        m.insert(key.to_owned(), json!(v));
    }
}

/// `add <kind>`: the plan, with every flag checked against the kind. `may_prompt`: a person can
/// answer a prompt, so a missing API key is asked for, not refused.
pub(super) fn build(
    kind: ProviderKind,
    f: &ProviderSettings,
    may_prompt: bool,
) -> Result<Plan<'_>, CliError> {
    let mut params = Map::new();
    let tag = match kind {
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::Openai => "openai",
        ProviderKind::OpenaiCompatible => "openai-compatible",
        ProviderKind::AzureOpenai => "azure-openai",
        ProviderKind::Bedrock => "bedrock",
        ProviderKind::Vertex => "vertex",
    };
    params.insert("kind".to_owned(), json!(tag));
    let (mode, secrets) = match kind {
        ProviderKind::Anthropic => {
            refuse(f, &[&KEY[..], &["--auth"]].concat(), tag)?;
            // Where OpenShell places the key (owner decision `3B` on #442): `x-api-key` unless
            // the agents send it as `Authorization: Bearer` (the Python library, M0 L-I12).
            match f.auth.as_deref() {
                None | Some("x-api-key") => {}
                Some("bearer") => {
                    params.insert("auth".to_owned(), json!("bearer"));
                }
                Some(_) => return Err(usage("anthropic --auth takes x-api-key or bearer")),
            }
            (CredentialMode::ApiKey, vec![need_key(f, may_prompt)?])
        }
        ProviderKind::Openai => {
            refuse(f, &KEY, tag)?;
            (CredentialMode::ApiKey, vec![need_key(f, may_prompt)?])
        }
        ProviderKind::OpenaiCompatible => compatible(f, &mut params, may_prompt)?,
        ProviderKind::AzureOpenai => {
            refuse(
                f,
                &[&KEY[..], &["--endpoint", "--api-version"]].concat(),
                tag,
            )?;
            let endpoint = f
                .endpoint
                .as_ref()
                .ok_or_else(|| usage("azure-openai needs --endpoint"))?;
            params.insert("endpoint".to_owned(), json!(endpoint));
            opt(&mut params, "api_version", f.api_version.as_ref());
            (CredentialMode::ApiKey, vec![need_key(f, may_prompt)?])
        }
        ProviderKind::Bedrock => bedrock(f, &mut params)?,
        ProviderKind::Vertex => vertex(f, &mut params)?,
    };
    Ok(Plan {
        params,
        mode,
        secrets,
    })
}

fn vertex<'a>(
    f: &'a ProviderSettings,
    params: &mut Map<String, Value>,
) -> Result<(CredentialMode, Vec<Secret<'a>>), CliError> {
    let own = ["--project-id", "--region", "--service-account-key-file"];
    refuse(f, &own, "vertex")?;
    let project = f
        .project_id
        .as_ref()
        .ok_or_else(|| usage("vertex needs --project-id"))?;
    let key = f
        .service_account_key_file
        .as_deref()
        .ok_or_else(|| usage("vertex needs --service-account-key-file"))?;
    if f.region.is_empty() {
        return Err(usage("vertex needs at least one --region"));
    }
    params.insert("project_id".to_owned(), json!(project));
    params.insert("regions".to_owned(), json!(f.region));
    Ok((
        CredentialMode::GcpServiceAccount,
        vec![Secret::VertexKey(key)],
    ))
}

fn compatible<'a>(
    f: &'a ProviderSettings,
    params: &mut Map<String, Value>,
    may_prompt: bool,
) -> Result<(CredentialMode, Vec<Secret<'a>>), CliError> {
    let own = [
        "--base-url",
        "--auth",
        "--key-env",
        "--base-url-env",
        "--allowed-ip",
    ];
    refuse(f, &[&KEY[..], &own].concat(), "openai-compatible")?;
    let base_url = f
        .base_url
        .as_ref()
        .ok_or_else(|| usage("openai-compatible needs --base-url"))?;
    let given = f.auth.as_deref().unwrap_or("bearer");
    let none = given == "none";
    let auth = match given {
        "bearer" => json!({"type": "bearer"}),
        "none" => json!({"type": "none"}),
        other => match other.strip_prefix("header:") {
            Some(name) if !name.is_empty() => json!({"type": "header", "name": name}),
            _ => return Err(usage("--auth takes bearer, header:<name> or none")),
        },
    };
    params.insert("base_url".to_owned(), json!(base_url));
    params.insert("auth".to_owned(), auth);
    let key_env = f.key_env.as_deref().unwrap_or("OPENAI_API_KEY");
    let url_env = f.base_url_env.as_deref().unwrap_or("OPENAI_BASE_URL");
    params.insert("key_env".to_owned(), json!(key_env));
    params.insert("base_url_env".to_owned(), json!(url_env));
    params.insert("allowed_ips".to_owned(), json!(f.allowed_ip));
    if none {
        if key_source(f)?.is_some() {
            return Err(usage("--auth none takes no API key"));
        }
        return Ok((CredentialMode::None, Vec::new()));
    }
    Ok((CredentialMode::ApiKey, vec![need_key(f, may_prompt)?]))
}

fn bedrock<'a>(
    f: &'a ProviderSettings,
    params: &mut Map<String, Value>,
) -> Result<(CredentialMode, Vec<Secret<'a>>), CliError> {
    let own = [
        "--region",
        "--fips",
        "--role-arn",
        "--external-id",
        "--session-name",
        "--source-keys-env",
        "--static-keys",
    ];
    refuse(f, &own, "bedrock")?;
    if f.region.is_empty() {
        return Err(usage("bedrock needs at least one --region"));
    }
    params.insert("regions".to_owned(), json!(f.region));
    params.insert("fips".to_owned(), json!(f.fips));
    match (&f.role_arn, f.static_keys) {
        (Some(arn), false) => {
            params.insert("role_arn".to_owned(), json!(arn));
            opt(params, "external_id", f.external_id.as_ref());
            opt(params, "session_name", f.session_name.as_ref());
            if f.source_keys_env {
                Ok((CredentialMode::AwsAssumeRoleSourceKeys, aws_keys()))
            } else {
                Ok((CredentialMode::AwsAssumeRole, Vec::new()))
            }
        }
        (None, true) => {
            if f.external_id.is_some() || f.session_name.is_some() || f.source_keys_env {
                return Err(usage("--static-keys takes no role flags"));
            }
            Ok((CredentialMode::AwsStaticKeys, aws_keys()))
        }
        _ => Err(usage(
            "bedrock needs --role-arn ARN or --static-keys, not both",
        )),
    }
}

/// `rotate NAME`: only the parameters a rotation may change, and whichever secrets are given.
/// A plan with no secret is a refresh or a role change (design/08 §3.3); the server checks it.
pub(super) fn rotation(f: &ProviderSettings) -> Result<Plan<'_>, CliError> {
    let own = [
        "--role-arn",
        "--external-id",
        "--session-name",
        "--source-keys-env",
        "--static-keys",
        "--service-account-key-file",
    ];
    refuse(f, &[&KEY[..], &own].concat(), "rotate")?;
    if f.source_keys_env && f.static_keys {
        return Err(usage("give --source-keys-env or --static-keys, not both"));
    }
    let mut params = Map::new();
    opt(&mut params, "role_arn", f.role_arn.as_ref());
    opt(&mut params, "external_id", f.external_id.as_ref());
    opt(&mut params, "session_name", f.session_name.as_ref());
    let mut secrets: Vec<Secret<'_>> = key_source(f)?
        .map(|s| Secret::Value(SecretField::ApiKey, s))
        .into_iter()
        .collect();
    if f.source_keys_env || f.static_keys {
        secrets.extend(aws_keys());
    }
    if let Some(key) = f.service_account_key_file.as_deref() {
        secrets.push(Secret::VertexKey(key));
    }
    Ok(Plan {
        params,
        mode: CredentialMode::Unspecified,
        secrets,
    })
}

/// Reads every secret (before connecting) and completes the parameters; `typed` checks them
/// as `ProviderParams` (add only).
pub(super) async fn read(
    ctx: &Ctx,
    mut plan: Plan<'_>,
    typed: bool,
    term: &Arc<dyn Terminal>,
) -> Result<Prepared, CliError> {
    let mut values = Vec::new();
    for s in &plan.secrets {
        match s {
            Secret::Value(field, source) => {
                let mut value = read_value(ctx, *source, "--api-key-stdin").await?;
                // An API key from a file or a pipe loses one trailing newline (`echo`, editors).
                if *field == SecretField::ApiKey
                    && matches!(source, Source::File(_) | Source::Stdin)
                {
                    trim_newline(&mut value);
                    if value.is_empty() {
                        return Err(usage("the API key is empty"));
                    }
                }
                values.push((i32::from(*field), value));
            }
            Secret::Hidden(field, label) => {
                let value = prompt::ask(term, label, "the API key").await?;
                values.push((i32::from(*field), value));
            }
            Secret::VertexKey(path) => {
                let (email, key) = vertex_key(path)?;
                plan.params.insert("client_email".to_owned(), json!(email));
                values.push((i32::from(SecretField::GcpPrivateKey), key));
            }
            // The variable's own copy is moved into the wiped buffer, never copied.
            Secret::OptionalEnv(field, var) => {
                if let Some(v) = std::env::var_os(var) {
                    let value = Zeroizing::new(v.into_encoded_bytes());
                    if u64::try_from(value.len()).unwrap_or(u64::MAX) > MAX_KEY_FILE {
                        return Err(failed(
                            exit::INVALID,
                            format!("`{var}` is larger than 64 KiB"),
                        ));
                    }
                    if !value.is_empty() {
                        values.push((i32::from(*field), value));
                    }
                }
            }
        }
    }
    if typed {
        serde_json::from_value::<ProviderParams>(Value::Object(plan.params.clone()))
            .map_err(|e| usage(format!("invalid provider settings: {e}")))?;
    }
    Ok((plan.params, plan.mode, values))
}

/// The parameters, the mode and the secret values, read.
pub(super) type Prepared = (
    Map<String, Value>,
    CredentialMode,
    Vec<(i32, Zeroizing<Vec<u8>>)>,
);

/// A service-account key file's `client_email` and `private_key`. serde_json's scratch buffer
/// for escaped text (the key's `\n`s) is not wiped; the file's bytes and the key are.
fn vertex_key(path: &Path) -> Result<(String, Zeroizing<Vec<u8>>), CliError> {
    let cannot = || failed(exit::ERROR, format!("cannot read `{}`", path.display()));
    if !std::fs::metadata(path).map_err(|_| cannot())?.is_file() {
        return Err(failed(
            exit::ERROR,
            format!("`{}` is not a regular file", path.display()),
        ));
    }
    // Reserved in full: a buffer that grew while reading would leave an unwiped copy.
    let mut raw = Zeroizing::new(Vec::with_capacity(
        usize::try_from(MAX_KEY_FILE + 1).unwrap_or(usize::MAX),
    ));
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_KEY_FILE + 1).read_to_end(&mut raw))
        .map_err(|_| cannot())?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_KEY_FILE {
        return Err(failed(exit::INVALID, "the key file is larger than 64 KiB"));
    }
    let not_key = || {
        usage(format!(
            "`{}` is not a service-account key file",
            path.display()
        ))
    };
    let mut parsed: KeyFile = serde_json::from_slice(&raw).map_err(|_| not_key())?;
    let key = Zeroizing::new(std::mem::take(&mut parsed.private_key.0).into_bytes());
    if parsed.kind != "service_account" || parsed.client_email.is_empty() || key.is_empty() {
        return Err(not_key());
    }
    Ok((std::mem::take(&mut parsed.client_email), key))
}

/// The two fields used of a key file.
#[derive(serde::Deserialize)]
struct KeyFile {
    #[serde(rename = "type")]
    kind: String,
    client_email: String,
    private_key: Wiped,
}

/// A decoded secret string, wiped on drop: also when parsing fails after it was read (a later
/// field missing), since serde then drops the fields it built.
struct Wiped(String);

impl<'de> serde::Deserialize<'de> for Wiped {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self)
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

#[cfg(test)]
#[path = "params_tests.rs"]
mod tests;
