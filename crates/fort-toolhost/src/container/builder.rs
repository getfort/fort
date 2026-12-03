//! The hardened create request (design/10 §3.2, TLH-002, TLH-011) and credentials by env only
//! (§3.5, TLH-003). The only caller of [`ToolSecrets::reveal`] (TLH-014). Fort's copies of the
//! env are zeroised when the [`CreateRequest`] drops; bollard, hyper and Docker keep their own
//! (a documented limit, design/10 §2.3).
//!
//! `redact` is the second `reveal` site, also in the builder: the values `GetToolLogs` redacts
//! (owner decision on #137).

mod redact;

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use bollard::models::{
    ContainerCreateBody, HostConfig, HostConfigLogConfig, RestartPolicy, RestartPolicyNameEnum,
};
use fort_core::policy_ir::ProjectName;
use fort_core::toolhost::SpecHash;
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::ToolhostConfig;
use crate::container::labels::ContainerLabels;
use crate::container::{ImageInfo, RegistryCredentials};
use crate::host::ToolHostError;
use crate::secrets::{RevealKey, SecretError, SecretValue, ToolSecrets};
use crate::spec::ToolServerSpec;

pub(crate) use redact::{
    Print, Redactor, fingerprint, redactions, startup_redactions, verify_startup_prints,
};

/// Prefix of the environment Fort sets itself; a spec may not set or override it.
pub const RESERVED_ENV_PREFIX: &str = "FORT_";
/// The largest process limit a spec may ask for (the top of `[toolhost].default_pids`).
pub const MAX_PIDS: u32 = 4096;

/// What the lifecycle supplies for one container; not part of [`ToolServerSpec`].
pub struct BuildContext {
    /// The project's name (`FORT_PROJECT`, and part of the container name).
    pub project_name: ProjectName,
    /// The container's revision.
    pub rev: u32,
    /// The per-container relay token (`FORT_RELAY_TOKEN`).
    pub relay_token: Zeroizing<String>,
    /// The probe id of a `doctor --probe` container.
    pub probe_id: Option<String>,
}

impl fmt::Debug for BuildContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuildContext")
            .field("project_name", &self.project_name)
            .field("rev", &self.rev)
            .field("relay_token", &"[redacted]")
            .field("probe_id", &self.probe_id)
            .finish()
    }
}

/// A container name and its create body. Fort's copies of the env are zeroised on drop, and
/// `Debug` prints the name only.
pub struct CreateRequest {
    name: String,
    body: ContainerCreateBody,
    prints: Vec<Print>,
}

impl CreateRequest {
    /// `arc-tool-<project_name>-<server_name>-<rev>-<tool_server_id>`; the full lowercase id keeps
    /// two servers whose names join the same way apart.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The body Docker receives.
    pub fn body(&self) -> &ContainerCreateBody {
        &self.body
    }

    /// The fingerprint of each injected credential, in the spec's order.
    pub(crate) fn credential_prints(&self) -> &[Print] {
        &self.prints
    }
}

impl Drop for CreateRequest {
    fn drop(&mut self) {
        if let Some(env) = self.body.env.as_mut() {
            env.zeroize();
        }
    }
}

impl fmt::Debug for CreateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateRequest")
            .field("name", &self.name)
            .field("body", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// A `registry` secret's JSON value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrySecret {
    server: String,
    username: String,
    password: String,
}

/// Reveals and parses the spec's registry secret, for the pull only (design/10 §3.3). A missing,
/// unreadable or malformed secret is [`ToolHostError::RegistryAuth`].
pub async fn registry_credentials(
    secrets: &dyn ToolSecrets,
    spec: &ToolServerSpec,
) -> Result<Option<RegistryCredentials>, ToolHostError> {
    let Some(name) = &spec.registry_auth else {
        return Ok(None);
    };
    let (value, _version) = secrets
        .reveal(&spec.project, name, &RevealKey::new())
        .await
        .map_err(|_| ToolHostError::RegistryAuth)?;
    let RegistrySecret {
        server,
        username,
        password,
    } = serde_json::from_slice(value.expose()).map_err(|_| ToolHostError::RegistryAuth)?;
    Ok(Some(RegistryCredentials::new(server, username, password)))
}

/// Builds the hardened create request for `spec` on the verified `image`.
pub async fn build(
    secrets: &dyn ToolSecrets,
    spec: &ToolServerSpec,
    image: &ImageInfo,
    spec_hash: &SpecHash,
    ctx: &BuildContext,
    cfg: &ToolhostConfig,
) -> Result<CreateRequest, ToolHostError> {
    let user = effective_user(spec, image)?;
    check_resources(spec, cfg)?;
    let (mut env, prints) = env(secrets, spec, ctx).await?;
    let labels = ContainerLabels {
        tool_server: spec.id,
        project: spec.project,
        rev: ctx.rev,
        spec_hash: *spec_hash,
        probe: ctx.probe_id.clone(),
    };
    let body = ContainerCreateBody {
        image: Some(image.id.clone()),
        user: Some(user),
        // Each only when non-empty (owner decision 1(a) on PR #111): an empty `command` keeps the
        // image's entrypoint and cmd; a set one drops the image's cmd, so `args` are the only
        // arguments. Never a secret: credentials stay env.
        entrypoint: (!spec.command.is_empty()).then(|| spec.command.clone()),
        cmd: (!spec.args.is_empty()).then(|| spec.args.clone()),
        env: Some(std::mem::take(&mut *env)),
        labels: Some(labels.to_map()),
        host_config: Some(host_config(spec, cfg)),
        ..ContainerCreateBody::default()
    };
    let id = spec.id.to_lowercase();
    let name = format!(
        "arc-tool-{}-{}-{}-{id}",
        ctx.project_name, spec.name, ctx.rev
    );
    Ok(CreateRequest { name, body, prints })
}

/// Digits only (`u32::from_str` would also take a leading `+`), as a `u32`.
fn digits(s: &str) -> Option<u32> {
    let all_digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    all_digits.then(|| s.parse().ok()).flatten()
}

/// A numeric `uid` or `uid:gid`; the uid.
fn numeric_uid(user: &str) -> Option<u32> {
    match user.split_once(':') {
        Some((uid, gid)) => digits(gid).and(digits(uid)),
        None => digits(user),
    }
}

/// The user the container runs as (TLH-011). Fails closed: without `allow_root`, it must be a
/// numeric uid other than 0, from `run_as` or the image's `USER`. An empty `USER`, `root`, `0`
/// or a user *name* (whose uid Fort cannot know) is [`ToolHostError::RootImage`]; the author
/// sets `run_as` instead.
fn effective_user(spec: &ToolServerSpec, image: &ImageInfo) -> Result<String, ToolHostError> {
    let (user, uid) = match spec.run_as {
        Some((uid, gid)) => (format!("{uid}:{gid}"), Some(uid)),
        None => (image.user.clone(), numeric_uid(&image.user)),
    };
    match uid {
        Some(uid) if uid != 0 => Ok(user),
        _ if spec.allow_root && user.is_empty() => Ok("0".to_owned()),
        _ if spec.allow_root => Ok(user),
        _ => Err(ToolHostError::RootImage),
    }
}

/// Every limit is set, above 0 and within `[toolhost]`'s maximum.
fn check_resources(spec: &ToolServerSpec, cfg: &ToolhostConfig) -> Result<(), ToolHostError> {
    let r = &spec.resources;
    let ok = r.cpus_milli > 0
        && f64::from(r.cpus_milli) <= cfg.max_cpus * 1000.0
        && r.memory_mb > 0
        && r.memory_mb <= cfg.max_memory_mb
        && r.pids > 0
        && r.pids <= MAX_PIDS;
    ok.then_some(()).ok_or(ToolHostError::ResourceLimit)
}

/// A revealed credential as text: UTF-8 without NUL, which an env var cannot carry.
fn credential_text(value: &SecretValue) -> Result<&str, ToolHostError> {
    std::str::from_utf8(value.expose())
        .ok()
        .filter(|s| !s.contains('\0'))
        .ok_or(ToolHostError::SecretStore)
}

/// An env key Docker reads as exactly that key: not empty, no `=`, no NUL, not `FORT_*`.
fn env_key_ok(key: &str) -> bool {
    !key.is_empty() && !key.contains(['=', '\0']) && !key.starts_with(RESERVED_ENV_PREFIX)
}

/// `spec.env`, then each credential (and its fingerprint), then Fort's own variables. A key that is not
/// [`env_key_ok`] or repeats another, or a `spec.env` value holding NUL, is
/// [`ToolHostError::SecretStore`], so nothing can override `FORT_RELAY_TOKEN`.
async fn env(
    secrets: &dyn ToolSecrets,
    spec: &ToolServerSpec,
    ctx: &BuildContext,
) -> Result<(Zeroizing<Vec<String>>, Vec<Print>), ToolHostError> {
    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut env = Zeroizing::new(Vec::new());
    let mut prints = Vec::with_capacity(spec.credentials.len());
    for (key, value) in &spec.env {
        if !env_key_ok(key) || value.contains('\0') || !names.insert(key.as_str()) {
            return Err(ToolHostError::SecretStore);
        }
        env.push(entry(key, value));
    }
    for c in &spec.credentials {
        let key = c.env.as_str();
        if !env_key_ok(key) || !names.insert(key) {
            return Err(ToolHostError::SecretStore);
        }
        let missing = |e| match e {
            SecretError::NotFound => ToolHostError::SecretMissing(c.secret.clone()),
            _ => ToolHostError::SecretStore,
        };
        let (value, _version) = secrets
            .reveal(&spec.project, &c.secret, &RevealKey::new())
            .await
            .map_err(missing)?;
        prints.push(fingerprint(value.expose())?);
        env.push(entry(key, credential_text(&value)?));
    }
    env.push(entry("FORT_TOOL_SERVER", spec.name.as_str()));
    env.push(entry("FORT_PROJECT", ctx.project_name.as_str()));
    env.push(entry("FORT_RELAY_TOKEN", &ctx.relay_token));
    Ok((env, prints))
}

/// `key=value`, allocated once so no partial copy of a secret is left behind by a reallocation.
fn entry(key: &str, value: &str) -> String {
    let mut s = String::with_capacity(key.len() + 1 + value.len());
    s.push_str(key);
    s.push('=');
    s.push_str(value);
    s
}

/// The host config of design/10 §3.2.
fn host_config(spec: &ToolServerSpec, cfg: &ToolhostConfig) -> HostConfig {
    let r = &spec.resources;
    let memory = i64::from(r.memory_mb) * 1024 * 1024;
    HostConfig {
        network_mode: Some(cfg.network_name.clone()),
        port_bindings: Some(HashMap::new()),
        publish_all_ports: Some(false),
        binds: Some(Vec::new()),
        mounts: Some(Vec::new()),
        volumes_from: Some(Vec::new()),
        privileged: Some(false),
        cap_drop: Some(vec!["ALL".to_owned()]),
        cap_add: Some(Vec::new()),
        security_opt: Some(vec!["no-new-privileges:true".to_owned()]),
        readonly_rootfs: Some(true),
        tmpfs: Some(HashMap::from([(
            "/tmp".to_owned(),
            "rw,noexec,nosuid,nodev,size=64m".to_owned(),
        )])),
        nano_cpus: Some(i64::from(r.cpus_milli) * 1_000_000),
        memory: Some(memory),
        memory_swap: Some(memory),
        pids_limit: Some(i64::from(r.pids)),
        restart_policy: Some(RestartPolicy {
            name: Some(RestartPolicyNameEnum::NO),
            maximum_retry_count: None,
        }),
        log_config: Some(HostConfigLogConfig {
            typ: Some("json-file".to_owned()),
            config: Some(HashMap::from([
                ("max-size".to_owned(), format!("{}m", cfg.log_max_size_mb)),
                ("max-file".to_owned(), cfg.log_max_files.to_string()),
            ])),
        }),
        ipc_mode: Some("private".to_owned()),
        extra_hosts: Some(Vec::new()),
        ..HostConfig::default()
    }
}
