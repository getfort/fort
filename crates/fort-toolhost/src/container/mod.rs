//! The Docker interface tool-server containers run through (design/10 §3.1–§3.4), the
//! container labels, the digest-checked image pull ([`image`]) and the hardened create request
//! ([`builder`]). [`Docker`] is implemented by [`bollard::BollardDocker`] and by
//! `fort_testkit`'s `FakeDocker`; create requests are bollard's own types, so tests see exactly
//! what Docker receives.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use ::bollard::models::{ContainerCreateBody, NetworkCreateRequest};
use async_trait::async_trait;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::host::ToolHostError;

pub mod bollard;
pub mod builder;
pub mod image;
pub mod labels;
mod startup_frames;
mod startup_http;
mod startup_io;
#[cfg(test)]
mod startup_output_tests;
#[cfg(test)]
mod startup_test_io;

/// A Docker call failed. Messages are fixed text: no Docker output, no secret value.
#[derive(thiserror::Error, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockerError {
    /// The object does not exist (HTTP 404).
    #[error("docker object not found")]
    NotFound,
    /// The daemon cannot be reached (socket missing, connection refused or reset).
    #[error("docker unavailable")]
    Unavailable,
    /// Docker or the registry refused the credentials (HTTP 401 or 403).
    #[error("docker refused the credentials")]
    Unauthorized,
    /// The call did not finish within its timeout.
    #[error("docker call timed out")]
    Timeout,
    /// The engine does not serve Engine API 1.48 (Docker Engine ≥ 28.0 is required).
    #[error("docker engine API version unsupported")]
    Unsupported,
    /// Any other failure.
    #[error("docker call failed")]
    Failed,
}

impl DockerError {
    /// `Unavailable` (and `Unsupported`, an unusable engine) and `Timeout` keep their meaning; any other failure is `otherwise`.
    pub fn toolhost(self, otherwise: ToolHostError) -> ToolHostError {
        match self {
            Self::Unavailable | Self::Unsupported => ToolHostError::DockerUnavailable,
            Self::Timeout => ToolHostError::DockerTimeout,
            Self::NotFound | Self::Unauthorized | Self::Failed => otherwise,
        }
    }
}

/// From `docker image inspect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageInfo {
    /// The image id; containers are created from it, never from a tag.
    pub id: String,
    /// `RepoDigests`: every `repo@sha256:…` the image is known by.
    pub repo_digests: Vec<String>,
    /// `Config.User`; empty means root.
    pub user: String,
}

/// From `docker network inspect`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkInfo {
    /// The driver.
    pub driver: String,
    /// Every IPAM subnet.
    pub subnets: Vec<String>,
    /// The driver options.
    pub options: HashMap<String, String>,
    /// The labels.
    pub labels: HashMap<String, String>,
    /// Whether IPv6 is enabled.
    pub ipv6: bool,
}

/// From `docker inspect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerInfo {
    /// The id.
    pub id: String,
    /// The name, without Docker's leading `/`.
    pub name: String,
    /// The labels.
    pub labels: HashMap<String, String>,
    /// Whether it is running.
    pub running: bool,
    /// The last run's exit code, once exited.
    pub exit_code: Option<i64>,
    /// Its address on `fort-tools`.
    pub ip: Option<IpAddr>,
    /// The image id it was created from.
    pub image: String,
}

/// A container event the lifecycle reacts to (design/10 §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// `start`.
    Start,
    /// `die`.
    Die,
    /// `oom`.
    Oom,
    /// `health_status: …`.
    HealthStatus,
    /// Any other action.
    Other,
}

/// One container event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerEvent {
    /// The container id.
    pub id: String,
    /// What happened.
    pub kind: EventKind,
    /// The exit code, for `die`.
    pub exit_code: Option<i64>,
}

/// Which container logs to read (design/10 §3.12).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogsQuery {
    /// Only the last `tail` lines; `None` = all.
    pub tail: Option<u32>,
    /// Only lines since this Unix time in seconds.
    pub since: Option<i64>,
    /// Keep streaming new lines.
    pub follow: bool,
}

/// One container log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// From stderr rather than stdout.
    pub stderr: bool,
    /// The text, lossily decoded as UTF-8.
    pub line: String,
}

/// Registry credentials for one pull (design/10 §3.3), from a `registry` tool secret: zeroised
/// on drop, `Debug` prints `[redacted]`, never written to a file.
pub struct RegistryCredentials {
    server: Zeroizing<String>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl RegistryCredentials {
    /// Wraps the three fields of a `registry` secret.
    pub fn new(server: String, username: String, password: String) -> Self {
        let z = Zeroizing::new;
        Self {
            server: z(server),
            username: z(username),
            password: z(password),
        }
    }

    /// The registry server.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The user name.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The password or token.
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for RegistryCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Results of a long-running Docker stream (events, logs).
pub type DockerStream<T> = mpsc::Receiver<Result<T, DockerError>>;

/// The Docker calls the tool host makes. Implementations own the timeouts
/// (`[toolhost].docker_timeout_secs`, and `pull_timeout_secs` for a pull).
#[async_trait]
pub trait Docker: Send + Sync {
    /// Checks that the daemon answers.
    async fn ping(&self) -> Result<(), DockerError>;
    /// The network called `name`, `None` if absent.
    async fn inspect_network(&self, name: &str) -> Result<Option<NetworkInfo>, DockerError>;
    /// Creates a network.
    async fn create_network(&self, req: &NetworkCreateRequest) -> Result<(), DockerError>;
    /// The image known as `reference` (or with that id), `None` if absent.
    async fn inspect_image(&self, reference: &str) -> Result<Option<ImageInfo>, DockerError>;
    /// Pulls `reference`, sending `auth` with this request only.
    async fn pull_image(
        &self,
        reference: &str,
        auth: Option<&RegistryCredentials>,
    ) -> Result<(), DockerError>;
    /// Removes an image by reference or id.
    async fn remove_image(&self, reference: &str) -> Result<(), DockerError>;
    /// Creates a container called `name`; returns its id.
    async fn create_container(
        &self,
        name: &str,
        body: &ContainerCreateBody,
    ) -> Result<String, DockerError>;
    /// Starts a container.
    async fn start_container(&self, id: &str) -> Result<(), DockerError>;
    /// SIGTERM, then SIGKILL after `grace`.
    async fn stop_container(&self, id: &str, grace: Duration) -> Result<(), DockerError>;
    /// Removes a container.
    async fn remove_container(&self, id: &str) -> Result<(), DockerError>;
    /// The container `id`, `None` if absent.
    async fn inspect_container(&self, id: &str) -> Result<Option<ContainerInfo>, DockerError>;
    /// Every container, running or not, carrying `label` (`key` or `key=value`).
    async fn list_containers(&self, label: &str) -> Result<Vec<ContainerInfo>, DockerError>;
    /// Events of containers carrying `label`, until the receiver is dropped.
    async fn events(&self, label: &str) -> Result<DockerStream<ContainerEvent>, DockerError>;
    /// Finite, bounded raw startup output; ownership and redaction remain host responsibilities.
    async fn startup_output(&self, id: &str) -> Result<StartupOutput, DockerError>;
    /// The logs of container `id`.
    async fn logs(&self, id: &str, q: LogsQuery) -> Result<DockerStream<LogLine>, DockerError>;
}

/// Bounded raw startup bytes, never a verified or redacted log snapshot.
pub struct StartupOutput {
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
}
impl StartupOutput {
    /// Copies only checked bounded parts; never validates ownership or creates a log lease.
    pub fn try_from_parts(stdout: &[u8], stderr: &[u8]) -> Result<Self, DockerError> {
        if stdout.len() > 65_536
            || stderr.len() > 65_536
            || stdout
                .len()
                .checked_add(stderr.len())
                .is_none_or(|n| n > 131_072)
        {
            return Err(DockerError::Failed);
        }
        let mut out = Zeroizing::new(Vec::new());
        let mut err = Zeroizing::new(Vec::new());
        out.try_reserve_exact(stdout.len())
            .map_err(|_| DockerError::Failed)?;
        err.try_reserve_exact(stderr.len())
            .map_err(|_| DockerError::Failed)?;
        out.extend_from_slice(stdout);
        err.extend_from_slice(stderr);
        Ok(Self {
            stdout: out,
            stderr: err,
        })
    }
    pub(crate) fn parts(&self) -> (&[u8], &[u8]) {
        (&self.stdout, &self.stderr)
    }
}
impl fmt::Debug for StartupOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StartupOutput([redacted])")
    }
}
