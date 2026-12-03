//! [`Docker`] over bollard and the local socket. This adapter owns the timeouts: every call is
//! bounded by `docker_timeout_secs` (a stop by that plus its grace) and a pull by
//! `pull_timeout_secs`, so callers need none (design/10 §4). Errors carry no Docker text.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::time::Duration;

use ::bollard::auth::DockerCredentials;
use ::bollard::container::LogOutput;
use ::bollard::errors::Error;
use ::bollard::models::{
    ContainerCreateBody, ContainerInspectResponse, EventMessage, ImageInspect,
    NetworkCreateRequest, NetworkInspect,
};
use ::bollard::query_parameters::{
    CreateContainerOptions, CreateImageOptions, EventsOptions, ListContainersOptions, LogsOptions,
    RemoveContainerOptions, RemoveImageOptions, StopContainerOptions,
};
use ::bollard::{ClientVersion, Docker as Client};
use async_trait::async_trait;
use futures_core::Stream;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::ToolhostConfig;
use crate::container::{
    ContainerEvent, ContainerInfo, Docker, DockerError, DockerStream, EventKind, ImageInfo,
    LogLine, LogsQuery, NetworkInfo, RegistryCredentials,
};

/// The Engine API version Fort speaks: Docker Engine 28.0's, the v0 baseline (design/11 §1).
pub const API_VERSION: &ClientVersion = &ClientVersion {
    major_version: 1,
    minor_version: 48,
};

/// Whether an engine reporting API range `min..=max` serves [`API_VERSION`]; an absent or
/// unparsable bound fails closed.
pub fn serves_api(min: Option<&str>, max: Option<&str>) -> bool {
    let parse = |v: Option<&str>| {
        let (major, minor) = v?.split_once('.')?;
        Some((major.parse::<usize>().ok()?, minor.parse::<usize>().ok()?))
    };
    let want = (API_VERSION.major_version, API_VERSION.minor_version);
    matches!((parse(min), parse(max)), (Some(lo), Some(hi)) if lo <= want && want <= hi)
}

/// The [`DockerError`] class of a bollard error.
pub fn map_error(e: &Error) -> DockerError {
    match e {
        Error::DockerResponseServerError { status_code, .. } => match status_code {
            404 => DockerError::NotFound,
            401 | 403 => DockerError::Unauthorized,
            _ => DockerError::Failed,
        },
        Error::RequestTimeoutError => DockerError::Timeout,
        Error::SocketNotFoundError(_)
        | Error::IOError { .. }
        | Error::HyperResponseError { .. }
        | Error::HyperLegacyError { .. } => DockerError::Unavailable,
        _ => DockerError::Failed,
    }
}

/// Runs `call` within `limit`; bollard's own timeout covers only the response headers.
async fn bounded<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, Error>> + Send,
) -> Result<T, DockerError> {
    match tokio::time::timeout(limit, call).await {
        Ok(r) => r.map_err(|e| map_error(&e)),
        Err(_) => Err(DockerError::Timeout),
    }
}

/// The next item of a pinned stream.
async fn next<S: Stream + ?Sized>(s: &mut Pin<Box<S>>) -> Option<S::Item> {
    poll_fn(|cx| s.as_mut().poll_next(cx)).await
}

/// `Ok(None)` for a 404.
fn absent<T>(r: Result<T, DockerError>) -> Result<Option<T>, DockerError> {
    match r {
        Err(DockerError::NotFound) => Ok(None),
        r => r.map(Some),
    }
}

/// Forwards a bollard stream into a channel until it ends or the receiver is dropped; with a
/// `limit`, the whole read is bounded and ends with one [`DockerError::Timeout`].
fn forward<S, T, U>(stream: S, map: fn(T) -> Option<U>, limit: Option<Duration>) -> DockerStream<U>
where
    S: Stream<Item = Result<T, Error>> + Send + 'static,
    T: Send + 'static,
    U: Send + 'static,
{
    let (tx, rx) = mpsc::channel(256);
    let deadline = limit.map(|l| Instant::now() + l);
    tokio::spawn(pump(stream, map, tx, deadline));
    rx
}

/// The body of [`forward`]. A dropped receiver ends it (and drops `stream`) at once, not at the
/// next send; a passed `deadline` drops `stream` and sends one [`DockerError::Timeout`].
async fn pump<S, T, U>(
    stream: S,
    map: fn(T) -> Option<U>,
    tx: mpsc::Sender<Result<U, DockerError>>,
    deadline: Option<Instant>,
) where
    S: Stream<Item = Result<T, Error>>,
{
    let mut stream = Box::pin(stream);
    let expiry = async {
        match deadline {
            Some(d) => tokio::time::sleep_until(d).await,
            None => std::future::pending().await,
        }
    };
    let mut expiry = pin!(expiry);
    loop {
        let item = tokio::select! {
            () = tx.closed() => return,
            () = &mut expiry => break,
            item = next(&mut stream) => item,
        };
        let out = match item.map(|r| r.map(map)) {
            None => return,
            Some(Ok(None)) => continue,
            Some(Ok(Some(u))) => Ok(u),
            Some(Err(e)) => Err(map_error(&e)),
        };
        tokio::select! {
            sent = tx.send(out) => if sent.is_err() { return },
            () = &mut expiry => break,
        }
    }
    drop(stream);
    let _ = tx.send(Err(DockerError::Timeout)).await;
}

fn network_info(n: NetworkInspect) -> NetworkInfo {
    let subnets = n.ipam.and_then(|i| i.config).unwrap_or_default();
    NetworkInfo {
        driver: n.driver.unwrap_or_default(),
        subnets: subnets.into_iter().filter_map(|c| c.subnet).collect(),
        options: n.options.unwrap_or_default(),
        labels: n.labels.unwrap_or_default(),
        ipv6: n.enable_ipv6.unwrap_or(false),
    }
}

/// An image without an id cannot be pinned: [`DockerError::Failed`].
fn image_info(i: ImageInspect) -> Result<ImageInfo, DockerError> {
    let id =
        i.id.filter(|id| !id.is_empty())
            .ok_or(DockerError::Failed)?;
    Ok(ImageInfo {
        id,
        repo_digests: i.repo_digests.unwrap_or_default(),
        user: i.config.and_then(|c| c.user).unwrap_or_default(),
    })
}

fn event(m: EventMessage) -> Option<ContainerEvent> {
    let actor = m.actor?;
    let kind = match m.action.as_deref().unwrap_or_default() {
        "start" => EventKind::Start,
        "die" => EventKind::Die,
        "oom" => EventKind::Oom,
        a if a.starts_with("health_status") => EventKind::HealthStatus,
        _ => EventKind::Other,
    };
    let exit_code = actor.attributes.as_ref().and_then(|a| a.get("exitCode"));
    Some(ContainerEvent {
        id: actor.id?,
        kind,
        exit_code: exit_code.and_then(|c| c.parse().ok()),
    })
}

fn log_line(o: &LogOutput) -> LogLine {
    LogLine {
        stderr: matches!(o, LogOutput::StdErr { .. }),
        line: String::from_utf8_lossy(o.as_ref()).into_owned(),
    }
}

fn label_filter(label: &str) -> HashMap<String, Vec<String>> {
    HashMap::from([("label".to_owned(), vec![label.to_owned()])])
}

/// The `log`/`tracing` targets of the Docker client stack (bollard and the hyper crates under
/// it). At DEBUG and TRACE bollard logs whole request bodies and decoded responses, and a
/// create body carries credential env values and `FORT_RELAY_TOKEN`; so a daemon's log filter
/// must cap every target here at WARN (SEC-002). `fortd` does.
pub const DOCKER_CLIENT_LOG_TARGETS: &[&str] =
    &["bollard", "hyper", "hyper_util", "hyperlocal", "h2"];

/// Docker over its unix socket.
///
/// bollard logs request payloads at DEBUG through the `log` facade, which the daemon's
/// subscriber forwards; those payloads hold secrets. Its log filter therefore caps
/// [`DOCKER_CLIENT_LOG_TARGETS`] at WARN (SEC-002; `fortd`'s `log_filter`).
#[derive(Clone, Debug)]
pub struct BollardDocker {
    client: Client,
    timeout: Duration,
    pull_timeout: Duration,
    network: String,
    socket: std::path::PathBuf,
}

impl BollardDocker {
    /// Connects to `[toolhost].docker_socket` at [`API_VERSION`] and checks, within
    /// `docker_timeout_secs`, that the engine serves it (else [`DockerError::Unsupported`]).
    /// bollard's own default (1.53) is newer than Docker 28 accepts, and its negotiation
    /// request is sent at that version, so the client is pinned instead.
    pub async fn connect(cfg: &ToolhostConfig) -> Result<Self, DockerError> {
        let path = cfg.docker_socket.to_str().ok_or(DockerError::Unavailable)?;
        let secs = u64::from(cfg.docker_timeout_secs);
        let client =
            Client::connect_with_unix(path, secs, API_VERSION).map_err(|e| map_error(&e))?;
        let timeout = Duration::from_secs(secs);
        let v = bounded(timeout, client.version()).await?;
        if !serves_api(v.min_api_version.as_deref(), v.api_version.as_deref()) {
            return Err(DockerError::Unsupported);
        }
        Ok(Self {
            client,
            timeout,
            pull_timeout: Duration::from_secs(u64::from(cfg.pull_timeout_secs)),
            network: cfg.network_name.clone(),
            socket: cfg.docker_socket.clone(),
        })
    }

    fn info(&self, c: ContainerInspectResponse) -> ContainerInfo {
        let state = c.state.unwrap_or_default();
        let running = state.running.unwrap_or(false);
        let networks = c.network_settings.and_then(|n| n.networks);
        let ip = networks
            .as_ref()
            .and_then(|n| n.get(&self.network)?.ip_address.as_deref());
        let name = c.name.unwrap_or_default();
        ContainerInfo {
            id: c.id.unwrap_or_default(),
            name: name.trim_start_matches('/').to_owned(),
            labels: c.config.and_then(|cfg| cfg.labels).unwrap_or_default(),
            running,
            exit_code: if running { None } else { state.exit_code },
            ip: ip.and_then(|ip| ip.parse().ok()),
            image: c.image.unwrap_or_default(),
        }
    }
}

#[async_trait]
impl Docker for BollardDocker {
    async fn ping(&self) -> Result<(), DockerError> {
        bounded(self.timeout, self.client.ping()).await.map(drop)
    }

    async fn inspect_network(&self, name: &str) -> Result<Option<NetworkInfo>, DockerError> {
        let r = bounded(self.timeout, self.client.inspect_network(name, None)).await;
        absent(r).map(|n| n.map(network_info))
    }

    async fn create_network(&self, req: &NetworkCreateRequest) -> Result<(), DockerError> {
        let call = self.client.create_network(req.clone());
        bounded(self.timeout, call).await.map(drop)
    }

    async fn inspect_image(&self, reference: &str) -> Result<Option<ImageInfo>, DockerError> {
        let r = bounded(self.timeout, self.client.inspect_image(reference)).await;
        absent(r)?.map(image_info).transpose()
    }

    async fn pull_image(
        &self,
        reference: &str,
        auth: Option<&RegistryCredentials>,
    ) -> Result<(), DockerError> {
        let opts = CreateImageOptions {
            from_image: Some(reference.to_owned()),
            ..CreateImageOptions::default()
        };
        let creds = auth.map(|a| DockerCredentials {
            username: Some(a.username().to_owned()),
            password: Some(a.password().to_owned()),
            serveraddress: Some(a.server().to_owned()),
            ..DockerCredentials::default()
        });
        // bollard's own header timeout must allow the pull too, not just `docker_timeout_secs`.
        let client = self.client.clone().with_timeout(self.pull_timeout);
        let mut stream = Box::pin(client.create_image(Some(opts), None, creds));
        let drain = async {
            while let Some(item) = next(&mut stream).await {
                item?;
            }
            Ok(())
        };
        bounded(self.pull_timeout, drain).await
    }

    async fn remove_image(&self, reference: &str) -> Result<(), DockerError> {
        let opts = Some(RemoveImageOptions::default());
        let call = self.client.remove_image(reference, opts, None);
        bounded(self.timeout, call).await.map(drop)
    }

    async fn create_container(
        &self,
        name: &str,
        body: &ContainerCreateBody,
    ) -> Result<String, DockerError> {
        let opts = CreateContainerOptions {
            name: Some(name.to_owned()),
            ..CreateContainerOptions::default()
        };
        let call = self.client.create_container(Some(opts), body.clone());
        bounded(self.timeout, call).await.map(|r| r.id)
    }

    async fn start_container(&self, id: &str) -> Result<(), DockerError> {
        bounded(self.timeout, self.client.start_container(id, None)).await
    }

    async fn stop_container(&self, id: &str, grace: Duration) -> Result<(), DockerError> {
        let opts = StopContainerOptions {
            t: Some(i32::try_from(grace.as_secs()).unwrap_or(i32::MAX)),
            signal: None,
        };
        // bollard's response-header timeout is per client: this call needs the grace too.
        let limit = self.timeout.saturating_add(grace);
        let client = self.client.clone().with_timeout(limit);
        bounded(limit, client.stop_container(id, Some(opts))).await
    }

    async fn remove_container(&self, id: &str) -> Result<(), DockerError> {
        let opts = RemoveContainerOptions {
            force: true,
            ..RemoveContainerOptions::default()
        };
        bounded(self.timeout, self.client.remove_container(id, Some(opts))).await
    }

    async fn inspect_container(&self, id: &str) -> Result<Option<ContainerInfo>, DockerError> {
        let r = bounded(self.timeout, self.client.inspect_container(id, None)).await;
        absent(r).map(|c| c.map(|c| self.info(c)))
    }

    /// Lists ids, then inspects each (skipping any removed meanwhile), all in one timeout.
    async fn list_containers(&self, label: &str) -> Result<Vec<ContainerInfo>, DockerError> {
        let opts = ListContainersOptions {
            all: true,
            filters: Some(label_filter(label)),
            ..ListContainersOptions::default()
        };
        let all = async {
            let list = bounded(self.timeout, self.client.list_containers(Some(opts))).await?;
            let mut out = Vec::with_capacity(list.len());
            for id in list.into_iter().filter_map(|c| c.id) {
                out.extend(self.inspect_container(&id).await?);
            }
            Ok(out)
        };
        tokio::time::timeout(self.timeout, all)
            .await
            .unwrap_or(Err(DockerError::Timeout))
    }

    async fn events(&self, label: &str) -> Result<DockerStream<ContainerEvent>, DockerError> {
        let mut filters = label_filter(label);
        filters.insert("type".to_owned(), vec!["container".to_owned()]);
        let opts = EventsOptions {
            filters: Some(filters),
            ..EventsOptions::default()
        };
        Ok(forward(self.client.events(Some(opts)), event, None))
    }

    async fn startup_output(&self, id: &str) -> Result<super::StartupOutput, DockerError> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let io = tokio::time::timeout_at(deadline, tokio::net::UnixStream::connect(&self.socket))
            .await
            .map_err(|_| DockerError::Timeout)?
            .map_err(|_| DockerError::Unavailable)?;
        super::startup_http::capture_http(io, id, deadline).await
    }

    async fn logs(&self, id: &str, q: LogsQuery) -> Result<DockerStream<LogLine>, DockerError> {
        let opts = LogsOptions {
            follow: q.follow,
            stdout: true,
            stderr: true,
            since: q.since.map_or(0, |s| i32::try_from(s).unwrap_or(i32::MAX)),
            tail: q.tail.map_or_else(|| "all".to_owned(), |t| t.to_string()),
            ..LogsOptions::default()
        };
        // A finite read is one call: bounded like any other (a follow runs until dropped).
        let limit = (!q.follow).then_some(self.timeout);
        let stream = self.client.logs(id, Some(opts));
        Ok(forward(stream, |o| Some(log_line(&o)), limit))
    }
}

#[cfg(test)]
#[path = "bollard_tests.rs"]
mod tests;
