//! `FakeDocker` (M12b2a): the tool host's [`Docker`] interface in memory (design/10 §7). Every
//! call is recorded and can be made to `fail` (or `delay`); a pull yields the pinned digest unless
//! `wrong_digest`. `logs` honours [`LogsQuery`]; a `follow` stream gets each later `push_log`
//! until the container is removed or the receiver drops. `stop_container` emits `die` as Docker
//! does; `kill`, `vanish` and `move_ip` change a container behind Fort's back (M12b3b).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bollard::models::{ContainerCreateBody, NetworkCreateRequest};
use fort_toolhost::container::{
    ContainerEvent, ContainerInfo, Docker, DockerError, DockerStream, EventKind, ImageInfo,
    LogLine, LogsQuery, NetworkInfo, RegistryCredentials,
};
use tokio::sync::mpsc;

pub use crate::docker_hold::OpHold;

/// One [`Docker`] method, named after it.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DockerOp {
    StartupOutput,
    Ping,
    InspectNetwork,
    CreateNetwork,
    InspectImage,
    PullImage,
    RemoveImage,
    CreateContainer,
    StartContainer,
    StopContainer,
    RemoveContainer,
    InspectContainer,
    ListContainers,
    Events,
    Logs,
}

/// One recorded call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerCall {
    /// The method.
    pub op: DockerOp,
    /// Its name, reference, id or label argument.
    pub target: String,
    /// For a pull with credentials, the password it carried (plaintext: this is a fake).
    pub auth: Option<String>,
}

#[path = "docker_startup.rs"]
mod startup;

type EventTx = mpsc::Sender<Result<ContainerEvent, DockerError>>;
/// A follower's queue: unbounded, drained into its bounded stream by its own task, so a
/// full stream applies backpressure like Docker instead of losing lines.
type LogTx = mpsc::UnboundedSender<Result<LogLine, DockerError>>;

#[derive(Debug, Default)]
struct State {
    networks: HashMap<String, NetworkInfo>,
    images: HashMap<String, ImageInfo>,
    wrong_digest: HashSet<String>,
    containers: Vec<(ContainerInfo, ContainerCreateBody)>,
    failures: HashMap<DockerOp, DockerError>,
    calls: Vec<DockerCall>,
    stop_graces: Vec<Duration>,
    subscribers: Vec<(String, EventTx)>,
    logs: HashMap<String, Vec<(i64, LogLine)>>,
    followers: Vec<(String, LogTx)>,
    next: u32,
    delays: HashMap<DockerOp, Duration>,
    holds: HashMap<DockerOp, Arc<OpHold>>,
    error_first: u32,
}

/// The in-memory Docker. Clones share one state.
#[derive(Clone, Debug, Default)]
pub struct FakeDocker {
    state: Arc<Mutex<State>>,
}

/// `key` or `key=value` against a container's labels.
fn has_label(labels: &HashMap<String, String>, filter: &str) -> bool {
    match filter.split_once('=') {
        Some((k, v)) => labels.get(k).is_some_and(|x| x == v),
        None => labels.contains_key(filter),
    }
}

/// What `docker network inspect` shows for a network created from `req`.
fn network_info(req: &NetworkCreateRequest) -> NetworkInfo {
    let ipam = req
        .ipam
        .clone()
        .unwrap_or_default()
        .config
        .unwrap_or_default();
    NetworkInfo {
        driver: req.driver.clone().unwrap_or_default(),
        subnets: ipam.into_iter().filter_map(|c| c.subnet).collect(),
        options: req.options.clone().unwrap_or_default(),
        labels: req.labels.clone().unwrap_or_default(),
        ipv6: req.enable_ipv6.unwrap_or(false),
    }
}

impl FakeDocker {
    /// An empty Docker: no networks, images or containers.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a call; the scripted failure for `op`, if any.
    fn record(&self, op: DockerOp, target: &str, auth: Option<String>) -> Result<(), DockerError> {
        let mut s = self.lock();
        s.calls.push(DockerCall {
            op,
            target: target.to_owned(),
            auth,
        });
        s.failures.get(&op).map_or(Ok(()), |e| Err(*e))
    }

    /// Applies `f` to container `id` with a fresh counter value; `NotFound` if absent.
    fn update(&self, id: &str, f: impl FnOnce(&mut ContainerInfo, u32)) -> Result<(), DockerError> {
        let mut s = self.lock();
        s.next += 1;
        let n = s.next;
        let (c, _) = s
            .containers
            .iter_mut()
            .find(|(c, _)| c.id == id)
            .ok_or(DockerError::NotFound)?;
        f(c, n);
        Ok(())
    }

    /// Every later call of `op` fails with `e`.
    pub fn fail(&self, op: DockerOp, e: DockerError) {
        self.lock().failures.insert(op, e);
    }

    /// Undoes [`FakeDocker::fail`] for `op`.
    pub fn heal(&self, op: DockerOp) {
        self.lock().failures.remove(&op);
    }

    /// Pulls, creates, starts, stops and removes (`op`) take `d` of tokio time once recorded.
    pub fn delay(&self, op: DockerOp, d: Duration) {
        self.lock().delays.insert(op, d);
    }

    /// Holds the next pull, create or inspect (`op`) before it does anything, until
    /// [`OpHold::release`]. One-shot: later calls of `op` are not held.
    pub fn hold(&self, op: DockerOp) -> Arc<OpHold> {
        let h = Arc::new(OpHold::default());
        self.lock().holds.insert(op, h.clone());
        h
    }

    async fn held(&self, op: DockerOp) {
        let h = self.lock().holds.remove(&op);
        if let Some(h) = h {
            h.wait().await;
        }
    }

    async fn pause(&self, op: DockerOp) {
        let d = self.lock().delays.get(&op).copied();
        if let Some(d) = d {
            tokio::time::sleep(d).await;
        }
    }

    /// The next `n` `events()` calls return a stream whose first item is an error, as bollard
    /// does when the daemon is down.
    pub fn events_error_first(&self, n: u32) {
        self.lock().error_first = n;
    }

    /// Ends every events subscription.
    pub fn close_events(&self) {
        self.lock().subscribers.clear();
    }

    /// Container `id` exits with `exit_code`, and `die` is emitted.
    pub fn kill(&self, id: &str, exit_code: i64) {
        self.kill_silently(id, exit_code);
        self.emit_die(id, Some(exit_code));
    }

    /// Container `id` exits with `exit_code`, with no event.
    pub fn kill_silently(&self, id: &str, exit_code: i64) {
        let _ = self.update(id, |c, _| {
            (c.running, c.exit_code) = (false, Some(exit_code));
        });
    }

    /// Container `id` is removed behind Fort's back: `die` first, while its labels are known.
    pub fn vanish(&self, id: &str) {
        self.emit_die(id, Some(137));
        self.lock().containers.retain(|(c, _)| c.id != id);
    }

    /// Container `id` now has address `ip` (Docker restarted it), with no event.
    pub fn move_ip(&self, id: &str, ip: IpAddr) {
        let _ = self.update(id, |c, _| c.ip = Some(ip));
    }

    /// Every container still present, as `inspect` would show it (no call recorded).
    pub fn containers(&self) -> Vec<ContainerInfo> {
        self.lock()
            .containers
            .iter()
            .map(|(c, _)| c.clone())
            .collect()
    }

    fn emit_die(&self, id: &str, exit_code: Option<i64>) {
        let (id, kind) = (id.to_owned(), EventKind::Die);
        self.emit(&ContainerEvent {
            id,
            kind,
            exit_code,
        });
    }

    /// Makes `info` present locally as `reference`.
    pub fn with_image(&self, reference: &str, info: ImageInfo) {
        self.lock().images.insert(reference.to_owned(), info);
    }

    /// A pull of `reference` yields an image whose `RepoDigests` lack it.
    pub fn wrong_digest(&self, reference: &str) {
        self.lock().wrong_digest.insert(reference.to_owned());
    }

    /// Makes a network called `name` exist with `info`.
    pub fn with_network(&self, name: &str, info: NetworkInfo) {
        self.lock().networks.insert(name.to_owned(), info);
    }

    /// The lines `logs` returns for container `id`, all written at Unix time 0.
    pub fn with_logs(&self, id: &str, lines: Vec<LogLine>) {
        let lines = lines.into_iter().map(|l| (0, l)).collect();
        self.lock().logs.insert(id.to_owned(), lines);
    }

    /// Container `id` writes `line` at Unix time `at`; every `follow` stream of it gets it.
    pub fn push_log(&self, id: &str, at: i64, line: LogLine) {
        let mut s = self.lock();
        s.followers
            .retain(|(c, tx)| c != id || tx.send(Ok(line.clone())).is_ok());
        s.logs.entry(id.to_owned()).or_default().push((at, line));
    }

    /// Sends `event` to every subscriber whose label filter the container matches.
    pub fn emit(&self, event: &ContainerEvent) {
        let s = self.lock();
        let labels = s
            .containers
            .iter()
            .find(|(c, _)| c.id == event.id)
            .map(|(c, _)| c.labels.clone())
            .unwrap_or_default();
        for (label, tx) in &s.subscribers {
            if has_label(&labels, label) {
                let _ = tx.try_send(Ok(event.clone()));
            }
        }
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<DockerCall> {
        self.lock().calls.clone()
    }

    /// The grace each `stop_container` call asked for, in order.
    pub fn stop_graces(&self) -> Vec<Duration> {
        self.lock().stop_graces.clone()
    }

    /// Every call of `op` so far.
    pub fn calls_of(&self, op: DockerOp) -> Vec<DockerCall> {
        self.calls().into_iter().filter(|c| c.op == op).collect()
    }

    /// Every container still present: its name and the body it was created with.
    pub fn created(&self) -> Vec<(String, ContainerCreateBody)> {
        let s = self.lock();
        s.containers
            .iter()
            .map(|(c, b)| (c.name.clone(), b.clone()))
            .collect()
    }

    /// The network called `name`.
    pub fn network(&self, name: &str) -> Option<NetworkInfo> {
        self.lock().networks.get(name).cloned()
    }

    /// The image present as `reference`.
    pub fn image(&self, reference: &str) -> Option<ImageInfo> {
        self.lock().images.get(reference).cloned()
    }
}

#[async_trait]
impl Docker for FakeDocker {
    async fn ping(&self) -> Result<(), DockerError> {
        self.record(DockerOp::Ping, "", None)
    }

    async fn inspect_network(&self, name: &str) -> Result<Option<NetworkInfo>, DockerError> {
        self.record(DockerOp::InspectNetwork, name, None)?;
        Ok(self.network(name))
    }

    async fn create_network(&self, req: &NetworkCreateRequest) -> Result<(), DockerError> {
        self.record(DockerOp::CreateNetwork, &req.name, None)?;
        let mut s = self.lock();
        if s.networks.contains_key(&req.name) {
            return Err(DockerError::Failed);
        }
        s.networks.insert(req.name.clone(), network_info(req));
        Ok(())
    }

    async fn inspect_image(&self, reference: &str) -> Result<Option<ImageInfo>, DockerError> {
        self.record(DockerOp::InspectImage, reference, None)?;
        let s = self.lock();
        let by_id = || s.images.values().find(|i| i.id == reference);
        Ok(s.images.get(reference).or_else(by_id).cloned())
    }

    async fn pull_image(
        &self,
        reference: &str,
        auth: Option<&RegistryCredentials>,
    ) -> Result<(), DockerError> {
        self.held(DockerOp::PullImage).await;
        let password = auth.map(|a| a.password().to_owned());
        let r = self.record(DockerOp::PullImage, reference, password);
        self.pause(DockerOp::PullImage).await;
        r?;
        let mut s = self.lock();
        s.next += 1;
        let digest = if s.wrong_digest.contains(reference) {
            let repo = reference.split('@').next().unwrap_or_default();
            format!("{repo}@sha256:{}", "0".repeat(64))
        } else {
            reference.to_owned()
        };
        let info = ImageInfo {
            id: format!("sha256:{:064x}", s.next),
            repo_digests: vec![digest],
            user: "10001".to_owned(),
        };
        s.images.insert(reference.to_owned(), info);
        Ok(())
    }

    async fn remove_image(&self, reference: &str) -> Result<(), DockerError> {
        self.record(DockerOp::RemoveImage, reference, None)?;
        let mut s = self.lock();
        let before = s.images.len();
        s.images.retain(|k, i| k != reference && i.id != reference);
        if s.images.len() == before {
            return Err(DockerError::NotFound);
        }
        Ok(())
    }

    async fn create_container(
        &self,
        name: &str,
        body: &ContainerCreateBody,
    ) -> Result<String, DockerError> {
        self.held(DockerOp::CreateContainer).await;
        let r = self.record(DockerOp::CreateContainer, name, None);
        self.pause(DockerOp::CreateContainer).await;
        r?;
        let mut s = self.lock();
        if s.containers.iter().any(|(c, _)| c.name == name) {
            return Err(DockerError::Failed);
        }
        s.next += 1;
        let info = ContainerInfo {
            id: format!("c{:08x}", s.next),
            name: name.to_owned(),
            labels: body.labels.clone().unwrap_or_default(),
            running: false,
            exit_code: None,
            ip: None,
            image: body.image.clone().unwrap_or_default(),
        };
        let id = info.id.clone();
        s.containers.push((info, body.clone()));
        Ok(id)
    }

    async fn start_container(&self, id: &str) -> Result<(), DockerError> {
        let r = self.record(DockerOp::StartContainer, id, None);
        self.pause(DockerOp::StartContainer).await;
        r?;
        self.update(id, |c, n| {
            c.running = true;
            c.exit_code = None;
            let host = u8::try_from(n % 250 + 2).unwrap_or(2);
            c.ip = Some(IpAddr::V4(Ipv4Addr::new(172, 30, 0, host)));
        })
    }

    async fn stop_container(&self, id: &str, grace: Duration) -> Result<(), DockerError> {
        self.lock().stop_graces.push(grace);
        let r = self.record(DockerOp::StopContainer, id, None);
        self.pause(DockerOp::StopContainer).await;
        r?;
        self.update(id, |c, _| (c.running, c.exit_code) = (false, Some(0)))?;
        self.emit_die(id, Some(0));
        Ok(())
    }

    async fn remove_container(&self, id: &str) -> Result<(), DockerError> {
        let r = self.record(DockerOp::RemoveContainer, id, None);
        self.pause(DockerOp::RemoveContainer).await;
        r?;
        let mut s = self.lock();
        let before = s.containers.len();
        s.containers.retain(|(c, _)| c.id != id && c.name != id); // Docker takes either
        s.followers.retain(|(c, _)| c != id);
        if s.containers.len() == before {
            return Err(DockerError::NotFound);
        }
        Ok(())
    }

    async fn inspect_container(&self, id: &str) -> Result<Option<ContainerInfo>, DockerError> {
        self.held(DockerOp::InspectContainer).await;
        self.record(DockerOp::InspectContainer, id, None)?;
        let s = self.lock();
        let found = s
            .containers
            .iter()
            .find(|(c, _)| c.id == id || c.name == id);
        Ok(found.map(|(c, _)| c.clone()))
    }

    async fn list_containers(&self, label: &str) -> Result<Vec<ContainerInfo>, DockerError> {
        self.record(DockerOp::ListContainers, label, None)?;
        let s = self.lock();
        let found = s
            .containers
            .iter()
            .filter(|(c, _)| has_label(&c.labels, label));
        Ok(found.map(|(c, _)| c.clone()).collect())
    }

    async fn events(&self, label: &str) -> Result<DockerStream<ContainerEvent>, DockerError> {
        self.record(DockerOp::Events, label, None)?;
        let (tx, rx) = mpsc::channel(256);
        let mut s = self.lock();
        if s.error_first > 0 {
            s.error_first -= 1;
            let _ = tx.try_send(Err(DockerError::Unavailable));
        } else {
            s.subscribers.push((label.to_owned(), tx));
        }
        Ok(rx)
    }

    async fn startup_output(
        &self,
        id: &str,
    ) -> Result<fort_toolhost::container::StartupOutput, DockerError> {
        self.read_startup(id).await
    }

    /// `since` first, then the last `tail` of what is left (as Docker does).
    async fn logs(&self, id: &str, q: LogsQuery) -> Result<DockerStream<LogLine>, DockerError> {
        self.record(DockerOp::Logs, id, None)?;
        let mut s = self.lock();
        let all = s.logs.get(id).cloned().unwrap_or_default();
        let since = |at: &i64| q.since.is_none_or(|t| *at >= t);
        let lines: Vec<_> = all.into_iter().filter(|(at, _)| since(at)).collect();
        let tail = q
            .tail
            .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let skip = lines.len().saturating_sub(tail);
        let (tx, rx) = mpsc::channel(lines.len().max(256));
        for (_, line) in lines.into_iter().skip(skip) {
            let _ = tx.try_send(Ok(line));
        }
        if q.follow && s.containers.iter().any(|(c, _)| c.id == id) {
            let (queue, mut later) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                // Ends once the receiver drops, even with no line queued.
                while let Some(line) = tokio::select! {
                    () = tx.closed() => None,
                    line = later.recv() => line,
                } {
                    if tx.send(line).await.is_err() {
                        break;
                    }
                }
            });
            s.followers.push((id.to_owned(), queue));
        }
        Ok(rx)
    }
}
