//! The one Docker events stream for every tool-server actor (design/10 §3.4). Events are routed
//! by container id (`ContainerEvent` carries no labels); the router never blocks on an actor, and
//! an actor whose queue is full is marked `missed`, so it resyncs. Until a subscription is proven
//! (its first event, or 30 s without an error) `events_up` stays false and every health check
//! inspects its container first; after it, every actor resyncs. An event can only lower
//! readiness: only a health success republishes an endpoint.

use std::collections::HashMap;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::toolhost::ToolServerId;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep};

use crate::container::labels::managed_filter;
use crate::container::{ContainerEvent, Docker, DockerStream};

/// What the router hands an actor.
pub(crate) enum ActorEvent {
    Container(ContainerEvent),
    /// Inspect every container: the stream may have missed something.
    Resync,
}

struct Route {
    tx: mpsc::Sender<ActorEvent>,
    missed: Arc<AtomicBool>,
}

#[derive(Default)]
struct RouteMap {
    by_cid: HashMap<String, ToolServerId>,
    actors: HashMap<ToolServerId, Route>,
}

/// Container id → actor, and actor → its event queue.
#[derive(Default)]
pub(crate) struct Routes(Mutex<RouteMap>);

fn send(route: &Route, ev: ActorEvent) {
    if let Err(TrySendError::Full(_)) = route.tx.try_send(ev) {
        route.missed.store(true, Ordering::Release);
    }
}

impl Routes {
    fn lock(&self) -> MutexGuard<'_, RouteMap> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add_actor(
        &self,
        id: ToolServerId,
        tx: mpsc::Sender<ActorEvent>,
        missed: Arc<AtomicBool>,
    ) {
        self.lock().actors.insert(id, Route { tx, missed });
    }

    pub fn add(&self, cid: &str, id: ToolServerId) {
        self.lock().by_cid.insert(cid.to_owned(), id);
    }

    pub fn remove(&self, cid: &str) {
        self.lock().by_cid.remove(cid);
    }

    /// To the actor that owns the container; an unknown id is dropped.
    pub fn deliver(&self, ev: ContainerEvent) {
        let map = self.lock();
        let route = map.by_cid.get(&ev.id).and_then(|id| map.actors.get(id));
        if let Some(route) = route {
            send(route, ActorEvent::Container(ev));
        } else {
            tracing::debug!("docker event for a container no tool server owns");
        }
    }

    pub fn resync_all(&self) {
        for route in self.lock().actors.values() {
            send(route, ActorEvent::Resync);
        }
    }
}

const FIRST: Duration = Duration::from_secs(1);
const MAX: Duration = Duration::from_secs(30);
/// A stream up this long without an error counts as proven.
pub(crate) const HEALTHY_STREAM: Duration = Duration::from_secs(30);

/// The reopen backoff: 1 s doubling to 30 s, reset only on evidence of recovery.
pub(crate) struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self { next: FIRST }
    }
}

impl Backoff {
    pub fn failed(&mut self) -> Duration {
        let d = self.next;
        self.next = d.saturating_mul(2).min(MAX);
        d
    }

    pub fn reset(&mut self) {
        self.next = FIRST;
    }
}

/// Clears `events_up` when the router ends, however it ends.
struct UpGuard(Arc<AtomicBool>);

impl Drop for UpGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Router {
    routes: Arc<Routes>,
    up: Arc<AtomicBool>,
    stop: watch::Receiver<()>,
    warned: bool,
}

impl Router {
    /// The subscription is proven: health checks may rely on events, after one resync.
    fn proven(&mut self) {
        self.up.store(true, Ordering::Release);
        self.warned = false;
        self.routes.resync_all();
    }

    /// Reads one stream until it ends; `None` once the host is gone, else whether it delivered.
    async fn read(&mut self, rx: &mut DockerStream<ContainerEvent>) -> Option<bool> {
        let mut timer = pin!(sleep(HEALTHY_STREAM));
        let (mut ready, mut delivered) = (false, false);
        loop {
            let item = tokio::select! {
                _ = self.stop.changed() => return None,
                () = &mut timer, if !ready => {
                    ready = true;
                    self.proven();
                    continue;
                }
                item = rx.recv() => item,
            };
            let Some(Ok(ev)) = item else {
                return Some(delivered);
            };
            if !ready {
                ready = true;
                self.proven();
            }
            delivered = true;
            self.routes.deliver(ev);
        }
    }
}

impl Router {
    /// Waits `d`; `false` once the host is gone.
    async fn wait(&mut self, d: Duration) -> bool {
        tokio::select! {
            _ = self.stop.changed() => false,
            () = sleep(d) => true,
        }
    }

    /// One subscription; `None` once the host is gone, else whether it delivered an event.
    async fn subscribe(&mut self, docker: &dyn Docker, filter: &str) -> Option<bool> {
        let stream = tokio::select! {
            _ = self.stop.changed() => return None,
            s = docker.events(filter) => s,
        };
        match stream {
            Ok(mut rx) => self.read(&mut rx).await,
            Err(_) => Some(false),
        }
    }
}

/// The router: until `stop`'s sender (the host) is dropped.
pub(crate) async fn run(
    docker: Arc<dyn Docker>,
    routes: Arc<Routes>,
    up: Arc<AtomicBool>,
    stop: watch::Receiver<()>,
) {
    let _guard = UpGuard(up.clone());
    let mut r = Router {
        routes,
        up,
        stop,
        warned: false,
    };
    let (mut backoff, filter) = (Backoff::default(), managed_filter());
    loop {
        let opened = Instant::now();
        let Some(delivered) = r.subscribe(&*docker, &filter).await else {
            return;
        };
        r.up.store(false, Ordering::Release);
        if !std::mem::replace(&mut r.warned, true) {
            tracing::warn!(
                "docker events stream down; tool servers are inspected before each check"
            );
        }
        if delivered || opened.elapsed() >= HEALTHY_STREAM {
            backoff.reset();
        }
        if !r.wait(backoff.failed()).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::EventKind;

    // The reopen waits double to 30 s; only `reset` brings them back to 1 s.
    #[test]
    fn events_backoff_schedule() {
        let mut b = Backoff::default();
        let secs: Vec<u64> = (0..7).map(|_| b.failed().as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30]);
        b.reset();
        assert_eq!(b.failed(), FIRST);
    }

    // A full actor queue never blocks the router; the actor is marked to resync instead.
    #[test]
    fn routes_full_sets_missed() {
        let routes = Routes::default();
        let id = ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let (tx, mut rx) = mpsc::channel(1);
        let missed = Arc::new(AtomicBool::new(false));
        routes.add_actor(id, tx, missed.clone());
        routes.add("c1", id);
        let ev = |id: &str| ContainerEvent {
            id: id.to_owned(),
            kind: EventKind::Die,
            exit_code: None,
        };
        routes.deliver(ev("nobody"));
        assert!(rx.try_recv().is_err(), "an unknown id is dropped");
        routes.deliver(ev("c1"));
        routes.deliver(ev("c1"));
        assert!(missed.swap(false, Ordering::AcqRel));
        routes.resync_all();
        assert!(
            missed.load(Ordering::Acquire),
            "a full queue marks a resync too"
        );
        assert!(matches!(rx.try_recv(), Ok(ActorEvent::Container(_))));
    }
}
