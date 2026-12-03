//! Docker `die` events, restarts with backoff, the Unhealthy restart, `CrashLoop`, resync and the
//! address change (design/10 §3.4). A `die` withdraws a published endpoint before its `inspect`;
//! a restarted container comes back only through a health success. While `stopping`, events and
//! resyncs do nothing: a `remove` that failed is retried only by another `remove`.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use fort_config::toolhost::ToolhostConfig;
use fort_core::ledger::payload::{EntryBody, ToolRestartCause, ToolServerRestarted};
use fort_core::toolhost::{ToolHostErrorKind as Kind, ToolServerState as S};
use tokio::time::Instant;

use crate::actor::{Actor, Phase, Slot};
use crate::checks::START_POLL;
use crate::container::{ContainerInfo, DockerError, EventKind};
use crate::events::ActorEvent;

/// What an `inspect` says about a container Fort runs at `addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    Same,
    Moved(IpAddr),
    Exited(Option<i64>),
    Gone,
    Unknown,
}

pub(crate) fn classify(r: Result<Option<ContainerInfo>, DockerError>, addr: SocketAddr) -> Seen {
    match r {
        Ok(None) | Err(DockerError::NotFound) => Seen::Gone,
        Err(_) => Seen::Unknown,
        Ok(Some(i)) if !i.running => Seen::Exited(i.exit_code),
        Ok(Some(i)) => match i.ip {
            Some(ip) if ip != addr.ip() => Seen::Moved(ip),
            Some(_) => Seen::Same,
            None => Seen::Unknown,
        },
    }
}

/// A draining rev no longer serves: only its disappearance changes it.
pub(crate) fn drain_forgets(seen: Seen) -> bool {
    seen == Seen::Gone
}

/// The wait before restart number `k` (from 1): `initial × 2^(k−1)`, at most the maximum.
pub(crate) fn backoff(cfg: &ToolhostConfig, k: usize) -> Duration {
    let shift = u32::try_from(k.saturating_sub(1))
        .unwrap_or(u32::MAX)
        .min(31);
    let ms = u64::from(cfg.restart_backoff_initial_ms).saturating_mul(1 << shift);
    let max = Duration::from_secs(u64::from(cfg.restart_backoff_max_secs));
    Duration::from_millis(ms).min(max)
}

pub(crate) fn prune(window: &mut VecDeque<Instant>, now: Instant, span: Duration) {
    while window
        .front()
        .is_some_and(|t| now.duration_since(*t) >= span)
    {
        window.pop_front();
    }
}

impl Actor {
    pub(crate) async fn on_event(&mut self, ev: ActorEvent) {
        if self.stopping {
            return; // teardown only
        }
        let e = match ev {
            ActorEvent::Resync => return self.resync().await,
            ActorEvent::Container(e) if e.kind == EventKind::Die => e,
            ActorEvent::Container(_) => return,
        };
        let Some(slot) = self.slot_of(&e.id) else {
            return;
        };
        let Some(r) = self.slot(slot) else {
            return;
        };
        let down = matches!(
            r.phase,
            Phase::Restarting | Phase::CrashLoop | Phase::Draining
        );
        if down {
            return;
        }
        let published = slot == Slot::Serving && r.phase == Phase::Healthy;
        let addr = r.serving.addr;
        if published {
            self.endpoint(false); // before the inspect, which may hang or fail
        }
        let docker = self.shared.deps.docker.clone();
        match classify(docker.inspect_container(&e.id).await, addr) {
            Seen::Same if published => {
                if let Some(r) = self.slot_mut(slot) {
                    r.enter_starting(true, START_POLL);
                }
                self.publish().await;
            }
            Seen::Same => {}
            Seen::Moved(ip) => self.address_change(slot, ip).await,
            Seen::Gone => self.vanished(slot).await,
            Seen::Exited(code) => self.died(slot, code).await,
            Seen::Unknown => self.died(slot, e.exit_code).await,
        }
    }

    pub(crate) async fn died(&mut self, slot: Slot, exit: Option<i64>) {
        let Some(r) = self.slot(slot) else {
            return;
        };
        let (rev, served) = (r.rev, r.served);
        match slot {
            Slot::Next => self.replace_failed(rev, Kind::HealthTimeout).await,
            Slot::Serving if !served => self.failed(Some(rev), Kind::HealthTimeout).await,
            Slot::Serving => self.schedule_restart(ToolRestartCause::Crash, exit).await,
            Slot::Draining => {}
        }
    }

    /// The serving rev goes down: withdrawn first, then a backoff restart or `CrashLoop`.
    pub(crate) async fn schedule_restart(&mut self, cause: ToolRestartCause, exit: Option<i64>) {
        if self.stopping {
            return;
        }
        self.endpoint(false);
        let shared = self.shared.clone();
        let cfg = &shared.deps.config;
        let (now, span) = (
            Instant::now(),
            Duration::from_secs(u64::from(cfg.crashloop_window_secs)),
        );
        let limit = usize::try_from(cfg.crashloop_restarts).unwrap_or(usize::MAX);
        let Some(r) = self.running.as_mut() else {
            return;
        };
        prune(&mut r.window, now, span);
        // This incident's cause and exit code, before CrashLoop too: its retry records them.
        (r.restart_cause, r.exit_code) = (cause, exit);
        if r.crash_looping || r.window.len() >= limit {
            return self.enter_crashloop().await;
        }
        // Only the first Unhealthy restart is immediate; a failed attempt (already Restarting)
        // backs off like a crash, so a short Docker outage cannot use up the restarts at once.
        let immediate = cause == ToolRestartCause::Unhealthy && r.phase != Phase::Restarting;
        r.phase = Phase::Restarting;
        let wait = backoff(cfg, r.window.len().saturating_add(1));
        r.due = Some(if immediate { now } else { now + wait });
        self.publish().await;
    }

    async fn enter_crashloop(&mut self) {
        let shared = self.shared.clone();
        let retry = Duration::from_secs(u64::from(shared.deps.config.crashloop_retry_secs));
        let Some(r) = self.running.as_mut() else {
            return;
        };
        let first = !r.crash_looping;
        (r.phase, r.crash_looping, r.due) = (Phase::CrashLoop, true, Some(Instant::now() + retry));
        let rev = r.rev;
        self.last_error = Some(Kind::CrashLoop);
        self.publish().await;
        if first {
            self.record_failed(Some(rev), Kind::CrashLoop).await;
            tracing::warn!(tool_server = %self.id, "tool server crash-looping");
        }
    }

    /// A Restarting or `CrashLoop` timer fired: stop and start the same container (same rev, same
    /// token); the endpoint comes back only through a health success.
    pub(crate) async fn relaunch(&mut self) {
        if self.stopping {
            return;
        }
        let shared = self.shared.clone();
        let (docker, cfg) = (&shared.deps.docker, &shared.deps.config);
        let grace = Duration::from_secs(u64::from(cfg.stop_grace_secs));
        let Some(r) = self.running.as_mut() else {
            return;
        };
        if !r.crash_looping {
            r.window.push_back(Instant::now());
        }
        r.restarts = r.restarts.saturating_add(1);
        let (cid, cause, exit) = (r.container_id.clone(), r.restart_cause, r.exit_code);
        // Its `die`, if any, is stale by the time the actor reads it (the container runs again).
        let _ = docker.stop_container(&cid, grace).await;
        match docker.start_container(&cid).await {
            Err(DockerError::NotFound) => return self.vanished(Slot::Serving).await,
            Err(_) => return self.schedule_restart(cause, exit).await,
            Ok(()) => {}
        }
        let ip = docker
            .inspect_container(&cid)
            .await
            .ok()
            .flatten()
            .and_then(|i| i.ip);
        let Some(ip) = ip else {
            return self.schedule_restart(cause, exit).await;
        };
        let Some(r) = self.running.as_mut() else {
            return;
        };
        if ip != r.serving.addr.ip() {
            r.serving = r.serving.with_addr(SocketAddr::new(ip, r.spec.port));
        }
        r.enter_starting(false, START_POLL);
        r.unhealthy_since = None;
        let exit_code = r.exit_code.and_then(|c| i32::try_from(c).ok());
        let body = ToolServerRestarted {
            rev: r.rev,
            container_id: cid,
            previous_container_id: None,
            exit_code,
            restarts: r.restarts,
            cause,
        };
        self.publish().await;
        self.record(EntryBody::ToolServerRestarted(body)).await;
    }

    pub(crate) async fn vanished(&mut self, slot: Slot) {
        match slot {
            Slot::Serving => {
                self.endpoint(false);
                let Some(r) = self.running.take() else {
                    return;
                };
                self.shared.routes.remove(&r.container_id);
                // A pending N+1 stays: it is now the first-deploy candidate.
                (self.state, self.last_error, self.update) =
                    (S::Failed, Some(Kind::DockerUnavailable), None);
                self.publish().await;
                self.record_failed(Some(r.rev), Kind::DockerUnavailable)
                    .await;
            }
            Slot::Next => {
                let rev = self.slot(slot).map_or(0, |r| r.rev);
                self.replace_failed(rev, Kind::DockerUnavailable).await;
            }
            Slot::Draining => {
                if let Some(r) = self.draining.take() {
                    self.shared.routes.remove(&r.container_id);
                }
            }
        }
    }

    /// Docker restarted the container behind Fort's back: recheck at the new address.
    pub(crate) async fn address_change(&mut self, slot: Slot, ip: IpAddr) {
        if self.stopping || slot == Slot::Draining {
            return;
        }
        let served = slot == Slot::Serving && self.running.as_ref().is_some_and(|r| r.served);
        if served {
            self.endpoint(false);
        }
        let Some(r) = self.slot_mut(slot) else {
            return;
        };
        r.serving = r.serving.with_addr(SocketAddr::new(ip, r.spec.port));
        r.enter_starting(true, START_POLL);
        if slot == Slot::Serving {
            self.publish().await;
        }
    }

    /// After the events stream (re)opens, or a missed event: inspect every container.
    pub(crate) async fn resync(&mut self) {
        if self.stopping {
            return;
        }
        for slot in [Slot::Serving, Slot::Next] {
            let down = |p: Phase| matches!(p, Phase::Restarting | Phase::CrashLoop);
            if self.slot(slot).is_some_and(|r| !down(r.phase)) {
                self.inspect_slot(slot).await;
            }
        }
        let Some(r) = self.draining.as_ref() else {
            return;
        };
        let (cid, addr) = (r.container_id.clone(), r.serving.addr);
        let docker = self.shared.deps.docker.clone();
        if drain_forgets(classify(docker.inspect_container(&cid).await, addr)) {
            self.vanished(Slot::Draining).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn info(running: bool, ip: &str) -> ContainerInfo {
        ContainerInfo {
            id: "c".into(),
            name: "n".into(),
            labels: HashMap::new(),
            running,
            exit_code: (!running).then_some(1),
            ip: Some(ip.parse().unwrap()),
            image: String::new(),
        }
    }

    #[test]
    fn classify_outcomes() {
        let addr: SocketAddr = "172.30.0.2:8080".parse().unwrap();
        assert_eq!(classify(Ok(None), addr), Seen::Gone);
        assert_eq!(classify(Err(DockerError::NotFound), addr), Seen::Gone);
        assert_eq!(classify(Err(DockerError::Timeout), addr), Seen::Unknown);
        let exited = classify(Ok(Some(info(false, "172.30.0.2"))), addr);
        assert_eq!(exited, Seen::Exited(Some(1)));
        let moved = classify(Ok(Some(info(true, "172.30.0.9"))), addr);
        assert_eq!(moved, Seen::Moved("172.30.0.9".parse().unwrap()));
        assert_eq!(
            classify(Ok(Some(info(true, "172.30.0.2"))), addr),
            Seen::Same
        );
    }

    // A draining rev keeps its phase, deadline and timer for every outcome but its disappearance.
    #[test]
    fn resync_during_drain_keeps_deadline() {
        let ip = "172.30.0.9".parse().unwrap();
        for seen in [
            Seen::Moved(ip),
            Seen::Exited(None),
            Seen::Same,
            Seen::Unknown,
        ] {
            assert!(!drain_forgets(seen));
        }
        assert!(drain_forgets(Seen::Gone));
    }

    #[test]
    fn restart_backoff_schedule() {
        let cfg = ToolhostConfig::default();
        let secs: Vec<u64> = (1..=8).map(|k| backoff(&cfg, k).as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(backoff(&cfg, usize::MAX), Duration::from_mins(1));
    }

    #[test]
    fn crash_window_counts() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut w: VecDeque<Instant> = [0, 150, 300, 450, 599].into_iter().map(at).collect();
        let span = Duration::from_mins(10);
        prune(&mut w, at(599), span);
        assert_eq!(w.len(), 5);
        prune(&mut w, at(601), span);
        assert_eq!(w.len(), 4);
    }
}
