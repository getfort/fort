//! Health checks per container (design/10 §3.11) and what they decide (§3.4): the first-deploy
//! switch, a served rev rejoining after a restart or a recheck, Unhealthy and back, and the
//! Unhealthy restart. While the events subscription is not proven, every check inspects first.

use std::time::Duration;

use fort_core::ledger::payload::{
    EntryBody, ToolRestartCause, ToolServerDeployed, ToolServerUnhealthy,
};
use fort_core::toolhost::ToolHostErrorKind as Kind;
use tokio::time::Instant;

use crate::actor::{Actor, Phase, Running, Slot};
use crate::container::image::pinned_reference;
use crate::restart::{Seen, classify};

/// Health-check cadence while a rev is Starting.
pub(crate) const START_POLL: Duration = Duration::from_secs(1);

fn secs(s: u32) -> Duration {
    Duration::from_secs(u64::from(s))
}

/// What one health check decides (design/10 §3.4).
enum Act {
    Switch,
    ReplaceSwitch,
    ReplaceFailed,
    Rejoin,
    /// A restarted rev missed its start deadline: it crashed again.
    Crashed,
    Failed,
    Healthy,
    Unhealthy,
    RestartUnhealthy,
    Nothing,
}

/// A Starting container's check: the switch, a rejoin, or its deadline.
fn starting_act(slot: Slot, ok: bool, timed_out: bool, r: &Running) -> Act {
    match (slot, ok) {
        (Slot::Next, true) => Act::ReplaceSwitch,
        (Slot::Next, false) if timed_out => Act::ReplaceFailed,
        (_, true) if r.served => Act::Rejoin,
        (_, true) => Act::Switch,
        _ if !timed_out => Act::Nothing,
        // A restarted rev that misses its deadline crashed again; a recheck that does failed.
        _ if r.served && !r.rechecking => Act::Crashed,
        _ => Act::Failed,
    }
}

impl Actor {
    pub(crate) async fn check(&mut self, slot: Slot) {
        if !self.shared.events_up() && self.inspect_slot(slot).await {
            return;
        }
        let shared = self.shared.clone();
        let cfg = &shared.deps.config;
        let timeout = Duration::from_millis(u64::from(cfg.health_timeout_ms));
        let start_timeout = secs(cfg.start_timeout_secs);
        let Some(r) = self.slot(slot) else {
            return;
        };
        let (phase, started) = (r.phase, r.started);
        let starting = phase == Phase::Starting;
        // A Starting probe may not run past the start deadline, nor succeed after it.
        let left = start_timeout.saturating_sub(started.elapsed());
        let timeout = if starting { timeout.min(left) } else { timeout };
        let (addr, token, health) = (
            r.serving.addr,
            r.serving.token.clone(),
            r.spec.health.clone(),
        );
        let ok = shared
            .deps
            .health
            .check(addr, &health, &token, timeout)
            .await;
        let ok = ok && !(starting && started.elapsed() > start_timeout);
        let timed_out = starting && !ok && started.elapsed() >= start_timeout;
        let Some(r) = self.slot_mut(slot) else {
            return;
        };
        // Polled every second until the first success; then every `health_interval_secs`.
        let poll = starting && !ok;
        let interval = if poll {
            START_POLL
        } else {
            secs(cfg.health_interval_secs)
        };
        r.due = Some(Instant::now() + interval);
        let restart_after = secs(cfg.unhealthy_restart_secs);
        let act = match (phase, ok) {
            (Phase::Starting, _) => starting_act(slot, ok, timed_out, r),
            (Phase::Healthy | Phase::Unhealthy, true) => Act::Healthy,
            (Phase::Healthy, false) => Act::Unhealthy,
            _ if r
                .unhealthy_since
                .is_some_and(|t| t.elapsed() >= restart_after) =>
            {
                Act::RestartUnhealthy
            }
            _ => Act::Nothing,
        };
        let rev = r.rev;
        self.act(act, phase, rev, cfg.health_failures).await;
    }

    async fn act(&mut self, act: Act, phase: Phase, rev: u32, threshold: u32) {
        match act {
            Act::Switch => self.switch().await,
            Act::ReplaceSwitch => self.replace_switch().await,
            Act::ReplaceFailed => self.replace_failed(rev, Kind::HealthTimeout).await,
            Act::Rejoin => self.rejoin().await,
            Act::Crashed => self.died(Slot::Serving, None).await,
            Act::Failed => self.failed(Some(rev), Kind::HealthTimeout).await,
            Act::Healthy => self.healthy(phase).await,
            Act::Unhealthy => self.unhealthy(threshold).await,
            Act::RestartUnhealthy => {
                self.schedule_restart(ToolRestartCause::Unhealthy, None)
                    .await;
            }
            Act::Nothing => {}
        }
    }

    /// First deploy, Starting → Healthy: store the sealed token (or fail closed), then switch.
    async fn switch(&mut self) {
        let Some(r) = self.running.as_ref().filter(|_| !self.stopping) else {
            return;
        };
        let (rev, cid, sealed) = (r.rev, r.container_id.clone(), r.sealed.clone());
        let repo = self.shared.deps.tool_servers.clone();
        let now = self.shared.deps.clock.now();
        if repo.set_relay_token(&self.id, &sealed, now).await.is_err() {
            self.failed(Some(rev), Kind::Store).await;
            return;
        }
        if let Some(r) = self.running.as_mut() {
            r.served = true;
        }
        self.endpoint(true);
        if repo.set_rev(&self.id, rev, &cid, now).await.is_err() {
            tracing::warn!(tool_server = %self.id, "tool server rev not stored");
        }
        self.deployed(rev, cid).await;
    }

    /// A restarted or re-addressed served rev passed health; its token is already stored.
    async fn rejoin(&mut self) {
        let Some(r) = self.running.as_mut().filter(|_| !self.stopping) else {
            return;
        };
        (r.phase, r.failures, r.rechecking) = (Phase::Healthy, 0, false);
        if std::mem::take(&mut r.crash_looping) {
            r.window.clear();
            // A replacement that still has not succeeded keeps its cause (`UpdateFailed`).
            self.last_error = self.update.as_ref().map(|u| u.kind);
        }
        self.endpoint(true);
        self.publish().await;
        tracing::info!(tool_server = %self.id, "tool server healthy again");
    }

    pub(crate) async fn deployed(&mut self, rev: u32, container_id: String) {
        self.shared.startup.clear(&self.id);
        self.startup_failure = None;
        let Some(r) = self.running.as_mut() else {
            return;
        };
        (r.phase, r.failures) = (Phase::Healthy, 0);
        let (name, image_digest) = (r.spec.name.clone(), pinned_reference(&r.spec.image));
        let (spec_hash, bundle_hash) = (r.hash, r.bundle_hash);
        let body = ToolServerDeployed {
            rev,
            name,
            image_digest,
            container_id,
            spec_hash,
            bundle_hash,
        };
        self.publish().await;
        self.record(EntryBody::ToolServerDeployed(body)).await;
        tracing::info!(tool_server = %self.id, "tool server healthy");
    }

    /// A success while Healthy or Unhealthy; Unhealthy → Healthy puts the endpoint back.
    async fn healthy(&mut self, phase: Phase) {
        let Some(r) = self.running.as_mut() else {
            return;
        };
        (r.phase, r.failures, r.unhealthy_since) = (Phase::Healthy, 0, None);
        if phase == Phase::Unhealthy {
            self.endpoint(true);
            self.publish().await;
            tracing::warn!(tool_server = %self.id, "tool server healthy again");
        }
    }

    /// A failure while Healthy; at `threshold` the endpoint becomes `NotReady`.
    async fn unhealthy(&mut self, threshold: u32) {
        let Some(r) = self.running.as_mut() else {
            return;
        };
        r.failures = r.failures.saturating_add(1);
        if r.failures < threshold {
            return;
        }
        (r.phase, r.unhealthy_since) = (Phase::Unhealthy, Some(Instant::now()));
        let (rev, container_id, n) = (r.rev, r.container_id.clone(), r.failures);
        let body = ToolServerUnhealthy {
            rev,
            container_id,
            consecutive_failures: n,
        };
        self.endpoint(false);
        self.publish().await;
        self.record(EntryBody::ToolServerUnhealthy(body)).await;
        tracing::warn!(tool_server = %self.id, "tool server unhealthy");
    }

    /// Inspects a serving or N+1 container; true if it acted (the inspect is the detection, and
    /// every action withdraws first).
    pub(crate) async fn inspect_slot(&mut self, slot: Slot) -> bool {
        let Some(r) = self.slot(slot) else {
            return false;
        };
        let (cid, addr) = (r.container_id.clone(), r.serving.addr);
        let docker = self.shared.deps.docker.clone();
        match classify(docker.inspect_container(&cid).await, addr) {
            Seen::Gone => self.vanished(slot).await,
            Seen::Exited(code) => self.died(slot, code).await,
            Seen::Moved(ip) => self.address_change(slot, ip).await,
            Seen::Same | Seen::Unknown => return false,
        }
        true
    }
}
