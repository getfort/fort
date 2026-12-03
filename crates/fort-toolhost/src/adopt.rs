//! Adoption at start-up (design/10 §3.6): fortd's labelled containers are re-linked without a
//! restart, replaced, or removed as orphans. A `fort.io/probe` container and one whose labels do
//! not parse are never touched.
//!
//! A container is re-linked only when it is running on `fort-tools`, its project and spec hash
//! match, and the row's sealed relay token opens for its rev. When a lookup fails (the row, the
//! project, the bundle, the secret metadata, the token, the network or an inspect), its
//! containers wait in `unadopted`, untouched and unserved; every later `ensure` retries them
//! first, and nothing new is created meanwhile. A hash mismatch is a replace, not a rolling one:
//! the old rev's port and health check cannot be recovered (owner decision on PR #111).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolServerStopped, ToolStopCause};
use fort_core::toolhost::{SpecHash, ToolServerId, ToolServerStatus};

use crate::actor::{Actor, Leftover, Msg, Running, Target};
use crate::checks::START_POLL;
use crate::container::labels::{self, ContainerLabels};
use crate::container::{ContainerInfo, DockerError};
use crate::endpoints::{Serving, UpstreamRoute};
use crate::host::{ToolHost, ToolHostError};
use crate::lifecycle::{Context, DockerToolHost, Shared, kind_of, wanted};
use crate::spec::ToolServerSpec;
use crate::token::RelayToken;

fn docker_err(e: DockerError) -> ToolHostError {
    e.toolhost(ToolHostError::DockerUnavailable)
}

fn stopped(container_id: String, cause: ToolStopCause) -> Box<EntryBody> {
    Box::new(EntryBody::ToolServerStopped(ToolServerStopped {
        container_id,
        cause,
    }))
}

/// `ToolHost::adopt`: one listing, every desired server's containers to its actor, then the
/// orphans removed. Only a failed listing fails the call; a server's own error is in its status.
pub(crate) async fn adopt_all(
    host: &DockerToolHost,
    desired: &[ToolServerSpec],
) -> Result<Vec<ToolServerStatus>, ToolHostError> {
    let shared = host.shared.clone();
    let found = shared
        .deps
        .docker
        .list_containers(&labels::managed_filter())
        .await;
    let mut groups: HashMap<ToolServerId, Vec<ContainerInfo>> = HashMap::new();
    for c in found.map_err(docker_err)? {
        if c.labels.contains_key(labels::PROBE) {
            continue; // the probe start-up cleanup owns it (design/06 §3.5.1)
        }
        if let Some(l) = ContainerLabels::parse(&c.labels) {
            groups.entry(l.tool_server).or_default().push(c);
        }
    }
    // Orphans first: a re-added name (a new id) would otherwise collide with the old
    // container's name on its first create.
    let wanted: std::collections::HashSet<ToolServerId> = desired.iter().map(|s| s.id).collect();
    for (id, containers) in groups.extract_if(|id, _| !wanted.contains(id)) {
        for c in containers {
            remove_orphan(&shared, id, c.id).await;
        }
    }
    let mut out = Vec::with_capacity(desired.len());
    for spec in desired {
        let mine = groups.remove(&spec.id).unwrap_or_default();
        let msg = |reply| Msg::Adopt(Box::new(spec.clone()), mine, reply);
        match host.call(spec.id, true, msg).await {
            Some(Ok(status)) => out.push(status),
            _ => out.extend(host.status(&spec.id).await),
        }
    }
    Ok(out)
}

/// Stops and removes a container whose tool server is not desired. It has no route and no
/// endpoint, so a failure only leaves it running unreachable until the next start.
async fn remove_orphan(shared: &Shared, id: ToolServerId, cid: String) {
    let (docker, cfg) = (&shared.deps.docker, &shared.deps.config);
    let grace = Duration::from_secs(u64::from(cfg.stop_grace_secs));
    let gone = |r: Result<(), DockerError>| matches!(r, Ok(()) | Err(DockerError::NotFound));
    if gone(docker.stop_container(&cid, grace).await) && gone(docker.remove_container(&cid).await) {
        shared
            .record(id, *stopped(cid, ToolStopCause::Orphan))
            .await;
    } else {
        tracing::warn!(tool_server = %id, "orphan tool container not removed");
    }
}

impl Actor {
    /// This server's containers from the listing, then a normal `ensure`. Always answers with a
    /// status; an error that leaves containers waiting is its `last_error`.
    pub(crate) async fn adopt(
        &mut self,
        spec: ToolServerSpec,
        found: Vec<ContainerInfo>,
    ) -> Result<ToolServerStatus, ToolHostError> {
        let fresh = self.running.is_none()
            && self.next.is_none()
            && self.draining.is_none()
            && self.last_rev == 0
            && !self.stopping;
        let top = found
            .iter()
            .filter_map(|c| ContainerLabels::parse(&c.labels))
            .map(|l| l.rev)
            .max();
        // New revs start above every rev found, so container names never collide.
        self.last_rev = self.last_rev.max(top.unwrap_or(0));
        if fresh {
            if !found.is_empty() {
                // Before any status is published: one with no serving rev must not store a zero
                // restart count over this container's history. Unread (`None`), no status is
                // stored at all until the row is read (`Actor::publish`).
                let rows = self.shared.deps.tool_servers.desired_all().await;
                let row = rows
                    .ok()
                    .and_then(|r| r.into_iter().find(|r| r.id == self.id));
                self.held_restarts = row.map(|r| r.restarts);
            }
            self.unadopted = found;
        } else {
            for c in found {
                if !self.knows(&c.id) {
                    self.leftovers.push(orphan(c.id));
                }
            }
        }
        // Every failure is in the status the caller gets and the reconciler sees, so an
        // unavailable server is never mistaken for one being deployed.
        match self.ensure(spec).await {
            // A stale adoption is not a failure: nothing new is set or published.
            Ok(_) | Err(ToolHostError::NotWanted) => {}
            Err(e) => {
                let kind = kind_of(&e);
                (self.last_error, self.adopt_error) = (Some(kind), Some(kind));
                self.publish().await;
            }
        }
        Ok(self.status())
    }

    /// In a slot, waiting, or already in cleanup.
    fn knows(&self, cid: &str) -> bool {
        let leftover = |l: &Leftover| matches!(&l.target, Target::Id(id) if id == cid);
        self.slot_of(cid).is_some()
            || self.unadopted.iter().any(|u| u.id == cid)
            || self.leftovers.iter().any(leftover)
    }

    /// `remove` takes the waiting containers too: stopped and removed, never re-linked.
    pub(crate) fn retire_unadopted(&mut self) {
        (self.adopt_error, self.held_restarts) = (None, None);
        for c in std::mem::take(&mut self.unadopted) {
            let record = stopped(c.id.clone(), ToolStopCause::RemovedFromBundle);
            self.leftovers.push(Leftover {
                target: Target::Id(c.id),
                stop_first: true,
                record: Some(record),
            });
        }
    }

    /// Settles the waiting containers before anything else `ensure` does. An error returns before
    /// any container is touched, and they keep waiting.
    pub(crate) async fn resolve_unadopted(
        &mut self,
        spec: &ToolServerSpec,
        ctx: &Context,
        hash: SpecHash,
    ) -> Result<(), ToolHostError> {
        if self.unadopted.is_empty() {
            // The lookups an adoption failed on have just succeeded: its error is stale.
            if self.clear_adopt_error() {
                self.publish().await;
            }
            return Ok(());
        }
        let shared = self.shared.clone();
        shared.network().await?; // design/10 §3.6 step 2: fort-tools is checked before re-linking
        // The saved snapshot is never trusted: each container's state now.
        let mut now = Vec::with_capacity(self.unadopted.len());
        for c in &self.unadopted {
            match shared.deps.docker.inspect_container(&c.id).await {
                Ok(Some(info)) => now.push(info),
                Ok(None) | Err(DockerError::NotFound) => {} // gone
                Err(e) => return Err(docker_err(e)),
            }
        }
        self.unadopted = now;
        let rows = shared.deps.tool_servers.desired_all().await;
        let rows = rows.map_err(|_| ToolHostError::Store)?;
        let row = rows.into_iter().find(|r| r.id == self.id);
        let row = row.ok_or(ToolHostError::Store)?;
        // On the row read after the inspections, with no await before the relink.
        if !wanted(&row, spec) {
            return Err(ToolHostError::NotWanted);
        }
        let token = match row.relay_token {
            Some(blob) => Some((RelayToken::open(&*shared.deps.kek, &self.id, &blob)?, blob)),
            None => None,
        };
        let serves = |c: &ContainerInfo, rev: u32| {
            let l = ContainerLabels::parse(&c.labels);
            let ours =
                l.is_some_and(|l| l.project == spec.project && l.spec_hash == hash && l.rev == rev);
            c.running && c.ip.is_some() && ours
        };
        let waiting = std::mem::take(&mut self.unadopted);
        let pick = token
            .as_ref()
            .and_then(|(t, _)| waiting.iter().position(|c| serves(c, t.rev())));
        let mut candidate = None;
        for (i, c) in waiting.into_iter().enumerate() {
            if Some(i) == pick {
                candidate = Some(c);
            } else {
                self.leftovers.push(orphan(c.id));
            }
        }
        let held = self.held_restarts.take().unwrap_or(0);
        let restarts = row.restarts.max(held);
        if let (Some(c), Some((t, blob))) = (candidate, token) {
            self.relink(spec, ctx, hash, &c, &t, blob, restarts);
        }
        self.clear_adopt_error();
        self.publish().await;
        Ok(())
    }

    /// Clears `last_error` if it is still the one adoption set; true if it changed.
    fn clear_adopt_error(&mut self) -> bool {
        let stale = self.last_error.is_some() && self.last_error == self.adopt_error.take();
        if stale {
            self.last_error = None;
        }
        stale
    }

    /// The candidate becomes the serving rev, already served: its first health success rejoins.
    #[allow(clippy::too_many_arguments, reason = "one container's identity")]
    fn relink(
        &mut self,
        spec: &ToolServerSpec,
        ctx: &Context,
        hash: SpecHash,
        c: &ContainerInfo,
        token: &RelayToken,
        blob: fort_store::types::SealedBlob,
        restarts: u32,
    ) {
        let Some(ip) = c.ip else {
            return;
        };
        let rev = token.rev();
        let serving = Serving::new(
            SocketAddr::new(ip, spec.port),
            rev,
            Arc::new(token.encoded()),
            UpstreamRoute::of(spec),
        );
        let mut r = Running::new(
            spec.clone(),
            c.id.clone(),
            rev,
            serving,
            blob,
            hash,
            ctx.bundle_hash,
        );
        (r.served, r.restarts) = (true, restarts);
        r.enter_starting(false, START_POLL);
        self.shared.routes.add(&c.id, self.id);
        self.shared.watch_events();
        (self.key, self.hash) = (Some((spec.project, spec.name.clone())), hash);
        self.running = Some(r);
        tracing::info!(tool_server = %self.id, "tool container adopted");
    }
}

/// A container of this server that can never serve: stopped, removed, recorded as an orphan.
fn orphan(cid: String) -> Leftover {
    Leftover {
        record: Some(stopped(cid.clone(), ToolStopCause::Orphan)),
        target: Target::Id(cid),
        stop_first: true,
    }
}
