//! Creating a rev's container (`pull`, then `launch`), the first deploy, and taking containers
//! down: `failed`, the `CrashLoop` teardown and `remove`, all through `retire` (out of its slot,
//! no timer, no route) and then `clear_leftovers`. `launch` never touches the endpoint, and a
//! container it fails to start never reaches a slot.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolServerFailed, ToolServerStopped, ToolStopCause};
use fort_core::toolhost::{SpecHash, ToolHostErrorKind as Kind, ToolServerState as S};
use tokio::time::Instant;

use crate::actor::{Actor, Leftover, Next, Running, Target};
use crate::checks::START_POLL;
use crate::container::builder::{self, BuildContext};
use crate::container::image::ensure_image;
use crate::container::labels::ContainerLabels;
use crate::container::{ContainerInfo, Docker, DockerError, ImageInfo};
use crate::endpoints::{Serving, UpstreamRoute};
use crate::host::ToolHostError;
use crate::lifecycle::{Context, Shared, kind_of};
use crate::spec::ToolServerSpec;
use crate::token::RelayToken;

fn docker_err(e: DockerError) -> ToolHostError {
    e.toolhost(ToolHostError::DockerUnavailable)
}

// A failed start API call is not evidence that a process exited.
async fn initial_address(docker: &dyn Docker, cid: &str) -> Result<IpAddr, (ToolHostError, bool)> {
    docker
        .start_container(cid)
        .await
        .map_err(|e| (docker_err(e), false))?;
    let info = docker
        .inspect_container(cid)
        .await
        .map_err(|e| (docker_err(e), true))?;
    info.filter(|i| i.running)
        .and_then(|i| i.ip)
        .ok_or((ToolHostError::Network, true))
}

/// `fort-tools`, the registry credentials (for this pull only) and the verified image.
pub(crate) async fn pull(
    shared: &Shared,
    spec: &ToolServerSpec,
) -> Result<ImageInfo, ToolHostError> {
    let d = &shared.deps;
    shared.network().await?;
    let creds = builder::registry_credentials(&*d.secrets, spec).await?;
    let image = ensure_image(&*d.docker, &spec.image, creds.as_ref()).await;
    drop(creds);
    image
}

impl Actor {
    /// A first deploy (nothing serves): Pulling, then Starting; the health wait goes on in the actor.
    pub(crate) async fn deploy(
        &mut self,
        spec: ToolServerSpec,
        ctx: Context,
        hash: SpecHash,
    ) -> Result<(), ToolHostError> {
        self.startup_failure = None;
        let before = (self.state, self.last_error, self.hash);
        (self.state, self.last_error, self.hash, self.update) = (S::Pulling, None, hash, None);
        self.endpoint(false);
        self.publish().await;
        let rev = ctx.row_rev.max(self.last_rev).saturating_add(1);
        self.last_rev = rev;
        let shared = self.shared.clone();
        let started = match pull(&shared, &spec).await {
            Ok(image) => self.launch(spec, &ctx, hash, rev, &image).await,
            Err(e) => Err(e),
        };
        match started {
            Ok(mut r) => {
                r.due = Some(Instant::now() + START_POLL);
                self.running = Some(r);
                self.publish().await;
                Ok(())
            }
            Err(ToolHostError::NotWanted) => {
                // Not a failure: no entry and no retry; the later apply's own step follows.
                let shown = self.status();
                (self.state, self.last_error, self.hash) = before;
                if self.status() != shown {
                    self.publish().await;
                }
                Err(ToolHostError::NotWanted)
            }
            Err(e) => {
                self.failed(Some(rev), kind_of(&e)).await;
                Err(e)
            }
        }
    }

    /// Build, create and start rev `rev`; a created container is removed on a later error.
    pub(crate) async fn launch(
        &mut self,
        spec: ToolServerSpec,
        ctx: &Context,
        hash: SpecHash,
        rev: u32,
        image: &ImageInfo,
    ) -> Result<Running, ToolHostError> {
        let shared = self.shared.clone();
        let d = &shared.deps;
        let token = RelayToken::generate(rev)?;
        let sealed = token.seal(&*d.kek, &self.id)?;
        let (project_name, relay_token) = (ctx.project_name.clone(), token.encoded());
        let bctx = BuildContext {
            project_name,
            rev,
            relay_token,
            probe_id: ctx.probe_id.clone(),
        };
        let req = builder::build(&*d.secrets, &spec, image, &hash, &bctx, &d.config).await?;
        // The final check: the row may have changed during the pull or the credential reads.
        shared.still_wanted(&spec).await?;
        let prints = req.credential_prints().to_vec();
        shared.watch_events();
        let name = req.name().to_owned();
        let created = d.docker.create_container(&name, req.body()).await;
        drop(req);
        let cid = match created {
            Ok(cid) => cid,
            Err(e) => {
                // A timeout or lost reply may still have created it: removed by name (or kept).
                self.discard(Target::Name(name, rev)).await;
                return Err(docker_err(e));
            }
        };
        // A row changed while the create ran: removed, never started or published.
        if let Err(e) = shared.still_wanted(&spec).await {
            self.discard(Target::Id(cid)).await;
            return Err(e);
        }
        // Registered before `start`, so no `die` of this container can arrive unrouted.
        shared.routes.add(&cid, self.id);
        let ip = match initial_address(&*d.docker, &cid).await {
            Ok(ip) => ip,
            Err((e, started)) => {
                if started {
                    self.capture_startup(crate::startup::capture::CaptureSource::created(
                        &spec,
                        cid.clone(),
                        hash,
                        rev,
                        prints,
                        bctx.relay_token,
                    ))
                    .await;
                }
                self.discard(Target::Id(cid)).await;
                return Err(e);
            }
        };
        let serving = Serving::new(
            SocketAddr::new(ip, spec.port),
            rev,
            Arc::new(bctx.relay_token),
            UpstreamRoute::of(&spec),
        );
        let bundle_hash = ctx.bundle_hash;
        let mut r = Running::new(spec, cid, rev, serving, sealed, hash, bundle_hash);
        r.cred_prints = Some(prints);
        Ok(r)
    }

    /// Hands `r` to cleanup. Its caller took it out of its slot and withdrew its endpoint.
    pub(crate) fn retire(&mut self, r: Running, stop_first: bool, record: Option<EntryBody>) {
        self.shared.routes.remove(&r.container_id);
        self.leftovers.push(Leftover {
            target: Target::Id(r.container_id),
            stop_first,
            record: record.map(Box::new),
        });
    }

    /// Removes a container Fort no longer wants; on failure it is kept for `clear_leftovers`.
    pub(crate) async fn discard(&mut self, target: Target) {
        let left = Leftover {
            target,
            stop_first: false,
            record: None,
        };
        self.leftovers.push(left);
        if self.clear_leftovers().await.is_err() {
            tracing::warn!(tool_server = %self.id, "tool container not removed");
        }
    }

    /// Retries every pending cleanup in order; until it works nothing new is created.
    pub(crate) async fn clear_leftovers(&mut self) -> Result<(), ToolHostError> {
        let shared = self.shared.clone();
        let (docker, cfg) = (&shared.deps.docker, &shared.deps.config);
        let grace = Duration::from_secs(u64::from(cfg.stop_grace_secs));
        let gone = |r: Result<(), DockerError>| match r {
            Ok(()) | Err(DockerError::NotFound) => Ok(()),
            Err(e) => Err(docker_err(e)),
        };
        while let Some(left) = self.leftovers.first() {
            let cid = match &left.target {
                Target::Id(cid) => Some(cid.clone()),
                Target::Name(name, rev) => {
                    let info = match docker.inspect_container(name).await {
                        Err(DockerError::NotFound) => None,
                        r => r.map_err(docker_err)?,
                    };
                    // Another server's container of the same name, or not Fort's: never touched.
                    let ours = |l: ContainerLabels| l.tool_server == self.id && l.rev == *rev;
                    let ours =
                        |i: &ContainerInfo| ContainerLabels::parse(&i.labels).is_some_and(ours);
                    info.filter(ours).map(|i| i.id)
                }
            };
            if let Some(cid) = cid {
                if left.stop_first {
                    gone(docker.stop_container(&cid, grace).await)?;
                    if let Some(l) = self.leftovers.first_mut() {
                        l.stop_first = false;
                    }
                }
                gone(docker.remove_container(&cid).await)?;
                shared.routes.remove(&cid);
            }
            let left = self.leftovers.remove(0);
            if let Some(body) = left.record {
                self.record(*body).await;
            }
        }
        Ok(())
    }

    /// The serving rev failed: out of its slot, endpoint withdrawn, then removed.
    pub(crate) async fn failed(&mut self, rev: Option<u32>, kind: Kind) {
        let r = self.running.take();
        self.endpoint(false); // withdraw first, as on every teardown path
        (self.state, self.last_error) = (S::Failed, Some(kind));
        if r.is_none()
            && let Some(rev) = rev
        {
            self.uncaptured_startup(rev, self.hash);
        }
        if let Some(r) = r {
            self.retire_failed(r).await;
        }
        self.publish().await;
        self.record_failed(rev, kind).await;
    }

    /// Capture an unserved failure before retiring its container.
    async fn retire_failed(&mut self, running: Running) {
        if running.served {
            self.startup_failure = None;
        } else {
            self.capture_startup(crate::startup::capture::CaptureSource::running(&running))
                .await;
        }
        self.retire(running, false, None);
        if self.clear_leftovers().await.is_err() {
            tracing::warn!(tool_server = %self.id, "tool container not removed");
        }
    }

    pub(crate) async fn record_failed(&self, rev: Option<u32>, kind: Kind) {
        let body = ToolServerFailed { rev, kind };
        self.record(EntryBody::ToolServerFailed(body)).await;
    }

    /// A crash-looping serving rev, before a new spec is deployed: out of its slot first.
    pub(crate) async fn teardown_serving(&mut self) -> Result<(), ToolHostError> {
        if let Some(r) = self.running.take() {
            self.endpoint(false);
            self.retire(r, true, None);
        }
        self.state = S::Failed;
        let cleared = self.clear_leftovers().await;
        if let Err(e) = &cleared {
            self.last_error = Some(kind_of(e));
        }
        cleared
    }

    /// Stopping → Stopped. Everything moves to `leftovers` before the first Docker call; on an
    /// error they wait there, inert, for the next `remove`.
    pub(crate) async fn remove(&mut self) -> Result<(), ToolHostError> {
        // Removal can have queued behind capture after the public entry already cleared it.
        self.shared.startup.clear(&self.id);
        self.startup_failure = None;
        self.stopping = true;
        if let Some(Next::Pulling { abort, .. }) = &self.next {
            abort.abort();
            self.next = None;
        }
        self.endpoint(false);
        self.publish().await;
        if let Some(Next::Starting(r)) = self.next.take() {
            self.retire(*r, true, None);
        }
        if let Some(r) = self.draining.take() {
            self.retire(r, true, None);
        }
        if let Some(r) = self.running.take() {
            let container_id = r.container_id.clone();
            let cause = ToolStopCause::RemovedFromBundle;
            let body = EntryBody::ToolServerStopped(ToolServerStopped {
                container_id,
                cause,
            });
            self.retire(r, true, Some(body));
        }
        self.retire_unadopted();
        self.clear_leftovers().await?;
        // The key is given up before Stopped is visible: once it is, the name may be re-added
        // under a new id (design/15 S9), whose endpoint this actor must never touch.
        if let Some((project, name)) = self.key.take() {
            self.shared.endpoints.forget(project, name);
        }
        (self.stopping, self.state, self.update) = (false, S::Stopped, None);
        self.publish().await;
        Ok(())
    }
}
