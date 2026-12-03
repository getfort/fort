//! Rolling replace (design/10 §3.4 steps 1–4). Rev N+1 is pulled off the actor, then created and
//! started beside N. The endpoint switches only once N+1 is Healthy and its sealed relay token is
//! stored; N then drains on its own in-flight counter and is stopped. A failure of N+1 removes it
//! and never touches N's endpoint: N keeps serving, and the state is `UpdateFailed`.

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolRestartCause, ToolServerRestarted};
use fort_core::toolhost::ToolServerStatus;
use fort_core::toolhost::{SpecHash, ToolHostErrorKind as Kind, ToolServerState as S};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::actor::{Actor, Msg, Next, Phase, Running, UpdateFailure};
use crate::checks::START_POLL;
use crate::container::ImageInfo;
use crate::container::builder::Print;
use crate::deploy::pull;
use crate::endpoints::Serving;
use crate::host::ToolHostError;
use crate::lifecycle::{Context, desired_hash, kind_of};
use crate::spec::ToolServerSpec;

/// The first retry of a hash whose replace failed, doubling to `RETRY_MAX` (design/10 §3.4).
const RETRY_FIRST: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_mins(10);
const DRAIN_POLL: Duration = Duration::from_millis(250);

/// The old rev may stop: no request in flight on it, or the drain deadline passed.
pub(crate) fn drain_ready(s: &Serving, deadline: Instant, now: Instant) -> bool {
    s.in_flight() == 0 || now >= deadline
}

/// The drain's ledger entry, from the draining rev alone (its captured successor and its own
/// id): N+1 may have vanished or restarted since the switch.
pub(crate) fn drain_entry(
    successor: Option<&(u32, String)>,
    previous: &str,
    cause: ToolRestartCause,
) -> Option<EntryBody> {
    let (rev, container_id) = successor.cloned()?;
    Some(EntryBody::ToolServerRestarted(ToolServerRestarted {
        rev,
        container_id,
        previous_container_id: Some(previous.to_owned()),
        exit_code: None,
        restarts: 0,
        cause,
    }))
}

/// The container `GetToolLogs` reads, and what its redaction is checked against.
pub(crate) struct LogSource {
    pub container_id: String,
    /// Its own `FORT_RELAY_TOKEN`, known before a switch stores it.
    pub token: Arc<Zeroizing<String>>,
    pub spec: ToolServerSpec,
    pub cred_prints: Option<Vec<Print>>,
}

impl Actor {
    /// Starts rev N+1's pull; nothing is published (the status shows the serving rev).
    pub(crate) async fn begin_replace(
        &mut self,
        spec: ToolServerSpec,
        ctx: Context,
        hash: SpecHash,
        cause: ToolRestartCause,
    ) -> Result<(), ToolHostError> {
        self.shared.network().await?;
        self.replace_cause = cause;
        let rev = ctx.row_rev.max(self.last_rev).saturating_add(1);
        self.last_rev = rev;
        // Only a weak sender: a host dropped during the pull ends the actor, and nothing is created.
        let (weak, shared, s) = (self.me.clone(), self.shared.clone(), spec.clone());
        let task = tokio::spawn(async move {
            let image = pull(&shared, &s).await;
            if let Some(tx) = weak.upgrade() {
                let _ = tx.send(Msg::Pulled { rev, image }).await;
            }
        });
        let (spec, abort) = (Box::new(spec), task.abort_handle());
        self.next = Some(Next::Pulling {
            rev,
            spec,
            ctx,
            hash,
            abort,
        });
        Ok(())
    }

    pub(crate) async fn pulled(&mut self, rev: u32, image: Result<ImageInfo, ToolHostError>) {
        let current = matches!(&self.next, Some(Next::Pulling { rev: r, .. }) if *r == rev);
        // A completion queued before the host was dropped: the actor is ending, create nothing.
        let host_gone = self.me.upgrade().is_none();
        if self.stopping || !current || host_gone {
            return; // aborted, stale or shutting down
        }
        // What subscribers last saw, while N+1 still counted (it may be the only rev).
        let shown = self.status();
        let Some(Next::Pulling {
            spec, ctx, hash, ..
        }) = self.next.take()
        else {
            return;
        };
        // A cleanup that failed while N+1 pulled (N failed, its removal too) blocks the create.
        let cleared = match image {
            Ok(image) => self.clear_leftovers().await.map(|()| image),
            Err(e) => Err(e),
        };
        let launched = match cleared {
            Ok(image) => self.launch(*spec, &ctx, hash, rev, &image).await,
            Err(e) => Err(e),
        };
        match launched {
            Ok(mut r) => {
                r.due = Some(Instant::now() + START_POLL);
                self.next = Some(Next::Starting(Box::new(r)));
                if self.running.is_none() {
                    self.publish().await; // N+1 is the only rev: Pulling → Starting is seen
                }
            }
            // Not a failure: no entry and no backoff; the later apply's own step follows. The
            // superseded update's error goes with it (the serving rev's own failure stays), as
            // an ensure of the serving spec does, and the change is published.
            Err(ToolHostError::NotWanted) => {
                if let Some(u) = self.update.take()
                    && self.last_error == Some(u.kind)
                {
                    self.last_error = None;
                }
                if self.status() != shown {
                    self.publish().await;
                }
            }
            Err(e) => self.fail_replace(rev, hash, kind_of(&e)).await,
        }
    }

    /// N+1 is Healthy: token stored first (or no switch), then one swap of the endpoint.
    pub(crate) async fn replace_switch(&mut self) {
        let Some(Next::Starting(n1)) = self.next.as_ref().filter(|_| !self.stopping) else {
            return;
        };
        let (rev, sealed) = (n1.rev, n1.sealed.clone());
        if self.running.as_ref().is_some_and(|r| r.rev >= rev) {
            self.drop_next().await; // never to an older rev
            return;
        }
        let shared = self.shared.clone();
        let (repo, now_ms) = (&shared.deps.tool_servers, shared.deps.clock.now());
        if repo
            .set_relay_token(&self.id, &sealed, now_ms)
            .await
            .is_err()
        {
            self.replace_failed(rev, Kind::Store).await;
            return;
        }
        if let Some(Next::Starting(n1)) = self.next.take() {
            self.switch_to(*n1).await;
        }
    }

    /// The swap itself, then N drains on its own counter with its successor captured.
    async fn switch_to(&mut self, mut n1: Running) {
        let shared = self.shared.clone();
        let (cfg, now, now_ms) = (&shared.deps.config, Instant::now(), shared.deps.clock.now());
        let (rev, cid, hash) = (n1.rev, n1.container_id.clone(), n1.hash);
        (n1.served, n1.phase, n1.failures, n1.rechecking) = (true, Phase::Healthy, 0, false);
        n1.due = Some(now + Duration::from_secs(u64::from(cfg.health_interval_secs)));
        let serving = n1.serving.clone();
        let old = self.running.replace(n1);
        let in_flight = match self.key.clone() {
            Some((project, name)) => shared.endpoints.set(project, name, Some(serving)),
            None => 0,
        };
        let repo = &shared.deps.tool_servers;
        if repo.set_rev(&self.id, rev, &cid, now_ms).await.is_err() {
            tracing::warn!(tool_server = %self.id, "tool server rev not stored");
        }
        if let Some(mut old) = old {
            // Why it was replaced, for its drain's ledger entry.
            old.restart_cause = self.replace_cause;
            let drain = Duration::from_secs(u64::from(cfg.drain_secs));
            (old.phase, old.drain_deadline) = (Phase::Draining, Some(now + drain));
            old.successor = Some((rev, cid.clone()));
            old.due = Some(if in_flight == 0 {
                now
            } else {
                now + DRAIN_POLL
            });
            self.draining = Some(old);
        }
        (self.update, self.last_error, self.hash) = (None, None, hash);
        self.deployed(rev, cid).await;
    }

    /// Stops a pending N+1; never touches the endpoint.
    pub(crate) async fn drop_next(&mut self) {
        match self.next.take() {
            Some(Next::Pulling { abort, .. }) => abort.abort(),
            Some(Next::Starting(r)) => {
                self.retire(*r, false, None);
                if self.clear_leftovers().await.is_err() {
                    tracing::warn!(tool_server = %self.id, "tool container not removed");
                }
            }
            None => {}
        }
    }

    pub(crate) async fn drain_poll(&mut self) {
        let now = Instant::now();
        let Some(old) = self.draining.as_mut() else {
            return;
        };
        if !drain_ready(&old.serving, old.drain_deadline.unwrap_or(now), now) {
            old.due = Some(now + DRAIN_POLL);
            return;
        }
        let Some(old) = self.draining.take() else {
            return;
        };
        let entry = drain_entry(old.successor.as_ref(), &old.container_id, old.restart_cause);
        self.retire(old, true, entry);
        if self.clear_leftovers().await.is_err() {
            tracing::warn!(tool_server = %self.id, "replaced tool container not removed");
        }
    }

    /// N+1 of `rev` failed; a call for a rev that is no longer pending is stale.
    pub(crate) async fn replace_failed(&mut self, rev: u32, kind: Kind) {
        let Some(hash) = self
            .next
            .as_ref()
            .filter(|n| n.rev() == rev)
            .map(Next::hash)
        else {
            return;
        };
        if let Some(Next::Starting(r)) = &self.next {
            let source = crate::startup::capture::CaptureSource::running(r);
            self.capture_startup(source).await;
        }
        self.drop_next().await;
        self.fail_replace(rev, hash, kind).await;
    }

    async fn fail_replace(&mut self, rev: u32, hash: SpecHash, kind: Kind) {
        self.uncaptured_startup(rev, hash);
        if self.running.is_some() {
            let backoff = match &self.update {
                Some(u) if u.hash == hash => u.backoff.saturating_mul(2).min(RETRY_MAX),
                _ => RETRY_FIRST,
            };
            let retry_at = Instant::now() + backoff;
            let forced = self.replace_cause == ToolRestartCause::Operator;
            self.update = Some(UpdateFailure {
                hash,
                kind,
                retry_at,
                backoff,
                forced,
            });
        } else {
            // The serving rev was lost meanwhile: a plain Failed, retried by the next `ensure`.
            (self.state, self.update) = (S::Failed, None);
        }
        self.last_error = Some(kind);
        self.publish().await;
        self.record_failed(Some(rev), kind).await;
    }

    /// `RestartTool`: rev N+1 of the serving spec, hashed with the credential versions its
    /// builder will inject (a rotation not yet reconciled makes it a replace towards them).
    /// `None` when nothing serves, a replace is pending or draining, or the actor is stopping.
    pub(crate) async fn restart(&mut self) -> Result<Option<ToolServerStatus>, ToolHostError> {
        let busy = self.stopping || self.next.is_some() || self.draining.is_some();
        let Some(spec) = self
            .running
            .as_ref()
            .filter(|_| !busy)
            .map(|r| r.spec.clone())
        else {
            return Ok(None);
        };
        let ctx = self.shared.context(&spec).await?;
        let hash = desired_hash(&*self.shared.deps.secrets, &spec).await?;
        self.clear_leftovers().await?;
        self.update = None; // a new request starts its own backoff
        self.begin_replace(spec, ctx, hash, ToolRestartCause::Operator)
            .await?;
        Ok(Some(self.status()))
    }

    /// A failed `RestartTool` replace with the serving hash: its failure stays shown, and it
    /// is tried again once its backoff has passed and no other replace runs (design/10 §3.4).
    pub(crate) async fn retry_forced(
        &mut self,
        spec: ToolServerSpec,
        ctx: Context,
        hash: SpecHash,
    ) -> Result<(), ToolHostError> {
        let due = self
            .update
            .as_ref()
            .is_some_and(|u| Instant::now() >= u.retry_at);
        if !due || self.next.is_some() || self.draining.is_some() {
            return Ok(());
        }
        self.clear_leftovers().await?;
        self.begin_replace(spec, ctx, hash, ToolRestartCause::Operator)
            .await
    }

    /// The container `GetToolLogs` reads: the serving rev, else a starting N+1.
    pub(crate) fn log_source(&self) -> Option<LogSource> {
        let starting = match &self.next {
            Some(Next::Starting(r)) => Some(&**r),
            _ => None,
        };
        let r = self.running.as_ref().or(starting)?;
        Some(LogSource {
            container_id: r.container_id.clone(),
            token: r.serving.token.clone(),
            spec: r.spec.clone(),
            cred_prints: r.cred_prints.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use fort_core::ProjectId;
    use fort_core::toolhost::ToolServerName;
    use zeroize::Zeroizing;

    use super::*;
    use crate::endpoints::{EndpointTable, UpstreamRoute};

    // A request held on the old rev keeps the drain open until it ends or the deadline passes;
    // the drain's entry names the successor captured at the switch.
    #[test]
    fn drain_waits_for_guard() {
        let t = EndpointTable::default();
        let p = ProjectId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let n = ToolServerName::new("ops").unwrap();
        let addr: SocketAddr = "172.30.0.2:8080".parse().unwrap();
        let token = Arc::new(Zeroizing::new("t".to_owned()));
        t.set(
            p,
            n.clone(),
            Some(Serving::new(addr, 1, token.clone(), UpstreamRoute::test())),
        );
        let (old, guard) = t.serving(&p, &n).unwrap();
        t.set(
            p,
            n.clone(),
            Some(Serving::new(addr, 2, token, UpstreamRoute::test())),
        );
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        assert!(!drain_ready(&old, deadline, now));
        assert!(drain_ready(&old, deadline, deadline));
        drop(guard);
        assert!(drain_ready(&old, deadline, now));
        let entry = drain_entry(
            Some(&(2, "B".to_owned())),
            "A",
            ToolRestartCause::SpecChanged,
        )
        .unwrap();
        let EntryBody::ToolServerRestarted(e) = entry else {
            panic!("a restart entry")
        };
        assert_eq!((e.rev, e.container_id.as_str()), (2, "B"));
        assert_eq!(e.previous_container_id.as_deref(), Some("A"));
        assert_eq!(e.cause, ToolRestartCause::SpecChanged);
        assert!(
            drain_entry(None, "A", ToolRestartCause::SpecChanged).is_none(),
            "no successor, no entry"
        );
    }
}
