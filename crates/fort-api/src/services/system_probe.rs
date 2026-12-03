//! `SystemService.RunProbe`: `fort doctor --probe` (design/16 §2.3; M16b). The run is a task on
//! the daemon's task group that owns the probe mutex, the cleanup and the ledger write; the
//! handler only awaits it. A client whose deadline passes drops the handler, never the run:
//! cleanup, the `probe_run` entry and its checkpoint still happen (R101, TRU-004).

use std::sync::Arc;

use fort_core::actor::ActorRef;
use fort_core::ledger::{Actor, Via};
use fort_core::ledger_payload::ProbeOutcome;
use fort_proto::v1::{self as pb, RunProbeRequest, RunProbeResponse};
use tonic::{Request, Response, Status};

use super::apply::actor_of;
use super::state::Services;
use crate::authz::call_context;
use crate::error::ApiError;
use crate::probe::{Report, RunResult};

/// The ledger actor of the caller: its principal, the admin socket's uid, or `system`.
fn actor(by: &ActorRef) -> Result<Actor, ApiError> {
    if let Some(principal_id) = by.principal_id() {
        return Ok(Actor::Principal {
            principal_id,
            via: Via::Api,
            display: None,
        });
    }
    if by.is_system() {
        return Ok(Actor::System {});
    }
    let uid = by
        .as_str()
        .strip_prefix("break-glass:")
        .and_then(|u| u.parse().ok())
        .ok_or(ApiError::Internal)?;
    Ok(Actor::BreakGlass { uid })
}

fn outcome(o: ProbeOutcome) -> pb::ProbeOutcome {
    match o {
        ProbeOutcome::Blocked => pb::ProbeOutcome::Blocked,
        ProbeOutcome::Succeeded => pb::ProbeOutcome::Succeeded,
        ProbeOutcome::Error => pb::ProbeOutcome::Error,
    }
}

fn response(r: Report) -> RunProbeResponse {
    RunProbeResponse {
        probe_id: r.probe_id.to_string(),
        attempts: r
            .attempts
            .into_iter()
            .map(|a| pb::ProbeAttempt {
                id: a.id,
                from: a.from.as_str().to_owned(),
                target: a.target,
                outcome: outcome(a.outcome) as i32,
                evidence: a.evidence,
            })
            .collect(),
        result: match r.result {
            RunResult::Pass => pb::ProbeResult::Pass,
            RunResult::Fail => pb::ProbeResult::Fail,
            RunResult::Inconclusive => pb::ProbeResult::Inconclusive,
        } as i32,
        ledger_seq: r.ledger_seq,
        checkpoint_seq: r.checkpoint_seq,
        duration_ms: r.duration_ms,
    }
}

/// `SystemService.RunProbe`. `system:admin` is the layer's rule for this method.
pub(crate) async fn run_probe(
    s: &Arc<Services>,
    request: Request<RunProbeRequest>,
) -> Result<Response<RunProbeResponse>, Status> {
    let caller = call_context(&request)?
        .caller
        .clone()
        .ok_or(ApiError::Internal)?;
    let by = actor(&actor_of(&caller))?;
    let keep = request.into_inner().keep_on_failure;
    // Not installed yet (start-up before the reconciler), or the reconciler never spawned.
    let Some(runner) = s.probe.get().cloned() else {
        return Err(ApiError::Unavailable {
            reason: "probe_unavailable",
            message: "the escape test is not ready yet; retry shortly",
        }
        .into());
    };
    // One run at a time, and never alongside a start-up cleanup attempt (R101).
    let guard = runner
        .lock()
        .try_lock_owned()
        .map_err(|_| ApiError::Precondition {
            reason: "probe_running",
            message: "another probe run is in progress",
        })?;
    let task = runner.clone();
    let handle = runner.tasks().spawn(async move {
        let _guard = guard;
        task.run(by, keep).await
    });
    // A dropped handler leaves the task running to its end; only a task that panicked is lost.
    let report = handle.await.map_err(|_| ApiError::Internal)??;
    Ok(Response::new(response(report)))
}

#[cfg(test)]
#[path = "system_probe_tests.rs"]
mod tests;
