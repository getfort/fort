//! Reading agent watches: the snapshot, then events in order, a dead connection noticed, and
//! what `restart --wait` and `stop --wait` count as done (design/06 §3.5, §3.14, §3.15).

use std::future::Future;
use std::time::Duration;

use fort_proto::v1::watch_agents_response::Event;
use fort_proto::v1::{Agent, AgentState, StopScope, WatchAgentsRequest, WatchAgentsResponse};
use tonic::Streaming;

use super::{client, state_of};
use crate::client::{Conn, status_error};
use crate::cmd::bundle::failed;
use crate::{CliError, exit};

/// The server sends something at least every 15 s on every stream (API-008); three times that
/// silence means the connection is gone.
const IDLE: Duration = Duration::from_secs(45);

/// How long `restart --wait` and `stop --wait` wait in all.
const WAIT_LIMIT: Duration = Duration::from_mins(10);

/// One read of a stream, bounded by [`IDLE`] (exit 7 past it).
pub(crate) async fn within_idle<T>(read: impl Future<Output = T>) -> Result<T, CliError> {
    within(IDLE, read).await
}

async fn within<T>(limit: Duration, read: impl Future<Output = T>) -> Result<T, CliError> {
    tokio::time::timeout(limit, read).await.map_err(|_| {
        CliError::Connect(format!(
            "the server sent nothing for {} s; the connection is lost",
            limit.as_secs()
        ))
    })
}

/// The end of an agent watch (exit 7).
pub(crate) fn watch_ended() -> CliError {
    CliError::Connect("the agent watch ended".to_owned())
}

/// The next event of a watch; its end, or [`IDLE`] silence, is an error (exit 7).
pub(crate) async fn next_event(s: &mut Streaming<WatchAgentsResponse>) -> Result<Event, CliError> {
    loop {
        match within_idle(s.message()).await? {
            Ok(Some(WatchAgentsResponse { event: Some(e), .. })) => return Ok(e),
            Ok(Some(_)) => {}
            Ok(None) => return Err(watch_ended()),
            Err(st) => return Err(status_error(&st)),
        }
    }
}

/// Opens a watch and reads its snapshot up to `snapshot_end`.
pub(crate) async fn open_watch(
    conn: &mut Conn,
    msg: WatchAgentsRequest,
) -> Result<(Streaming<WatchAgentsResponse>, Vec<Agent>), CliError> {
    let mut stream = conn
        .unary(msg, |ch, r| async move { client(ch).watch_agents(r).await })
        .await?;
    let mut snapshot: Vec<Agent> = Vec::new();
    loop {
        match next_event(&mut stream).await? {
            Event::Upsert(a) => {
                snapshot.retain(|b| b.id != a.id);
                snapshot.push(a);
            }
            Event::RemovedAgentId(id) => snapshot.retain(|b| b.id != id),
            Event::SnapshotEnd(_) => return Ok((stream, snapshot)),
            Event::Heartbeat(_) => {}
        }
    }
}

/// [`WAIT_LIMIT`] around a wait (exit 1 past it).
async fn bounded(
    what: &str,
    wait: impl Future<Output = Result<(), CliError>>,
) -> Result<(), CliError> {
    tokio::time::timeout(WAIT_LIMIT, wait)
        .await
        .unwrap_or_else(|_| Err(failed(exit::ERROR, format!("timed out waiting for {what}"))))
}

/// A wait that can no longer succeed: the agent was deleted, or the stop switch stopped it
/// (design/06 §3.5 rows 19-20, 24-25).
fn dead_end(a: &Agent, during: &str) -> Option<CliError> {
    let why = match state_of(a) {
        // DELETING is also a step of a recreate; only DELETED is the end.
        AgentState::Deleted => "the agent was deleted",
        AgentState::Stopping | AgentState::Stopped
            if a.stop_scope != i32::from(StopScope::Unspecified) =>
        {
            "the agent was stopped"
        }
        _ => return None,
    };
    Some(failed(exit::ERROR, format!("{why} {during}")))
}

/// What the watch has shown of this restart since the snapshot.
#[derive(Clone, Copy)]
enum Evidence {
    /// Nothing yet.
    None,
    /// A move into STOPPING at this generation (IN_PLACE stops, then starts; row 28).
    Stopped(u64),
    /// A move into DELETING at this generation (a recreate deletes first; rows 13, 25).
    Deleted(u64),
}

/// `restart --wait`: reads the watch until the restart of `id` shows, from `before` (the agent
/// in the snapshot). Only moves seen after the snapshot count, so a create or recovery already
/// under way is not taken for the restart (design/06 §3.5):
/// - RECREATE settles on RUNNING above the generation of a DELETING seen after the snapshot
///   (row 13); from CRASHED or FAILED, which have no sandbox to delete, on RUNNING above the
///   snapshot's generation (row 26).
/// - IN_PLACE settles on RUNNING at the generation of a STOPPING seen after the snapshot
///   (row 28), or as a recreate does if one superseded it.
pub(super) async fn restarted(
    stream: &mut Streaming<WatchAgentsResponse>,
    id: &str,
    before: Agent,
    in_place: bool,
) -> Result<(), CliError> {
    let from_dead = matches!(state_of(&before), AgentState::Crashed | AgentState::Failed);
    let base = before.generation;
    let mut last = before;
    let follow = async {
        let mut seen = Evidence::None;
        loop {
            let a = match next_event(stream).await? {
                Event::Upsert(a) if a.id == id => a,
                Event::RemovedAgentId(gone) if gone == id => {
                    return Err(failed(
                        exit::ERROR,
                        "the agent left the watch before it restarted",
                    ));
                }
                _ => continue,
            };
            if let Some(e) = dead_end(&a, "before it restarted") {
                return Err(e);
            }
            let moved = last.state != a.state || last.state_time != a.state_time;
            match state_of(&a) {
                AgentState::Stopping if moved && in_place => seen = Evidence::Stopped(a.generation),
                AgentState::Deleting if moved => seen = Evidence::Deleted(a.generation),
                _ => {}
            }
            let done = match seen {
                Evidence::Stopped(g) => a.generation == g,
                Evidence::Deleted(g) => a.generation > g,
                Evidence::None => from_dead && a.generation > base,
            };
            match state_of(&a) {
                AgentState::Running if done => return Ok(()),
                AgentState::Failed | AgentState::Crashed if done => {
                    let what = format!("failed: {}/{}", a.project_name, a.name);
                    return Err(failed(exit::ERROR, what));
                }
                _ => last = a,
            }
        }
    };
    bounded("the restart", follow).await
}

/// `stop --wait` while the sandbox has yet to stop: until the agent is STOPPED, CRASHED or
/// COMPLETED (no workload runs), or FAILED with no sandbox left. A failed policy update keeps
/// its sandbox running on the last-known-good policy (design/06 §3.5 row 12).
pub(super) async fn until_stopped(conn: &mut Conn, id: String) -> Result<(), CliError> {
    let filter = WatchAgentsRequest {
        agent_ids: vec![id.clone()],
        ..WatchAgentsRequest::default()
    };
    let (mut stream, snapshot) = open_watch(conn, filter).await?;
    let gone = || failed(exit::ERROR, "the agent left the watch before it stopped");
    let mut seen = snapshot.into_iter().find(|a| a.id == id).ok_or_else(gone)?;
    let follow = async {
        loop {
            match state_of(&seen) {
                AgentState::Stopped | AgentState::Crashed | AgentState::Completed => return Ok(()),
                AgentState::Failed if seen.sandbox_id.is_empty() => return Ok(()),
                // DELETING is also a step of a recreate the stop may overlap (rows 13, 25).
                AgentState::Deleted => return Err(failed(exit::ERROR, "the agent was deleted")),
                _ => {}
            }
            seen = match next_event(&mut stream).await? {
                Event::Upsert(a) if a.id == id => a,
                Event::RemovedAgentId(r) if r == id => return Err(gone()),
                _ => continue,
            };
        }
    };
    bounded("the agent to stop", follow).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_silent_stream_is_a_lost_connection() {
        let silent = std::future::pending::<()>();
        let r = within(Duration::from_millis(20), silent).await;
        assert!(matches!(r, Err(CliError::Connect(m)) if m.contains("connection is lost")));
    }
}
