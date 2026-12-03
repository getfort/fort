//! Admin-socket peers (design/05 §2.7, AUTH-004, AUTH-013): uid, gid and pid from `SO_PEERCRED`
//! (no pid: refused); on Linux the supplementary groups from `/proc/<pid>/status`, on macOS none
//! (owner decision on PR #104). Each accepted connection is ledgered as `break_glass_session`
//! before it is served; one that cannot be recorded is refused (fail closed).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::clock::Clock;
use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_core::ledger::{Actor, DurableSink, LedgerRecord, StreamRef};
use fort_core::ledger_payload::{BreakGlassSession, EntryBody};
use tokio::net::UnixStream;

use crate::principal::{Authenticator, AuthnError, RequestCredentials};

const RECORD_TIMEOUT: Duration = Duration::from_secs(5);

/// A peer's credentials from `SO_PEERCRED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// Effective uid.
    pub uid: u32,
    /// Effective primary gid.
    pub gid: u32,
    /// Process id.
    pub pid: u32,
}

/// Why an admin-socket peer was refused. The caller closes the connection without a response.
#[derive(thiserror::Error, Debug)]
pub enum PeerError {
    /// `SO_PEERCRED` failed.
    #[error("peer credentials unavailable: {0}")]
    Cred(std::io::Error),
    /// The kernel gave no pid.
    #[error("peer pid unavailable")]
    NoPid,
    /// `/proc/<pid>/status` could not be read or has no valid `Groups:` line.
    #[error("peer groups unreadable")]
    Groups,
    /// Neither uid 0 nor a member of `fort`.
    #[error("peer uid {uid} pid {pid} not allowed")]
    Refused {
        /// The peer uid.
        uid: u32,
        /// The peer pid.
        pid: u32,
    },
    /// The `break_glass_session` record did not commit.
    #[error("session could not be recorded")]
    Unrecorded,
}

/// The credentials of the peer of `s`; no pid is [`PeerError::NoPid`].
pub fn peer_cred(s: &UnixStream) -> Result<PeerCred, PeerError> {
    let c = s.peer_cred().map_err(PeerError::Cred)?;
    let pid = c.pid().and_then(|p| u32::try_from(p).ok());
    let pid = pid.ok_or(PeerError::NoPid)?;
    let (uid, gid) = (c.uid(), c.gid());
    Ok(PeerCred { uid, gid, pid })
}

/// The supplementary groups of process `pid`: on Linux from `/proc/<pid>/status`, read right
/// after accept; elsewhere none (macOS, owner decision a).
pub fn supplementary_groups(pid: u32) -> Result<Vec<u32>, PeerError> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .map_err(|_| PeerError::Groups)?;
        parse_groups(&text)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Ok(vec![])
    }
}

/// The ids on the `Groups:` line of a `/proc/<pid>/status` text; a missing line or a value that
/// is not a number is an error.
pub fn parse_groups(status: &str) -> Result<Vec<u32>, PeerError> {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("Groups:"))
        .ok_or(PeerError::Groups)?;
    line.split_whitespace()
        .map(|g| g.parse().map_err(|_| PeerError::Groups))
        .collect()
}

/// AUTH-004: uid 0, primary gid `fort`, or `fort` among the supplementary groups.
pub fn allowed(uid: u32, gid: u32, groups: &[u32], fort_gid: u32) -> bool {
    uid == 0 || gid == fort_gid || groups.contains(&fort_gid)
}

/// This process's effective gid: the group of a pipe it creates. `std` exposes no `getegid`,
/// and `nix` is reserved to other crates (ARC-017).
pub fn effective_gid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let (read, _write) = std::io::pipe()?;
    let file = std::fs::File::from(std::os::fd::OwnedFd::from(read));
    Ok(file.metadata()?.gid())
}

/// An accepted, recorded peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPeer {
    /// Its credentials.
    pub cred: PeerCred,
    /// Its supplementary groups (empty on macOS).
    pub groups: Vec<u32>,
}

/// The admin socket's peer check and `Authenticator`.
pub struct AdminPeers {
    fort_gid: u32,
    sink: Arc<dyn DurableSink>,
    clock: Arc<dyn Clock>,
    record_timeout: Duration,
}

impl AdminPeers {
    /// The check for group `fort` (`fort_gid`), recording sessions through `sink`.
    pub fn new(fort_gid: u32, sink: Arc<dyn DurableSink>, clock: Arc<dyn Clock>) -> Self {
        Self {
            fort_gid,
            sink,
            clock,
            record_timeout: RECORD_TIMEOUT,
        }
    }

    /// Checks the peer of a just-accepted connection and records the session. Any `Err` means
    /// the caller closes the connection without serving it.
    pub async fn admit(&self, s: &UnixStream) -> Result<AdmittedPeer, PeerError> {
        let cred = peer_cred(s)?;
        let PeerCred { uid, gid, pid } = cred;
        let groups = decide(cred, self.fort_gid, || supplementary_groups(pid))
            .map_err(|e| refuse(&cred, e))?;
        let exe = exe_of(pid);
        let body = EntryBody::BreakGlassSession(BreakGlassSession { uid, gid, pid, exe });
        let (now, actor) = (self.clock.now(), Actor::BreakGlass { uid });
        let rec = LedgerRecord::new(StreamRef::System, now, actor, None, body, None);
        let recorded = match rec {
            Ok(rec) => self.sink.record_durable(rec, self.record_timeout).await,
            Err(e) => Err(e),
        };
        if recorded.is_err() {
            return Err(refuse(&cred, PeerError::Unrecorded));
        }
        Ok(AdmittedPeer { cred, groups })
    }
}

/// AUTH-004's decision for `cred`. Uid 0 or primary gid `fort` decides without reading the
/// supplementary groups, so a `/proc` mounted `hidepid` refuses neither (SPA-344); otherwise the
/// groups are read, and a read failure refuses. The groups read, if any, are returned.
pub(crate) fn decide(
    cred: PeerCred,
    fort_gid: u32,
    groups: impl FnOnce() -> Result<Vec<u32>, PeerError>,
) -> Result<Vec<u32>, PeerError> {
    let PeerCred { uid, gid, pid } = cred;
    if uid == 0 || gid == fort_gid {
        return Ok(Vec::new());
    }
    let groups = groups()?;
    if allowed(uid, gid, &groups, fort_gid) {
        Ok(groups)
    } else {
        Err(PeerError::Refused { uid, pid })
    }
}

fn refuse(c: &PeerCred, e: PeerError) -> PeerError {
    tracing::warn!(uid = c.uid, pid = c.pid, why = %e, "admin socket peer refused");
    e
}

fn exe_of(pid: u32) -> Option<String> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    exe.filter(|_| cfg!(target_os = "linux"))
        .map(|p| p.to_string_lossy().into_owned())
}

#[async_trait]
impl Authenticator for AdminPeers {
    /// A `UnixPeer` that passes AUTH-004 again (defence in depth) is break-glass; mutations it
    /// makes are recorded `by = "break-glass:<uid>"` (AUTH-013).
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        match *req {
            RequestCredentials::UnixPeer {
                uid,
                gid,
                pid,
                groups,
            } if allowed(uid, gid, groups, self.fort_gid) => Ok(Caller {
                principal: CallerPrincipal::BreakGlass,
                via: AuthVia::BreakGlass { uid, pid },
                groups: vec![],
                credential_expires_at: None,
            }),
            _ => Err(AuthnError::Invalid),
        }
    }
}

#[cfg(test)]
#[path = "peercred_tests.rs"]
mod tests;
