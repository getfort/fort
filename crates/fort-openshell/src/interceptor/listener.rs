//! The two Unix sockets (design/07 §3.10): account lookup, bind with the final group and mode
//! before any accept, the peer-uid filter (ICP-005), and the server with its shutdown cutoff.

use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;

use super::service::{Service, Shared};
use super::{InstanceRole, InterceptorConfig, InterceptorStartError, Stats};
use crate::beats::{IDLE_TICK, ServerBeats, Ticked};
use crate::pb::openshell::gateway_interceptor::v1::gateway_interceptor_server::GatewayInterceptorServer;

/// The gateway refuses bodies over 1 MiB + 5 bytes (design/07 §4); this leaves room for the
/// evaluation envelope.
const MAX_DECODE_BYTES: usize = 2 * 1024 * 1024;
/// How long the servers outlive `shutdown`; an evaluation cut off never answers, which the
/// gateway's `fail_closed` turns into a denial.
pub(crate) const CUTOFF: Duration = Duration::from_secs(1);

/// The gateway user's uid and the socket group's gid, from the system account database: NSS
/// on Linux (`getent`), Open Directory on macOS (dev and tests). Absolute paths, so `PATH` is
/// never consulted; any failure stops start-up.
pub(crate) fn resolve(cfg: &InterceptorConfig) -> Result<(u32, u32), InterceptorStartError> {
    let c = &cfg.interceptor;
    let (user, group) = (c.gateway_user.as_str(), c.socket_group.as_str());
    let uid = if cfg!(target_os = "linux") {
        run("/usr/bin/getent", &["passwd", user]).and_then(|t| passwd_uid(&t, user))
    } else {
        run("/usr/bin/id", &["-u", user]).and_then(|t| t.trim().parse().ok())
    };
    let gid = if cfg!(target_os = "linux") {
        run("/usr/bin/getent", &["group", group]).and_then(|t| group_gid(&t, group))
    } else {
        let record = format!("/Groups/{group}");
        let out = run("/usr/bin/dscl", &[".", "-read", &record, "PrimaryGroupID"]);
        out.and_then(|t| {
            t.trim()
                .strip_prefix("PrimaryGroupID:")?
                .trim()
                .parse()
                .ok()
        })
    };
    let uid = uid.ok_or_else(|| InterceptorStartError::GatewayUser(user.to_owned()))?;
    let gid = gid.ok_or_else(|| InterceptorStartError::Group(group.to_owned()))?;
    Ok((uid, gid))
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    out.status
        .success()
        .then_some(out.stdout)
        .and_then(|b| String::from_utf8(b).ok())
}

/// Field 3 of `name`'s line in a 7-field `passwd` record.
pub(crate) fn passwd_uid(text: &str, name: &str) -> Option<u32> {
    field3(text, name, |n| n == 7)
}

/// Field 3 of `name`'s line in a 4-field `group` record.
pub(crate) fn group_gid(text: &str, name: &str) -> Option<u32> {
    field3(text, name, |n| n == 4)
}

fn field3(text: &str, name: &str, arity: impl Fn(usize) -> bool) -> Option<u32> {
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (arity(f.len()) && f.first() == Some(&name))
            .then(|| f.get(2)?.parse().ok())
            .flatten()
    })
}

/// `[interceptor] socket_mode` as bits; only `0600` and `0660` (fort-config's rule) pass.
pub(crate) fn mode(text: &str, path: &Path) -> Result<u32, InterceptorStartError> {
    match text {
        "0600" => Ok(0o600),
        "0660" => Ok(0o660),
        _ => Err(bind_err(
            path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket_mode must be 0600 or 0660",
            ),
        )),
    }
}

fn bind_err(path: &Path, source: io::Error) -> InterceptorStartError {
    InterceptorStartError::Bind {
        path: path.to_owned(),
        source,
    }
}

/// Binds `path` with group `gid` and `mode` set before the listener is handed to tokio, so no
/// connection is ever accepted under looser permissions. A stale socket is removed first; any
/// other file at `path` is an error. The directory is design/11's (`/run/fort/icp`).
pub(crate) fn bind(
    path: &Path,
    gid: u32,
    mode: u32,
) -> Result<UnixListener, InterceptorStartError> {
    let e = |source| bind_err(path, source);
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path).map_err(e)?,
        Ok(_) => {
            let other = io::Error::new(io::ErrorKind::AlreadyExists, "exists and is not a socket");
            return Err(e(other));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(e(err)),
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(e)?;
    std::os::unix::fs::chown(path, None, Some(gid)).map_err(e)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(e)?;
    listener.set_nonblocking(true).map_err(e)?;
    UnixListener::from_std(listener).map_err(e)
}

/// Accepted streams whose peer is the gateway user; any other peer is closed before a frame
/// is read (ICP-005, I27).
struct PeerFiltered {
    listener: UnixListener,
    uid: u32,
    role: InstanceRole,
    stats: Arc<Stats>,
}

impl futures_core::Stream for PeerFiltered {
    type Item = io::Result<UnixStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let stream = match self.listener.poll_accept(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Ok((stream, _))) => stream,
            };
            let peer = stream.peer_cred().ok().map(|c| c.uid());
            if peer == Some(self.uid) {
                return Poll::Ready(Some(Ok(stream)));
            }
            self.stats.peer_rejected.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(role = self.role.as_str(), uid = ?peer, "interceptor peer refused");
        }
    }
}

/// Serves `role` on `listener` until `shutdown`, then for at most [`CUTOFF`].
pub(crate) fn serve(
    role: InstanceRole,
    shared: Arc<Shared>,
    listener: UnixListener,
    uid: u32,
    beats: ServerBeats,
    shutdown: CancellationToken,
) -> impl Future<Output = ()> + Send + 'static {
    let incoming = PeerFiltered {
        listener,
        uid,
        role,
        stats: Arc::clone(&shared.stats),
    };
    let incoming = Ticked::new(incoming, beats.accept.clone(), IDLE_TICK);
    let service = GatewayInterceptorServer::new(Service {
        role,
        shared,
        beats,
    })
    .max_decoding_message_size(MAX_DECODE_BYTES);
    let serve = Server::builder()
        .add_service(service)
        .serve_with_incoming_shutdown(incoming, shutdown.clone().cancelled_owned());
    let cutoff = async move {
        shutdown.cancelled().await;
        tokio::time::sleep(CUTOFF).await;
    };
    async move {
        tokio::select! {
            served = serve => if let Err(e) = served {
                tracing::error!(role = role.as_str(), error = %e, "interceptor server stopped");
            },
            () = cutoff => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_records_parse() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nopenshell:x:998:997::/var/lib/openshell:/usr/sbin/nologin\n";
        assert_eq!(passwd_uid(passwd, "openshell"), Some(998));
        assert_eq!(passwd_uid(passwd, "fort"), None);
        assert_eq!(
            passwd_uid("openshell:x:abc:1::/:/bin/sh", "openshell"),
            None
        );
        assert_eq!(passwd_uid("openshell:x:5:1", "openshell"), None);
        assert_eq!(
            group_gid("fort-icp:x:996:fort,openshell\n", "fort-icp"),
            Some(996)
        );
        assert_eq!(group_gid("fort-icp:x:996\n", "fort-icp"), None);
        let path = Path::new("/run/fort/icp/validate.sock");
        assert_eq!(mode("0660", path).unwrap(), 0o660);
        assert!(mode("0666", path).is_err());
    }
}
