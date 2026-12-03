use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

use fort_openshell::interceptor::InstanceRole::{Audit, Validate};
use fort_openshell::interceptor::InterceptorStartError;
use fort_openshell::interceptor::testing::TestShell;
use fort_openshell::interceptor::{InterceptorConfig, InterceptorDeps};
use fort_testkit::TestClock;
use fort_testkit::gateway::{MockGateway, contract_gateway};
use fort_testkit::supervisor::{TempDir, TokenMinter};
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;

use crate::support::{Harness, KID, NOW, Script, ScriptedGuard};

fn id(flag: &str) -> u32 {
    let out = std::process::Command::new("/usr/bin/id")
        .arg(flag)
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

// contract: ICP-005 (I27: a peer other than the gateway user is closed before any frame; the
// sockets carry the configured group and exactly the configured mode)
#[tokio::test]
async fn icp_005_peer_uid() {
    let guard = ScriptedGuard::new(Script::Allow);
    let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| {
        c.interceptor.gateway_user = "root".into();
    })
    .await;
    let path = Validate.socket(&h.gw.cfg).to_owned();
    let mut raw = UnixStream::connect(&path).await.unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(
        raw.read(&mut buf).await.unwrap(),
        0,
        "closed before any frame"
    );
    assert_eq!(h.gw.shell.handles.stats().peer_rejected, 1);
    let err =
        h.gw.describe(Validate, Some(&contract_gateway()))
            .await
            .unwrap_err();
    // The connection closes under the call: a transport failure (the pipe to the socket
    // reports it as `Unknown`), never an answer.
    assert!(
        matches!(err.code.as_str(), "Unavailable" | "Unknown"),
        "{err:?}"
    );
    assert!(guard.checks().is_empty());

    // The right user passes; both sockets have the group, and each mode exactly.
    for (mode, bits) in [("0660", 0o660), ("0600", 0o600)] {
        let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| {
            c.interceptor.socket_mode = mode.into();
        })
        .await;
        for role in [Validate, Audit] {
            let meta = std::fs::metadata(role.socket(&h.gw.cfg)).unwrap();
            assert_eq!(meta.gid(), id("-g"), "{role:?}");
            assert_eq!(meta.permissions().mode() & 0o777, bits, "{role:?} {mode}");
            h.gw.describe(role, Some(&contract_gateway()))
                .await
                .unwrap();
        }
        assert_eq!(h.gw.shell.handles.stats().peer_rejected, 0);
    }
}

fn start(cfg: InterceptorConfig) -> Result<TestShell, InterceptorStartError> {
    let deps = InterceptorDeps {
        guard: ScriptedGuard::new(Script::Allow),
        clock: std::sync::Arc::new(TestClock::new(NOW)),
        profiles: std::sync::Arc::new(fort_openshell::interceptor::testing::SentinelOnly),
    };
    TestShell::start(cfg, deps)
}

/// I35 and the other start-up errors: each stops the shell before it serves.
#[tokio::test]
async fn start_errors() {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new(KID).unwrap();
    let base = MockGateway::config(&dir, &minter).unwrap();
    let bend = |f: &dyn Fn(&mut InterceptorConfig)| {
        let mut c = base.clone();
        f(&mut c);
        start(c).err()
    };
    let r = bend(&|c| c.interceptor.require_bundle_signature = true);
    assert!(
        matches!(r, Some(InterceptorStartError::SignatureNotSupported)),
        "{r:?}"
    );
    let r = bend(&|c| c.interceptor.gateway_user = "fort-no-such-user".into());
    assert!(
        matches!(r, Some(InterceptorStartError::GatewayUser(_))),
        "{r:?}"
    );
    let r = bend(&|c| c.interceptor.socket_group = "fort-no-such-group".into());
    assert!(matches!(r, Some(InterceptorStartError::Group(_))), "{r:?}");
    let r = bend(&|c| c.interceptor.gateway_jwt_kid_path = dir.path().join("absent"));
    assert!(matches!(r, Some(InterceptorStartError::JwtKey(_))), "{r:?}");
    // A socket directory with the wrong mode stops the shell before any socket is bound.
    let icp = dir.path().join("icp");
    std::fs::DirBuilder::new().mode(0o700).create(&icp).unwrap();
    std::fs::set_permissions(&icp, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = bend(&|_| {});
    assert!(
        matches!(
            r,
            Some(InterceptorStartError::SocketDir { reason: "mode", .. })
        ),
        "{r:?}"
    );
    assert!(!icp.join("validate.sock").exists(), "nothing was bound");
    // A valid socket directory (exactly 0750): a file where the socket goes is refused, untouched.
    std::fs::set_permissions(&icp, std::fs::Permissions::from_mode(0o750)).unwrap();
    let not_a_socket = icp.join("plain");
    std::fs::write(&not_a_socket, b"x").unwrap();
    let r = bend(&|c| c.interceptor.socket.clone_from(&not_a_socket));
    assert!(
        matches!(r, Some(InterceptorStartError::Bind { .. })),
        "{r:?}"
    );
    assert_eq!(std::fs::read(&not_a_socket).unwrap(), b"x", "never removed");
    // A stale socket is replaced.
    let shell = start(base.clone()).unwrap();
    shell.stop().await;
    let again = start(base).unwrap();
    again.stop().await;
}

/// M08i2: the shell binds at `spawn` but serves only once fortd releases its serve barrier, and
/// never if the barrier's sender is dropped (start-up failed after the bind): then it closes its
/// listeners without accepting. The wrong-user
/// peer check is the observable: only a serving listener accepts, and then rejects, a peer.
#[tokio::test]
async fn interceptor_serves_only_after_barrier() {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new(KID).unwrap();
    let mut cfg = MockGateway::config(&dir, &minter).unwrap();
    cfg.interceptor.gateway_user = "root".into();
    let deps = || InterceptorDeps {
        guard: ScriptedGuard::new(Script::Allow),
        clock: std::sync::Arc::new(TestClock::new(NOW)),
        profiles: std::sync::Arc::new(fort_openshell::interceptor::testing::SentinelOnly),
    };
    let path = Validate.socket(&cfg).to_owned();

    // Held: bound (a connect is queued), but nothing is accepted.
    let (shell, release) = TestShell::start_held(cfg.clone(), deps()).unwrap();
    let _queued = UnixStream::connect(&path).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        shell.handles.stats().peer_rejected,
        0,
        "served before the barrier"
    );
    // Released: the queued peer is accepted, and rejected as the wrong user.
    release.send(true).unwrap();
    crate::support::eventually(|| shell.handles.stats().peer_rejected == 1).await;
    shell.stop().await;

    // Dropped: start-up failed after the bind, so the shell never serves: its listeners close
    // without accepting. A connect racing that close succeeds (queued), is refused, or is reset
    // (Linux, when it meets the close); any of them is fine, so long as nothing is served.
    let (shell, release) = TestShell::start_held(cfg, deps()).unwrap();
    drop(release);
    let _queued = match UnixStream::connect(&path).await {
        Ok(s) => Some(s),
        Err(e) => {
            use std::io::ErrorKind::{ConnectionRefused, ConnectionReset};
            assert!(
                matches!(e.kind(), ConnectionRefused | ConnectionReset),
                "{e:?}"
            );
            None
        }
    };
    // The listener is closed, not merely idle: a new connect fails.
    crate::support::eventually(|| std::os::unix::net::UnixStream::connect(&path).is_err()).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        shell.handles.stats().peer_rejected,
        0,
        "served without a barrier"
    );
    shell.stop().await;
}

/// Every gid the test user belongs to, with its name, in `id` order.
fn group_names() -> Vec<(u32, String)> {
    let ids = id_text("-G");
    let names = id_text("-Gn");
    ids.split_whitespace()
        .zip(names.split_whitespace())
        .map(|(g, n)| (g.parse().unwrap(), n.to_owned()))
        .collect()
}

fn id_text(flag: &str) -> String {
    let out = std::process::Command::new("/usr/bin/id")
        .arg(flag)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A configuration whose two sockets are in different directories, `v/` and `a/` of `dir`.
fn split(dir: &TempDir, minter: &TokenMinter) -> InterceptorConfig {
    let mut cfg = MockGateway::config(dir, minter).unwrap();
    cfg.interceptor.socket = dir.path().join("v").join("validate.sock");
    cfg.interceptor.audit_socket = dir.path().join("a").join("audit.sock");
    cfg
}

fn make_dir(path: &std::path::Path, mode: u32) {
    std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    std::os::unix::fs::chown(path, None, Some(id("-g"))).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// design/07 §3.10: a missing socket directory is made by start-up, with the group and `0750`.
#[tokio::test]
async fn spawn_creates_the_socket_directory_and_binds() {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new(KID).unwrap();
    let cfg = MockGateway::config(&dir, &minter).unwrap();
    let icp = dir.path().join("icp");
    assert!(!icp.exists());
    let guard = ScriptedGuard::new(Script::Allow);
    let clock = std::sync::Arc::new(TestClock::new(NOW));
    let gw = MockGateway::start_with(cfg, minter, guard, clock)
        .await
        .unwrap();
    let m = std::fs::metadata(&icp).unwrap();
    assert_eq!((mode_of(&icp), m.gid()), (0o750, id("-g")));
    for role in [Validate, Audit] {
        gw.describe(role, Some(&contract_gateway())).await.unwrap();
    }
    gw.shell.stop().await;
}

/// Each socket's own directory is prepared (every other spawn test shares one `icp/`).
#[tokio::test]
async fn spawn_creates_each_sockets_own_missing_directory() {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new(KID).unwrap();
    let cfg = split(&dir, &minter);
    let (v, a) = (dir.path().join("v"), dir.path().join("a"));
    assert!(!v.exists() && !a.exists());
    let guard = ScriptedGuard::new(Script::Allow);
    let clock = std::sync::Arc::new(TestClock::new(NOW));
    let gw = MockGateway::start_with(cfg, minter, guard, clock)
        .await
        .unwrap();
    for d in [&v, &a] {
        let m = std::fs::metadata(d).unwrap();
        assert_eq!((mode_of(d), m.gid()), (0o750, id("-g")), "{d:?}");
    }
    for role in [Validate, Audit] {
        gw.describe(role, Some(&contract_gateway())).await.unwrap();
    }
    gw.shell.stop().await;
}

/// An invalid directory of either socket stops start-up before anything is created or bound.
#[tokio::test]
async fn spawn_refuses_an_invalid_directory_before_creating_or_binding_anything() {
    for (bad, missing) in [("a", "v"), ("v", "a")] {
        let dir = TempDir::new().unwrap();
        let minter = TokenMinter::new(KID).unwrap();
        let cfg = split(&dir, &minter);
        let (bad_dir, missing_dir) = (dir.path().join(bad), dir.path().join(missing));
        make_dir(&bad_dir, 0o755);
        match start(cfg).err() {
            Some(InterceptorStartError::SocketDir {
                path,
                reason: "mode",
            }) => assert_eq!(path, bad_dir),
            other => panic!("{bad}: {other:?}"),
        }
        assert!(
            !missing_dir.exists(),
            "{bad}: the other directory was created"
        );
        for sock in [
            dir.path().join("v").join("validate.sock"),
            dir.path().join("a").join("audit.sock"),
        ] {
            assert!(!sock.exists(), "{bad}: {sock:?} was bound");
        }
    }
}

/// The expected group is the configured one, not what the filesystem says: the audit directory is
/// in the user's primary group, `socket_group` names another, and the validate directory is
/// still not created.
#[tokio::test]
async fn spawn_refuses_an_audit_directory_of_the_wrong_group_before_creating_anything() {
    let primary = id("-g");
    let Some((_, other)) = group_names().into_iter().find(|(g, _)| *g != primary) else {
        eprintln!("SKIPPED: the test user has only one group");
        return;
    };
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new(KID).unwrap();
    let mut cfg = split(&dir, &minter);
    cfg.interceptor.socket_group = other;
    let a = dir.path().join("a");
    make_dir(&a, 0o750);
    match start(cfg).err() {
        Some(InterceptorStartError::SocketDir {
            path,
            reason: "group",
        }) => assert_eq!(path, a),
        other => panic!("{other:?}"),
    }
    assert!(
        !dir.path().join("v").exists(),
        "the validate directory was created"
    );
}
