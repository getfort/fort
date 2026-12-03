//! Admin-socket peers: AUTH-004 (AS-01 rule, `/proc` groups, a real socket) and AUTH-013 (every
//! accepted connection ledgered; an unrecordable one refused; the break-glass caller).

use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::ledger::LedgerError;
use fort_core::time::TimestampMs;
use fort_testkit::{FakeLedger, TestClock};
use tokio::net::{UnixListener, UnixStream};

use super::*;
use crate::client::current_uid;

const FORT: u32 = 990;

fn peers(fort_gid: u32) -> (Arc<FakeLedger>, AdminPeers) {
    let ledger = Arc::new(FakeLedger::new());
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    (ledger.clone(), AdminPeers::new(fort_gid, ledger, clock))
}

/// A connected pair over a real socket in a temp dir: (server side, client side).
async fn connect() -> (UnixStream, UnixStream) {
    let path = std::env::temp_dir().join(format!("fa-{}.sock", ulid::Ulid::generate()));
    let listener = UnixListener::bind(&path).unwrap();
    let (client, accepted) = tokio::join!(UnixStream::connect(&path), listener.accept());
    let _ = std::fs::remove_file(&path);
    (accepted.unwrap().0, client.unwrap())
}

#[test]
fn auth_004_peer_rule_matrix() {
    // contract: AUTH-004
    let rows: [(&str, u32, u32, &[u32], bool); 5] = [
        ("uid 0", 0, 100, &[], true),
        ("primary gid fort", 1000, FORT, &[], true),
        ("supplementary fort", 1000, 100, &[27, FORT], true),
        ("neither", 1000, 100, &[27, 44], false),
        ("nobody", 65_534, 65_534, &[], false),
    ];
    for (name, uid, gid, groups, ok) in rows {
        assert_eq!(allowed(uid, gid, groups, FORT), ok, "{name}");
    }
}

#[test]
fn auth_004_proc_groups_parse() {
    // contract: AUTH-004
    let status = "Name:\tbash\nUid:\t1000\t1000\t1000\t1000\nGid:\t100\t100\t100\t100\n\
                  Groups:\t27 990 1000 \nNSpid:\t7\n";
    assert_eq!(parse_groups(status).unwrap(), vec![27, 990, 1000]);
    assert!(parse_groups("Name:\tx\nGroups:\t\n").unwrap().is_empty());
    for bad in ["Name:\tx\nUid:\t0\n", "Groups:\t27 x\n", "Groups:\t-1\n"] {
        assert!(matches!(parse_groups(bad), Err(PeerError::Groups)), "{bad}");
    }
}

#[tokio::test]
async fn auth_004_admin_socket_peer() {
    // contract: AUTH-004
    let (uid, gid) = (current_uid().unwrap(), effective_gid().unwrap());
    let (server, _client) = connect().await;
    let cred = peer_cred(&server).unwrap();
    let pid = std::process::id();
    assert_eq!(cred, PeerCred { uid, gid, pid });
    let (ledger, ours) = peers(gid);
    let admitted = ours.admit(&server).await.unwrap();
    assert_eq!(admitted.cred, cred);
    assert_eq!(ledger.records().len(), 1);
    let (ledger, theirs) = peers(4_000_000_000);
    let refused = theirs.admit(&server).await;
    if uid == 0 {
        assert!(refused.is_ok(), "uid 0 is always allowed");
    } else {
        assert!(matches!(refused, Err(PeerError::Refused { uid: u, .. }) if u == uid));
        assert!(ledger.records().is_empty(), "a refused peer: no entry");
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn auth_004_macos_ignores_supplementary_groups() {
    // contract: AUTH-004
    assert!(supplementary_groups(std::process::id()).unwrap().is_empty());
    // Every macOS account is in `everyone` (12) only as a supplementary group.
    let (uid, gid) = (current_uid().unwrap(), effective_gid().unwrap());
    if uid == 0 || gid == 12 {
        return;
    }
    let (server, _client) = connect().await;
    let (_ledger, everyone) = peers(12);
    let refused = everyone.admit(&server).await;
    assert!(matches!(refused, Err(PeerError::Refused { .. })));
}

#[tokio::test]
async fn auth_013_as01_session_ledgered() {
    // contract: AUTH-013
    let (uid, gid) = (current_uid().unwrap(), effective_gid().unwrap());
    let (ledger, admin) = peers(gid);
    for _ in 0..2 {
        let (server, _client) = connect().await;
        admin.admit(&server).await.unwrap();
    }
    let records = ledger.records();
    assert_eq!(records.len(), 2, "one entry per accepted connection");
    for r in records {
        assert_eq!(*r.stream(), StreamRef::System);
        assert_eq!(*r.actor(), Actor::BreakGlass { uid });
        let EntryBody::BreakGlassSession(s) = r.body() else {
            panic!("break_glass_session expected, got {:?}", r.body().kind());
        };
        assert_eq!((s.uid, s.gid, s.pid), (uid, gid, std::process::id()));
    }
}

#[tokio::test]
async fn auth_013_unrecordable_session_refused() {
    // contract: AUTH-013
    let (ledger, admin) = peers(effective_gid().unwrap());
    ledger.fail_next_durable(&LedgerError::Timeout, 1);
    ledger.fail_next_append(1);
    for _ in 0..2 {
        let (server, _client) = connect().await;
        let refused = admin.admit(&server).await;
        assert!(matches!(refused, Err(PeerError::Unrecorded)), "{refused:?}");
    }
}

#[tokio::test]
async fn auth_013_break_glass_caller() {
    // contract: AUTH-013
    let (_ledger, admin) = peers(FORT);
    let fort: &[u32] = &[FORT];
    for (uid, gid, groups) in [(0, 1, &[][..]), (1000, FORT, &[]), (1000, 1, fort)] {
        let req = RequestCredentials::UnixPeer {
            uid,
            gid,
            pid: 4242,
            groups,
        };
        let want = Caller {
            principal: CallerPrincipal::BreakGlass,
            via: AuthVia::BreakGlass { uid, pid: 4242 },
            groups: vec![],
            credential_expires_at: None,
        };
        assert_eq!(admin.authenticate(&req).await, Ok(want));
        // The actor every mutation through this caller records (AUTH-013).
        assert_eq!(
            ActorRef::break_glass(uid).as_str(),
            format!("break-glass:{uid}")
        );
    }
    let other = RequestCredentials::UnixPeer {
        uid: 1000,
        gid: 1,
        pid: 1,
        groups: &[2],
    };
    assert_eq!(admin.authenticate(&other).await, Err(AuthnError::Invalid));
    let bearer = RequestCredentials::Bearer {
        header: "Bearer x",
        peer: "127.0.0.1:1".parse().unwrap(),
    };
    assert_eq!(admin.authenticate(&bearer).await, Err(AuthnError::Invalid));
}

#[test]
fn admit_checks_uid_and_gid_before_groups() {
    // SPA-344: uid 0 or primary gid `fort` decides without reading `/proc/<pid>/status`.
    const FORT: u32 = 990;
    let peer = |uid, gid| PeerCred { uid, gid, pid: 42 };
    let never = || -> Result<Vec<u32>, PeerError> { panic!("groups read when uid or gid decides") };
    assert_eq!(decide(peer(0, 0), FORT, never).unwrap(), Vec::<u32>::new());
    assert_eq!(
        decide(peer(1000, FORT), FORT, never).unwrap(),
        Vec::<u32>::new()
    );
    let unreadable = || Err(PeerError::Groups);
    assert!(matches!(
        decide(peer(1000, 1000), FORT, unreadable),
        Err(PeerError::Groups)
    ));
    assert_eq!(
        decide(peer(1000, 1000), FORT, || Ok(vec![4, FORT])).unwrap(),
        [4, FORT]
    );
    assert!(matches!(
        decide(peer(1000, 1000), FORT, || Ok(vec![4])),
        Err(PeerError::Refused { uid: 1000, pid: 42 })
    ));
}
