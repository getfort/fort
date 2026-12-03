//! `--rotate`: the tool-secret KEK's resumable rotation (owner decisions D1 and D3 on PR #113)
//! and the single-key targets (design/11 §3.5).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::slice;

use common::{Root, input, mode};
use fort_cli::cmd::ops::RotateKey;
use fort_cli::ops::keys::{OpsError, ensure_keys};
use fort_cli::ops::rotate::{
    FollowUp, KekState, PromoteReady, Quiesced, ensure_quiesced, kek_id, kek_rotation_state,
    promote_kek, rotate, stage_kek,
};
use fort_config::keys;
use fort_toolhost::secrets::{FileKek, Kek as _};

fn id_of(path: &Path) -> String {
    kek_id(fs::read(path).unwrap().as_slice().try_into().unwrap())
}

fn loaded_id(path: &Path) -> String {
    FileKek::load(path).unwrap().id().0
}

/// One install root mid-rotation.
struct Rotation {
    root: Root,
    q: Quiesced,
    kek: PathBuf,
    next: PathBuf,
}

impl Rotation {
    fn new() -> Self {
        let root = Root::new();
        ensure_keys(&root.layout, &root.owners()).unwrap();
        let q = ensure_quiesced(&root.layout).unwrap();
        let (kek, next) = (
            root.path(keys::TOOLSECRETS_KEK),
            root.path(keys::TOOLSECRETS_KEK_NEXT),
        );
        Self { root, q, kek, next }
    }

    fn state(&self, ids: &[String]) -> KekState {
        kek_rotation_state(&self.root.layout, ids, &self.q).unwrap()
    }

    fn ready(&self, ids: &[String]) -> PromoteReady {
        match self.state(ids) {
            KekState::NeedsPromote(ready) => ready,
            other => panic!("expected NeedsPromote, got {other:?}"),
        }
    }

    fn stage(&self) -> String {
        stage_kek(&self.root.layout, &self.root.owners(), &self.q).unwrap()
    }

    fn promote(&self, ready: PromoteReady) -> Result<(), OpsError> {
        promote_kek(
            &self.root.layout,
            &self.root.owners(),
            &self.q,
            ready,
            input().now,
        )
    }
}

/// Staging twice (a resumed rotation) keeps the same `.next`, and the D3 barrier holds.
fn staging_is_reused(t: &Rotation, old: &str) -> (String, Vec<u8>) {
    assert_eq!(loaded_id(&t.kek), old);
    assert_eq!(t.state(&[old.to_owned()]), KekState::Stable);
    let staged = t.stage();
    let staged_bytes = fs::read(&t.next).unwrap();
    assert_eq!(t.stage(), staged);
    assert_eq!(fs::read(&t.next).unwrap(), staged_bytes);
    assert_eq!(mode(&t.next), 0o600);
    // Nothing loads the old KEK while `.next` exists, across a reboot too.
    assert!(FileKek::load(&t.kek).is_err());
    (staged, staged_bytes)
}

/// Crash after staging: rows still on the current key give no proof; mixed or unknown ids
/// refuse; a proof for a `.next` that changed afterwards is refused. Nothing changes.
fn no_promotion_before_reseal(t: &Rotation, old: &str, staged: &str, staged_bytes: &[u8]) {
    let old = old.to_owned();
    assert_eq!(t.state(&[old.clone(), old.clone()]), KekState::NeedsReseal);
    for ids in [
        vec![old.clone(), staged.to_owned()],
        vec!["00000000deadbeef".to_owned()],
    ] {
        assert_eq!(t.state(&ids), KekState::Inconsistent);
    }
    let outdated = t.ready(&[staged.to_owned()]);
    assert_eq!(outdated.staged_kek_id(), staged);
    fs::write(&t.next, [42u8; 32]).unwrap();
    assert_eq!(t.promote(outdated), Err(OpsError::KekChanged));
    assert_eq!(id_of(&t.kek), old);
    fs::write(&t.next, staged_bytes).unwrap();
}

#[test]
fn kek_rotation_resumes_at_each_crash_boundary() {
    let t = Rotation::new();
    let old = id_of(&t.kek);
    let (staged, staged_bytes) = staging_is_reused(&t, &old);
    no_promotion_before_reseal(&t, &old, &staged, &staged_bytes);

    // Crash after the re-seal, before promotion: every row uses `.next`; promote.
    t.promote(t.ready(slice::from_ref(&staged))).unwrap();
    assert_eq!(fs::read(&t.kek).unwrap(), staged_bytes);
    assert!(!t.next.exists());
    assert_eq!(mode(&t.kek), 0o600);
    // Crash after the rename: stable, and the promoted key loads again. Rows still on the
    // retired key with nothing staged cannot be opened: refuse.
    assert_eq!(t.state(slice::from_ref(&staged)), KekState::Stable);
    assert_eq!(loaded_id(&t.kek), staged);
    assert_eq!(t.state(&[old]), KekState::Inconsistent);

    // An empty store needs no re-seal: stage through `rotate`, crash, resume, promote.
    let (layout, owners) = (&t.root.layout, t.root.owners());
    let rotated = rotate(RotateKey::ToolsecretsKek, layout, &owners, &input()).unwrap();
    assert_eq!(rotated.follow_up, vec![FollowUp::ResealToolSecrets]);
    let second = id_of(&t.next);
    t.promote(t.ready(&[])).unwrap();
    assert_eq!(t.state(&[]), KekState::Stable);
    assert_eq!(loaded_id(&t.kek), second);

    // While something listens on the admin socket, no step can run.
    let _listener = UnixListener::bind(t.root.path("/run/fort/admin.sock")).unwrap();
    assert!(matches!(
        ensure_quiesced(layout),
        Err(OpsError::FortdRunning)
    ));
    let refused = rotate(RotateKey::ToolsecretsKek, layout, &owners, &input());
    assert!(matches!(refused, Err(OpsError::FortdRunning)));
    assert!(!t.next.exists());
}

#[test]
fn single_key_rotations_back_up_and_replace() {
    let root = Root::new();
    let owners = root.owners();
    ensure_keys(&root.layout, &owners).unwrap();
    let cases = [
        (
            RotateKey::Attest,
            keys::ATTEST_KEY,
            vec![FollowUp::RestartFortd],
        ),
        (
            RotateKey::SlackAction,
            keys::SLACK_ACTION_KEY,
            vec![FollowUp::RestartFortd],
        ),
        (
            RotateKey::Pepper,
            keys::TOKEN_PEPPER,
            vec![FollowUp::ResetLocalTokens, FollowUp::RestartFortd],
        ),
        (
            RotateKey::Otlp,
            keys::OTLP_TOKEN,
            vec![
                FollowUp::RerenderGatewayEnv,
                FollowUp::RestartFortd,
                FollowUp::RestartGateway,
            ],
        ),
    ];
    for (target, path, follow_up) in cases {
        let full = root.path(path);
        let before = fs::read(&full).unwrap();
        let run = input();
        let rotated = rotate(target, &root.layout, &owners, &run).unwrap();
        assert_eq!(rotated.replaced, vec![full.clone()]);
        assert_eq!(rotated.follow_up, follow_up);
        let after = fs::read(&full).unwrap();
        assert_ne!(after, before);
        assert_eq!(after.len(), before.len());
        assert_eq!(mode(&full), 0o600);
        let backup = root
            .path("/var/backups/fort")
            .join(run.now.as_millis().to_string())
            .join(path.trim_start_matches('/'));
        assert_eq!(fs::read(&backup).unwrap(), before);
        assert_eq!(mode(&backup), 0o600);
    }
    // The rotated keys pass the next `ensure`.
    let report = ensure_keys(&root.layout, &owners).unwrap();
    assert!(report.created.is_empty() && report.fixed.is_empty());
}
