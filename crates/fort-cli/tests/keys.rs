//! Generated keys: owners and modes, never overwriting, and the ledger pair (design/11 §3.3–§3.5).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use common::{Root, input, mode};
use fort_cli::cmd::ops::RotateKey;
use fort_cli::ops::keys::{OpsError, Owners, ensure_keys, ledger_archive_path, sweep_temps};
use fort_cli::ops::pki::ensure_pki;
use fort_cli::ops::rotate::{
    FollowUp, KekState, ensure_quiesced, kek_rotation_state, promote_kek, rotate, stage_kek,
};
use fort_config::keys::{self, KEY_DIRS, KeyKind, Owner, REGISTRY};
use fort_ledger::keys::LedgerKey;

fn snapshot(root: &Root) -> BTreeMap<PathBuf, Vec<u8>> {
    common::files_under(&root.layout.root)
        .into_iter()
        .map(|p| {
            let bytes = fs::read(&p).unwrap();
            (p, bytes)
        })
        .collect()
}

fn pub_of(seed: &[u8]) -> String {
    LedgerKey::from_seed(seed.try_into().unwrap())
        .unwrap()
        .public_key_file_text()
}

/// Every created registry file has its owner and mode; every secret is 0600 with no group or
/// world bits; the reserved A2A key is absent.
fn assert_registry_modes(root: &Root, owners: &Owners) {
    for file in REGISTRY {
        let path = root.path(file.path);
        if !file.created {
            assert!(!path.exists(), "{} must not be created", file.path);
            continue;
        }
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file(), "{}", file.path);
        assert_eq!(meta.mode() & 0o7777, file.mode, "{}", file.path);
        let ids = owners.of(file.owner);
        let found = (meta.uid(), meta.gid());
        assert_eq!(found, (ids.uid, ids.gid), "{}", file.path);
        if file.purpose.is_some() || file.owner == Owner::Openshell {
            assert_eq!(file.mode, 0o600, "{}", file.path);
            assert_eq!(meta.mode() & 0o077, 0, "{} is readable", file.path);
        }
        if file.kind == KeyKind::Secret32 {
            assert_eq!(meta.len(), 32, "{}", file.path);
        }
    }
    assert_eq!(fs::read(root.path(keys::OTLP_TOKEN)).unwrap().len(), 43);
}

/// The key directories have their registry modes; `keys/` and `tls/` are 0700.
fn assert_dir_modes(root: &Root) {
    for dir in KEY_DIRS {
        assert_eq!(mode(&root.path(dir.path)), dir.mode, "{}", dir.path);
    }
    for dir in [keys::KEYS_DIR, keys::TLS_DIR] {
        assert_eq!(mode(&root.path(dir)), 0o700);
    }
}

// contract: SEC-001
// contract: SEC-005
#[test]
fn sec_005_generated_key_modes() {
    let root = Root::new();
    let owners = root.owners();
    ensure_keys(&root.layout, &owners).unwrap();
    ensure_pki(&root.layout, &owners, &input()).unwrap();
    assert_registry_modes(&root, &owners);
    assert_dir_modes(&root);

    // A second run keeps every byte.
    let before = snapshot(&root);
    let again = ensure_keys(&root.layout, &owners).unwrap();
    let pki = ensure_pki(&root.layout, &owners, &input()).unwrap();
    assert!(again.created.is_empty() && pki.created.is_empty());
    assert!(again.fixed.is_empty() && pki.fixed.is_empty());
    assert_eq!(snapshot(&root), before);

    // A loosened key gets its mode back, with the same bytes.
    let attest = root.path(keys::ATTEST_KEY);
    fs::set_permissions(&attest, Permissions::from_mode(0o644)).unwrap();
    let report = ensure_keys(&root.layout, &owners).unwrap();
    assert_eq!(report.fixed, vec![attest.clone()]);
    assert_eq!(mode(&attest), 0o600);
    assert_eq!(snapshot(&root), before);

    // A short key refuses and is never replaced.
    let pepper = root.path(keys::TOKEN_PEPPER);
    fs::write(&pepper, [1u8; 16]).unwrap();
    let err = ensure_keys(&root.layout, &owners).unwrap_err();
    assert!(
        matches!(err, OpsError::Existing { ref path, .. } if *path == pepper),
        "{err:?}"
    );
    assert_eq!(fs::read(&pepper).unwrap(), vec![1u8; 16]);
    // No key bytes in the error (SEC-002): it names the path and the reason only.
    assert!(!format!("{err} {err:?}").contains("[1"));
}

#[test]
fn ledger_rotation_interrupted_is_completed() {
    let root = Root::new();
    let owners = root.owners();
    ensure_keys(&root.layout, &owners).unwrap();
    let (seed_path, pub_path) = (root.path(keys::LEDGER_KEY), root.path(keys::LEDGER_PUB));
    let pub1 = fs::read(&pub_path).unwrap();
    assert_eq!(pub1, pub_of(&fs::read(&seed_path).unwrap()).into_bytes());

    // A full rotation archives the old public key, then pairs the new seed and ledger.pub.
    let rotated = rotate(RotateKey::Ledger, &root.layout, &owners, &input()).unwrap();
    assert_eq!(rotated.follow_up, vec![FollowUp::RestartFortd]);
    let archive1 = ledger_archive_path(&root.layout, &pub1).unwrap();
    assert_eq!(fs::read(&archive1).unwrap(), pub1);
    assert_eq!(mode(&archive1), 0o644);
    let pub2 = fs::read(&pub_path).unwrap();
    assert_ne!(pub2, pub1);
    assert_eq!(pub2, pub_of(&fs::read(&seed_path).unwrap()).into_bytes());
    assert!(LedgerKey::load(&seed_path).is_ok());

    // A crash after step 2 (old key archived, seed replaced, ledger.pub still old) is completed.
    let archive2 = ledger_archive_path(&root.layout, &pub2).unwrap();
    fs::write(&archive2, &pub2).unwrap();
    fs::write(&seed_path, [9u8; 32]).unwrap();
    let report = ensure_keys(&root.layout, &owners).unwrap();
    assert!(report.fixed.contains(&pub_path));
    assert_eq!(
        fs::read(&pub_path).unwrap(),
        pub_of(&[9u8; 32]).into_bytes()
    );
    assert_eq!(fs::read(&archive2).unwrap(), pub2);
    assert_eq!(fs::read(&archive1).unwrap(), pub1);

    // A mismatch whose public key is not archived refuses and changes nothing.
    let pub3 = fs::read(&pub_path).unwrap();
    fs::write(&seed_path, [10u8; 32]).unwrap();
    assert_eq!(
        ensure_keys(&root.layout, &owners),
        Err(OpsError::IncoherentLedgerKey)
    );
    assert_eq!(fs::read(&pub_path).unwrap(), pub3);
}

const TEMP: &str = "0123456789abcdef";

fn put(path: &std::path::Path) {
    fs::write(path, b"key bytes").unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn keys_sweep_removes_registry_temp_files_and_nothing_else() {
    let root = Root::new();
    ensure_keys(&root.layout, &root.owners()).unwrap();
    let dir = root.path("/var/lib/fort/keys");
    let leftover = dir.join(format!(".ledger.ed25519.tmp-{TEMP}"));
    put(&leftover);
    // Things that look similar but are not a leftover of a registry file.
    let link = dir.join(format!(".attest.key.tmp-{TEMP}"));
    std::os::unix::fs::symlink(dir.join("attest.key"), &link).unwrap();
    let sub = dir.join(format!(".otlp.token.tmp-{TEMP}"));
    fs::create_dir(&sub).unwrap();
    let keep = [
        dir.join(".ledger.ed25519.tmp-xyz"),
        dir.join(format!(".other.tmp-{TEMP}")),
        dir.join(".hidden"),
    ];
    for k in &keep {
        put(k);
    }
    let swept = sweep_temps(&root.layout).unwrap();
    assert_eq!(swept, vec![leftover.clone()]);
    assert!(!leftover.exists());
    assert!(fs::symlink_metadata(&link).is_ok(), "a symlink was removed");
    assert!(sub.is_dir(), "a directory was removed");
    for k in &keep {
        assert!(k.exists(), "{} was removed", k.display());
    }
}

#[test]
fn keys_sweep_never_removes_kek_next() {
    let root = Root::new();
    ensure_keys(&root.layout, &root.owners()).unwrap();
    let q = ensure_quiesced(&root.layout).unwrap();
    stage_kek(&root.layout, &root.owners(), &q).unwrap();
    let next = root.path(keys::TOOLSECRETS_KEK_NEXT);
    let staged = fs::read(&next).unwrap();
    let dir = root.path("/var/lib/fort/keys");
    let (a, b) = (
        dir.join(format!(".ca.key.tmp-{TEMP}")),
        dir.join(format!(".toolsecrets.kek.next.tmp-{TEMP}")),
    );
    put(&a);
    put(&b);
    let mut swept = sweep_temps(&root.layout).unwrap();
    swept.sort();
    let mut want = vec![a.clone(), b.clone()];
    want.sort();
    assert_eq!(swept, want);
    assert!(!a.exists() && !b.exists());
    assert_eq!(fs::read(&next).unwrap(), staged, "the barrier changed");
}

#[test]
fn keys_sweep_removes_a_staged_kek_temp() {
    let root = Root::new();
    ensure_keys(&root.layout, &root.owners()).unwrap();
    let t = root
        .path("/var/lib/fort/keys")
        .join(format!(".toolsecrets.kek.next.tmp-{TEMP}"));
    put(&t);
    assert_eq!(sweep_temps(&root.layout).unwrap(), vec![t.clone()]);
    assert!(!t.exists());
}

#[test]
fn keys_sweep_then_rotation_recovery_completes() {
    let root = Root::new();
    ensure_keys(&root.layout, &root.owners()).unwrap();
    let q = ensure_quiesced(&root.layout).unwrap();
    stage_kek(&root.layout, &root.owners(), &q).unwrap();
    let staged = fs::read(root.path(keys::TOOLSECRETS_KEK_NEXT)).unwrap();
    let dir = root.path("/var/lib/fort/keys");
    let temp = dir.join(format!(".toolsecrets.kek.next.tmp-{TEMP}"));
    put(&temp);
    sweep_temps(&root.layout).unwrap();
    assert!(!temp.exists(), "the sweep left the temp file");
    let KekState::NeedsPromote(ready) = kek_rotation_state(&root.layout, &[], &q).unwrap() else {
        panic!("the staged rotation was not found after the sweep");
    };
    promote_kek(&root.layout, &root.owners(), &q, ready, input().now).unwrap();
    assert_eq!(fs::read(root.path(keys::TOOLSECRETS_KEK)).unwrap(), staged);
    assert!(!root.path(keys::TOOLSECRETS_KEK_NEXT).exists());
}
