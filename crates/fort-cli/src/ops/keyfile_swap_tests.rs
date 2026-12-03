//! `read_existing` and `fix_meta` never follow a symlink (SPA-338): a path swapped for a link to
//! another file between the check and the read or change must not make either touch that file.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use super::keyfile::{AFTER_CHECK, fix_meta, read_existing};
use super::keys::Ids;

/// A fresh directory for one test.
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fort-keyfile-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn file(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn ids_of(path: &Path) -> Ids {
    let m = fs::symlink_metadata(path).unwrap();
    Ids {
        uid: m.uid(),
        gid: m.gid(),
    }
}

/// Installs a hook that moves `path` aside (to `<path>.orig`) and puts a symlink to `victim` in
/// its place; removed when dropped.
struct Swap;

impl Swap {
    fn install(victim: &Path) -> Self {
        let victim = victim.to_path_buf();
        AFTER_CHECK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |path: &Path| {
                let aside = path.with_extension("orig");
                fs::rename(path, &aside).unwrap();
                symlink(&victim, path).unwrap();
            }));
        });
        Self
    }
}

impl Drop for Swap {
    fn drop(&mut self) {
        AFTER_CHECK.with(|h| *h.borrow_mut() = None);
    }
}

#[test]
fn keys_read_existing_swap_after_check_never_reads_the_target() {
    let d = dir("read-swap");
    let (key, victim) = (d.join("key"), d.join("victim"));
    file(&key, b"original", 0o600);
    file(&victim, b"victim-secret", 0o600);
    let _swap = Swap::install(&victim);
    if let Ok(Some(bytes)) = read_existing(&key) {
        assert_eq!(&bytes[..], b"original", "read through the swapped link");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn keys_fix_meta_swap_after_check_never_modifies_the_target() {
    let d = dir("fix-swap");
    let (key, victim) = (d.join("key"), d.join("victim"));
    file(&key, b"original", 0o600);
    file(&victim, b"victim-secret", 0o600);
    let ids = ids_of(&victim);
    let _swap = Swap::install(&victim);
    let result = fix_meta(&key, ids, 0o640);
    assert_eq!(
        mode_of(&victim),
        0o600,
        "the swapped link's target was chmod-ed"
    );
    assert_eq!(ids_of(&victim), ids);
    if result.is_ok() {
        // The handle the check opened is the original file; the link was never followed.
        assert_eq!(mode_of(&key.with_extension("orig")), 0o640);
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn keys_fix_meta_refuses_a_symlink_and_leaves_its_target_alone() {
    let d = dir("fix-link");
    let (link, victim) = (d.join("key"), d.join("victim"));
    file(&victim, b"victim-secret", 0o600);
    symlink(&victim, &link).unwrap();
    let ids = ids_of(&victim);
    assert!(fix_meta(&link, ids, 0o640).is_err());
    assert_eq!(mode_of(&victim), 0o600);
    assert_eq!(ids_of(&victim), ids);
    let _ = fs::remove_dir_all(&d);
}

/// A regression pin: `main`'s check by `symlink_metadata` already refused this; the swap test
/// above is the proof of the fix.
#[test]
fn keys_read_existing_refuses_a_symlink() {
    let d = dir("read-link");
    let (link, victim) = (d.join("key"), d.join("victim"));
    file(&victim, b"victim-secret", 0o600);
    symlink(&victim, &link).unwrap();
    assert!(read_existing(&link).is_err());
    let dangling = d.join("dangling");
    symlink(d.join("nowhere"), &dangling).unwrap();
    assert!(read_existing(&dangling).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn keys_fix_meta_fixes_a_regular_file_and_a_directory() {
    let d = dir("fix-ok");
    let f = d.join("key");
    file(&f, b"k", 0o644);
    let sub = d.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, Permissions::from_mode(0o755)).unwrap();
    let ids = ids_of(&f);
    for (path, want) in [(&f, 0o600), (&sub, 0o700)] {
        assert!(fix_meta(path, ids, want).unwrap());
        assert_eq!(mode_of(path), want);
        assert!(!fix_meta(path, ids, want).unwrap(), "already as wanted");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn keys_read_existing_absent_is_none_and_present_is_read() {
    let d = dir("read-ok");
    assert!(read_existing(&d.join("missing")).unwrap().is_none());
    let f = d.join("key");
    file(&f, b"bytes", 0o600);
    assert_eq!(&read_existing(&f).unwrap().unwrap()[..], b"bytes");
    assert!(read_existing(&d).is_err(), "a directory is not a key file");
    let _ = fs::remove_dir_all(&d);
}
