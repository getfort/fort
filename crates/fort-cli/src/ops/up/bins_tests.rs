#![allow(clippy::unwrap_used)]

use std::fs;

use super::*;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fbin{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn swap_link_replaces_atomically() {
    let d = dir("link");
    let layout = Layout::new(&d);
    let m = fs::metadata(&d).unwrap();
    let me = Ids {
        uid: std::os::unix::fs::MetadataExt::uid(&m),
        gid: std::os::unix::fs::MetadataExt::gid(&m),
    };
    let backup = Backup {
        layout: &layout,
        owner: me,
        run: fort_core::time::TimestampMs::from_millis(4),
    };
    let link = d.join("current");
    assert_eq!(
        swap_link(&link, "releases/1", &backup).unwrap(),
        Change::Create
    );
    assert_eq!(
        swap_link(&link, "releases/1", &backup).unwrap(),
        Change::Skip
    );
    let c = swap_link(&link, "releases/2", &backup).unwrap();
    assert_eq!(c, Change::Update { diff: None });
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("releases/2"));
    // No temp link is left behind.
    assert_eq!(fs::read_dir(&d).unwrap().count(), 1);

    // A regular file at the link's path is backed up, then replaced by the link.
    let file = d.join("fort");
    fs::write(&file, b"someone else's").unwrap();
    swap_link(&file, "/opt/fort/current/bin/fort", &backup).unwrap();
    assert_eq!(
        fs::read_link(&file).unwrap(),
        Path::new("/opt/fort/current/bin/fort")
    );
    let saved = d.join("var/backups/fort/4").join("fort");
    assert_eq!(fs::read(saved).unwrap(), b"someone else's");
    // A directory there is never replaced.
    fs::create_dir(d.join("dir")).unwrap();
    assert!(swap_link(&d.join("dir"), "x", &backup).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn copy_checked_against_source() {
    let d = dir("copy");
    let dst = d.join("fortd");
    let bytes = b"fortd binary";
    let sha = hex(&Sha256::digest(bytes));
    let m = fs::metadata(&d).unwrap();
    let me = Ids {
        uid: std::os::unix::fs::MetadataExt::uid(&m),
        gid: std::os::unix::fs::MetadataExt::gid(&m),
    };
    let layout = Layout::new(&d);
    let backup = Backup {
        layout: &layout,
        owner: me,
        run: fort_core::time::TimestampMs::from_millis(3),
    };
    assert_eq!(
        install_copy(bytes, &sha, &dst, &backup).unwrap(),
        Change::Create
    );
    assert_eq!(
        install_copy(bytes, &sha, &dst, &backup).unwrap(),
        Change::Skip
    );
    // Same bytes with the execute bits gone: only the mode is fixed.
    fs::set_permissions(&dst, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert_eq!(
        install_copy(bytes, &sha, &dst, &backup).unwrap(),
        Change::FixPerms
    );
    assert_eq!(
        std::os::unix::fs::MetadataExt::mode(&fs::metadata(&dst).unwrap()) & 0o7777,
        0o755
    );
    // Different bytes: the old binary is backed up before it is replaced.
    let newer = b"fortd binary v2";
    let sha2 = hex(&Sha256::digest(newer));
    let change = install_copy(newer, &sha2, &dst, &backup).unwrap();
    assert_eq!(change, Change::Update { diff: None });
    let rel = dst.strip_prefix(&d).unwrap();
    let saved = d.join("var/backups/fort/3").join(rel);
    assert_eq!(fs::read(saved).unwrap(), bytes);
    // Bytes that do not hash to the source's digest are never renamed into place.
    let e = install_copy(b"tampered", &sha, &d.join("other"), &backup).unwrap_err();
    assert!(e.to_string().contains("does not match its source"), "{e}");
    assert!(!d.join("other").exists());
    let _ = fs::remove_dir_all(&d);
}
