//! SPA-681: the run's binaries go into a folder of their own that other users can enter, and
//! only into one whose every folder on the way only its owner can write to.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::{Trust, dir_in, place, safe_dir};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-binhome-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn trust(top: &Path) -> Trust<'_> {
    Trust {
        owner: std::fs::metadata(top).unwrap().uid(),
        top,
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn the_binaries_land_in_a_folder_every_user_can_enter() {
    // contract: ENF-011
    let top = scratch("enter");
    let root = top.join("libexec/fort-e2e");
    let run = Path::new("/home/runner/work/fort/fort/target/e2e/20261125T103207Z");
    let files: [(&str, &[u8], u32); 2] = [
        ("fort", b"fort bytes", 0o755),
        ("release.toml", b"t", 0o644),
    ];
    let out = place(&root, run, trust(&top), &files).unwrap();
    assert_eq!(out, root.join("20261125T103207Z"));
    assert_eq!(out, dir_in(&root, run).unwrap());
    // Others can enter every folder made and run the binary, and write to none of them.
    for dir in [&root, &out] {
        assert_eq!(mode(dir), 0o755, "{}", dir.display());
    }
    assert_eq!(mode(&out.join("fort")), 0o755);
    assert_eq!(mode(&out.join("release.toml")), 0o644);
    assert_eq!(std::fs::read(out.join("fort")).unwrap(), b"fort bytes");
    // The same run again: its folder is there already, so nothing is written over it.
    let again: [(&str, &[u8], u32); 1] = [("fort", b"other", 0o755)];
    assert!(place(&root, run, trust(&top), &again).is_err());
    assert_eq!(std::fs::read(out.join("fort")).unwrap(), b"fort bytes");
    let _ = std::fs::remove_dir_all(&top);
}

#[test]
fn a_folder_others_can_write_to_stops_staging() {
    // contract: ENF-011
    // Anyone who can write on the way could swap the binary the suite runs as root.
    let top = scratch("writable");
    let parent = top.join("libexec");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    let root = parent.join("fort-e2e");
    let files: [(&str, &[u8], u32); 1] = [("fort", b"x", 0o755)];
    let err = place(&root, Path::new("/x/run1"), trust(&top), &files).unwrap_err();
    assert!(err.to_string().contains("libexec"), "{err}");
    assert!(!root.join("run1").exists(), "nothing is placed");
    // Checked before anything is created under it: not even the root folder is made.
    assert!(!root.exists(), "nothing is created under an unsafe folder");
    // Group-writable is refused too.
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(place(&root, Path::new("/x/run2"), trust(&top), &files).is_err());
    let _ = std::fs::remove_dir_all(&top);
}

#[test]
fn a_link_or_another_owner_is_never_trusted() {
    // contract: ENF-011
    let top = scratch("link");
    let real = top.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&real, top.join("libexec")).unwrap();
    let owner = std::fs::metadata(&top).unwrap().uid();
    assert!(safe_dir(&top.join("libexec"), owner).is_err(), "a link");
    assert!(safe_dir(&real, owner).is_ok());
    assert!(
        safe_dir(&real, owner.wrapping_add(1)).is_err(),
        "another owner"
    );
    let files: [(&str, &[u8], u32); 1] = [("fort", b"x", 0o755)];
    let root = top.join("libexec/fort-e2e");
    assert!(place(&root, Path::new("/x/run"), trust(&top), &files).is_err());
    let _ = std::fs::remove_dir_all(&top);
}
