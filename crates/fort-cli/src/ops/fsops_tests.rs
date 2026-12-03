use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::time::TimestampMs;

use super::*;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A temp root with `/etc`, removed on drop, and the current user for every principal.
struct Root(Layout);

impl Root {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("fsops{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc")).unwrap();
        Self(Layout::new(root))
    }

    fn ids(&self) -> HostIds {
        let m = fs::metadata(&self.0.root).unwrap();
        let me = Ids {
            uid: m.uid(),
            gid: m.gid(),
        };
        HostIds {
            root: me,
            fort: me,
            openshell: me,
            fort_icp_gid: me.gid,
        }
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0.root);
    }
}

const FILE: PathSpec = file("/etc/fort.conf", User::Root, Group::Fort, 0o640);
const DIR: PathSpec = dir("/etc/fort", User::Root, Group::Fort, 0o751);

fn backup<'a>(layout: &'a Layout, ids: &HostIds) -> Backup<'a> {
    Backup {
        layout,
        owner: ids.root,
        run: TimestampMs::from_millis(1_000),
    }
}

#[test]
fn fsops_write_skips_same_bytes_and_backs_up() {
    let root = Root::new();
    let (l, ids) = (&root.0, root.ids());
    let b = backup(l, &ids);
    let path = l.path(FILE.path);

    assert_eq!(
        plan_file(l, &FILE, b"a\n", false, Some(&ids))
            .unwrap()
            .change,
        Change::Create
    );
    assert_eq!(
        write_file(&b, l, &FILE, b"a\n", &ids).unwrap(),
        Change::Create
    );
    let mtime = fs::metadata(&path).unwrap().mtime_nsec();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o640);

    // The same bytes: nothing written.
    assert_eq!(
        plan_file(l, &FILE, b"a\n", false, Some(&ids))
            .unwrap()
            .change,
        Change::Skip
    );
    assert_eq!(
        write_file(&b, l, &FILE, b"a\n", &ids).unwrap(),
        Change::Skip
    );
    assert_eq!(fs::metadata(&path).unwrap().mtime_nsec(), mtime);

    // Different bytes: a diff (none for a secret), a backup of the old file, then the new one.
    let plan = plan_file(l, &FILE, b"b\n", false, Some(&ids)).unwrap();
    assert_eq!(
        plan.change,
        Change::Update {
            diff: Some("-a\n+b\n".into())
        }
    );
    let secret = plan_file(l, &FILE, b"b\n", true, Some(&ids)).unwrap();
    assert_eq!(secret.change, Change::Update { diff: None });
    assert_eq!(
        write_file(&b, l, &FILE, b"b\n", &ids).unwrap(),
        Change::Update { diff: None }
    );
    assert_eq!(fs::read(&path).unwrap(), b"b\n");
    let saved = l.path("/var/backups/fort/1000/etc/fort.conf");
    assert_eq!(fs::read(saved).unwrap(), b"a\n");

    // A directory where the file belongs refuses.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(write_file(&b, l, &FILE, b"b\n", &ids).is_err());
}

/// A group of the current user other than `gid`, if it has one (`id -G`).
fn other_group(gid: u32) -> Option<u32> {
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-G")
        .output()
        .ok()?;
    String::from_utf8(out.stdout)
        .ok()?
        .split_whitespace()
        .filter_map(|g| g.parse().ok())
        .find(|g| *g != gid)
}

#[test]
fn fsops_owner_drift_plans_fix_perms() {
    let root = Root::new();
    let (l, ids) = (&root.0, root.ids());
    assert_eq!(apply_dir(l, &DIR, &ids).unwrap(), Change::Create);
    let b = backup(l, &ids);
    write_file(&b, l, &FILE, b"x\n", &ids).unwrap();

    // Right modes, a different expected gid: fix-perms, for the directory and the file.
    let mut wrong = ids;
    wrong.fort.gid = ids.fort.gid.wrapping_add(1);
    assert_eq!(
        plan_dir(l, &DIR, Some(&wrong)).unwrap().change,
        Change::FixPerms
    );
    assert_eq!(
        plan_file(l, &FILE, b"x\n", false, Some(&wrong))
            .unwrap()
            .change,
        Change::FixPerms
    );
    // Before the users exist, an existing path cannot be theirs.
    assert_eq!(plan_dir(l, &DIR, None).unwrap().change, Change::FixPerms);
    assert_eq!(plan_dir(l, &DIR, Some(&ids)).unwrap().change, Change::Skip);

    // A mode-only drift is repaired too.
    fs::set_permissions(l.path(DIR.path), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        plan_dir(l, &DIR, Some(&ids)).unwrap().change,
        Change::FixPerms
    );
    assert_eq!(apply_dir(l, &DIR, &ids).unwrap(), Change::FixPerms);
    assert_eq!(
        fs::metadata(l.path(DIR.path)).unwrap().mode() & 0o7777,
        0o751
    );

    // An owner-only drift on disk (a supplementary group of the test user) is repaired, and
    // the file keeps its bytes and mtime.
    let Some(g) = other_group(ids.fort.gid) else {
        return;
    };
    let mut other = ids;
    other.fort.gid = g;
    let path = l.path(FILE.path);
    assert_eq!(
        write_file(&b, l, &FILE, b"x\n", &other).unwrap(),
        Change::FixPerms
    );
    let mtime = fs::metadata(&path).unwrap().mtime_nsec();
    assert_eq!(
        plan_file(l, &FILE, b"x\n", false, Some(&ids))
            .unwrap()
            .change,
        Change::FixPerms
    );
    assert_eq!(
        write_file(&b, l, &FILE, b"x\n", &ids).unwrap(),
        Change::FixPerms
    );
    let m = fs::metadata(&path).unwrap();
    assert_eq!((m.gid(), m.mtime_nsec()), (ids.fort.gid, mtime));
    assert_eq!(fs::read(&path).unwrap(), b"x\n");
}
