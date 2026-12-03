#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::MetadataExt as _;

use super::*;
use crate::ops::keys::Ids;

fn root() -> (Layout, HostIds) {
    let dir = std::env::temp_dir().join(format!("fpend{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("var/lib/fort")).unwrap();
    fs::create_dir_all(dir.join("var/backups/fort")).unwrap();
    let m = fs::metadata(&dir).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    let ids = HostIds {
        root: me,
        fort: me,
        openshell: me,
        fort_icp_gid: me.gid,
    };
    (Layout::new(dir), ids)
}

#[test]
fn pending_record_word_round_trips() {
    // S23's marker: the `record` word saves, loads and clears like the other flags, and an old
    // binary-unknown word still refuses.
    let (layout, ids) = root();
    let path = layout.path(PENDING.path);
    let mut p = Pending::default();
    p.set(Flag::Record, &layout, &ids).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "record\n");
    assert!(Pending::load(&layout).unwrap().has(Flag::Record));
    p.clear(Flag::Record, &layout, &ids).unwrap();
    assert!(!path.exists());
    fs::write(&path, "recordz\n").unwrap();
    assert!(Pending::load(&layout).is_err());
}

#[test]
fn pending_many_saves_one_run() {
    let (layout, ids) = root();
    let path = layout.path(PENDING.path);
    let mut p = Pending::default();
    let mut states = vec![];
    for f in ALL {
        p.set(f, &layout, &ids).unwrap();
        states.push(fs::read_to_string(&path).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(Pending::load(&layout).unwrap(), p);
    }
    assert_eq!(
        states,
        [
            "restart_fortd\n",
            "restart_fortd\nrestart_gateway\n",
            "restart_fortd\nrestart_gateway\napply_firewall\n",
            "restart_fortd\nrestart_gateway\napply_firewall\ndaemon_reload\n",
            "restart_fortd\nrestart_gateway\napply_firewall\ndaemon_reload\nrecord\n"
        ]
    );
    for f in ALL {
        p.clear(f, &layout, &ids).unwrap();
        assert_eq!(Pending::load(&layout).unwrap(), p);
    }
    assert!(!path.exists());
    let backups = layout.path("/var/backups/fort");
    assert_eq!(fs::read_dir(backups).unwrap().count(), 0);

    // Fort's holds round-trip, and a held package Fort does not know refuses.
    p.hold(&["docker-ce".to_owned()], &layout, &ids).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "hold docker-ce\n");
    assert_eq!(Pending::load(&layout).unwrap(), p);
    fs::write(&path, "hold other\n").unwrap();
    let e = Pending::load(&layout).unwrap_err();
    assert!(e.to_string().contains("rather than"), "{e}");

    // A line this binary does not know refuses (a dropped flag would skip an apply).
    fs::write(&path, "restart_everything\n").unwrap();
    assert!(Pending::load(&layout).is_err());
    let _ = fs::remove_dir_all(&layout.root);
}
