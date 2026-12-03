//! Layout, environment, path-table, space and trust checks that keep an archive restorable and
//! a restore safe.

use super::*;

#[test]
fn restore_guards_units_while_moving() {
    let (root, fake, good, _) = super::restore_cases::changed();
    let disk = FakeDisk::new(&fake);
    let done = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap();
    let seen = disk.guarded_on_rename.lock().unwrap().clone();
    assert!(
        !seen.is_empty() && seen.iter().all(|g| *g),
        "guarded at every move"
    );
    // The fake starts no guarded unit, so both running means the guard went before the start.
    assert_eq!(guarded(&root.0.root), [false; 2]);
    assert!(fake.host(services_active));
    let j: Journal =
        serde_json::from_slice(&fs::read(done.pre_restore.join(DONE)).unwrap()).unwrap();
    assert!(!j.blocked);
}

#[test]
fn backup_refuses_relocating_environment() {
    for (env, refused) in [
        ("FORT_STORE_STATE_DB=/srv/state.db", true),
        ("LANG=C FORT_DAEMON_DATA_DIR=srv", true),
        ("\"FORT_LOG_FILE=/tmp/fortd.log\"", true),
        // A placeholder the daemon expands, or a path-named key, is a relocation too.
        ("FORT_SECRETS_KEK_PATH=${run_dir}/toolsecrets.kek", true),
        ("FORT_TOOLHOST_KEK_PATH=keys/kek", true),
        // A key with no path-like name, whose value is only a placeholder.
        ("FORT_TOOLHOST_KEK=${run_dir}/kek", true),
        (
            "FORT_GATE_JWT_REQUIRED=true FORT_LOG_LEVEL=debug LANG=C",
            false,
        ),
        ("FORT_LOG_LEVEL=debug LANG=C", false),
    ] {
        let (root, fake) = installed();
        fake.host(|h| h.unit_env.insert("Environment".into(), env.into()));
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert_eq!(r.is_err(), refused, "{env}: {r:?}");
    }
}

#[test]
fn backup_refuses_moved_gateway_storage() {
    let gw = "openshell-gateway.service Environment";
    let rendered = "OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml XDG_STATE_HOME=/var/lib";
    let kek = "[openshell.gateway.credential_storage]\nkey_encryption_key_path";
    for (env, toml, refused) in [
        (rendered.to_owned(), None, false),
        (format!("{rendered} XDG_STATE_HOME=/srv"), None, true),
        (
            "OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml".into(),
            None,
            true,
        ),
        (
            format!("{rendered} OPENSHELL_DB=sqlite:///srv/o.db"),
            None,
            true,
        ),
        (
            rendered.into(),
            Some(format!("{kek} = \"/srv/kek.bin\"\n")),
            true,
        ),
        (rendered.into(), Some("[gw]\n".into()), true),
        (
            rendered.into(),
            Some(format!("db = \"sqlite:///srv/o.db\"\n{kek} = \"{KEK}\"\n")),
            true,
        ),
    ] {
        let (root, fake) = installed();
        fake.host(|h| h.unit_env.insert(gw.into(), env.clone()));
        if let Some(t) = &toml {
            put(&root, "/etc/openshell/gateway.toml", t.as_bytes(), 0o640);
        }
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert_eq!(r.is_err(), refused, "{env} {toml:?}: {r:?}");
    }
}

#[test]
fn verify_refuses_owners_and_modes_off_the_table() {
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    let entry = |path: &'static str, owner: &'static str, mode: u32| {
        move |m: &mut Vec<Member>| {
            let mf = m.iter_mut().find(|x| x.path == "./MANIFEST.json").unwrap();
            let mut man = BackupManifest::parse(&mf.bytes()).unwrap();
            let f = man.files.iter_mut().find(|f| f.path == path).unwrap();
            (f.owner, f.group, f.mode) = (owner.into(), owner.into(), mode);
            mf.set_bytes(&man.to_json().unwrap());
        }
    };
    let key = super::cases::edited(
        &good,
        "key",
        entry("/var/lib/fort/keys/ledger.ed25519", "root", 0o644),
    );
    let suid = super::cases::edited(&good, "suid", entry(KEK, "openshell", 0o4600));
    for bad in [key, suid] {
        let e = verify(&root, &fake, &FakeDisk::new(&fake), &bad).unwrap_err();
        assert!(
            e.to_string().contains("disagrees with the path table"),
            "{e}"
        );
    }
}

#[test]
fn create_budgets_the_ledger_floor() {
    let (root, fake) = installed();
    put(
        &root,
        "/etc/fort/fortd.toml",
        b"[ledger]\ncritical_free_bytes = 1073741824\n",
        0o640,
    );
    let mut disk = FakeDisk::new(&fake);
    let dev = disk.device(&root.0.path("/var/backups/fort")).unwrap();
    disk.free.insert(dev, 1 << 30);
    let r = with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    });
    assert!(matches!(r, Err(BackupError::Space { .. })), "{r:?}");
    assert_eq!(
        fs::read_dir(root.0.path("/var/backups/fort"))
            .unwrap()
            .count(),
        0
    );
    disk.free.insert(dev, 2 << 30);
    with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    })
    .unwrap();
}

#[test]
fn create_refuses_what_restore_would() {
    for dir in ["/var/lib/openshell/gateway", "/etc/fort/secrets"] {
        let (root, fake) = installed();
        let (live, moved) = (root.0.path(dir), root.0.path("/srv/moved"));
        fs::create_dir_all(moved.parent().unwrap()).unwrap();
        fs::rename(&live, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &live).unwrap();
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert!(r.is_err(), "{dir}: {r:?}");
    }
}

#[test]
fn backups_dir_is_swept_and_trusted() {
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    let backups = root.0.path("/var/backups/fort");
    for left in [".staging-dead", ".verify-dead"] {
        fs::create_dir_all(backups.join(left).join("x")).unwrap();
    }
    verify(&root, &fake, &FakeDisk::new(&fake), &good).unwrap();
    assert!(!backups.join(".staging-dead").exists() && !backups.join(".verify-dead").exists());
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o777)).unwrap();
    let e = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new())).unwrap_err();
    assert!(e.to_string().contains("writable by others"), "{e}");
}

#[test]
fn verify_waits_for_the_lifecycle_lock() {
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    let staging = root.0.path("/var/backups/fort/.staging-live");
    fs::create_dir_all(staging.join("x")).unwrap();
    let held = fort_cli::ops::lifecycle::Lock::take(&root.0, false).unwrap();
    let e = with_ctx(&fake, &root, |ctx| {
        fort_cli::ops::backup::verify::verify(ctx, &good)
    });
    assert!(e.is_err() && staging.exists(), "{e:?}");
    drop(held);
}

#[test]
fn up_waits_for_the_lifecycle_lock() {
    let (root, fake) = installed();
    let held = fort_cli::ops::lifecycle::Lock::take(&root.0, false).unwrap();
    let opts = fort_cli::ops::up::UpOptions::default();
    let from = fake.cmds().len();
    let e = with_ctx(&fake, &root, |ctx| {
        fort_cli::ops::lifecycle::up_locked(ctx, &opts, &mut Vec::new())
    })
    .unwrap_err();
    assert!(e.to_string().contains("another `fort up`"), "{e}");
    assert!(since(&fake, from).is_empty(), "up ran nothing");
    drop(held);
}

#[test]
fn up_refuses_an_unfinished_restore() {
    let (root, fake) = installed();
    let pre = root
        .0
        .path("/var/backups/fort/pre-restore-20261107T000000Z");
    fs::create_dir_all(&pre).unwrap();
    fs::write(pre.join("MOVED.json"), b"{}").unwrap();
    let from = fake.cmds().len();
    let opts = fort_cli::ops::up::UpOptions::default();
    let e = with_ctx(&fake, &root, |ctx| {
        fort_cli::ops::lifecycle::up_locked(ctx, &opts, &mut Vec::new())
    })
    .unwrap_err();
    assert!(e.to_string().contains("--revert-unfinished"), "{e}");
    assert!(since(&fake, from).is_empty(), "up ran nothing");
    assert!(!root.0.path("/var/lib/fort/up.pending").exists());
}

#[test]
fn headroom_counts_the_units_floor_override() {
    // The unit's FORT_LEDGER_CRITICAL_FREE_BYTES wins over fortd.toml's default, so a create
    // that would leave the daemon below it is refused for space.
    let (root, fake) = installed();
    fake.host(|h| {
        h.unit_env.insert(
            "Environment".into(),
            "FORT_LEDGER_CRITICAL_FREE_BYTES=1073741824".into(),
        )
    });
    let mut disk = FakeDisk::new(&fake);
    let dev = disk.device(&root.0.path("/var/backups/fort")).unwrap();
    disk.free.insert(dev, 1 << 30);
    let r = with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    });
    assert!(matches!(r, Err(BackupError::Space { .. })), "{r:?}");
    disk.free.insert(dev, 2 << 30);
    with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    })
    .unwrap();
    // Not a number: refused, never read as zero.
    let (root, fake) = installed();
    fake.host(|h| {
        h.unit_env.insert(
            "Environment".into(),
            "FORT_LEDGER_CRITICAL_FREE_BYTES=lots".into(),
        )
    });
    let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
    assert!(r.is_err(), "{r:?}");
}
