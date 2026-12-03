//! `restore`: refusals before the stop, the journalled revert after a failure at any point, and
//! `--revert-unfinished` after a crash.

use super::*;

fn journal_of(pre: &Path, name: &str) -> Journal {
    serde_json::from_slice(&fs::read(pre.join(name)).unwrap()).unwrap()
}

/// The host is byte-equal to `before`, the journal was consumed by a revert, and exit 1.
fn assert_reverted(root: &Root, before: &Tree, r: Result<Restored, BackupError>) {
    let e = r.unwrap_err();
    assert!(matches!(e, BackupError::Reverted(_)), "{e}");
    assert_eq!(e.exit_code(), 1);
    assert_eq!(&snapshot(root), before);
    let pre = pre_restore_dirs(root);
    assert_eq!(pre.len(), 1);
    assert!(!pre[0].join(JOURNAL).exists() && pre[0].join(REVERTED).is_file());
}

pub fn changed() -> (Root, FakeSys, PathBuf, Tree) {
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    change_host(&root);
    let before = snapshot(&root);
    (root, fake, good, before)
}

#[test]
fn restore_rolls_back_when_fortd_not_ready() {
    let (root, fake, good, before) = changed();
    fake.host(|h| h.dead = true);
    let sink = Sink::default();
    assert_reverted(
        &root,
        &before,
        run_restore(&root, &fake, &FakeDisk::new(&fake), &sink, &good),
    );
    assert!(
        sink.pending.lock().unwrap().is_empty(),
        "nothing is recorded"
    );
}

#[test]
fn restore_gateway_failure_stops_first() {
    let (root, fake, good, before) = changed();
    fake.host(|h| h.readyz = false);
    let disk = FakeDisk::new(&fake);
    let from = fake.cmds().len();
    assert_reverted(
        &root,
        &before,
        run_restore(&root, &fake, &disk, &Sink::default(), &good),
    );
    let seen = disk.active_on_rename.lock().unwrap().clone();
    assert!(
        !seen.is_empty() && seen.iter().all(|a| !a),
        "no move while a unit runs"
    );
    let stops: Vec<_> = since(&fake, from)
        .into_iter()
        .filter(|c| c.program == bin::SYSTEMCTL && c.first_arg() == "stop")
        .map(|c| c.args[1].clone())
        .collect();
    assert_eq!(
        stops,
        ["openshell-gateway.service", "fortd.service"].repeat(2)
    );
}

#[test]
fn restore_revert_drops_claimed_entry() {
    let (root, fake, good, before) = changed();
    fake.host(|h| h.readyz = false);
    let sink = Sink {
        claim: true,
        ..Sink::default()
    };
    assert_reverted(
        &root,
        &before,
        run_restore(&root, &fake, &FakeDisk::new(&fake), &sink, &good),
    );
    assert!(sink.pending.lock().unwrap().is_empty() && sink.claimed.lock().unwrap().is_empty());
    // An entry still pending for the current ledger refuses before the stop.
    let from = fake.cmds().len();
    let busy = Sink {
        busy: true,
        ..Sink::default()
    };
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &busy, &good).unwrap_err();
    assert!(e.to_string().contains("still pending"), "{e}");
    assert!(mutating(&since(&fake, from)).is_empty());
}

#[test]
fn restore_reverts_mid_replacement() {
    let (root, fake) = installed();
    let files = manifest_of(&backup(&root, &fake)).files.len();
    drop((root, fake));
    for (fail_at, fail_append) in [
        (Some(0), false),
        (Some(files / 2), false),
        (Some(files - 1), false),
        (None, true),
    ] {
        let (root, fake, good, before) = changed();
        let disk = FakeDisk {
            fail_at,
            ..FakeDisk::new(&fake)
        };
        let sink = Sink {
            fail_append,
            ..Sink::default()
        };
        assert_reverted(
            &root,
            &before,
            run_restore(&root, &fake, &disk, &sink, &good),
        );
        assert!(
            fake.host(|h| h.units.values().all(|u| u.active)),
            "both started again"
        );
    }
}

#[test]
fn restore_unfinished_journal() {
    let (root, fake, good, before) = changed();
    let crash = FakeDisk {
        crash_at: Some(2),
        ..FakeDisk::new(&fake)
    };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_restore(&root, &fake, &crash, &Sink::default(), &good)
    }));
    assert!(r.is_err(), "the run crashed after its third move");
    assert_eq!(
        guarded(&root.0.root),
        [true; 2],
        "a crash leaves both units guarded"
    );
    let journals = with_ctx(&fake, &root, |ctx| unfinished(&ctx.layout)).unwrap();
    assert_eq!(journals.len(), 1);
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert!(e.to_string().contains("--revert-unfinished"), "{e}");
    let (disk, sink) = (FakeDisk::new(&fake), Sink::default());
    let deps = RestoreDeps {
        sink: &sink,
        disk: &disk,
        confirm: &|_| true,
    };
    let revert = || {
        with_ctx(&fake, &root, |ctx| {
            revert_unfinished(ctx, &deps, &journals[0], &mut Vec::new())
        })
    };
    // A journal others could have written is never acted on.
    fs::set_permissions(&journals[0], fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        revert()
            .unwrap_err()
            .to_string()
            .contains("writable by others")
    );
    fs::set_permissions(&journals[0], fs::Permissions::from_mode(0o600)).unwrap();
    revert().unwrap();
    assert_eq!(snapshot(&root), before);
    assert_eq!(guarded(&root.0.root), [false; 2]);
    assert!(journals[0].with_file_name(REVERTED).is_file());
    assert!(fake.host(|h| h.units.values().all(|u| u.active)));
}

#[test]
fn restore_across_filesystems() {
    let (root, fake, good, _) = changed();
    let other = root.0.path("/var/lib/fort");
    let disk = FakeDisk {
        other: Some(other.clone()),
        ..FakeDisk::new(&fake)
    };
    let done = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap();
    let j = journal_of(&done.pre_restore, DONE);
    assert!(!j.moves.is_empty());
    for m in &j.moves {
        let copy = m.live.starts_with("/var/lib/fort/");
        let want = if copy { "Copy" } else { "Rename" };
        assert_eq!(format!("{:?}", m.how), want, "{}", m.live);
    }
    assert_eq!(fs::read(root.0.path(SECRET)).unwrap(), b"xapp-secret");
    // A revert across the same split puts every original back.
    let (root, fake, good, before) = changed();
    fake.host(|h| h.readyz = false);
    let disk = FakeDisk {
        other: Some(root.0.path("/var/lib/fort")),
        ..FakeDisk::new(&fake)
    };
    assert_reverted(
        &root,
        &before,
        run_restore(&root, &fake, &disk, &Sink::default(), &good),
    );
}

#[test]
fn restore_placement_space_refuses() {
    let (root, fake, good, before) = changed();
    let mut disk = FakeDisk {
        other: Some(root.0.path("/var/lib/fort")),
        ..FakeDisk::new(&fake)
    };
    disk.free.insert(99, 1000);
    let from = fake.cmds().len();
    let e = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap_err();
    assert!(matches!(e, BackupError::Space { .. }), "{e}");
    assert!(mutating(&since(&fake, from)).is_empty());
    assert_eq!(snapshot(&root), before);
}

#[test]
fn restore_version_checks_and_record() {
    // Another OpenShell version refuses before any stop.
    let (root, fake, good, _) = changed();
    write_record(&root, &record("0.0.7", "0.1.6", "aaaa"));
    let from = fake.cmds().len();
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert!(e.to_string().contains("OpenShell 0.1.5"), "{e}");
    assert!(mutating(&since(&fake, from)).is_empty());
    // Another Fort major.minor refuses too.
    let (root, fake) = installed();
    write_record(&root, &record("0.1.0", "0.1.5", "aaaa"));
    let newer = backup(&root, &fake);
    let e = run_restore(
        &root,
        &fake,
        &FakeDisk::new(&fake),
        &Sink::default(),
        &newer,
    )
    .unwrap_err();
    assert!(e.to_string().contains("Fort 0.1.0"), "{e}");
    // Across a patch version: the record keeps the host's versions and binaries, and takes
    // the archive's config hashes.
    let (root, fake, good, _) = changed();
    let mut host = record("0.0.3", "0.1.5", "bbbb");
    host.rendered
        .insert("/etc/fort/fortd.toml".into(), "sha256:hostcfg".into());
    write_record(&root, &host);
    run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    let after = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert_eq!(after.fort_version, "0.0.3");
    assert_eq!(after.rendered[FORTD_BIN], "sha256:bbbb");
    assert_eq!(after.rendered["/etc/fort/fortd.toml"], "sha256:cfg");
}

#[test]
fn restore_creates_missing_dirs() {
    let (root, fake, good, _) = changed();
    fs::remove_dir_all(root.0.path("/etc/fort/secrets")).unwrap();
    run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    let dir = root.0.path("/etc/fort/secrets");
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::read(root.0.path(SECRET)).unwrap(), b"xapp-secret");
}

#[test]
fn restore_with_crash_left_wal() {
    let (root, fake, good, _) = changed();
    put(
        &root,
        "/var/lib/fort/state.db-wal",
        b"crash-left wal",
        0o600,
    );
    put(&root, "/var/lib/fort/state.db-shm", b"shm", 0o600);
    let done = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    let mut members = read_archive(&good);
    assert_eq!(
        fs::read(root.0.path(STATE_DB)).unwrap(),
        member(&mut members, STATE_DB).bytes()
    );
    for side in ["-wal", "-shm"] {
        assert!(!root.0.path(&format!("{STATE_DB}{side}")).exists());
        assert!(
            done.pre_restore
                .join(format!("var/lib/fort/state.db{side}"))
                .is_file()
        );
    }
    assert_eq!(
        fs::read(done.pre_restore.join("var/lib/fort/state.db")).unwrap(),
        b"not the archived state"
    );
}

#[test]
fn restore_maps_owners_by_name() {
    // The manifest carries names only (no uid field is accepted, see the manifest tests), and
    // restore resolves each on this host: a name that does not resolve refuses before the stop.
    // TODO(M15e): placing files as another uid (997 on the source, 990 here) needs root; the
    // unprivileged fake gives every account the test user's ids.
    let (root, fake) = installed_with(&["fort"]);
    let good = backup(&root, &fake);
    assert!(
        manifest_of(&good)
            .files
            .iter()
            .any(|f| f.owner == "openshell")
    );
    change_host(&root);
    let before = snapshot(&root);
    let from = fake.cmds().len();
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert!(
        e.to_string().contains("account openshell does not exist"),
        "{e}"
    );
    assert!(mutating(&since(&fake, from)).is_empty());
    assert_eq!(snapshot(&root), before);
    let looked_up = since(&fake, from)
        .iter()
        .any(|c| c.program == bin::GETENT && c.args == ["passwd", "openshell"]);
    assert!(looked_up);
}

#[test]
fn restore_tolerates_sidecar_removed_by_stop() {
    let (root, fake, good, _) = changed();
    let wal = root.0.path("/var/lib/fort/state.db-wal");
    put(
        &root,
        "/var/lib/fort/state.db-wal",
        b"checkpointed at shutdown",
        0o600,
    );
    let disk = FakeDisk::new(&fake);
    *disk.vanish.lock().unwrap() = Some(wal.clone());
    let done = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap();
    assert!(!wal.exists() && disk.vanish.lock().unwrap().is_none());
    let j = journal_of(&done.pre_restore, DONE);
    let wal_moved = j
        .moves
        .iter()
        .any(|m| m.live == "/var/lib/fort/state.db-wal");
    assert!(!wal_moved, "{j:?}");
    assert!(j.moves.iter().any(|m| m.live == STATE_DB));
}

#[test]
fn restore_budgets_revert_copy() {
    // `/var/lib/fort` on its own filesystem: the backups filesystem must also hold the revert's
    // copies of the incoming files into `failed/`, beside the saved originals.
    let (root, fake, good, before) = changed();
    let mut disk = FakeDisk {
        other: Some(root.0.path("/var/lib/fort")),
        ..FakeDisk::new(&fake)
    };
    // Exactly what moving the live files (with their sidecars) to the backups filesystem
    // takes, plus the margin: enough without the revert's copies, too little with them.
    let moved: u64 = manifest_of(&good)
        .files
        .iter()
        .filter(|f| f.path.starts_with("/var/lib/fort/"))
        .flat_map(|f| ["", "-wal", "-shm"].map(|s| format!("{}{s}", f.path)))
        .filter_map(|p| fs::metadata(root.0.path(&p)).ok())
        .map(|m| m.len())
        .sum();
    let backups = disk.device(&root.0.path("/var/backups/fort")).unwrap();
    disk.free.insert(backups, HEADROOM + moved);
    let from = fake.cmds().len();
    let e = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap_err();
    assert!(matches!(e, BackupError::Space { .. }), "{e}");
    assert!(mutating(&since(&fake, from)).is_empty());
    assert_eq!(snapshot(&root), before);
}

#[test]
fn restore_syncs_recovery_dirs_before_moving() {
    let (root, fake, good, _) = changed();
    let disk = FakeDisk::new(&fake);
    let done = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap();
    let pre = done.pre_restore;
    let early: Vec<PathBuf> = disk
        .syncs
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.0 == 0)
        .map(|s| s.1.clone())
        .collect();
    // `pre-restore-<ts>/` in `/var/backups/fort`, then each level down to the first saved file,
    // and the guards' new `<unit>.d` directories in `/etc/systemd/system`.
    for dir in [
        root.0.path("/etc/systemd/system"),
        root.0.path("/var/backups/fort"),
        pre.clone(),
        pre.join("var"),
        pre.join("var/lib"),
    ] {
        assert!(
            early.contains(&dir),
            "{} synced before the first move: {early:?}",
            dir.display()
        );
    }
}

#[test]
fn restore_reverts_when_ungoverned() {
    let (root, fake, good, before) = changed();
    fake.1.admin.state.lock().unwrap().ungoverned = true;
    let r = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good);
    assert_reverted(&root, &before, r);
}
