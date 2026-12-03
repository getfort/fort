//! Recovery and space: the recovery directory, the restore guard, pending system entries and
//! the create budget (OPS-015).

use super::*;

#[test]
fn restore_refuses_a_volatile_recovery_directory() {
    // contract: OPS-015 (the originals a restore moves aside must survive a reboot)
    let (root, fake, good, before) = super::restore_cases::changed();
    let mut disk = FakeDisk::new(&fake);
    let dev = disk.device(&root.0.path("/var/backups/fort")).unwrap();
    disk.fstype.insert(dev, "tmpfs");
    let e = run_restore(&root, &fake, &disk, &Sink::default(), &good).unwrap_err();
    assert!(e.to_string().contains("tmpfs"), "{e}");
    assert_eq!(snapshot(&root), before, "nothing was touched");
    assert!(fake.host(services_active), "nothing was stopped");
    assert_eq!(guarded(&root.0.root), [false; 2]);
}

#[test]
fn guard_holds_without_the_journal() {
    // contract: OPS-015 (an interrupted restore keeps the services down even if its recovery
    // directory is gone)
    let (root, fake, good, _) = super::restore_cases::changed();
    let crash = FakeDisk {
        crash_at: Some(2),
        ..FakeDisk::new(&fake)
    };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_restore(&root, &fake, &crash, &Sink::default(), &good)
    }));
    assert!(r.is_err(), "the run crashed");
    let guard = |unit: &str| {
        fs::read_to_string(
            root.0
                .path(&format!("/etc/systemd/system/{unit}.d/fort-restore.conf")),
        )
    };
    for unit in ["fortd.service", "openshell-gateway.service"] {
        let text = guard(unit).unwrap();
        let cond: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("ConditionPathExists="))
            .collect();
        // Never true, whatever the filesystem holds: a negated test of `/`.
        assert_eq!(cond, ["ConditionPathExists=!/"], "{unit}: {text}");
    }
    // The recovery directory is lost, as a tmpfs would lose it: the guard is unchanged.
    for e in fs::read_dir(root.0.path("/var/backups/fort"))
        .unwrap()
        .flatten()
    {
        if e.file_name().to_string_lossy().starts_with("pre-restore-") {
            fs::remove_dir_all(e.path()).unwrap();
        }
    }
    assert_eq!(guarded(&root.0.root), [true; 2]);
}

#[test]
fn create_refuses_while_system_entries_are_pending() {
    // contract: OPS-015 (a backup never omits ledger entries fortd has not recorded)
    use fort_cli::ops::pending::PendingEntry;
    use fort_core::ledger::Hash32;
    use fort_core::ledger_payload::{EntryBody, RestoredFromBackup};
    let entry = PendingEntry {
        id: ulid::Ulid::from_parts(1, 2),
        at_ms: 1,
        body: EntryBody::RestoredFromBackup(RestoredFromBackup {
            archive_sha256: Hash32::from_bytes([1; 32]),
            created_at: fort_core::time::TimestampMs::from_millis(1),
        }),
    };
    let json = |entries: &[&PendingEntry]| {
        serde_json::to_vec(&serde_json::json!({"format": 1, "entries": entries})).unwrap()
    };
    for (file, bytes, refused) in [
        ("pending-system.json", json(&[&entry]), true),
        (
            "pending-claimed-01ARZ3NDEKTSV4RRFFQ69G5FAV.json",
            json(&[&entry]),
            true,
        ),
        ("pending-system.json", b"not json".to_vec(), true),
        ("pending-system.json", json(&[]), false),
    ] {
        let (root, fake) = installed();
        put(&root, &format!("/var/lib/fort/{file}"), &bytes, 0o600);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert_eq!(r.is_err(), refused, "{file}: {r:?}");
        if refused {
            assert!(r.unwrap_err().to_string().contains("start fortd"), "{file}");
        }
    }
}

#[test]
fn create_budget_counts_what_small_files_take() {
    // contract: OPS-015 (the budget counts blocks and members, not just bytes)
    let (root, fake) = installed();
    let extra = root.0.path("/etc/fort/extra");
    fs::create_dir_all(&extra).unwrap();
    for i in 0..3000 {
        fs::write(extra.join(format!("f{i}")), b"x").unwrap();
    }
    let mut disk = FakeDisk::new(&fake);
    let dev = disk.device(&root.0.path("/var/backups/fort")).unwrap();
    // The 272 MiB headroom plus the payload's few bytes would fit; the members' blocks do not.
    disk.free.insert(dev, 290 << 20);
    let r = with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    });
    assert!(matches!(r, Err(BackupError::Space { .. })), "{r:?}");
    disk.free.insert(dev, 400 << 20);
    with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    })
    .unwrap();
}

#[test]
fn create_refuses_files_that_grow_after_the_budget() {
    // contract: OPS-015 (the budget is enforced while writing, not only before)
    let (root, fake) = installed();
    let extra = root.0.path("/etc/fort/late.bin");
    let disk = FakeDisk::new(&fake);
    *disk.on_free.lock().unwrap() = Some(Box::new(move || {
        fs::write(&extra, vec![7u8; 8 << 20]).unwrap();
    }));
    let r = with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    });
    let e = r.unwrap_err();
    assert!(
        e.to_string().contains("grew while the backup was made"),
        "{e}"
    );
    let archives = fs::read_dir(root.0.path("/var/backups/fort"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tar.zst"))
        .count();
    assert_eq!(archives, 0, "no archive was kept");
}

#[test]
fn create_refuses_a_database_that_grew_after_the_budget() {
    // contract: OPS-015 (a snapshot is never started into room another file has used up)
    let (root, fake) = installed();
    let ledger = root.0.path("/var/lib/fort/ledger.db");
    let mut disk = FakeDisk::new(&fake);
    let dev = disk.device(&root.0.path("/var/backups/fort")).unwrap();
    // The budget (about 275 MiB with the 272 MiB headroom) fits in 300 MiB; the ledger growing by
    // 40 MiB after it was taken does not.
    disk.free.insert(dev, 300 << 20);
    *disk.on_free.lock().unwrap() = Some(Box::new(move || {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new().append(true).open(&ledger).unwrap();
        f.write_all(&vec![0u8; 40 << 20]).unwrap();
    }));
    let r = with_ctx(&fake, &root, |ctx| {
        create_with(ctx, &disk, None, &mut Vec::new())
    });
    assert!(matches!(r, Err(BackupError::Space { .. })), "{r:?}");
    let backups = root.0.path("/var/backups/fort");
    let kept = fs::read_dir(&backups).unwrap().flatten().count();
    assert_eq!(kept, 0, "nothing was kept in {}", backups.display());
}
