//! `--revert-unfinished` after a revert itself was interrupted.

use super::restore_cases::changed;
use super::*;

#[test]
fn restore_revert_retry_keeps_originals() {
    // How many renames a failed restore and its full revert take.
    let (root, fake, good, _) = changed();
    fake.host(|h| h.readyz = false);
    let count = FakeDisk::new(&fake);
    let _ = run_restore(&root, &fake, &count, &Sink::default(), &good).unwrap_err();
    let total = count.renames.load(Ordering::SeqCst);
    // The same revert crashes before its second-to-last original is back; a retry finishes it.
    let (root, fake, good, before) = changed();
    fake.host(|h| h.readyz = false);
    let crash = FakeDisk {
        crash_at: Some(total - 2),
        ..FakeDisk::new(&fake)
    };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_restore(&root, &fake, &crash, &Sink::default(), &good)
    }));
    assert!(
        r.is_err(),
        "the revert crashed while putting originals back"
    );
    let journals = with_ctx(&fake, &root, |ctx| unfinished(&ctx.layout)).unwrap();
    let j: Journal = serde_json::from_slice(&fs::read(&journals[0]).unwrap()).unwrap();
    assert!(j.revert.aside_done && !j.revert.back.is_empty());
    fake.host(|h| h.readyz = true);
    let (disk, sink) = (FakeDisk::new(&fake), Sink::default());
    let deps = RestoreDeps {
        sink: &sink,
        disk: &disk,
        confirm: &|_| true,
    };
    with_ctx(&fake, &root, |ctx| {
        revert_unfinished(ctx, &deps, &journals[0], &mut Vec::new())
    })
    .unwrap();
    assert_eq!(snapshot(&root), before, "every original is live again");
}

/// Whether any revert has started setting files aside.
fn setting_aside(backups: &Path) -> bool {
    fs::read_dir(backups)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.path().join("failed").exists())
}

#[test]
fn restore_revert_retry_finishes_copies() {
    // `/var/lib/fort` on its own filesystem, so its files move by copy, then unlink. The revert
    // crashes after a copy is published and before its source is unlinked: once while setting
    // a placed file aside to `failed/`, once while putting an original back.
    for aside in [true, false] {
        let (root, fake, good, before) = changed();
        fake.host(|h| h.readyz = false);
        let (other, backups) = (
            root.0.path("/var/lib/fort"),
            root.0.path("/var/backups/fort"),
        );
        let when: Unlinked = if aside {
            let o = other.clone();
            Box::new(move |p: &Path| p.starts_with(&o) && setting_aside(&backups))
        } else {
            Box::new(|p: &Path| {
                let s = p.to_string_lossy();
                s.contains("/pre-restore-") && !s.contains("/failed/")
            })
        };
        let crash = FakeDisk {
            other: Some(other.clone()),
            crash_unlink: Mutex::new(Some(when)),
            ..FakeDisk::new(&fake)
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_restore(&root, &fake, &crash, &Sink::default(), &good)
        }));
        assert!(r.is_err(), "aside={aside}: the revert crashed mid-copy");
        let journals = with_ctx(&fake, &root, |ctx| unfinished(&ctx.layout)).unwrap();
        fake.host(|h| h.readyz = true);
        let disk = FakeDisk {
            other: Some(other),
            ..FakeDisk::new(&fake)
        };
        let sink = Sink::default();
        let deps = RestoreDeps {
            sink: &sink,
            disk: &disk,
            confirm: &|_| true,
        };
        with_ctx(&fake, &root, |ctx| {
            revert_unfinished(ctx, &deps, &journals[0], &mut Vec::new())
        })
        .unwrap();
        assert_eq!(
            snapshot(&root),
            before,
            "aside={aside}: every original is live"
        );
        // The retry finished the interrupted copy: the copy and its directory were synced before
        // the first source was unlinked (a power loss then cannot lose the only copy).
        let events = disk.events.lock().unwrap().clone();
        let first_unlink = events.iter().position(|e| e.starts_with("unlink:"));
        let first_unlink = first_unlink.expect("the retry unlinked a finished copy's source");
        let unlinked = events[first_unlink].trim_start_matches("unlink:");
        let source_dir = Path::new(unlinked).parent().unwrap().display().to_string();
        let synced_before: Vec<&str> = events[..first_unlink]
            .iter()
            .filter_map(|e| e.strip_prefix("sync:"))
            .collect();
        assert!(
            synced_before.iter().any(|d| *d != source_dir),
            "aside={aside}: the destination's directory was synced before {unlinked} went: {events:?}"
        );
    }
}

#[test]
fn restore_refuses_symlinked_target_dirs() {
    // `/etc/fort/secrets` replaced by a link to an unrelated directory: restore refuses before
    // any stop, and nothing in the link's target is moved or written.
    let (root, fake, good, _) = changed();
    let secrets = root.0.path("/etc/fort/secrets");
    let shared = root.0.path("/srv/shared-secrets");
    fs::create_dir_all(&shared).unwrap();
    fs::write(shared.join("keep.txt"), b"someone else's").unwrap();
    let _ = fs::remove_dir_all(&secrets);
    std::os::unix::fs::symlink(&shared, &secrets).unwrap();
    let from = fake.cmds().len();
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert!(e.to_string().contains("not a plain directory"), "{e}");
    assert!(mutating(&since(&fake, from)).is_empty(), "nothing stopped");
    assert!(
        pre_restore_dirs(&root).is_empty(),
        "nothing was moved aside"
    );
    assert_eq!(
        fs::read_link(&secrets).unwrap(),
        shared,
        "the link is untouched"
    );
    let names: Vec<_> = fs::read_dir(&shared)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .collect();
    assert_eq!(names, ["keep.txt"], "the shared directory is untouched");
}

#[test]
fn verify_refuses_a_fifo_without_blocking() {
    let dir = std::env::temp_dir().join(format!("fort-fifo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("archive.tar.zst");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    // A blocking open of a FIFO with no writer never returns; the refusal must be immediate.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (root, fake) = installed();
        let _ = tx.send(verify(&root, &fake, &FakeDisk::new(&fake), &fifo).is_err());
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10)),
        Ok(true),
        "a FIFO is refused at once"
    );
}

/// Where each firewall and fortd command fell in `cmds`, as short labels.
fn firewall_order(cmds: &[Cmd]) -> Vec<String> {
    cmds.iter()
        .filter_map(|c| {
            match (
                c.program,
                c.args
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice(),
            ) {
                (p, ["-c", "-f", f]) if p == bin::NFT && f.ends_with("/etc/fort/firewall.nft") => {
                    Some("check".to_owned())
                }
                (p, ["-f", f]) if p == bin::NFT && f.ends_with("/etc/fort/firewall.nft") => {
                    Some("load".to_owned())
                }
                (p, ["start", u]) if p == bin::SYSTEMCTL && *u == "fort-firewall.service" => {
                    Some("start firewall".to_owned())
                }
                (p, ["start", "--no-block", u]) if p == bin::SYSTEMCTL && *u == "fortd.service" => {
                    Some("start fortd".to_owned())
                }
                _ => None,
            }
        })
        .collect()
}

#[test]
fn restore_applies_the_restored_firewall_rules() {
    // An active firewall gets the restored rules with one `nft -f` before fortd starts.
    let (root, fake, good, _) = changed();
    fake.host(|h| h.unit("fort-firewall.service").active = true);
    let from = fake.cmds().len();
    run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    assert_eq!(
        firewall_order(&since(&fake, from)),
        ["check", "load", "start fortd"]
    );
    // An inactive one is started, which loads the file.
    let (root, fake, good, _) = changed();
    put(
        &root,
        "/etc/systemd/system/fort-firewall.service",
        b"[Service]\n",
        0o644,
    );
    fake.host(|h| h.unit("fort-firewall.service").active = false);
    let from = fake.cmds().len();
    run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    assert_eq!(
        firewall_order(&since(&fake, from)),
        ["check", "start firewall", "start fortd"]
    );
    // A revert loads the original rules again before it restarts fortd.
    let (root, fake, good, before) = changed();
    fake.host(|h| {
        h.unit("fort-firewall.service").active = true;
        h.readyz = false;
    });
    let from = fake.cmds().len();
    let _ = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert_eq!(snapshot(&root), before);
    assert_eq!(
        firewall_order(&since(&fake, from)),
        [
            "check",
            "load",
            "start fortd",
            "check",
            "load",
            "start fortd"
        ]
    );
}

#[test]
fn restore_fails_closed_without_firewall_rules() {
    // Rules that cannot be read are never "nothing to load": the restore reverts.
    let (root, fake) = installed();
    fs::remove_file(root.0.path("/etc/fort/firewall.nft")).unwrap();
    let good = backup(&root, &fake);
    change_host(&root);
    let before = snapshot(&root);
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert!(
        e.to_string().contains("firewall rules were not loaded"),
        "{e}"
    );
    assert_eq!(snapshot(&root), before);
}
