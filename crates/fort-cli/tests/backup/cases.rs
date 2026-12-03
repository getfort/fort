//! `create` and `verify`, and OPS-015.

use super::*;

/// A copy of `good` named `name` with `f` applied to its members.
pub fn edited(good: &Path, name: &str, f: impl FnOnce(&mut Vec<Member>)) -> PathBuf {
    let bad = good.with_file_name(format!("{name}.tar.zst"));
    fs::copy(good, &bad).unwrap();
    tamper(&bad, f);
    bad
}

/// One member's byte flipped; and an `openshell.db` corrupted before it was archived, its hash
/// in the manifest matching.
fn damaged(good: &Path) -> [(PathBuf, &'static str); 2] {
    let flipped = edited(good, "bad", |m| {
        let f = member(m, "/etc/fort/fortd.toml");
        let mut b = f.bytes();
        b[0] ^= 1;
        f.set_bytes(&b);
    });
    let corrupt = edited(good, "corrupt", |m| {
        let garbage = vec![0xA5u8; 8192];
        member(m, OPENSHELL_DB).set_bytes(&garbage);
        let mf = m.iter_mut().find(|x| x.path == "./MANIFEST.json").unwrap();
        let mut man = BackupManifest::parse(&mf.bytes()).unwrap();
        let entry = man.files.iter_mut().find(|f| f.path == OPENSHELL_DB);
        entry.unwrap().sha256 = fort_cli_sha(&garbage);
        mf.set_bytes(&man.to_json().unwrap());
    });
    [
        (flipped, "does not match its SHA-256"),
        (corrupt, "integrity check"),
    ]
}

/// Every archived file is live again with its bytes, mode and owner.
fn assert_placed(root: &Root, good: &Path) {
    let members = read_archive(good);
    for f in &manifest_of(good).files {
        let live = root.0.path(&f.path);
        let m = members.iter().find(|m| m.path == format!(".{}", f.path));
        if f.path != INSTALL_RECORD {
            assert_eq!(fs::read(&live).unwrap(), m.unwrap().bytes(), "{}", f.path);
        }
        let meta = fs::metadata(&live).unwrap();
        assert_eq!(meta.mode() & 0o7777, f.mode, "{}", f.path);
        // Owners resolve by name; the fake gives every account the test user's ids.
        assert_eq!(meta.uid(), fake_uid(root), "{}", f.path);
    }
}

// contract: OPS-015
#[test]
fn ops_015_backup_manifest_verify() {
    let (root, fake) = installed();
    let disk = FakeDisk::new(&fake);
    let good = backup(&root, &fake);
    assert_eq!(
        verify(&root, &fake, &disk, &good).unwrap().manifest.host,
        "fort-vm"
    );
    // A damaged archive fails verify, and restore then changes nothing.
    let before = snapshot(&root);
    for (bad, why) in damaged(&good) {
        let e = verify(&root, &fake, &disk, &bad).unwrap_err();
        assert!(e.to_string().contains(why), "{e}");
        let from = fake.cmds().len();
        let e = run_restore(&root, &fake, &disk, &Sink::default(), &bad).unwrap_err();
        assert_eq!(e.exit_code(), 1);
        assert!(mutating(&since(&fake, from)).is_empty(), "{e}");
        assert_eq!(snapshot(&root), before);
    }
    // A good archive restored onto a changed host.
    change_host(&root);
    let sink = Sink::default();
    let done = run_restore(&root, &fake, &disk, &sink, &good).unwrap();
    assert_placed(&root, &good);
    assert!(done.pre_restore.join("var/lib/fort/state.db").is_file());
    let kept = fs::read(done.pre_restore.join("etc/fort/fortd.toml")).unwrap();
    assert_eq!(kept, b"[api]\nbind = 2\n");
    let pending = sink.pending.lock().unwrap();
    let [(EntryBody::RestoredFromBackup(r), _)] = pending.as_slice() else {
        panic!("{pending:?}");
    };
    assert_eq!(hex(r.archive_sha256.as_bytes()), done.archive_sha256);
    assert_eq!(done.archive_sha256, fort_cli_sha(&fs::read(&good).unwrap()));
    assert_eq!(r.created_at, manifest_of(&good).created_at);
    assert!(done.pre_restore.join(DONE).is_file() && !done.pre_restore.join(JOURNAL).exists());
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

pub fn fort_cli_sha(b: &[u8]) -> String {
    hex(&<sha2::Sha256 as sha2::Digest>::digest(b))
}

pub fn fake_uid(root: &Root) -> u32 {
    fs::metadata(&root.0.root).unwrap().uid()
}

fn owners(m: &BackupManifest, p: &str) -> (String, String, u32) {
    let f = m.file(p).unwrap();
    (f.owner.clone(), f.group.clone(), f.mode)
}

/// Every archived file hashes to its manifest entry.
fn assert_hashes(out: &Path, m: &BackupManifest) {
    for member in read_archive(out).iter().filter(|x| x.kind == "file") {
        let path = member.path.trim_start_matches('.');
        let want = m.file(path).map(|f| f.sha256.clone());
        if path != "/MANIFEST.json" {
            assert_eq!(want, Some(fort_cli_sha(&member.bytes())), "{path}");
        }
    }
}

#[test]
fn backup_create_contents() {
    let (root, fake) = installed();
    let mut log = Vec::new();
    let out = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut log)).unwrap();
    let log = String::from_utf8(log).unwrap();
    let state = log.find("snapshot /var/lib/fort/state.db").unwrap();
    assert!(
        state < log.find("snapshot /var/lib/fort/ledger.db").unwrap(),
        "{log}"
    );
    let name = out.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("fort-fort-vm-2026"), "{name}");
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o7777, 0o600);
    let m = manifest_of(&out);
    let own = |o: &str, g: &str, mode: u32| (o.to_owned(), g.to_owned(), mode);
    assert_eq!(owners(&m, STATE_DB), own("fort", "fort", 0o600));
    assert_eq!(
        owners(&m, OPENSHELL_DB),
        own("openshell", "openshell", 0o600)
    );
    assert_eq!(owners(&m, INSTALL_RECORD), own("root", "fort", 0o640));
    assert!(m.file(KEK).is_some() && m.file(SECRET).is_some());
    let secrets = m.dirs.iter().find(|d| d.path == "/etc/fort/secrets");
    assert_eq!(
        secrets.map(|d| (d.mode, d.owner.as_str())),
        Some((0o700, "fort"))
    );
    assert!(m.dirs.iter().any(|d| d.path == "/etc/openshell/tls"));
    assert_eq!(
        (m.fort_version.as_str(), m.openshell_version.as_str()),
        ("0.0.7", "0.1.5")
    );
    assert_hashes(&out, &m);
    // Nothing of staging is left, and a second backup to the same name refuses.
    assert_eq!(fs::read_dir(out.parent().unwrap()).unwrap().count(), 1);
    let again = with_ctx(&fake, &root, |ctx| create(ctx, Some(&out), &mut Vec::new()));
    assert!(matches!(again, Err(BackupError::Exists(_))));
}

#[test]
fn create_archive_never_readable() {
    let (root, fake) = installed();
    let out = backup(&root, &fake);
    let w = fake.host(|h| h.tar_writes.clone());
    assert_eq!((w.len(), w[0].mode, w[0].dir_mode), (1, 0o600, 0o700));
    assert!(w[0].path.ends_with("archive.tar.zst") && w[0].path != out);
    fake.host(|h| h.failing.push((bin::TAR, "--zstd".into())));
    let dest = root.0.path("/var/backups/fort/failed.tar.zst");
    let r = with_ctx(&fake, &root, |ctx| {
        create(ctx, Some(&dest), &mut Vec::new())
    });
    assert!(r.is_err());
    assert!(!dest.exists());
    let left: Vec<_> = fs::read_dir(dest.parent().unwrap()).unwrap().collect();
    assert_eq!(left.len(), 1, "only the first archive");
}

fn symlink(path: &str, target: &str) -> Member {
    Member {
        kind: "symlink".into(),
        target: target.into(),
        ..Member::file(path, b"")
    }
}

type Edit = Box<dyn Fn(&mut Vec<Member>)>;

#[test]
fn verify_prescan_refuses() {
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    let cases: Vec<(&str, Edit)> = vec![
        (
            "symlink",
            Box::new(|m| m.push(symlink("./etc/fort/l", "/etc/shadow"))),
        ),
        ("dotdot", Box::new(|m| m.push(Member::file("./../x", b"x")))),
        (
            "absolute",
            Box::new(|m| m.push(Member::file("/etc/x", b"x"))),
        ),
        ("duplicate", Box::new(|m| m.push(m[1].clone()))),
    ];
    for (name, f) in cases {
        let bad = edited(&good, name, |m| f(m));
        let from = fake.cmds().len();
        let e = verify(&root, &fake, &FakeDisk::new(&fake), &bad).unwrap_err();
        assert!(matches!(e, BackupError::Refused(_)), "{name}: {e}");
        let cmds = since(&fake, from);
        let xf = cmds
            .iter()
            .any(|c| c.args.get(1).is_some_and(|a| a == "-xf"));
        assert!(!xf, "{name}: nothing is extracted");
    }
    let mut small = FakeDisk::new(&fake);
    let dev = small.device(&root.0.path("/var/backups/fort")).unwrap();
    small.free.insert(dev, 100);
    let e = verify(&root, &fake, &small, &good).unwrap_err();
    assert!(matches!(e, BackupError::Space { .. }), "{e}");
}

#[test]
fn verify_refuses_traversal_and_links() {
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    let disk = FakeDisk::new(&fake);
    let check = |name: &str, f: &dyn Fn(&mut Vec<Member>)| {
        let bad = edited(&good, name, |m| f(m));
        verify(&root, &fake, &disk, &bad).unwrap_err().to_string()
    };
    let e = check("traversal", &|m| {
        let mf = m.iter_mut().find(|x| x.path == "./MANIFEST.json").unwrap();
        let text = String::from_utf8(mf.bytes()).unwrap();
        mf.set_bytes(
            text.replace("/etc/fort/fortd.toml", "/etc/fort/../shadow")
                .as_bytes(),
        );
    });
    assert!(e.contains("may not hold"), "{e}");
    let e = check("link", &|m| m.push(symlink("./etc/fort/l", "x")));
    assert!(e.contains("link"), "{e}");
    let e = check("extra", &|m| {
        m.push(Member::file("./etc/fort/extra.toml", b"x"));
    });
    assert!(e.contains("does not list"), "{e}");
}

#[test]
fn verify_uses_one_snapshot() {
    let (root, fake) = installed();
    let first = backup(&root, &fake);
    let (first_sha, first_manifest) = (
        fort_cli_sha(&fs::read(&first).unwrap()),
        manifest_of(&first),
    );
    fake.advance(2000);
    put(&root, "/etc/fort/fortd.toml", b"[api]\nbind = 2\n", 0o640);
    let second = backup(&root, &fake);
    // The original is replaced by another valid archive just before the first `tar` call.
    fake.host(|h| h.swap_before_tar = Some((first.clone(), fs::read(&second).unwrap())));
    let v = verify(&root, &fake, &FakeDisk::new(&fake), &first).unwrap();
    assert_eq!(
        fs::read(&first).unwrap(),
        fs::read(&second).unwrap(),
        "the swap happened"
    );
    assert_eq!(v.archive_sha256, first_sha);
    assert_eq!(v.manifest, first_manifest);
    assert_eq!(
        fs::read(v.extracted("/etc/fort/fortd.toml")).unwrap(),
        b"[api]\nbind = 1\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn verify_real_tar_keeps_parent_private() {
    use fort_cli::ops::backup::verify::unpack;
    use fort_cli::ops::sys::HostSys;
    let base = std::env::temp_dir().join(format!("frt{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let src = base.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("f"), b"x").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o777)).unwrap();
    let archive = base.join("a.tar.zst");
    let made = std::process::Command::new("tar")
        .args(["--zstd", "-cf"])
        .arg(&archive)
        .arg("-C")
        .arg(&src)
        .arg(".")
        .status()
        .unwrap();
    assert!(made.success());
    let parent = base.join("p");
    fs::create_dir_all(&parent).unwrap();
    let u = unpack(&HostSys, &HostDisk { sys: &HostSys }, &parent, &archive, 0).unwrap();
    let m = fs::metadata(u.dir.path()).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o700);
    assert_eq!(m.uid(), fs::metadata(&parent).unwrap().uid());
    assert_eq!(fs::read(u.dir.path().join("x/f")).unwrap(), b"x");
    drop(u);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn create_relative_out() {
    // `--out backup.tar.zst` names a file in the working directory (its parent is empty).
    let (root, fake) = installed();
    let here = std::env::current_dir().unwrap();
    let dir = root.0.path("/var/backups");
    std::env::set_current_dir(&dir).unwrap();
    let r = with_ctx(&fake, &root, |ctx| {
        create(ctx, Some(Path::new("backup.tar.zst")), &mut Vec::new())
    });
    std::env::set_current_dir(here).unwrap();
    r.unwrap();
    let out = dir.join("backup.tar.zst");
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(manifest_of(&out).host, "fort-vm");
}

#[test]
fn verify_budgets_the_private_copy_first() {
    // Free space for less than the archive plus the 64 MiB headroom: refused before any copy.
    let (root, fake) = installed();
    let good = backup(&root, &fake);
    let size = fs::metadata(&good).unwrap().len();
    let mut tight = FakeDisk::new(&fake);
    let dev = tight.device(&root.0.path("/var/backups/fort")).unwrap();
    tight.free.insert(dev, size + HEADROOM - 1);
    let e = verify(&root, &fake, &tight, &good).unwrap_err();
    assert!(matches!(e, BackupError::Space { .. }), "{e}");
    let copies = fs::read_dir(root.0.path("/var/backups/fort"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".verify"))
        .count();
    assert_eq!(copies, 0, "no private copy was started");
}

#[test]
fn backup_refuses_a_relocated_store() {
    for line in [
        "[daemon]\nkeys_dir = \"/srv/keys\"\n",
        "[daemon]\ntls_dir = \"/var/lib/fort/other-tls\"\n",
        "[slack]\naction_key_path = \"/srv/keys/slack-action.key\"\n",
        "[store]\nstate_db = \"/srv/fort/state.db\"\n",
        "[store]\nledger_db = \"/var/lib/fort/other/ledger.db\"\n",
        "[daemon]\ndata_dir = \"/srv/fort\"\n",
        // Under /var/lib/fort, but not a path the archive holds.
        "[attest]\nkey_path = \"/var/lib/fort/custom-attest.key\"\n",
        // A runtime location only by its prefix.
        "[icp]\nsocket = \"/run/../var/lib/fort/x.key\"\n",
    ] {
        let (root, fake) = installed();
        put(&root, "/etc/fort/fortd.toml", line.as_bytes(), 0o640);
        let mut log = Vec::new();
        let e = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut log)).unwrap_err();
        assert!(
            e.to_string().contains("default store layout"),
            "{line}: {e}"
        );
        let archives = fs::read_dir(root.0.path("/var/backups/fort"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tar.zst"))
            .count();
        assert_eq!(archives, 0, "{line}: no archive was written");
    }
    // The default layout as `fort up` renders it (M15a's snapshot), written out, is accepted.
    let (root, fake) = installed();
    let rendered = "[daemon]\ndata_dir = \"/var/lib/fort\"\nkeys_dir = \"/var/lib/fort/keys\"\ntls_dir = \"/var/lib/fort/tls\"\nrun_dir = \"/run/fort\"\n[api]\ntls_key = \"${tls_dir}/api.key\"\nadmin_socket = \"${run_dir}/admin.sock\"\n[slack]\napp_token_file = \"/etc/fort/secrets/slack.app_token\"\n[openshell]\nca = \"/etc/openshell/tls/ca.pem\"\n[toolhost]\ndocker_socket = \"/var/run/docker.sock\"\n";
    put(&root, "/etc/fort/fortd.toml", rendered.as_bytes(), 0o640);
    backup(&root, &fake);
    let (root, fake) = installed();
    put(
        &root,
        "/etc/fort/fortd.toml",
        b"[daemon]\ndata_dir = \"/var/lib/fort\"\n[store]\nstate_db = \"${data_dir}/state.db\"\n",
        0o640,
    );
    backup(&root, &fake);
}
