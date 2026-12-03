//! The relay's clock marks (`attest.high_water_file`, design/10 §3.7, TLH-006) under backup and
//! restore: a stock `fort up` config must back up, and no restore may lower the marks (SPA-613).

use fort_cli::ops::render_files::{InstallInputs, fortd_config, fortd_toml};

use super::*;

const MARKS: &str = "/var/lib/fort/relay-high-water";

/// The `fortd.toml` `fort up` renders for a host with no optional inputs.
fn stock_fortd_toml() -> String {
    let inputs = InstallInputs {
        api_addr: "10.0.1.20".parse().unwrap(),
        docker0_ip: "172.17.0.1".parse().unwrap(),
        oidc: None,
        slack: None,
        step_up_client_id: None,
        step_up_secret: false,
        ledger_retention_days: None,
        console: None,
        local: false,
    };
    fortd_toml(&fortd_config(&inputs).unwrap()).unwrap()
}

/// [`installed`] with the stock config and the marks file a running relay keeps (0600).
fn stock_host(marks: &str) -> (Root, FakeSys) {
    let (root, fake) = installed();
    put(
        &root,
        "/etc/fort/fortd.toml",
        stock_fortd_toml().as_bytes(),
        0o640,
    );
    put(&root, MARKS, marks.as_bytes(), 0o600);
    (root, fake)
}

fn marks(root: &Root) -> Option<String> {
    fs::read_to_string(root.0.path(MARKS)).ok()
}

#[test]
fn backup_create_accepts_the_stock_rendered_config() {
    // contract: OPS-015 (`fort backup create` works on every host `fort up` makes)
    let (root, fake) = stock_host("v1 1000 10\n");
    let archive = backup(&root, &fake);
    // The marks are runtime state: no older copy of them is ever archived.
    assert!(
        manifest_of(&archive).file(MARKS).is_none(),
        "the archive must not hold the relay's marks"
    );
    assert!(
        read_archive(&archive)
            .iter()
            .all(|m| !m.path.ends_with("relay-high-water")),
        "the archive must not hold the relay's marks"
    );
}

#[test]
fn restore_never_lowers_the_relay_marks() {
    // contract: TLH-006 (a restore must not re-open replay of attestations seen since the backup)
    let (root, fake) = stock_host("v1 1000 10\n");
    let good = backup(&root, &fake);
    // The relay ran on after the backup and raised its marks.
    put(&root, MARKS, b"v1 9000 90\n", 0o600);
    run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    assert_eq!(marks(&root).as_deref(), Some("v1 9000 90\n"));
    assert_eq!(
        fs::metadata(root.0.path(MARKS)).unwrap().mode() & 0o7777,
        0o600
    );
}

#[test]
fn restore_on_a_host_without_marks_adds_none() {
    // contract: TLH-006 (a missing file is the relay's first start, which its start guard covers)
    let (root, fake) = stock_host("v1 1000 10\n");
    let good = backup(&root, &fake);
    fs::remove_file(root.0.path(MARKS)).unwrap();
    run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap();
    assert_eq!(marks(&root), None, "restore never writes the marks");
}

#[test]
fn a_relocated_marks_file_refuses_backup_and_restore() {
    // contract: OPS-015 (only the default marks file is supported: another path might be one the
    // archive holds, and a restore would then lower it)
    for path in [
        // Files the generic rule accepts and the archive holds: only the exact-match pin
        // refuses them, and a restore would replace them with an older copy.
        "/etc/fort/secrets/relay-high-water",
        "/var/lib/fort/keys/attest.key",
        // Refused by the generic rule as well.
        "/etc/fort/relay-high-water",
        "/var/lib/fort/relay-high-water.old",
        "/srv/relay-high-water",
    ] {
        let toml = stock_fortd_toml().replace(
            "high_water_file = \"${data_dir}/relay-high-water\"",
            &format!("high_water_file = \"{path}\""),
        );
        assert!(toml.contains(path), "{path}: the setting was not replaced");
        let (root, fake) = stock_host("v1 1000 10\n");
        // The archive moves aside, so a second `create` is not refused for its name.
        let made_first = backup(&root, &fake);
        let good = made_first.with_file_name("kept.tar.zst");
        fs::rename(&made_first, &good).unwrap();
        put(&root, "/etc/fort/fortd.toml", toml.as_bytes(), 0o640);
        let made = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert!(
            matches!(made, Err(BackupError::Refused(_))),
            "{path}: {made:?}"
        );
        let restored = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good);
        assert!(
            matches!(restored, Err(BackupError::Refused(_))),
            "{path}: {restored:?}"
        );
    }
}

#[test]
fn restore_refuses_an_archive_whose_config_moves_the_marks() {
    // contract: TLH-006 (an older archive that held the marks must not bring them back: restore
    // checks the archive's own fortd.toml, not only the live one)
    let (root, fake) = stock_host("v1 1000 10\n");
    let good = backup(&root, &fake);
    let moved = stock_fortd_toml().replace(
        "high_water_file = \"${data_dir}/relay-high-water\"",
        "high_water_file = \"/etc/fort/secrets/relay-high-water\"",
    );
    let old = super::cases::edited(&good, "old", |m| {
        let toml = member(m, "/etc/fort/fortd.toml");
        toml.set_bytes(moved.as_bytes());
        let mf = m.iter_mut().find(|x| x.path == "./MANIFEST.json").unwrap();
        let mut man = BackupManifest::parse(&mf.bytes()).unwrap();
        let entry = man
            .files
            .iter_mut()
            .find(|f| f.path == "/etc/fort/fortd.toml");
        entry.unwrap().sha256 = super::cases::fort_cli_sha(moved.as_bytes());
        mf.set_bytes(&man.to_json().unwrap());
    });
    // The live host is fine; only the archive's config moves the file.
    put(&root, MARKS, b"v1 9000 90\n", 0o600);
    let before = snapshot(&root);
    let from = fake.cmds().len();
    let r = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &old);
    assert!(matches!(r, Err(BackupError::Refused(_))), "{r:?}");
    assert!(mutating(&since(&fake, from)).is_empty(), "nothing stopped");
    assert_eq!(snapshot(&root), before);
}
