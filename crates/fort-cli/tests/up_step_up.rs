//! `fort up` step-up flags on the scripted host (SPA-435): the step-up client secret is checked
//! before any change, installed `fort`-owned 0600, kept, replaced, removed (and a removal that
//! stopped half-way is finished), and leaks nowhere; the client id and the ledger retention are
//! rendered and kept.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/slack_host.rs"]
mod slack_host;

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::render_files::OidcInputs;
use fort_cli::ops::up::{Step, StepReport, StepUpSecretFlag, UpOptions};
use fort_config::install_record::INSTALL_RECORD;
use sha2::{Digest as _, Sha256};
use slack_host::{Captured, TOML, opts, record, refused, restarted_fortd, word};

const SECRET: &str = "/etc/fort/secrets/step_up.client_secret";
const SECRET_BYTES: &[u8] = b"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123\n";
const ISSUER: &str = "https://accounts.example.test";
const SECRET_KEY: &str = "client_secret_path = \"/etc/fort/secrets/step_up.client_secret\"";

fn oidc() -> OidcInputs {
    OidcInputs {
        issuer: ISSUER.into(),
        client_id: "fort-cli".into(),
        audience: None,
        groups_claim: None,
    }
}

fn source(fake: &FakeSys, name: &str, bytes: &[u8]) -> PathBuf {
    let path = fake.1.home.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn install(path: &Path) -> UpOptions {
    UpOptions {
        oidc: Some(oidc()),
        step_up_secret: StepUpSecretFlag::Install(path.to_path_buf()),
        ..opts()
    }
}

fn remove() -> UpOptions {
    UpOptions {
        step_up_secret: StepUpSecretFlag::Remove,
        ..opts()
    }
}

/// A host with the OIDC issuer and the step-up secret set up, and the clock moved on.
fn with_secret() -> (Root, FakeSys, PathBuf) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let src = source(&fake, "secret", SECRET_BYTES);
    run(&fake, &root, &install(&src)).0.unwrap();
    fake.tick();
    (root, fake, src)
}

/// A host installed with the OIDC issuer only.
fn with_issuer() -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let o = UpOptions {
        oidc: Some(oidc()),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    fake.tick();
    (root, fake)
}

fn backed_up(root: &Root) -> Vec<Vec<u8>> {
    fs::read_dir(root.0.path("/var/backups/fort"))
        .map(|d| {
            d.map(|e| {
                e.unwrap()
                    .path()
                    .join("etc/fort/secrets/step_up.client_secret")
            })
            .filter(|p| p.exists())
            .map(|p| fs::read(p).unwrap())
            .collect()
        })
        .unwrap_or_default()
}

fn secret_installed(root: &Root) -> bool {
    record(root)
        .inputs
        .and_then(|i| i.step_up)
        .is_some_and(|s| s.secret_installed)
}

// contract: SEC-001, SEC-002, SEC-005
#[test]
fn up_step_up_secret_installed_0600_and_never_printed() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let src = source(&fake, "secret", SECRET_BYTES);
    let (r, out) = run(&fake, &root, &install(&src));
    let reports = r.unwrap();
    assert_eq!(fs::read(root.0.path(SECRET)).unwrap(), SECRET_BYTES);
    let m = fs::metadata(root.0.path(SECRET)).unwrap();
    let me = fs::metadata(&fake.1.home).unwrap().uid();
    assert_eq!((m.mode() & 0o7777, m.uid()), (0o600, me));
    assert!(root.read(TOML).contains(SECRET_KEY), "{}", root.read(TOML));
    assert_eq!(word(&reports, Step::S13, SECRET), Some("create"), "{out}");
    assert!(!out.contains("DISTINCTIVE"), "{out}");
    assert!(secret_installed(&root));
    // A secret's hash is not recorded: replacing it by hand is not drift.
    assert!(!record(&root).rendered.contains_key(SECRET));
}

// contract: SEC-001, OPS-001
#[test]
fn up_step_up_secret_kept_on_a_plain_rerun() {
    let (root, fake, _) = with_secret();
    fs::set_permissions(root.0.path(SECRET), fs::Permissions::from_mode(0o644)).unwrap();
    let n = fake.cmds().len();
    let reports = run(&fake, &root, &opts()).0.unwrap();
    assert_eq!(word(&reports, Step::S13, SECRET), Some("fix-perms"));
    let mode = fs::metadata(root.0.path(SECRET)).unwrap().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    assert_eq!(fs::read(root.0.path(SECRET)).unwrap(), SECRET_BYTES);
    assert!(root.read(TOML).contains(SECRET_KEY));
    assert!(!restarted_fortd(&fake, n), "same bytes: no restart");
}

// contract: OPS-001
#[test]
fn up_step_up_secret_replaced_backs_up_and_owes_a_restart() {
    let (root, fake, src) = with_secret();
    let toml_hash = record(&root).rendered.get(TOML).cloned();
    fs::write(&src, b"GOCSPX-REPLACED\n").unwrap();
    let n = fake.cmds().len();
    let reports = run(&fake, &root, &install(&src)).0.unwrap();
    assert_eq!(word(&reports, Step::S13, SECRET), Some("update"));
    assert_eq!(fs::read(root.0.path(SECRET)).unwrap(), b"GOCSPX-REPLACED\n");
    assert_eq!(backed_up(&root), vec![SECRET_BYTES.to_vec()]);
    assert!(restarted_fortd(&fake, n), "a new secret owes the restart");
    assert_eq!(record(&root).rendered.get(TOML).cloned(), toml_hash);
    // The same bytes again change nothing and restart nothing.
    fake.tick();
    let n = fake.cmds().len();
    let again = run(&fake, &root, &install(&src)).0.unwrap();
    assert!(again.iter().all(StepReport::all_skip), "{again:?}");
    assert!(!restarted_fortd(&fake, n));
}

// contract: SEC-001
#[test]
fn up_step_up_secret_refused_before_any_change() {
    let (root, fake) = with_issuer();
    let home = fake.1.home.clone();
    let good = source(&fake, "good", SECRET_BYTES);
    std::os::unix::fs::symlink(&good, home.join("link")).unwrap();
    fs::create_dir_all(home.join("dir")).unwrap();
    let cases: Vec<(&str, PathBuf)> = vec![
        ("missing", home.join("absent")),
        ("empty", source(&fake, "empty", b"")),
        ("multi-line", source(&fake, "lines", b"one\ntwo\n")),
        ("control", source(&fake, "bell", b"se\x07cret\n")),
        ("utf-8", source(&fake, "bytes", &[0xff, 0xfe, 0x41])),
        ("too long", source(&fake, "long", &[b'a'; 4097])),
        ("symlink", home.join("link")),
        ("directory", home.join("dir")),
    ];
    for (what, path) in cases {
        let e = refused(&fake, &root, &install(&path), 3);
        assert!(e.contains(&path.display().to_string()), "{what}: {e}");
        assert!(
            !e.contains("DISTINCTIVE") && !e.contains("se\x07"),
            "{what}: {e}"
        );
        assert!(!root.0.path(SECRET).exists(), "{what}");
    }
}

#[test]
fn up_step_up_secret_missing_installed_file_refused() {
    let (root, fake, _) = with_secret();
    fs::remove_file(root.0.path(SECRET)).unwrap();
    let e = refused(&fake, &root, &opts(), 3);
    assert!(e.contains("--step-up-client-secret-file"), "{e}");
}

// contract: OPS-001
#[test]
fn up_step_up_secret_removed_with_no_flag() {
    let (root, fake, _) = with_secret();
    let n = fake.cmds().len();
    let reports = run(&fake, &root, &remove()).0.unwrap();
    assert_eq!(word(&reports, Step::S13, SECRET), Some("remove"));
    assert!(!root.0.path(SECRET).exists());
    assert!(!root.read(TOML).contains("client_secret_path"));
    assert_eq!(backed_up(&root), vec![SECRET_BYTES.to_vec()]);
    assert!(restarted_fortd(&fake, n));
    assert!(!secret_installed(&root));
}

// contract: OPS-001
#[test]
fn up_step_up_secret_interrupted_removal_finished_by_a_plain_rerun() {
    let (root, fake, _) = with_secret();
    // The state a removal leaves when it stops after S04 wrote the record and before the file
    // is deleted: the record says no secret is installed, the file is still there.
    let mut rec = record(&root);
    rec.inputs.as_mut().unwrap().step_up = None;
    fs::write(root.0.path(INSTALL_RECORD), rec.to_json().unwrap()).unwrap();
    let n = fake.cmds().len();
    let (r, out) = run(&fake, &root, &opts());
    let reports = r.unwrap();
    assert_eq!(word(&reports, Step::S13, SECRET), Some("remove"), "{out}");
    assert!(!root.0.path(SECRET).exists());
    assert!(!root.read(TOML).contains("client_secret_path"));
    assert_eq!(backed_up(&root), vec![SECRET_BYTES.to_vec()]);
    assert!(restarted_fortd(&fake, n));
    assert!(
        out.contains("browser step-up for"),
        "the warning repeats: {out}"
    );
    // Done: a third run changes nothing.
    fake.tick();
    let n = fake.cmds().len();
    let again = run(&fake, &root, &opts()).0.unwrap();
    assert!(again.iter().all(StepReport::all_skip), "{again:?}");
    assert!(!restarted_fortd(&fake, n));
}

#[test]
fn up_step_up_secret_removal_warns_while_an_issuer_is_configured() {
    let (root, fake, _) = with_secret();
    let (r, out) = run(&fake, &root, &remove());
    r.unwrap();
    assert!(
        out.contains(&format!("browser step-up for {ISSUER} stops working")),
        "{out}"
    );
    assert!(!out.contains("DISTINCTIVE"), "{out}");
    // No issuer configured: removing the secret warns of nothing.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let src = source(&fake, "secret", SECRET_BYTES);
    let o = UpOptions {
        step_up_secret: StepUpSecretFlag::Install(src),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    fake.tick();
    let (r, out) = run(&fake, &root, &remove());
    r.unwrap();
    assert!(!out.contains("browser step-up"), "{out}");
}

// contract: SEC-002
#[test]
fn up_step_up_secret_leaks_nowhere() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let src = source(&fake, "secret", SECRET_BYTES);
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let outs = tracing::subscriber::with_default(subscriber, || {
        let (r, a) = run(&fake, &root, &install(&src));
        r.unwrap();
        fake.tick();
        let (_, b) = run(&fake, &root, &opts());
        fs::write(&src, b"GOCSPX-DISTINCTIVE-SECOND\n").unwrap();
        fake.tick();
        let (_, c) = run(&fake, &root, &install(&src));
        [a, b, c]
    });
    let rec = root.read(INSTALL_RECORD);
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let src_path = src.display().to_string();
    for needle in ["DISTINCTIVE", src_path.as_str()] {
        assert!(!rec.contains(needle), "install.json holds {needle}");
        assert!(!logged.contains(needle), "the trace log holds {needle}");
        for out in &outs {
            assert!(!out.contains(needle), "output holds {needle}");
        }
    }
}

// contract: OPS-001
#[test]
fn up_step_up_client_id_renders_and_survives() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let o = UpOptions {
        oidc: Some(oidc()),
        step_up_client_id: Some("google-device-client".into()),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    let id = "client_id = \"google-device-client\"";
    assert!(root.read(TOML).contains(id), "{}", root.read(TOML));
    fake.tick();
    run(&fake, &root, &opts()).0.unwrap();
    assert!(root.read(TOML).contains(id));
    let step_up = record(&root).inputs.unwrap().step_up.unwrap();
    assert_eq!(step_up.client_id.as_deref(), Some("google-device-client"));
}

#[test]
fn up_step_up_client_id_needs_an_issuer() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let o = UpOptions {
        step_up_client_id: Some("google-device-client".into()),
        ..opts()
    };
    let e = refused(&fake, &root, &o, 2);
    assert!(e.contains("--oidc-issuer"), "{e}");
}

#[test]
fn up_step_up_client_id_blank_refused_before_any_change() {
    let (root, fake) = with_issuer();
    for blank in ["", "   "] {
        let o = UpOptions {
            step_up_client_id: Some(blank.into()),
            ..opts()
        };
        let e = refused(&fake, &root, &o, 2);
        assert!(e.contains("must not be blank"), "{blank:?}: {e}");
    }
}

#[test]
fn up_ledger_retention_days_bounds() {
    for days in [0, 30, 36_500] {
        let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
        let o = UpOptions {
            ledger_retention_days: Some(days),
            ..opts()
        };
        run(&fake, &root, &o).0.unwrap();
        let want = format!("max_age_days = {days}");
        assert!(root.read(TOML).contains(&want), "{days}");
    }
    for days in [29, 36_501] {
        let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
        let o = UpOptions {
            ledger_retention_days: Some(days),
            ..opts()
        };
        let e = refused(&fake, &root, &o, 2);
        assert!(e.contains("--ledger-retention-days"), "{days}: {e}");
    }
}

// contract: OPS-001
#[test]
fn up_ledger_retention_days_survives() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let o = UpOptions {
        ledger_retention_days: Some(45),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    fake.tick();
    run(&fake, &root, &opts()).0.unwrap();
    assert!(root.read(TOML).contains("max_age_days = 45"));
    let inputs = record(&root).inputs.unwrap();
    assert_eq!(inputs.ledger_retention_days, Some(45));
}

// contract: OPS-005
#[test]
fn up_ledger_retention_days_applies_with_override_check_disk() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    fake.df_avail(5 << 30);
    let o = UpOptions {
        ledger_retention_days: Some(30),
        ..opts()
    };
    refused(&fake, &root, &o, 3);
    let o = UpOptions {
        overrides: vec!["disk".into()],
        ..o
    };
    let n = fake.cmds().len();
    run(&fake, &root, &o).0.unwrap();
    assert!(root.read(TOML).contains("max_age_days = 30"));
    assert!(restarted_fortd(&fake, n));
    assert!(record(&root).overrides.contains(&"disk".to_owned()));
}

#[test]
fn up_dry_run_shows_the_step_up_and_retention_changes() {
    let (root, fake) = with_issuer();
    let src = source(&fake, "secret", SECRET_BYTES);
    let toml = root.read(TOML);
    let o = UpOptions {
        dry_run: true,
        ledger_retention_days: Some(30),
        ..install(&src)
    };
    let (r, out) = run(&fake, &root, &o);
    let reports = r.unwrap();
    assert_eq!(word(&reports, Step::S13, SECRET), Some("create"), "{out}");
    assert_eq!(word(&reports, Step::S13, TOML), Some("update"), "{out}");
    assert!(!root.0.path(SECRET).exists());
    assert_eq!(root.read(TOML), toml);
}

// contract: OPS-007
#[test]
fn ops_007_rendered_step_up_keys_are_not_drift() {
    let (root, fake, _) = with_secret();
    let o = UpOptions {
        step_up_client_id: Some("google-device-client".into()),
        ledger_retention_days: Some(30),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    // What D07 compares: the recorded hash of fortd.toml against the file.
    let hash = |bytes: &[u8]| {
        let hex = Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });
        format!("sha256:{hex}")
    };
    let recorded = record(&root).rendered.get(TOML).cloned().unwrap();
    let on_disk = fs::read(root.0.path(TOML)).unwrap();
    assert_eq!(recorded, hash(&on_disk), "rendered keys are not drift");
    // The same key edited by hand is drift.
    let edited = root
        .read(TOML)
        .replace("max_age_days = 30", "max_age_days = 31");
    assert_ne!(recorded, hash(edited.as_bytes()));
}
