//! `fort up` Slack setup on the scripted host (SPA-330): the three ids and the two token files
//! go together, the files are installed `fort`-owned 0600 and leak nowhere, and a rerun keeps,
//! updates or replaces them.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/slack_host.rs"]
mod slack_host;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::up::{Step, StepReport, UpOptions};
use fort_config::install_record::INSTALL_RECORD;
use slack_host::{
    APP, APP_BYTES, BOT, BOT_BYTES, Captured, TOML, all_five, ids, opts, record, restarted_fortd,
    sources, with_slack, word,
};

#[test]
fn up_slack_first_run_without_flags_leaves_it_off() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    assert!(root.read(TOML).contains("enabled = false"));
    assert!(!root.0.path(APP).exists());
    assert!(record(&root).inputs.unwrap().slack.is_none());
}

#[test]
fn up_slack_first_setup_with_all_five_flags() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let (r, out) = run(&fake, &root, &all_five(&app, &bot));
    let reports = r.unwrap();
    let toml = root.read(TOML);
    assert!(toml.contains("app_id = \"A0FORT\""), "{toml}");
    assert!(toml.contains("default_channel = \"C0FORT\""), "{toml}");
    let slack = &toml[toml.find("[slack]").unwrap()..];
    assert!(slack.contains("enabled = true"), "{toml}");
    assert_eq!(fs::read(root.0.path(APP)).unwrap(), APP_BYTES);
    assert_eq!(fs::read(root.0.path(BOT)).unwrap(), BOT_BYTES);
    assert_eq!(word(&reports, Step::S13, APP), Some("create"), "{out}");
    let rec = record(&root);
    assert_eq!(rec.inputs.unwrap().slack.unwrap().app_id, "A0FORT");
    // A secret's hash is not recorded: replacing a token by hand must not read as drift.
    assert!(!rec.rendered.contains_key(APP) && !rec.rendered.contains_key(BOT));
}

#[test]
fn up_slack_token_files_are_installed_0600_and_never_printed() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let (r, out) = run(&fake, &root, &all_five(&app, &bot));
    r.unwrap();
    let me = fs::metadata(&fake.1.home).unwrap().uid();
    for p in [APP, BOT] {
        let m = fs::metadata(root.0.path(p)).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o600, "{p}");
        assert_eq!(m.uid(), me, "{p}");
    }
    assert!(!out.contains("DISTINCTIVE"), "{out}");
}

// contract: SEC-001
// contract: SEC-002
// contract: SEC-005
#[test]
fn up_slack_token_files_are_fort_owned_and_leak_nowhere() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    // Install, replace one token, and rerun, all under a TRACE subscriber.
    let (out, out2, out3) = tracing::subscriber::with_default(subscriber, || {
        let (r, out) = run(&fake, &root, &all_five(&app, &bot));
        r.unwrap();
        fake.tick();
        let (_, out2) = run(&fake, &root, &opts());
        fs::write(&app, b"xapp-1-DISTINCTIVE-SECOND\n").unwrap();
        fake.tick();
        let (_, out3) = run(&fake, &root, &all_five(&app, &bot));
        (out, out2, out3)
    });
    let me = fs::metadata(&fake.1.home).unwrap().uid();
    for p in [APP, BOT] {
        let m = fs::metadata(root.0.path(p)).unwrap();
        assert_eq!((m.mode() & 0o7777, m.uid()), (0o600, me), "{p}");
    }
    let record = root.read(INSTALL_RECORD);
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let paths = [app.display().to_string(), bot.display().to_string()];
    for needle in ["DISTINCTIVE", paths[0].as_str(), paths[1].as_str()] {
        for (what, text) in [
            ("install.json", &record),
            ("output", &out),
            ("rerun output", &out2),
            ("replacement output", &out3),
            ("trace log", &logged),
        ] {
            assert!(!text.contains(needle), "{what} holds {needle}");
        }
    }
}

#[test]
fn up_slack_plain_rerun_repairs_token_permissions() {
    let (root, fake, _, _) = with_slack();
    let loosen = || {
        for p in [APP, BOT] {
            fs::set_permissions(root.0.path(p), fs::Permissions::from_mode(0o644)).unwrap();
        }
    };
    let mode = |p: &str| fs::metadata(root.0.path(p)).unwrap().mode() & 0o7777;
    // A dry run says what it would fix and fixes nothing.
    loosen();
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let d = run(&fake, &root, &dry).0.unwrap();
    assert_eq!(word(&d, Step::S13, APP), Some("fix-perms"));
    assert_eq!(mode(APP), 0o644);
    // A plain rerun fixes them, and does not restart fortd (the bytes are the same).
    fake.tick();
    let n = fake.cmds().len();
    let r = run(&fake, &root, &opts()).0.unwrap();
    assert_eq!(word(&r, Step::S13, APP), Some("fix-perms"));
    assert_eq!((mode(APP), mode(BOT)), (0o600, 0o600));
    assert!(!restarted_fortd(&fake, n));
    // So does a rerun that gives the ids alone.
    loosen();
    fake.tick();
    let ids_only = UpOptions {
        slack_ids: Some(ids()),
        ..opts()
    };
    run(&fake, &root, &ids_only).0.unwrap();
    assert_eq!((mode(APP), mode(BOT)), (0o600, 0o600));
}

#[test]
fn up_slack_rerun_with_nothing_keeps_slack() {
    let (root, fake, _, _) = with_slack();
    let reports = run(&fake, &root, &opts()).0.unwrap();
    for r in &reports {
        assert!(r.all_skip(), "{r:?}");
    }
    assert!(root.read(TOML).contains("app_id = \"A0FORT\""));
    assert_eq!(
        record(&root).inputs.unwrap().slack.unwrap().team_id,
        "T0FORT"
    );
}

#[test]
fn up_slack_rerun_with_tokens_alone_replaces_them() {
    let (root, fake, app, bot) = with_slack();
    fs::write(&app, b"xapp-1-NEW-APP-TOKEN\n").unwrap();
    let o = UpOptions {
        slack_tokens: Some((app.clone(), bot.clone())),
        ..opts()
    };
    let n = fake.cmds().len();
    run(&fake, &root, &o).0.unwrap();
    assert_eq!(
        fs::read(root.0.path(APP)).unwrap(),
        b"xapp-1-NEW-APP-TOKEN\n"
    );
    assert_eq!(fs::read(root.0.path(BOT)).unwrap(), BOT_BYTES);
    assert!(restarted_fortd(&fake, n));
}

#[test]
fn up_slack_token_replacement_restarts_fortd_and_backs_up_the_old_bytes() {
    let (root, fake, app, bot) = with_slack();
    fs::write(&app, b"xapp-1-REPLACED\n").unwrap();
    let o = all_five(&app, &bot);
    let n = fake.cmds().len();
    let reports = run(&fake, &root, &o).0.unwrap();
    assert_eq!(word(&reports, Step::S13, APP), Some("update"));
    assert_eq!(word(&reports, Step::S13, BOT), Some("skip"));
    assert_eq!(fs::read(root.0.path(APP)).unwrap(), b"xapp-1-REPLACED\n");
    let saved: Vec<_> = fs::read_dir(root.0.path("/var/backups/fort"))
        .unwrap()
        .map(|e| e.unwrap().path().join("etc/fort/secrets/slack.app_token"))
        .filter(|p| p.exists())
        .collect();
    assert_eq!(saved.len(), 1, "{saved:?}");
    assert_eq!(fs::read(&saved[0]).unwrap(), APP_BYTES);
    assert!(restarted_fortd(&fake, n), "fortd did not restart");
    // The same bytes again change nothing and restart nothing.
    fake.tick();
    let n = fake.cmds().len();
    let again = run(&fake, &root, &o).0.unwrap();
    assert!(again.iter().all(StepReport::all_skip), "{again:?}");
    assert!(!restarted_fortd(&fake, n));
}

#[test]
fn up_slack_rerun_with_ids_alone_updates_the_ids() {
    let (root, fake, _, _) = with_slack();
    let before = fs::read(root.0.path(APP)).unwrap();
    let mut new = ids();
    new.default_channel = "C0OTHER".into();
    let o = UpOptions {
        slack_ids: Some(new),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    assert!(root.read(TOML).contains("default_channel = \"C0OTHER\""));
    assert_eq!(
        record(&root).inputs.unwrap().slack.unwrap().default_channel,
        "C0OTHER"
    );
    assert_eq!(fs::read(root.0.path(APP)).unwrap(), before);
}

#[test]
fn up_slack_rerun_with_all_five() {
    let (root, fake, app, bot) = with_slack();
    let mut o = all_five(&app, &bot);
    o.slack_ids.as_mut().unwrap().team_id = "T0OTHER".into();
    fs::write(&bot, b"xoxb-ANOTHER\n").unwrap();
    run(&fake, &root, &o).0.unwrap();
    assert_eq!(
        record(&root).inputs.unwrap().slack.unwrap().team_id,
        "T0OTHER"
    );
    assert_eq!(fs::read(root.0.path(BOT)).unwrap(), b"xoxb-ANOTHER\n");
}

#[test]
fn up_slack_rerun_with_tokens_restores_missing_files() {
    let (root, fake, app, bot) = with_slack();
    fs::remove_file(root.0.path(APP)).unwrap();
    fs::remove_file(root.0.path(BOT)).unwrap();
    let o = UpOptions {
        slack_tokens: Some((app, bot)),
        ..opts()
    };
    run(&fake, &root, &o).0.unwrap();
    assert_eq!(fs::read(root.0.path(APP)).unwrap(), APP_BYTES);
    assert!(root.read(TOML).contains("app_id = \"A0FORT\""));
}

#[test]
fn up_slack_unrecorded_files_alone_stay_off() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    fs::write(root.0.path(APP), APP_BYTES).unwrap();
    fs::write(root.0.path(BOT), BOT_BYTES).unwrap();
    run(&fake, &root, &opts()).0.unwrap();
    let toml = root.read(TOML);
    assert!(!toml[toml.find("[slack]").unwrap()..].contains("enabled = true"));
    assert_eq!(fs::read(root.0.path(APP)).unwrap(), APP_BYTES);
}

#[test]
fn up_slack_dry_run_matches_apply() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let o = all_five(&app, &bot);
    let dry = UpOptions {
        dry_run: true,
        ..o.clone()
    };
    let (d, d_out) = run(&fake, &root, &dry);
    let d = d.unwrap();
    assert!(!d_out.contains("DISTINCTIVE"), "{d_out}");
    assert!(!root.0.path(APP).exists(), "the dry run wrote a token file");
    fake.tick();
    let r = run(&fake, &root, &o).0.unwrap();
    for path in [APP, BOT] {
        assert_eq!(
            word(&d, Step::S13, path),
            word(&r, Step::S13, path),
            "{path}"
        );
        assert_eq!(word(&d, Step::S13, path), Some("create"));
    }
    for (step, path) in [(Step::S13, TOML), (Step::S04, INSTALL_RECORD)] {
        assert_eq!(word(&d, step, path), word(&r, step, path), "{path}");
    }
    assert_eq!(
        word(&d, Step::S24, INSTALL_RECORD),
        word(&r, Step::S24, INSTALL_RECORD)
    );
}

#[test]
fn up_slack_dry_run_shows_the_slack_change() {
    let (root, fake, app, bot) = with_slack();
    fs::write(&app, b"xapp-1-DRY\n").unwrap();
    let dry = UpOptions {
        dry_run: true,
        ..all_five(&app, &bot)
    };
    let d = run(&fake, &root, &dry).0.unwrap();
    assert_eq!(word(&d, Step::S13, APP), Some("update"));
    assert_eq!(
        fs::read(root.0.path(APP)).unwrap(),
        APP_BYTES,
        "the dry run wrote"
    );
}

#[test]
fn up_s22_says_slack_is_on() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let (r, out) = run(&fake, &root, &all_five(&app, &bot));
    r.unwrap();
    assert!(out.contains("Slack is on"), "{out}");
    assert!(!out.contains("Slack stays off"), "{out}");
}
