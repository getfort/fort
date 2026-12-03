//! `fort up` Slack input checks (SPA-330): every combination that leaves Slack partly set up, and
//! every token file or id `fortd` would reject, is refused before anything changes.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/slack_host.rs"]
mod slack_host;

use std::fs;
use std::os::unix::fs::symlink;
use std::time::{Duration, Instant};

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::up::UpOptions;
use slack_host::{
    APP, APP_BYTES, BOT, all_five, cli, ids, opts, refused, sources, token, with_slack,
};

#[test]
fn up_slack_token_source_fifo_is_refused_without_blocking() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (_, bot) = sources(&fake);
    let fifo = fake.1.home.join("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo");
    // A writer appears after two seconds; a reader that blocks on open waits for it.
    let w = fifo.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        let _ = fs::OpenOptions::new().write(true).open(w);
    });
    let started = Instant::now();
    refused(&fake, &root, &all_five(&fifo, &bot), 3);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the open blocked"
    );
    let dry = UpOptions {
        dry_run: true,
        ..all_five(&fifo, &bot)
    };
    let started = Instant::now();
    assert!(run(&fake, &root, &dry).0.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the dry run blocked"
    );
}

#[test]
fn up_slack_first_setup_with_ids_only_is_refused() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let o = UpOptions {
        slack_ids: Some(ids()),
        ..opts()
    };
    refused(&fake, &root, &o, 2);
}

#[test]
fn up_slack_first_setup_with_tokens_only_is_refused() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let o = UpOptions {
        slack_tokens: Some((app, bot)),
        ..opts()
    };
    refused(&fake, &root, &o, 2);
}

#[test]
fn up_slack_one_or_two_ids_are_refused() {
    for args in [
        &["--slack-app-id", "A"][..],
        &["--slack-team-id", "T", "--slack-default-channel", "C"],
        &["--slack-default-channel", "C"],
    ] {
        assert!(cli(args).is_err(), "{args:?}");
    }
    assert!(
        cli(&[
            "--slack-app-id",
            "A",
            "--slack-team-id",
            "T",
            "--slack-default-channel",
            "C"
        ])
        .is_ok()
    );
}

#[test]
fn up_slack_one_token_file_is_refused() {
    assert!(cli(&["--slack-app-token-file", "a"]).is_err());
    assert!(cli(&["--slack-bot-token-file", "b"]).is_err());
}

#[test]
fn up_slack_recorded_but_token_files_missing_is_refused() {
    let (root, fake, _, _) = with_slack();
    fs::remove_file(root.0.path(BOT)).unwrap();
    let msg = refused(&fake, &root, &opts(), 3);
    assert!(msg.contains("token files"), "{msg}");
    let ids_only = UpOptions {
        slack_ids: Some(ids()),
        ..opts()
    };
    refused(&fake, &root, &ids_only, 3);
}

#[test]
fn up_slack_blank_ids_are_refused() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    for blank in ["", "   ", "\t"] {
        for which in 0..3 {
            let mut o = all_five(&app, &bot);
            let i = o.slack_ids.as_mut().unwrap();
            match which {
                0 => i.app_id = blank.into(),
                1 => i.team_id = blank.into(),
                _ => i.default_channel = blank.into(),
            }
            refused(&fake, &root, &o, 2);
        }
    }
}

#[test]
fn up_slack_token_values_are_checked_like_the_daemon_reads_them() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (_, bot) = sources(&fake);
    let cases: [(&str, Vec<u8>, bool); 5] = [
        ("not UTF-8", vec![0xff, 0xfe, b'\n'], false),
        ("blank", b"  \n".to_vec(), false),
        ("4097 bytes", vec![b'x'; 4097], false),
        ("4096 bytes", vec![b'x'; 4096], true),
        ("normal", APP_BYTES.to_vec(), true),
    ];
    for (what, bytes, ok) in cases {
        let app = token(&fake, "app-case", &bytes);
        let o = all_five(&app, &bot);
        if ok {
            continue;
        }
        let msg = refused(&fake, &root, &o, 3);
        assert!(
            !msg.contains("xxxx"),
            "{what}: the message holds token bytes"
        );
    }
    // 4096 bytes is accepted.
    let app = token(&fake, "app-ok", &vec![b'x'; 4096]);
    run(&fake, &root, &all_five(&app, &bot)).0.unwrap();
    assert_eq!(fs::metadata(root.0.path(APP)).unwrap().len(), 4096);
}

#[test]
fn up_slack_token_file_checks() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    let missing = fake.1.home.join("nope");
    refused(&fake, &root, &all_five(&missing, &bot), 3);
    let empty = token(&fake, "empty", b"");
    refused(&fake, &root, &all_five(&empty, &bot), 3);
    let two = token(&fake, "two", b"line one\nline two\n");
    refused(&fake, &root, &all_five(&two, &bot), 3);
    let link = fake.1.home.join("link");
    symlink(&app, &link).unwrap();
    refused(&fake, &root, &all_five(&link, &bot), 3);
    let dir = fake.1.home.join("a-dir");
    fs::create_dir_all(&dir).unwrap();
    refused(&fake, &root, &all_five(&dir, &bot), 3);
}

#[test]
fn up_slack_rerun_with_an_unusable_installed_token_is_refused() {
    // An installed token that `fortd` could not read is caught before anything changes, for a
    // plain rerun and for one that gives new ids; only owner and mode differences are repaired.
    let ids_only = UpOptions {
        slack_ids: Some(ids()),
        ..opts()
    };
    for what in [
        "a directory",
        "a symlink",
        "empty",
        "blank",
        "4097 bytes",
        "not UTF-8",
    ] {
        let (root, fake, app, _) = with_slack();
        let path = root.0.path(BOT);
        fs::remove_file(&path).unwrap();
        match what {
            "a directory" => fs::create_dir(&path).unwrap(),
            "a symlink" => symlink(&app, &path).unwrap(),
            "empty" => fs::write(&path, b"").unwrap(),
            "blank" => fs::write(&path, b" \n").unwrap(),
            "4097 bytes" => fs::write(&path, vec![b'x'; 4097]).unwrap(),
            _ => fs::write(&path, [0xff, 0xfe, b'\n']).unwrap(),
        }
        for o in [opts(), ids_only.clone()] {
            let msg = refused(&fake, &root, &o, 3);
            assert!(msg.contains("slack.bot_token"), "{what}: {msg}");
        }
    }
}
