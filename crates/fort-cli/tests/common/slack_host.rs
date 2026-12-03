//! Shared by the Slack `fort up` tests: the host with Slack set up, the option builders and the
//! "refused and changed nothing" check.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::Parser;
use fort_cli::cmd::ops::UpArgs;
use fort_cli::ops::render_files::SlackInputs;
use fort_cli::ops::sys::{Cmd, bin};
use fort_cli::ops::up::{Step, StepReport, UpOptions};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

use super::fake_sys::{FakeSys, Root, run};

pub const APP: &str = "/etc/fort/secrets/slack.app_token";
pub const BOT: &str = "/etc/fort/secrets/slack.bot_token";
pub const TOML: &str = "/etc/fort/fortd.toml";
pub const APP_BYTES: &[u8] = b"xapp-1-DISTINCTIVE-APP-TOKEN-0123456789\n";
pub const BOT_BYTES: &[u8] = b"xoxb-DISTINCTIVE-BOT-TOKEN-0123456789\n";

pub fn opts() -> UpOptions {
    super::fake_sys::bootstrap_options()
}

pub fn ids() -> SlackInputs {
    SlackInputs {
        app_id: "A0FORT".into(),
        team_id: "T0FORT".into(),
        default_channel: "C0FORT".into(),
    }
}

pub fn token(fake: &FakeSys, name: &str, bytes: &[u8]) -> PathBuf {
    let path = fake.1.home.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// The two source files with the usual contents.
pub fn sources(fake: &FakeSys) -> (PathBuf, PathBuf) {
    (token(fake, "app", APP_BYTES), token(fake, "bot", BOT_BYTES))
}

pub fn all_five(app: &Path, bot: &Path) -> UpOptions {
    UpOptions {
        slack_ids: Some(ids()),
        slack_tokens: Some((app.to_path_buf(), bot.to_path_buf())),
        ..opts()
    }
}

/// A host with Slack set up by all five flags, and the clock moved on.
pub fn with_slack() -> (Root, FakeSys, PathBuf, PathBuf) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (app, bot) = sources(&fake);
    run(&fake, &root, &all_five(&app, &bot)).0.unwrap();
    fake.tick();
    (root, fake, app, bot)
}

pub fn record(root: &Root) -> InstallRecord {
    InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap()
}

pub fn mutating_since(fake: &FakeSys, from: usize) -> Vec<Cmd> {
    let verbs = [
        "start",
        "restart",
        "stop",
        "enable",
        "disable",
        "daemon-reload",
    ];
    fake.cmds()
        .into_iter()
        .skip(from)
        .filter(|c| {
            (c.program == bin::SYSTEMCTL && verbs.contains(&c.first_arg()))
                || c.program == bin::APT_MARK
                || c.program == bin::NFT
        })
        .collect()
}

/// Runs `o`, which must be refused with `code`, changing nothing: the host tree and
/// `install.json` are as before and no mutating command ran.
pub fn refused(fake: &FakeSys, root: &Root, o: &UpOptions, code: u8) -> String {
    let (tree, rec) = (
        root.tree(),
        fs::read(root.0.path(INSTALL_RECORD)).unwrap_or_default(),
    );
    let n = fake.cmds().len();
    let e = run(fake, root, o).0.unwrap_err();
    assert_eq!(e.exit_code(), code, "{e}");
    assert_eq!(root.tree(), tree, "files changed");
    assert_eq!(
        fs::read(root.0.path(INSTALL_RECORD)).unwrap_or_default(),
        rec
    );
    assert!(mutating_since(fake, n).is_empty(), "a command ran");
    e.to_string()
}

pub fn word(rs: &[StepReport], step: Step, path: &str) -> Option<&'static str> {
    rs.iter()
        .filter(|r| r.step == step)
        .flat_map(|r| &r.items)
        .find(|i| i.path == path)
        .map(|i| i.change.word())
}

pub fn cli(args: &[&str]) -> Result<UpArgs, clap::Error> {
    #[derive(Parser)]
    struct W {
        #[command(flatten)]
        up: UpArgs,
    }
    let mut v = vec!["fort"];
    v.extend_from_slice(args);
    W::try_parse_from(v).map(|w| w.up)
}

/// What a TRACE subscriber wrote.
#[derive(Clone, Default)]
pub struct Captured(pub Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn restarted_fortd(fake: &FakeSys, from: usize) -> bool {
    fake.cmds().iter().skip(from).any(|c| {
        c.program == bin::SYSTEMCTL
            && ["start", "restart"].contains(&c.first_arg())
            && c.args.iter().any(|a| a == "fortd.service")
    })
}
