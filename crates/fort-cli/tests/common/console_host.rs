//! Shared by the console `fort up` tests: a host with Fort installed, the three console files
//! where `fort` can read them, the flags, and the "refused and changed nothing" check.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use clap::Parser;
use fort_cli::cmd::ops::UpArgs;
use fort_cli::ops::render_files::OidcInputs;
use fort_cli::ops::sys::{Cmd, bin};
use fort_cli::ops::up::{ConsoleFlags, Step, StepReport, UpOptions};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

use super::fake_sys::{FakeSys, Root, run};

pub const CERT: &str = "/etc/fort/console.pem";
pub const KEY: &str = "/etc/fort/console.key";
pub const SECRET: &str = "/etc/fort/secrets/console.secret";
pub const TOML: &str = "/etc/fort/fortd.toml";
pub const SECRET_BYTES: &[u8] = b"DISTINCTIVE-CLIENT-SECRET-0123456789\n";

/// A self-signed certificate and its key, generated once per test process; the second pair is
/// for "the key belongs to another certificate".
fn pair(n: usize) -> &'static (Vec<u8>, Vec<u8>) {
    static PAIRS: std::sync::OnceLock<[(Vec<u8>, Vec<u8>); 2]> = std::sync::OnceLock::new();
    let make = || {
        let k = rcgen::generate_simple_self_signed(vec!["app.example.test".to_owned()]).unwrap();
        (
            k.cert.pem().into_bytes(),
            k.signing_key.serialize_pem().into_bytes(),
        )
    };
    PAIRS.get_or_init(|| [make(), make()]).get(n).unwrap()
}

/// The console certificate (PEM) fortd would load.
pub fn cert_bytes() -> &'static [u8] {
    &pair(0).0
}

/// Its key (PEM).
pub fn key_bytes() -> &'static [u8] {
    &pair(0).1
}

/// A key (PEM) that belongs to a different certificate.
pub fn other_key_bytes() -> &'static [u8] {
    &pair(1).1
}

/// The OIDC issuer the console needs.
pub fn oidc() -> OidcInputs {
    OidcInputs {
        issuer: "https://idp.example.test".into(),
        client_id: "fort".into(),
        audience: None,
        groups_claim: None,
    }
}

pub fn opts() -> UpOptions {
    UpOptions::default()
}

/// Writes `bytes` at `abs` under the root with `mode`, creating its directory.
pub fn put(root: &Root, abs: &str, bytes: &[u8], mode: u32) {
    let path = root.0.path(abs);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The three files, as `fort` can read them (the test process stands in for `fort`).
pub fn files(root: &Root) {
    put(root, CERT, cert_bytes(), 0o644);
    put(root, KEY, key_bytes(), 0o600);
    put(root, SECRET, SECRET_BYTES, 0o600);
}

/// A full set of console flags: listen on the host address with TLS and a separate OIDC client.
pub fn console() -> ConsoleFlags {
    ConsoleFlags {
        enable: Some(true),
        listen: Some("10.0.1.20:7451".parse().unwrap()),
        public_url: Some("https://app.example.test".into()),
        tls_cert: Some(CERT.into()),
        tls_key: Some(KEY.into()),
        environment_name: Some("demo".into()),
        oidc_client_id: Some("console".into()),
        oidc_client_secret_file: Some(SECRET.into()),
    }
}

pub fn with(flags: ConsoleFlags) -> UpOptions {
    UpOptions {
        console: flags,
        ..opts()
    }
}

/// A host with Fort installed (no console), the files in place, the clock moved on.
pub fn installed() -> (Root, FakeSys) {
    installed_on(FakeSys::fresh_ubuntu())
}

/// [`installed`] on a host the test has set up (a listener, a different `fort` uid, a failing
/// command).
pub fn installed_on(fake: FakeSys) -> (Root, FakeSys) {
    let root = Root::new();
    // Slack aside, the console needs an OIDC issuer: install with one (a rerun keeps it).
    let first = UpOptions {
        oidc: Some(oidc()),
        console: ConsoleFlags {
            enable: Some(false),
            ..ConsoleFlags::default()
        },
        ..opts()
    };
    run(&fake, &root, &first).0.unwrap();
    fake.tick();
    files(&root);
    (root, fake)
}

/// [`installed`] with the console turned on by all the flags.
pub fn with_console() -> (Root, FakeSys) {
    let (root, fake) = installed();
    run(&fake, &root, &with(console())).0.unwrap();
    fake.tick();
    (root, fake)
}

pub fn record(root: &Root) -> InstallRecord {
    InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap()
}

pub fn word(rs: &[StepReport], step: Step, path: &str) -> Option<&'static str> {
    rs.iter()
        .filter(|r| r.step == step)
        .flat_map(|r| &r.items)
        .find(|i| i.path == path)
        .map(|i| i.change.word())
}

/// Real command-line parsing, as `fort up` does it.
pub fn cli(args: &[&str]) -> Result<UpOptions, String> {
    #[derive(Parser)]
    struct W {
        #[command(flatten)]
        up: UpArgs,
    }
    let mut v = vec!["fort"];
    v.extend_from_slice(args);
    let w = W::try_parse_from(v).map_err(|e| e.to_string())?;
    UpOptions::from_args(&w.up).map_err(|e| e.to_string())
}

fn mutating_since(fake: &FakeSys, from: usize) -> Vec<Cmd> {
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

pub fn probes_since(fake: &FakeSys, from: usize) -> Vec<Cmd> {
    fake.cmds()
        .into_iter()
        .skip(from)
        .filter(|c| c.program == bin::SYSTEMD_RUN)
        .collect()
}

/// Runs `o`, which must be refused with `code`, changing nothing: the host tree and
/// `install.json` are as before and no mutating command ran. Returns the message.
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
