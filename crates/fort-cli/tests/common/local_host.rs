//! Shared by the local-account `fort up` tests (M25d): a host where Fort is installed once and no
//! administrator exists, the flags that turn local accounts on, and the delivery directory.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use fort_cli::ops::up::{ConsoleFlags, LocalFlags, UpOptions};

use super::console_host::{console, installed};
use super::fake_sys::{FakeSys, Root, run};

pub fn local_opts() -> UpOptions {
    UpOptions {
        // A local-only install: the console without an OIDC client.
        console: ConsoleFlags {
            oidc_client_id: None,
            oidc_client_secret_file: None,
            ..console()
        },
        local: LocalFlags {
            enable: Some(true),
            admin_username: None,
            ..LocalFlags::default()
        },
        ..UpOptions::default()
    }
}

pub fn dir(fake: &FakeSys) -> PathBuf {
    fake.1
        .home
        .join(".config")
        .join("fort")
        .join("local-accounts")
}

pub fn password(fake: &FakeSys, name: &str) -> String {
    let s = fake.1.admin.state.lock().unwrap();
    s.local
        .accounts
        .iter()
        .find(|a| a.username == name)
        .unwrap()
        .password
        .clone()
}

/// Fort installed once (the `fort` account exists, the console files are in place) and no
/// administrator yet: the state a server has before its first `--local-auth` run.
pub fn fresh() -> (Root, FakeSys) {
    let (root, fake) = installed();
    let mut s = fake.1.admin.state.lock().unwrap();
    s.bindings.clear();
    s.account = None;
    s.issued = 0;
    drop(s);
    let _ = fs::remove_file(fake.1.home.join(".config/fort/credentials/local.json"));
    (root, fake)
}

/// A fresh host, then `up --local-auth` run once.
pub fn local_install() -> (Root, FakeSys, String) {
    let (root, fake) = fresh();
    let (r, out) = run(&fake, &root, &local_opts());
    r.unwrap();
    fake.tick();
    (root, fake, out)
}
