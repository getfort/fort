#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests"
)]

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_core::clock::SystemClock;
use fort_testkit::FakeStore;

use super::{PEPPER_FILE, build, workers};
use crate::startup::EX_CONFIG;

fn keys_dir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("fortd-local-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn config(local: bool, keys: &std::path::Path) -> DaemonConfig {
    let mut c = DaemonConfig::default();
    c.auth.local.enabled = local;
    c.daemon.keys_dir = keys.to_path_buf();
    c
}

fn run(c: &DaemonConfig) -> Result<bool, u8> {
    let store = Arc::new(FakeStore::new());
    build(c, store.clone(), store, Arc::new(SystemClock), workers(c))
        .map(|l| l.is_some())
        .map_err(|f| f.exit)
}

fn write_pepper(keys: &std::path::Path, mode: u32, len: usize) {
    let path = keys.join(PEPPER_FILE);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    f.write_all(&vec![4u8; len]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn auth_012_local_disabled_before_verify() {
    // contract: AUTH-012, SEC-010
    // Local off: nothing is built and the pepper path is never opened, even an unusable one.
    let keys = keys_dir();
    write_pepper(&keys, 0o644, 3);
    assert_eq!(run(&config(false, &keys)), Ok(false));
    // Local on: a missing, open or short pepper stops fortd (exit 78), never recreated.
    let missing = keys_dir();
    assert_eq!(run(&config(true, &missing)), Err(EX_CONFIG));
    assert!(!missing.join(PEPPER_FILE).exists(), "never created");
    assert_eq!(run(&config(true, &keys)), Err(EX_CONFIG));
    let short = keys_dir();
    write_pepper(&short, 0o600, 31);
    assert_eq!(run(&config(true, &short)), Err(EX_CONFIG));
    let good = keys_dir();
    write_pepper(&good, 0o600, 32);
    assert_eq!(run(&config(true, &good)), Ok(true));
}
