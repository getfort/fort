//! `fort up` rotates the KEK in, and manages only, `/var/lib/fort/keys`, so the merged config
//! (TOML, then `FORT_*` overrides, as the production loader builds it) may not name another KEK
//! file or keys directory (SPA-453).

use super::tests::{MINIMAL, invalid_keys, load_ok};
use super::*;

pub(super) fn env_of(pairs: &[(&str, &str)]) -> Env {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

// SPA-453: `fort up` rotates the KEK at one path and manages one keys directory, so a merged
// config (TOML, then `FORT_*` overrides, as the production loader builds it) that names any
// other is refused.
#[test]
fn config_refuses_a_kek_path_from_an_environment_override() {
    let env = env_of(&[("FORT_SECRETS_KEK_PATH", "/srv/fort/keys/toolsecrets.kek")]);
    let keys = invalid_keys(MINIMAL, &env);
    assert!(keys.iter().any(|k| k == "secrets.kek_path"), "{keys:?}");
}

#[test]
fn config_refuses_a_keys_dir_from_an_environment_override() {
    let env = env_of(&[("FORT_DAEMON_KEYS_DIR", "/srv/fort/keys")]);
    let keys = invalid_keys(MINIMAL, &env);
    assert!(keys.iter().any(|k| k == "daemon.keys_dir"), "{keys:?}");
}

#[test]
fn config_refuses_a_kek_path_outside_the_keys_dir_in_the_file() {
    let text = format!("{MINIMAL}[secrets]\nkek_path = \"/srv/keys/toolsecrets.kek\"\n");
    let keys = invalid_keys(&text, &Env::new());
    assert!(keys.iter().any(|k| k == "secrets.kek_path"), "{keys:?}");
}

#[test]
fn config_allows_a_non_default_keys_dir_in_dev() {
    let text = format!("{MINIMAL}[daemon]\nkeys_dir = \"/k\"\n");
    let cfg = load_str(&text, "t", &env_of(&[("FORT_DEV", "1")])).unwrap();
    assert_eq!(
        cfg.secrets.kek_path,
        std::path::Path::new("/k/toolsecrets.kek")
    );
}

#[test]
fn config_default_passes() {
    let cfg = load_ok(MINIMAL);
    assert_eq!(
        cfg.secrets.kek_path,
        std::path::Path::new("/var/lib/fort/keys/toolsecrets.kek")
    );
}
