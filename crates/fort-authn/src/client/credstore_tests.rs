use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use fort_config::cli::CliConfig;

use super::credstore::current_uid;
use super::*;

/// A fresh `<tmp>/<ulid>/fort` that does not exist yet.
pub(super) fn fresh_dir() -> PathBuf {
    let root = std::env::temp_dir().join(format!("fort-authn-client-{}", ulid::Ulid::generate()));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root.join("fort")
}

pub(super) fn oidc(expires_ms: i64) -> Credential {
    Credential::Oidc {
        issuer: "https://login.example.com".into(),
        issuer_name: "corp".into(),
        bearer: "id_token".into(),
        id_token: zeroize::Zeroizing::new("id".into()),
        access_token: Some(zeroize::Zeroizing::new("access".into())),
        refresh_token: Some(zeroize::Zeroizing::new("refresh".into())),
        expires_at: TimestampMs::from_millis(expires_ms),
        principal_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().mode() & 0o777
}

#[test]
fn auth_008_cl01_refuses_broad_modes() {
    // contract: AUTH-008
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    store.save("default", &oidc(5)).unwrap();
    let file = dir.join("credentials/default.json");
    assert_eq!(store.load("default").unwrap(), oidc(5), "0600 is used");

    for broad in [0o644, 0o640, 0o604, 0o620] {
        chmod(&file, broad);
        let e = store.load("default").unwrap_err();
        assert!(
            matches!(&e, ClientError::Permissions { path, .. } if path == &file),
            "{broad:o}: {e}"
        );
        assert!(e.to_string().contains("chmod 600"), "{e}");
    }
    chmod(&file, 0o600);

    for (d, m) in [(dir.join("credentials"), 0o755), (dir.clone(), 0o750)] {
        chmod(&d, m);
        let e = store.load("default").unwrap_err();
        assert!(e.to_string().contains("chmod 700"), "{e}");
        chmod(&d, 0o700);
    }

    let elsewhere = dir.join("elsewhere.json");
    fs::rename(&file, &elsewhere).unwrap();
    symlink(&elsewhere, &file).unwrap();
    let e = store.load("default").unwrap_err();
    assert!(matches!(e, ClientError::Permissions { .. }), "symlink: {e}");
    fs::remove_file(&file).unwrap();
    fs::rename(&elsewhere, &file).unwrap();
    assert_eq!(store.load("default").unwrap(), oidc(5));
}

#[test]
fn auth_008_save_writes_0600_in_0700() {
    // contract: AUTH-008
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    store.save("prod", &oidc(7)).unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("credentials")), 0o700);
    assert_eq!(mode(&dir.join("credentials/prod.json")), 0o600);
    // Overwrite keeps the mode and leaves no temp file behind.
    store.save("prod", &oidc(8)).unwrap();
    let names: Vec<_> = fs::read_dir(dir.join("credentials"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["prod.json"]);
    assert_eq!(store.load("prod").unwrap(), oidc(8));
    // A pre-existing broad directory is refused, never silently used.
    let dir2 = fresh_dir();
    fs::create_dir(&dir2).unwrap();
    chmod(&dir2, 0o755);
    assert!(matches!(
        CredentialStore::new(&dir2).save("prod", &oidc(1)),
        Err(ClientError::Permissions { .. })
    ));
}

#[test]
fn client_current_uid_matches_new_file_owner() {
    let dir = fresh_dir();
    fs::create_dir(&dir).unwrap();
    let probe = dir.join("probe");
    fs::write(&probe, b"").unwrap();
    assert_eq!(current_uid().unwrap(), fs::metadata(&probe).unwrap().uid());
}

#[test]
fn client_env_token_cli_only() {
    let dir = fresh_dir();
    CredentialStore::new(&dir)
        .save("default", &oidc(5))
        .unwrap();
    let cli = CredentialStore::with_env_token(&dir, Some("arc_pat_env".into()));
    assert_eq!(
        cli.load("default").unwrap(),
        Credential::Token {
            token: zeroize::Zeroizing::new("arc_pat_env".to_owned())
        }
    );
    // The MCP loader ignores the environment and reads the file (design/09 §2.2).
    assert_eq!(CredentialStore::new(&dir).load("default").unwrap(), oidc(5));
    // The env value is never written.
    let env = Credential::Token {
        token: zeroize::Zeroizing::new("arc_pat_env".to_owned()),
    };
    assert!(cli.save("default", &env).is_err());
    assert_eq!(CredentialStore::new(&dir).load("default").unwrap(), oidc(5));
    assert!(!format!("{cli:?}").contains("arc_pat_env"));
}

#[test]
fn client_token_file_checks() {
    let dir = fresh_dir();
    fs::create_dir(&dir).unwrap();
    let f = dir.join("token");
    fs::write(&f, "  arc_pat_abc_def\n").unwrap();
    chmod(&f, 0o644);
    assert!(matches!(
        load_token_file(&f),
        Err(ClientError::Permissions { .. })
    ));
    chmod(&f, 0o600);
    assert_eq!(load_token_file(&f).unwrap().as_str(), "arc_pat_abc_def");
    fs::write(&f, " \n").unwrap();
    assert!(matches!(
        load_token_file(&f),
        Err(ClientError::Malformed { .. })
    ));
}

#[test]
fn client_round_trip_oidc_and_token() {
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    let token = Credential::Token {
        token: zeroize::Zeroizing::new("arc_pat_x".to_owned()),
    };
    store.save("a", &oidc(9)).unwrap();
    store.save("b", &token).unwrap();
    assert_eq!(store.load("a").unwrap(), oidc(9));
    assert_eq!(store.load("b").unwrap(), token);
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("credentials/a.json")).unwrap()).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["kind"], "oidc");
    assert_eq!(json["expires_at_ms"], 9);
    // An unknown version or a broken file is malformed, not silently used.
    fs::write(
        dir.join("credentials/b.json"),
        r#"{"version":2,"kind":"token","token":"t"}"#,
    )
    .unwrap();
    assert!(matches!(
        store.load("b"),
        Err(ClientError::Malformed { .. })
    ));
    assert!(matches!(
        store.load("../x"),
        Err(ClientError::InvalidContext(_))
    ));
}

#[test]
fn client_missing_file_is_not_logged_in() {
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    assert!(matches!(
        store.load("default"),
        Err(ClientError::NotLoggedIn { .. })
    ));
    store.save("other", &oidc(1)).unwrap();
    assert!(matches!(
        store.load("default"),
        Err(ClientError::NotLoggedIn { .. })
    ));
}

#[test]
fn client_logout_deletes() {
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    store.save("default", &oidc(1)).unwrap();
    store.delete("default").unwrap();
    store.delete("default").unwrap();
    assert!(matches!(
        store.load("default"),
        Err(ClientError::NotLoggedIn { .. })
    ));
}

#[test]
fn client_config_round_trip_and_refuses_writable() {
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    assert_eq!(store.load_config().unwrap(), CliConfig::default());
    let mut cfg = CliConfig::default();
    cfg.contexts.entry("prod".into()).or_default().server = "fort.example:7443".into();
    store.save_config(&cfg).unwrap();
    let path = dir.join("config.toml");
    assert_eq!(mode(&path), 0o600);
    assert_eq!(store.load_config().unwrap(), cfg);
    chmod(&path, 0o644);
    assert_eq!(
        store.load_config().unwrap(),
        cfg,
        "readable by others is tolerated"
    );
    for writable in [0o664, 0o646] {
        chmod(&path, writable);
        assert!(matches!(
            store.load_config(),
            Err(ClientError::Permissions { .. })
        ));
    }
    chmod(&path, 0o600);
    fs::write(&path, "contexts = 3").unwrap();
    assert!(matches!(
        store.load_config(),
        Err(ClientError::Malformed { .. })
    ));
}

#[test]
fn client_bound_credential_round_trips_and_plain_save_has_none() {
    let dir = fresh_dir();
    let store = CredentialStore::new(&dir);
    let ca = Fingerprint::of_der(b"fort-ca");
    store.save_bound("prod", &oidc(7), ca).unwrap();
    assert_eq!(store.load_bound("prod").unwrap(), (oidc(7), Some(ca)));
    assert_eq!(store.load("prod").unwrap(), oidc(7));
    store.save("prod", &oidc(8)).unwrap();
    assert_eq!(store.load_bound("prod").unwrap(), (oidc(8), None));
    // FORT_TOKEN carries no binding.
    let env = CredentialStore::with_env_token(&dir, Some("arc_pat_env".into()));
    assert_eq!(env.load_bound("prod").unwrap().1, None);
}
