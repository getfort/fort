#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test")]

use super::*;

fn sample() -> BackupManifest {
    BackupManifest {
        format: FORMAT,
        created_at: TimestampMs::from_millis(1_792_659_605_250),
        host: "fort-vm".into(),
        fort_version: "0.1.0".into(),
        openshell_version: "0.1.5".into(),
        schema: Schema {
            state: Some(3),
            ledger: None,
        },
        dirs: vec![DirEntry {
            path: "/etc/fort/secrets".into(),
            mode: 0o700,
            owner: "fort".into(),
            group: "fort".into(),
        }],
        files: vec![FileEntry {
            path: STATE_DB.into(),
            sha256: "ab".repeat(32),
            mode: 0o600,
            owner: "fort".into(),
            group: "fort".into(),
        }],
    }
}

#[test]
fn manifest_round_trip() {
    let m = sample();
    let back = BackupManifest::parse(&m.to_json().unwrap()).unwrap();
    assert_eq!(back, m);
    let text = String::from_utf8(m.to_json().unwrap()).unwrap();
    assert!(
        text.contains("\"created_at\": \"2026-10-22T09:00:05.250Z\""),
        "{text}"
    );
}

#[test]
fn manifest_denies_unknown_fields() {
    let mut v: serde_json::Value = serde_json::from_slice(&sample().to_json().unwrap()).unwrap();
    v["extra"] = serde_json::json!(1);
    let e = BackupManifest::parse(&serde_json::to_vec(&v).unwrap()).unwrap_err();
    assert!(matches!(e, ManifestError::Parse(_)), "{e}");
    let mut v: serde_json::Value = serde_json::from_slice(&sample().to_json().unwrap()).unwrap();
    v["files"][0]["uid"] = serde_json::json!(997);
    assert!(BackupManifest::parse(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut m = sample();
    m.format = 2;
    assert!(BackupManifest::parse(&m.to_json().unwrap()).is_err());
}

#[test]
fn manifest_path_rules() {
    for ok in [
        STATE_DB,
        LEDGER_DB,
        OPENSHELL_DB,
        GATEWAY_KEK,
        INSTALL_RECORD,
        "/etc/fort/fortd.toml",
        "/etc/fort/secrets/slack.app_token",
        "/etc/openshell/tls/server.key",
        "/var/lib/fort/keys/ledger.pub.d/ab.pub",
        "/var/lib/fort/tls/api.pem",
    ] {
        assert!(allowed_file(ok), "{ok}");
    }
    for bad in [
        "etc/fort/x",
        "/etc/fort",
        "/etc/fort/../passwd",
        "/etc/fort/./x",
        "/etc/fort//x",
        "/etc/fort/x/",
        "/etc/fortx/y",
        "/etc/passwd",
        "/var/lib/fort/up.pending",
        "/var/lib/fort/backups/state-3.db",
        "/var/lib/openshell/gateway/other.db",
    ] {
        assert!(!allowed_file(bad), "{bad}");
    }
    assert!(allowed_dir("/etc/fort") && allowed_dir(KEK_DIR));
    assert!(!allowed_dir("/var/lib/fort") && !allowed_dir("/"));
    let mut m = sample();
    m.files[0].path = "/etc/shadow".into();
    assert!(matches!(
        BackupManifest::parse(&m.to_json().unwrap()),
        Err(ManifestError::Path(_))
    ));
    let mut m = sample();
    m.files.push(m.files[0].clone());
    assert!(matches!(
        BackupManifest::parse(&m.to_json().unwrap()),
        Err(ManifestError::Duplicate(_))
    ));
    let mut m = sample();
    m.files[0].owner = "Root".into();
    assert!(BackupManifest::parse(&m.to_json().unwrap()).is_err());
}

#[test]
fn manifest_owners_come_from_the_path_table() {
    assert_eq!(owner_of(STATE_DB), (User::Fort, Group::Fort));
    assert_eq!(owner_of(OPENSHELL_DB), (User::Openshell, Group::Openshell));
    assert_eq!(owner_of(GATEWAY_KEK), (User::Openshell, Group::Openshell));
    assert_eq!(owner_of(INSTALL_RECORD), (User::Root, Group::Fort));
    assert_eq!(owner_of("/etc/fort/ca.pem"), (User::Root, Group::Root));
    assert_eq!(owner_of("/etc/fort/secrets/x"), (User::Fort, Group::Fort));
    assert_eq!(owner_of("/etc/fort/other.toml"), (User::Root, Group::Fort));
    assert_eq!(
        owner_of("/etc/openshell/jwt/signing.pem"),
        (User::Openshell, Group::Openshell)
    );
}

#[test]
fn manifest_modes_come_from_the_path_table() {
    assert_eq!(mode_for("/etc/fort/fortd.toml", 0o644), 0o640);
    assert_eq!(mode_for("/var/lib/fort/keys/new.key", 0o4755), 0o700);
    assert_eq!(mode_for("/etc/fort/other.toml", 0o2644), 0o644);
    assert!(secret(GATEWAY_KEK) && secret("/etc/openshell/tls/server.key"));
    assert!(!secret("/var/lib/fort/keys/ledger.pub") && !secret("/etc/openshell/jwt/kid"));
}

#[test]
fn parse_errors_never_echo_the_archive() {
    // contract: OPS-015 (an archive's contents are data, not something an error prints)
    for text in [
        r#"{"format":"SECRET-TOKEN-1"}"#,
        r#"{"format":1,"secret_field_SECRET-TOKEN-2":1}"#,
        r#"{"SECRET-TOKEN-3""#,
    ] {
        let e = BackupManifest::parse(text.as_bytes()).unwrap_err();
        let shown = e.to_string();
        assert!(matches!(e, ManifestError::Parse(_)), "{shown}");
        assert!(!shown.contains("SECRET-TOKEN"), "{shown}");
        assert!(shown.contains("line 1"), "{shown}");
    }
}
