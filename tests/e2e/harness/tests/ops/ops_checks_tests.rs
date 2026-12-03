//! The tightened checks' pure parts: the tarball refusal's wording, PEM blocks and the
//! operator certificate `fortd.toml` names, the restore's journal order, the seeded rows'
//! coverage and immutable columns, and fortd's start-up order.

use std::path::Path;
use std::process::Command;

use serde_json::json;

use crate::setup::fails_other_than;
use crate::steps::backup::{journal_verified_first, pre_restore_dir};
use crate::steps::der::{spki_algorithm, unreadable_key_oid};
use crate::steps::files::{
    ROOTS, certs_in, files_with, operator_cert, operator_key, pem_blocks, scan_roots,
    unreadable_by_fortd,
};
use crate::steps::install::names_hash_mismatch;
use crate::steps::migrate_checks::{
    IMMUTABLE, immutable_changed, key_expr, migrated_before_listeners, seeded_covered,
};

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[test]
fn the_tarball_refusal_is_the_hash_checks_own() {
    let refusal = "S05 FAIL the OpenShell gateway tarball does not match the release manifest \
                   (sha256 00ff); nothing was installed (OPS-006)\n";
    assert!(names_hash_mismatch(refusal));
    // Any other failure that happens to mention sha256 is not it.
    assert!(!names_hash_mismatch(
        "S05 FAIL download failed; sha256 not computed\n"
    ));
    assert!(!names_hash_mismatch(""));
}

const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIB\nAAAA\n-----END CERTIFICATE-----";

#[test]
fn only_complete_pem_blocks_are_certificates_or_keys() {
    let text = format!(
        "# a script: grep 'BEGIN CERTIFICATE' x\n{CERT}\nnoise\n  {CERT}  \n\
         -----BEGIN EC PRIVATE KEY-----\nKKKK\n-----END EC PRIVATE KEY-----\n\
         -----BEGIN OPENSSH PRIVATE KEY-----\nSSSS\n-----END OPENSSH PRIVATE KEY-----\n\
         -----BEGIN CERTIFICATE-----\nunterminated\n"
    );
    let certs = pem_blocks(&text, "CERTIFICATE");
    assert_eq!(certs.len(), 2, "{certs:?}");
    assert!(
        certs
            .iter()
            .all(|(l, b)| l == "CERTIFICATE" && *b == format!("{CERT}\n"))
    );
    let keys: Vec<String> = pem_blocks(&text, "PRIVATE KEY")
        .into_iter()
        .map(|(l, _)| l)
        .collect();
    assert_eq!(keys, ["EC PRIVATE KEY", "OPENSSH PRIVATE KEY"]);
    assert!(pem_blocks("echo 'BEGIN CERTIFICATE'", "CERTIFICATE").is_empty());
}

// contract: OPS-008
#[test]
fn the_certificate_scan_reads_only_forts_own_folders() {
    // Every root is a place Fort or its OpenShell gateway writes; none is a whole system tree,
    // where the runner image keeps certificates of its own (release dry run 45816219693).
    let owned = [
        "/etc/fort",
        "/etc/openshell",
        "/var/lib/fort",
        "/var/lib/openshell",
        "/opt/fort",
        "/opt/openshell",
        "/run/fort",
        "/var/backups/fort",
        "/etc/systemd/system/fort",
        "/etc/systemd/system/openshell-gateway.service",
        "/root/.config/fort",
    ];
    for root in ROOTS {
        assert!(
            owned.iter().any(|o| root.starts_with(o)),
            "{root} is not one of Fort's own folders"
        );
    }
    for path in ["/etc/fort", "/etc/openshell", "/var/lib/fort", "/opt/fort"] {
        assert!(ROOTS.contains(&path), "{path} is not scanned");
    }
    // The operator's certificate and key are scanned wherever fortd.toml puts them, each folder
    // once, and a folder a root already covers (the default keys_dir) adds no root.
    let roots = scan_roots(&["/srv/keys/op.pem", "/srv/keys/op.key"]);
    assert_eq!(roots.len(), ROOTS.len() + 1);
    assert_eq!(roots.last().map(String::as_str), Some("/srv/keys"));
    let default = scan_roots(&[
        "/var/lib/fort/keys/openshell-operator.pem",
        "/var/lib/fort/keys/openshell-operator.key",
    ]);
    assert_eq!(default, ROOTS);
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// contract: OPS-008
#[test]
fn the_scan_finds_certificates_only_under_its_roots() {
    let dir = scratch("scan-roots");
    let (fort, other) = (dir.join("fort"), dir.join("other"));
    std::fs::create_dir_all(fort.join("keys")).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(fort.join("keys/op.pem"), format!("{CERT}\n")).unwrap();
    std::fs::write(other.join("fixture.go"), format!("{CERT}\n")).unwrap();
    let roots = [
        fort.to_string_lossy().into_owned(),
        dir.join("missing").to_string_lossy().into_owned(),
    ];
    let found = files_with("BEGIN CERTIFICATE", &roots).unwrap();
    let op = fort.join("keys/op.pem").to_string_lossy().into_owned();
    assert_eq!(found, std::slice::from_ref(&op));
    // Nested roots (a keys folder inside a root, as the default keys_dir is) still find it once:
    // ops_008 counts operator certificates.
    let nested = [
        fort.to_string_lossy().into_owned(),
        fort.join("keys").to_string_lossy().into_owned(),
    ];
    assert_eq!(files_with("BEGIN CERTIFICATE", &nested).unwrap(), [op]);
    std::fs::remove_dir_all(&dir).unwrap();
}

// contract: OPS-008
#[test]
fn a_certificate_openssl_cannot_parse_under_a_root_still_fails() {
    let dir = scratch("bad-cert");
    let file = dir.join("ca.pem");
    std::fs::write(&file, format!("{CERT}\n")).unwrap();
    let err = certs_in(&file.to_string_lossy()).unwrap_err();
    assert!(err.contains("cannot parse"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_operator_certificate_is_the_one_fortd_toml_names() {
    let rendered = "[daemon]\nkeys_dir = \"/var/lib/fort/keys\"\n\n[openshell]\n\
                    ca_cert = \"/etc/openshell/tls/ca.pem\"\n\
                    client_cert = \"${keys_dir}/openshell-operator.pem\"\n";
    assert_eq!(
        operator_cert(rendered),
        "/var/lib/fort/keys/openshell-operator.pem"
    );
    let moved =
        "[daemon]\nkeys_dir = \"/srv/keys\"\n[openshell]\nclient_cert = \"${keys_dir}/op.pem\"\n";
    assert_eq!(operator_cert(moved), "/srv/keys/op.pem");
    // A `client_cert` of another section is not it, and the defaults fill what is left out.
    let other = "[a2a]\nclient_cert = \"/x.pem\"\n";
    assert_eq!(
        operator_cert(other),
        "/var/lib/fort/keys/openshell-operator.pem"
    );
}

#[test]
fn a_finished_restore_names_its_pre_restore_directory_after_placing() {
    let out = "files placed; starting fortd, then the gateway\nfortd active\n\
               restored; the replaced files are in /var/backups/fort/pre-restore-20261120T1\n";
    assert_eq!(
        pre_restore_dir(out),
        Some("/var/backups/fort/pre-restore-20261120T1")
    );
    let reversed = "restored; the replaced files are in /x\nfiles placed; starting fortd\n";
    assert_eq!(pre_restore_dir(reversed), None);
    assert_eq!(pre_restore_dir("files placed; starting fortd\n"), None);
}

#[test]
fn the_restore_journal_shows_the_verify_came_first() {
    let journal = json!({
        "archive_sha256": "sha256:abcd",
        "entry": "01JE2E0000000000000000000",
        "moves": [{"live": "/etc/fort/fortd.toml", "saved": "/p/etc/fort/fortd.toml", "how": "rename"}],
        "placed": ["/etc/fort/fortd.toml"],
    });
    assert!(journal_verified_first(&journal, "abcd").is_ok());
    assert!(
        journal_verified_first(&journal, "ffff").is_err(),
        "another archive"
    );
    assert!(
        journal_verified_first(&journal, "").is_err(),
        "an unhashed archive"
    );
    let mut empty = journal.clone();
    empty["moves"] = json!([]);
    assert!(journal_verified_first(&empty, "abcd").is_err());
    let mut unrecorded = journal;
    unrecorded["entry"] = json!(null);
    assert!(journal_verified_first(&unrecorded, "abcd").is_err());
}

fn full_report() -> serde_json::Value {
    let mut seeded = serde_json::Map::new();
    let mut keys = serde_json::Map::new();
    for (table, key, _) in IMMUTABLE {
        seeded.insert((*table).to_owned(), json!(["x"]));
        keys.insert((*table).to_owned(), json!(key));
    }
    json!({"seeded": seeded, "keys": keys})
}

#[test]
fn every_seeded_table_must_be_there_with_rows() {
    let report = full_report();
    assert!(seeded_covered(&report).is_ok());
    assert!(seeded_covered(&json!({})).is_err(), "nothing seeded");
    let mut missing = report.clone();
    missing["seeded"]
        .as_object_mut()
        .unwrap()
        .remove("approvals");
    assert!(seeded_covered(&missing).is_err());
    let mut empty = report.clone();
    empty["seeded"]["agents"] = json!([]);
    assert!(seeded_covered(&empty).is_err());
    let mut unknown = report;
    unknown["seeded"]["mystery"] = json!(["y"]);
    assert!(seeded_covered(&unknown).is_err());
}

#[test]
fn only_immutable_columns_count_as_changes() {
    let was = json!({"id": "p1", "name": "a", "openshell_workspace": "w", "created_at": 1, "state": "deleted"});
    let mut now = was.clone();
    now["state"] = json!("ready");
    now["updated_at"] = json!(9);
    assert!(immutable_changed("projects", &was, &now).is_empty());
    now["name"] = json!("b");
    assert_eq!(immutable_changed("projects", &was, &now), ["name"]);
    let mut gone = was.clone();
    gone.as_object_mut().unwrap().remove("created_at");
    assert_eq!(immutable_changed("projects", &was, &gone), ["created_at"]);
}

#[test]
fn the_fixture_seeds_every_table_with_its_immutable_columns() {
    let fixtures = root().join("tests/e2e/fixtures/releases");
    let migrations = root().join("crates/fort-store/migrations/state");
    let out = std::env::temp_dir().join(format!("fort-e2e-cols-{}.db", std::process::id()));
    let built = Command::new("python3")
        .arg("-I")
        .arg(fixtures.join("older_state_db.py"))
        .arg("--migrations")
        .arg(&migrations)
        .arg("--rows")
        .arg(fixtures.join("state-rows.sql"))
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&built.stdout).unwrap();
    seeded_covered(&report).unwrap();
    let cols = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import json,sqlite3,sys; c=sqlite3.connect(sys.argv[1]); \
             print(json.dumps({t: [r[1] for r in c.execute(f'PRAGMA table_info({t})')] for t in sys.argv[2:]}))",
        ])
        .arg(&out)
        .args(IMMUTABLE.iter().map(|(t, _, _)| *t))
        .output()
        .unwrap();
    let have: serde_json::Value = serde_json::from_slice(&cols.stdout).unwrap();
    for (table, _, columns) in IMMUTABLE {
        for c in *columns {
            assert!(
                have[*table].as_array().unwrap().iter().any(|h| h == c),
                "{table} has no column {c}"
            );
        }
    }
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", out.display()));
    }
}

fn line(v: &serde_json::Value) -> String {
    format!("{v}\n")
}

#[test]
fn the_backup_and_migration_come_before_the_first_listener() {
    let backup = line(&json!({"message": "pre-migration backup verified", "db": "state"}));
    let ledger = line(&json!({"message": "database ready", "db": "ledger", "from": 4, "to": 4}));
    let migrated = line(&json!({"message": "database ready", "db": "state", "from": 11, "to": 12}));
    let listeners = line(&json!({"message": "start-up step done", "step": "listeners"}));
    let ok = format!(
        "Starting fortd.service...\n{backup}{ledger}{migrated}{listeners}Started fortd.service.\n"
    );
    assert!(migrated_before_listeners(&ok, 11, 12).is_ok());
    // The first listener line counts, not a later start's.
    let late = format!("{listeners}{backup}{migrated}{listeners}");
    assert!(migrated_before_listeners(&late, 11, 12).is_err());
    // The migration line is required, with the versions asked for.
    assert!(migrated_before_listeners(&format!("{backup}{listeners}"), 11, 12).is_err());
    assert!(migrated_before_listeners(&ok, 10, 12).is_err());
    // The backup before the migration.
    let swapped = format!("{migrated}{backup}{listeners}");
    assert!(migrated_before_listeners(&swapped, 11, 12).is_err());
}

#[test]
fn a_blob_key_is_looked_up_through_hex_and_the_others_by_the_column() {
    assert_eq!(key_expr("bundles", "hash"), "hex(hash)");
    assert_eq!(key_expr("projects", "id"), "id");
    assert_eq!(key_expr("api_requests", "request_id"), "request_id");
}

#[test]
fn with_the_switch_on_only_d07_may_fail() {
    let report = json!({"checks": [
        {"id": "D03", "result": "ok"},
        {"id": "D07", "result": "fail"},
        {"id": "D14", "result": "warn"},
    ]});
    assert!(fails_other_than(&report, "D07").is_empty());
    let mut broken = report;
    broken["checks"][0]["result"] = json!("fail");
    assert_eq!(fails_other_than(&broken, "D07"), ["D03"]);
    assert_eq!(fails_other_than(&broken, "D03"), ["D07"]);
}

/// A DER element: `tag`, a short-form length, `content`.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = u8::try_from(content.len()).expect("test elements are short");
    [&[tag, len][..], content].concat()
}

/// A PKCS#8 key of `version` whose algorithm OID has content bytes `oid` (the key itself is a
/// placeholder: only the structure is read).
fn pkcs8(version: u8, oid: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[
            tlv(0x02, &[version]),
            tlv(0x30, &tlv(0x06, oid)),
            tlv(0x04, &[0; 8]),
        ]
        .concat(),
    )
}

const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

#[test]
fn a_key_of_another_type_than_the_cas_passes_unread_and_names_only_its_oid() {
    // contract: OPS-008
    // OpenShell's JWT signing key (Ed25519, PKCS#8 v0 or v1) next to an EC CA.
    let ca = spki_algorithm(&tlv(
        0x30,
        &[tlv(0x30, &tlv(0x06, EC)), tlv(0x03, &[0, 4])].concat(),
    ))
    .expect("an SPKI");
    assert_eq!(ca, "1.2.840.10045.2.1");
    for version in [0, 1] {
        assert_eq!(
            unreadable_key_oid("PRIVATE KEY", &pkcs8(version, ED25519), &ca).as_deref(),
            Ok("1.3.101.112"),
            "version {version}"
        );
    }
}

#[test]
fn an_unreadable_key_with_the_cas_own_algorithm_still_fails() {
    // contract: OPS-008
    // Two EC keys on different curves are still the same algorithm OID.
    let err = unreadable_key_oid("PRIVATE KEY", &pkcs8(0, EC), "1.2.840.10045.2.1").unwrap_err();
    assert!(err.contains("1.2.840.10045.2.1"), "{err}");
}

#[test]
fn an_unreadable_key_that_is_encrypted_or_has_another_label_still_fails() {
    // contract: OPS-008
    let ca = "1.2.840.10045.2.1";
    // An encrypted PKCS#8 key: its first element is the cipher's SEQUENCE, not a version.
    let pbes2 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
    let encrypted = tlv(
        0x30,
        &[tlv(0x30, &tlv(0x06, &pbes2)), tlv(0x04, &[0; 8])].concat(),
    );
    assert!(unreadable_key_oid("PRIVATE KEY", &encrypted, ca).is_err());
    // A good key under another label (an encrypted copy of the CA's key is labelled this way).
    for label in ["ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        let err = unreadable_key_oid(label, &pkcs8(0, ED25519), ca).unwrap_err();
        assert!(err.contains(label), "{err}");
    }
}

#[test]
fn an_unreadable_key_that_is_not_a_complete_known_pkcs8_key_still_fails() {
    // contract: OPS-008
    let ca = "1.2.840.10045.2.1";
    let good = pkcs8(1, ED25519);
    assert!(unreadable_key_oid("PRIVATE KEY", &good, ca).is_ok());
    // Version 2, an unknown algorithm OID, trailing bytes, truncation, and not DER at all.
    assert!(unreadable_key_oid("PRIVATE KEY", &pkcs8(2, ED25519), ca).is_err());
    let unknown = pkcs8(0, &[0x2b, 0x65, 0x7f]);
    let err = unreadable_key_oid("PRIVATE KEY", &unknown, ca).unwrap_err();
    assert!(err.contains("not a known key type"), "{err}");
    assert!(unreadable_key_oid("PRIVATE KEY", &[good.clone(), vec![0]].concat(), ca).is_err());
    assert!(unreadable_key_oid("PRIVATE KEY", &good[..good.len() - 1], ca).is_err());
    assert!(unreadable_key_oid("PRIVATE KEY", &[], ca).is_err());
    assert!(unreadable_key_oid("PRIVATE KEY", b"raw 32 byte seed ......", ca).is_err());
}

#[test]
fn gateway_toml_is_out_of_fortds_reach_when_root_owned_and_in_none_of_forts_groups() {
    // contract: OPS-007
    // What `fort up` renders: root:openshell 0640, with fort's groups elsewhere (`id -G fort`:
    // its own, and the unit's supplementary `docker` and `fort-icp`).
    assert!(unreadable_by_fortd(0, 990, 0o100_640, "991 988 989"));
    assert!(unreadable_by_fortd(0, 0, 0o100_600, "991 988"));
    // fortd's primary or a supplementary group can read it, anyone can, or it is not root's.
    assert!(!unreadable_by_fortd(0, 991, 0o100_640, "991 988"));
    assert!(!unreadable_by_fortd(0, 988, 0o100_640, "991 988"));
    assert!(!unreadable_by_fortd(0, 990, 0o100_644, "991"));
    assert!(!unreadable_by_fortd(1000, 990, 0o100_640, "991"));
    // A list that is empty or not numbers proves nothing.
    assert!(!unreadable_by_fortd(0, 990, 0o100_640, ""));
    assert!(!unreadable_by_fortd(0, 990, 0o100_640, "991 none"));
}

#[test]
fn the_operator_key_is_the_one_fortd_toml_names_beside_its_certificate() {
    // contract: OPS-008
    let rendered = "[daemon]\nkeys_dir = \"/srv/keys\"\n[openshell]\nclient_cert = \"${keys_dir}/op.pem\"\nclient_key = \"${keys_dir}/op.key\"\n";
    assert_eq!(operator_key(rendered), "/srv/keys/op.key");
    assert_eq!(operator_cert(rendered), "/srv/keys/op.pem");
    // Left out: fort-config's defaults.
    assert_eq!(
        operator_key(""),
        "/var/lib/fort/keys/openshell-operator.key"
    );
}
