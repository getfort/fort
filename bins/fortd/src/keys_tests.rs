#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt as _;

use fort_testkit::supervisor::{TempDir, TestPki};

use super::*;

fn euid() -> u32 {
    crate::wiring::toolhost::effective_uid().unwrap()
}

fn write(dir: &TempDir, name: &str, body: &[u8], mode: u32) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

const KEY: Option<Rule> = Some(Rule {
    owner: Owner::Fort,
    mode: 0o600,
});
const ANCHOR: Option<Rule> = Some(Rule {
    owner: Owner::Root,
    mode: 0o644,
});

// contract: SEC-005
#[test]
fn keys_owner_rules() {
    let dir = TempDir::new().unwrap();
    let me = euid();
    let key = write(&dir, "attest.key", &[7; 32], 0o600);
    let mine = Owners { root: me, fort: me };
    assert_eq!(check_file(&key, KEY, mine), Ok(()));
    let other = Owners {
        root: me,
        fort: me.wrapping_add(1),
    };
    assert_eq!(
        check_file(&key, KEY, other),
        Err(KeyFault::Owner {
            want: me.wrapping_add(1),
            got: me
        })
    );
    // The binary's rule: a trust anchor owned by a normal user is refused.
    let anchor = write(&dir, "ca.pem", b"pem", 0o644);
    if me != 0 {
        let production = Owners { root: 0, fort: me };
        assert_eq!(
            check_file(&anchor, ANCHOR, production),
            Err(KeyFault::Owner { want: 0, got: me })
        );
    }
    assert_eq!(check_file(&anchor, ANCHOR, mine), Ok(()));
}

// contract: SEC-005
#[test]
fn keys_refuse_mode_symlink_and_non_files() {
    let dir = TempDir::new().unwrap();
    let me = euid();
    let owners = Owners { root: me, fort: me };
    let open = write(&dir, "open.key", &[1; 32], 0o640);
    assert_eq!(
        check_file(&open, KEY, owners),
        Err(KeyFault::Mode {
            want: 0o600,
            got: 0o640
        })
    );
    let writable = write(&dir, "writable.pem", b"pem", 0o664);
    assert!(matches!(
        check_file(&writable, ANCHOR, owners),
        Err(KeyFault::Mode { .. })
    ));
    let target = write(&dir, "real.pem", b"pem", 0o644);
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(check_file(&link, ANCHOR, owners), Err(KeyFault::Symlink));
    assert_eq!(
        check_file(dir.path(), ANCHOR, owners),
        Err(KeyFault::NotAFile)
    );
    let absent = dir.path().join("absent");
    assert_eq!(check_file(&absent, KEY, owners), Err(KeyFault::Missing));
    assert_eq!(check_file(&target, None, owners), Err(KeyFault::NoRule));
}

#[test]
fn keys_rules_follow_registry() {
    let mut cfg = DaemonConfig::default();
    cfg.slack.enabled = true;
    cfg.console.enabled = true;
    cfg.console.tls_cert = Some("/etc/fort/console.pem".into());
    cfg.console.tls_key = Some("/etc/fort/console.key".into());
    let checked = files(&cfg);
    for c in &checked {
        let rule = c.rule.unwrap_or_else(|| panic!("{} has no rule", c.key));
        if let Some(row) = REGISTRY.iter().find(|f| Path::new(f.path) == c.path) {
            assert_eq!((rule.owner, rule.mode), (row.owner, row.mode), "{}", c.key);
        }
    }
    let keys: Vec<&str> = checked.iter().map(|c| c.key).collect();
    for key in [
        "api.ca_cert",
        "gate.jwt.public_key_path",
        "interceptor.gateway_jwt_public_key",
        "console.tls_key",
        "slack.bot_token_path",
    ] {
        assert!(keys.contains(&key), "{key} is checked");
    }
    assert!(
        !keys.iter().any(|k| k.starts_with("secrets.")),
        "the KEK is toolhost's"
    );
    // A configured path keeps its purpose's rule: the gate's JWT key moved elsewhere is still
    // a root-owned 0644 trust anchor.
    cfg.gate.jwt.public_key_path = "/srv/elsewhere/public.pem".into();
    let moved = files(&cfg)
        .into_iter()
        .find(|c| c.key == "gate.jwt.public_key_path")
        .unwrap();
    assert_eq!(moved.rule, ANCHOR);
    let default = DaemonConfig::default();
    assert!(files(&default).iter().all(|c| !c.key.starts_with("slack.")));
    assert!(
        files(&default)
            .iter()
            .all(|c| !c.key.starts_with("console."))
    );
}

#[test]
fn operator_fingerprint_matches_cli() {
    let dir = TempDir::new().unwrap();
    let pki = TestPki::new(dir.path()).unwrap();
    let got = operator_fingerprint(&pki.cert_path).unwrap();
    assert_eq!(got.len(), 64);
    assert!(
        got.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    // `fort` prints `Fingerprint::of_der` of the PEM's DER; the gateway's
    // `certificate_sha256` is the same digest.
    let pem = fs::read(&pki.cert_path).unwrap();
    let (_, block) = parse_x509_pem(&pem).unwrap();
    assert_eq!(got, Fingerprint::of_der(&block.contents).to_string());
    let other = TempDir::new().unwrap();
    let second = TestPki::new(other.path()).unwrap();
    assert_ne!(operator_fingerprint(&second.cert_path).unwrap(), got);
    assert!(matches!(
        operator_fingerprint(&pki.key_path),
        Err(KeyFault::Malformed(_))
    ));
}

// contract: OPS-018
#[test]
fn attest_key_must_be_32_bytes() {
    let dir = TempDir::new().unwrap();
    let short = write(&dir, "short.key", &[1; 31], 0o600);
    let long = write(&dir, "long.key", &[1; 33], 0o600);
    let good = write(&dir, "good.key", &[1; 32], 0o600);
    assert!(matches!(read_secret32(&short), Err(KeyFault::Malformed(_))));
    assert!(matches!(read_secret32(&long), Err(KeyFault::Malformed(_))));
    assert_eq!(*read_secret32(&good).unwrap(), [1; 32]);
}
