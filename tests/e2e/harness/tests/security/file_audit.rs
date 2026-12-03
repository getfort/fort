//! Keys and secrets on the installed machine (design/12 §6): owners and modes (SEC-001,
//! SEC-005), one purpose per key file (SEC-010), and the gateway's client CA key that must
//! never be on disk (OPS-008, threat 38).

use std::collections::BTreeMap;

use fort_e2e::cli::host_stdout;

use fort_config::keys as k;

use crate::steplog::step;
use crate::world::{owner_mode, sha256, world};

const KEYS: &str = k::KEYS_DIR;

/// (path, owner, mode) of design/12 §6 and design/11 §3.3, paths from `fort_config::keys`.
/// Material that is only created when its feature is configured (Slack, the step-up client
/// secret) is checked when present, and the post-v0 A2A key must be absent.
const FILES: &[(&str, &str, &str)] = &[
    (k::ATTEST_KEY, "fort", "600"),
    (k::LEDGER_KEY, "fort", "600"),
    (k::CA_KEY, "fort", "600"),
    (k::OPERATOR_KEY, "fort", "600"),
    (k::OTLP_TOKEN, "fort", "600"),
    ("/etc/fort/openshell-gateway.env", "root", "600"),
    (k::TOKEN_PEPPER, "fort", "600"),
    (k::LOCAL_PASSWORD_PEPPER, "fort", "600"),
    (k::TOOLSECRETS_KEK, "fort", "600"),
    (k::API_TLS_KEY, "fort", "600"),
    (k::GATE_TLS_KEY, "fort", "600"),
    (k::OPENSHELL_SERVER_KEY, "openshell", "600"),
    (k::GATEWAY_JWT_SIGNING, "openshell", "600"),
    (k::CA_CERT, "root", "644"),
    (k::API_TLS_CERT, "fort", "644"),
    (k::GATE_TLS_CERT, "fort", "644"),
    (k::OPERATOR_CERT, "fort", "644"),
    (k::LEDGER_PUB, "fort", "644"),
    (k::OPENSHELL_CA_CERT, "root", "644"),
    (k::OPENSHELL_SERVER_CERT, "root", "644"),
    (k::GATEWAY_JWT_PUBLIC, "root", "644"),
    (k::GATEWAY_JWT_KID, "root", "644"),
];
const OPTIONAL: &[(&str, &str, &str)] = &[
    (k::SLACK_ACTION_KEY, "fort", "600"),
    (k::SLACK_APP_TOKEN, "fort", "600"),
    (k::SLACK_BOT_TOKEN, "fort", "600"),
    ("/etc/fort/secrets/step_up.client_secret", "fort", "600"),
];
/// The directories holding Fort's own keys, private to `fort` (SEC-001's key directories).
const PRIVATE_DIRS: &[&str] = &[k::KEYS_DIR, k::TLS_DIR];
/// The OpenShell credential KEK: owner `openshell`, mode upstream's (design/12 §6), so SEC-001's
/// rule is what is checked: no group or other access. It protects the provider keys this suite
/// adds, so it must exist.
const KEK: &str = "/var/lib/openshell/gateway/credentials/key-encryption-key.bin";
/// The secrets directory, 0700 when it exists (SEC-001's key directories).
const SECRETS: &str = "/etc/fort/secrets";

// contract: SEC-001
// contract: SEC-005
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_005_file_audit() {
    let _step = step("sec_005_file_audit");
    let _w = world();
    for (path, owner, mode) in FILES.iter().chain(OPTIONAL) {
        match owner_mode(path) {
            Some((o, m)) => assert_eq!(
                (o.as_str(), m.as_str()),
                (*owner, *mode),
                "{path}: owner and mode"
            ),
            None => assert!(
                OPTIONAL.iter().any(|(p, _, _)| p == path),
                "{path} is missing"
            ),
        }
    }
    let (owner, mode) = owner_mode(KEK).unwrap_or_else(|| panic!("{KEK} is missing"));
    assert!(
        owner == "openshell" && mode.ends_with("00"),
        "{KEK}: {owner} {mode}, readable beyond its owner"
    );
    if let Some((_, mode)) = owner_mode(SECRETS) {
        assert_eq!(mode, "700", "{SECRETS} is not private");
    }
    for dir in PRIVATE_DIRS {
        assert_eq!(
            owner_mode(dir),
            Some(("fort".to_owned(), "700".to_owned())),
            "{dir} is private to fort"
        );
    }
    assert!(
        owner_mode(k::A2A_KEY).is_none(),
        "the A2A key is reserved and not created in v0"
    );
}

// contract: SEC-010
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_010_no_key_file_shared() {
    let _step = step("sec_010_no_key_file_shared");
    let _w = world();
    // Distinct files with distinct bytes: one purpose per key.
    let mut by_hash: BTreeMap<String, &str> = BTreeMap::new();
    // Every secret Fort holds in its own key directories, the TLS keys included.
    let secrets = FILES
        .iter()
        .filter(|(p, _, m)| *m == "600" && PRIVATE_DIRS.iter().any(|d| p.starts_with(d)));
    let mut compared = 0;
    for (path, _, _) in secrets {
        compared += 1;
        let digest = sha256(path);
        if let Some(other) = by_hash.insert(digest, path) {
            panic!("{path} and {other} hold the same bytes");
        }
    }
    assert!(compared >= 10, "only {compared} key files compared");
    // Fort's own configuration points each key setting at its own file. The positive control:
    // the settings that must exist are found (fortd.toml names them through `${keys_dir}`).
    let config = std::fs::read_to_string("/etc/fort/fortd.toml").expect("fortd.toml");
    let settings = key_settings(&config);
    let names: Vec<&str> = settings.iter().map(|s| s.0.as_str()).collect();
    for want in EXPECTED_KEY_SETTINGS {
        assert!(names.contains(want), "fortd.toml has no {want}: {names:?}");
    }
    assert_eq!(
        shared_key_files(&settings),
        Vec::<String>::new(),
        "key files shared"
    );
}

/// The key settings `fort up` always renders (design/12 §6), as `section.key`.
const EXPECTED_KEY_SETTINGS: &[&str] = &[
    "attest.key_path",
    "ledger.key_path",
    "ledger.otlp.token_path",
    "secrets.kek_path",
    "openshell.client_key",
];

/// Every setting of `toml` whose value is a file under the key directory, as (`section.key`,
/// resolved path): `${keys_dir}/x` (how `fort up` renders them) and literal `/var/lib/fort/keys/x`.
fn key_settings(toml: &str) -> Vec<(String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            line.trim_matches(['[', ']']).clone_into(&mut section);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        let file = value
            .strip_prefix("${keys_dir}/")
            .or_else(|| value.strip_prefix(KEYS).and_then(|v| v.strip_prefix('/')));
        if let Some(file) = file {
            out.push((
                format!("{section}.{}", key.trim()),
                format!("{KEYS}/{file}"),
            ));
        }
    }
    out
}

/// The key files more than one setting points at.
fn shared_key_files(settings: &[(String, String)]) -> Vec<String> {
    let mut by_file: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, file) in settings {
        *by_file.entry(file.as_str()).or_default() += 1;
    }
    by_file
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(f, _)| f.to_owned())
        .collect()
}

#[test]
fn the_rendered_fortd_toml_names_each_key_setting_once() {
    let snap = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../crates/fort-cli/src/ops/snapshots/fort_cli__ops__render_files__tests__fortd_toml.snap");
    let settings = key_settings(&std::fs::read_to_string(snap).expect("the fortd.toml snapshot"));
    let names: Vec<&str> = settings.iter().map(|s| s.0.as_str()).collect();
    for want in EXPECTED_KEY_SETTINGS {
        assert!(names.contains(want), "{want}: {names:?}");
    }
    assert!(shared_key_files(&settings).is_empty(), "{settings:?}");
    // Two purposes pointed at one file are caught, a literal path and `${keys_dir}` alike.
    let shared = "[attest]\nkey_path = \"${keys_dir}/attest.key\"\n[ledger]\nkey_path = \"/var/lib/fort/keys/attest.key\"\n";
    assert_eq!(
        shared_key_files(&key_settings(shared)),
        ["/var/lib/fort/keys/attest.key"]
    );
}

/// The audit covers every file `fort up` registers (`fort_config::keys::REGISTRY`), with the
/// same owner and mode: a key the product adds cannot be left out of the audit.
#[test]
fn the_audit_covers_every_registered_key_file() {
    let owner = |o: k::Owner| match o {
        k::Owner::Fort => "fort",
        k::Owner::Openshell => "openshell",
        k::Owner::Root => "root",
    };
    for f in k::REGISTRY.iter().filter(|f| f.created) {
        let row = FILES.iter().chain(OPTIONAL).find(|(p, _, _)| *p == f.path);
        let want = (f.path, owner(f.owner), format!("{:o}", f.mode));
        let got = row.map(|(p, o, m)| (*p, *o, (*m).to_owned()));
        assert_eq!(got, Some(want), "{} in the audit", f.path);
    }
}

fn public_key_hash(pem_path: &str, cert: bool) -> Option<String> {
    let args: Vec<&str> = if cert {
        vec!["x509", "-in", pem_path, "-noout", "-pubkey"]
    } else {
        vec!["pkey", "-in", pem_path, "-pubout"]
    };
    let key = host_stdout("openssl", &args).ok()?;
    let digest = host_stdout("sh", &["-c", &format!("printf '%s' '{key}' | sha256sum")]).ok()?;
    digest.split_whitespace().next().map(str::to_owned)
}

/// Every regular file under `dir` small enough to be a key or a certificate (under 1 MiB), whatever
/// its name: a CA key written as `.crt`, `.der` or with no extension is read too. `openssl`
/// answers nothing for the rest.
fn key_candidates_under(dir: &str) -> Vec<String> {
    host_stdout("find", &[dir, "-type", "f", "-size", "-1024k"])
        .unwrap_or_else(|e| panic!("find {dir}: {e}"))
        .lines()
        .map(str::to_owned)
        .collect()
}

// contract: OPS-008
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_38_one_operator_certificate() {
    let _step = step("threat_38_one_operator_certificate");
    let _w = world();
    // The gateway's client CA is named in gateway.toml ([live]: the key holding its path).
    let toml = std::fs::read_to_string("/etc/openshell/gateway.toml").expect("gateway.toml");
    let ca_path = toml
        .lines()
        .find(|l| l.contains("client_ca"))
        .and_then(|l| l.split('"').nth(1))
        .expect("gateway.toml names the client CA ([live]: confirm the key at gate 3)");
    let ca_public = public_key_hash(ca_path, true).expect("the client CA's public key");
    // Positive control: the key scan recognises a key by its public half (fortd's operator key
    // matches its certificate).
    let (cert, key) = (k::OPERATOR_CERT, k::OPERATOR_KEY);
    assert_eq!(
        public_key_hash(key, false),
        public_key_hash(cert, true),
        "the key scan"
    );
    // Exactly one certificate with OU=operator chains to it.
    let mut operators = 0;
    for dir in [
        "/etc/openshell",
        "/etc/fort",
        "/var/lib/fort",
        "/var/lib/openshell",
    ] {
        for path in key_candidates_under(dir) {
            let Ok(subject) = host_stdout("openssl", &["x509", "-in", &path, "-noout", "-subject"])
            else {
                continue;
            };
            let chains = host_stdout("openssl", &["verify", "-CAfile", ca_path, &path]).is_ok();
            if chains && (subject.contains("OU=operator") || subject.contains("OU = operator")) {
                operators += 1;
            }
        }
    }
    assert_eq!(
        operators, 1,
        "certificates with OU=operator chaining to the client CA"
    );
    // The CA's private key is on no disk the product writes. The control: the scan reached and
    // parsed the operator key, which the check above shows openssl reads (a count of keys was a
    // guess, VM run 21).
    let mut parsed: Vec<String> = Vec::new();
    for dir in [
        "/etc/openshell",
        "/etc/fort",
        "/var/lib/fort",
        "/var/lib/openshell",
    ] {
        for path in key_candidates_under(dir) {
            let public = public_key_hash(&path, false);
            if public.is_some() {
                parsed.push(path.clone());
            }
            assert!(
                public.is_none_or(|h| h != ca_public),
                "{path} holds the client CA's private key"
            );
        }
    }
    assert!(
        parsed.iter().any(|p| p == k::OPERATOR_KEY),
        "the key scan did not parse {}: {parsed:?}",
        k::OPERATOR_KEY
    );
}
