use serde_json::Value as Json;

use super::*;

/// The base without a console choice, for tests of the actual new default.
pub(crate) const MINIMAL_WITHOUT_CONSOLE: &str = "[openshell]\ndocker0_ip = \"172.17.0.1\"\n";
/// A valid no-OIDC fixture deliberately opts out of the default-enabled console.
pub(crate) const MINIMAL: &str =
    "[openshell]\ndocker0_ip = \"172.17.0.1\"\n[console]\nenabled = false\n";

pub(crate) fn env(pairs: &[(&str, &str)]) -> Env {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

pub(crate) fn load_ok(text: &str) -> DaemonConfig {
    match load_str(text, "test.toml", &Env::new()) {
        Ok(c) => c,
        Err(e) => panic!("expected a valid config, got {e}"),
    }
}

pub(crate) fn invalid_keys(text: &str, e: &Env) -> Vec<String> {
    match load_str(text, "test.toml", e) {
        Err(ConfigError::Invalid(v)) => v.into_iter().map(|x| x.key).collect(),
        other => panic!("expected ConfigError::Invalid, got {other:?}"),
    }
}

/// Every property name and description in the schema, with its dotted path.
fn schema_entries(root: &Json, s: &Json, path: &str, out: &mut Vec<(String, String)>) {
    let s = match s.get("$ref").and_then(Json::as_str) {
        Some(r) => r
            .strip_prefix("#/$defs/")
            .and_then(|n| root.get("$defs")?.get(n))
            .unwrap_or(s),
        None => s,
    };
    let desc = s.get("description").and_then(Json::as_str).unwrap_or("");
    out.push((path.to_owned(), desc.to_owned()));
    if let Some(props) = s.get("properties").and_then(Json::as_object) {
        for (k, sub) in props {
            schema_entries(root, sub, &format!("{path}.{k}"), out);
        }
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        for b in s.get(key).and_then(Json::as_array).into_iter().flatten() {
            schema_entries(root, b, path, out);
        }
    }
    for key in ["items", "additionalProperties"] {
        if let Some(sub) = s.get(key).filter(|v| v.is_object()) {
            schema_entries(root, sub, &format!("{path}[]"), out);
        }
    }
}

#[test]
fn sec_008_config_schema_has_no_fail_open_key() {
    // contract: SEC-008
    let schema = schemars::schema_for!(DaemonConfig);
    let root = schema.as_value();
    let mut entries = Vec::new();
    schema_entries(root, root, "", &mut entries);
    assert!(
        entries.len() > 300,
        "schema walk found only {}",
        entries.len()
    );
    let names = [
        "fail_open",
        "failopen",
        "allow_on_error",
        "on_error",
        "failure_policy",
        "failure_mode",
        "fail_mode",
        "error_policy",
        "bypass",
        "skip_verif",
        "skip_enforce",
        "enforcement",
    ];
    let prose = [
        "fail open",
        "fail-open",
        "allow on error",
        "allow-on-error",
        "allow on failure",
    ];
    for (path, desc) in &entries {
        let p = path.to_ascii_lowercase();
        let d = desc.to_ascii_lowercase();
        for n in names {
            assert!(!p.contains(n), "key {path} looks like a fail-open switch");
        }
        for w in prose {
            assert!(!d.contains(w), "key {path} is documented as {w}: {desc}");
        }
    }
}

#[test]
fn sec_008_jwt_relaxations_need_fort_dev() {
    // contract: SEC-008
    // contract: ENF-002
    for (text, key) in [
        ("[gate.jwt]\nrequired = false\n", "gate.jwt.required"),
        (
            "[interceptor]\nrequire_jwt = false\n",
            "interceptor.require_jwt",
        ),
    ] {
        let file = format!("{MINIMAL}{text}");
        assert_eq!(invalid_keys(&file, &Env::new()), vec![key.to_owned()]);
        assert_eq!(
            invalid_keys(&file, &env(&[("FORT_DEV", "true")])),
            vec![key.to_owned()],
            "only FORT_DEV=1 enables development mode"
        );
        let dev = load_str(&file, "t", &env(&[("FORT_DEV", "1")]));
        assert!(dev.is_ok(), "{key} = false with FORT_DEV=1: {dev:?}");
    }
    let e = env(&[("FORT_GATE_JWT_REQUIRED", "false")]);
    assert_eq!(
        invalid_keys(MINIMAL, &e),
        vec!["gate.jwt.required".to_owned()]
    );
}

#[test]
fn config_invalid_is_typed_error() {
    // contract: OPS-018
    let cases = [
        format!("{MINIMAL}[gate]\ndeadline = \"2s\"\n"),
        format!("{MINIMAL}[gate]\ndeadline = \"soon\"\n"),
        format!("{MINIMAL}[nope]\nx = 1\n"),
        "[openshell\n".to_owned(),
        String::new(),
    ];
    for text in &cases {
        let e = load_str(text, "fortd.toml", &Env::new());
        let Err(e) = e else {
            panic!("{text:?} must be rejected");
        };
        assert_eq!(e.exit_code(), 78, "{e}");
        assert_eq!(EXIT_CONFIG, 78);
    }
    let missing = load(std::path::Path::new("/nonexistent/fortd.toml"));
    assert!(matches!(missing, Err(ConfigError::Read { .. })));
    let e = load_str(
        &format!("{MINIMAL}[gate]\ndeadline = \"2s\"\n"),
        "t",
        &Env::new(),
    );
    let Err(e) = e else { panic!("invalid") };
    assert_eq!(e.violations().len(), 1);
    assert!(
        e.to_string()
            .contains("gate.deadline: 2s is outside 50ms..=450ms"),
        "{e}"
    );
}

/// `api.ca_cert` (M08i2): the Fort CA the API serves after its leaf, defaulting to the
/// installer's `/etc/fort/ca.pem`, and like every path an absolute one.
#[test]
fn api_ca_cert_default_and_absolute() {
    let c = load_str(MINIMAL, "t", &Env::new()).unwrap();
    assert_eq!(c.api.ca_cert, std::path::Path::new(crate::keys::CA_CERT));
    let e = load_str(
        &format!("{MINIMAL}[api]\nca_cert = \"ca.pem\"\n"),
        "t",
        &Env::new(),
    );
    let Err(e) = e else {
        panic!("a relative api.ca_cert must be rejected")
    };
    assert!(e.to_string().contains("api.ca_cert"), "{e}");
}

#[test]
fn defaults_snapshot_matches_design_docs() {
    let cfg = load_ok(MINIMAL);
    let text = toml::to_string(&cfg).unwrap_or_default();
    insta::assert_snapshot!("defaults", text);
}

/// design/11 §3.8.3, as `fort up` renders it (placeholders filled).
const RENDERED: &str = r#"
[daemon]
data_dir = "/var/lib/fort"
run_dir  = "/run/fort"
[log]
format = "json"
level  = "info"
[store]
state_db     = "/var/lib/fort/state.db"
ledger_db    = "/var/lib/fort/ledger.db"
backups_dir  = "/var/lib/fort/backups"
backups_keep = 5
[api]
listen       = "10.0.0.5:7443"
tls_cert     = "/var/lib/fort/tls/api.pem"
tls_key      = "/var/lib/fort/tls/api.key"
admin_socket = "/run/fort/admin.sock"
[metrics]
listen = "127.0.0.1:7449"
[gate]
listen               = "127.0.0.1:7444"
tls_cert_path        = "/var/lib/fort/tls/mcp-gate.pem"
tls_key_path         = "/var/lib/fort/tls/mcp-gate.key"
jwt.public_key_path  = "/etc/openshell/jwt/public.pem"
jwt.kid_path         = "/etc/openshell/jwt/kid"
jwt.issuer           = "openshell-gateway:fort"
[attest]
key_path = "/var/lib/fort/keys/attest.key"
[interceptor]
socket                 = "/run/fort/icp/validate.sock"
audit_socket           = "/run/fort/icp/audit.sock"
socket_group           = "fort-icp"
gateway_jwt_public_key = "/etc/openshell/jwt/public.pem"
gateway_id             = "fort"
[ledger]
key_path = "/var/lib/fort/keys/ledger.ed25519"
[ledger.otlp]
listen     = "127.0.0.1:7417"
token_path = "/var/lib/fort/keys/otlp.token"
[openshell]
endpoint        = "https://127.0.0.1:17670"
tls_server_name = "localhost"
ca_cert         = "/etc/openshell/tls/ca.pem"
client_cert     = "/var/lib/fort/keys/openshell-operator.pem"
client_key      = "/var/lib/fort/keys/openshell-operator.key"
docker0_ip      = "172.17.0.1"
[toolhost]
subnet = "172.30.0.0/24"
[relay]
[secrets]
kek_path = "/var/lib/fort/keys/toolsecrets.kek"
[auth]
[[auth.oidc.issuers]]
name      = "default"
issuer    = "https://login.example.com/realms/acme"
client_id = "fort"
audience  = "fort"
groups_claim = "groups"
default   = true

[slack]
enabled         = false
app_token_path  = "/etc/fort/secrets/slack.app_token"
bot_token_path  = "/etc/fort/secrets/slack.bot_token"
action_key_path = "/var/lib/fort/keys/slack-action.key"

[disk]
warn_free_bytes     = 5368709120
check_interval_secs = 10
"#;
#[test]
fn rendered_install_file_loads() {
    let rendered = RENDERED;
    let cfg = load_ok(rendered);
    assert_eq!(cfg.api.listen.port(), 7443);
    assert_eq!(cfg.auth.oidc.issuers.len(), 1);
    let mut defaults = load_ok(MINIMAL);
    defaults.console.enabled = true; // This rendered fixture supplies OIDC and omits opt-out.
    defaults.api.listen = cfg.api.listen;
    defaults
        .auth
        .oidc
        .issuers
        .clone_from(&cfg.auth.oidc.issuers);
    assert_eq!(cfg, defaults, "every other rendered value is the default");
}

#[test]
fn unknown_keys_are_rejected() {
    for extra in [
        "[gate]\nfail_open = true\n",
        "[gate.jwt]\nrequird = false\n",
        "[unknown]\n",
        "[[auth.oidc.issuers]]\nname=\"a\"\nissuer=\"https://a\"\nclient_id=\"c\"\nextra=1\n",
        "[ledger.retention]\nkeep = 1\n",
    ] {
        let e = load_str(&format!("{MINIMAL}{extra}"), "t", &Env::new());
        assert!(
            matches!(e, Err(ConfigError::Parse { .. })),
            "{extra}: {e:?}"
        );
    }
}

#[test]
fn env_overrides_beat_the_file_and_the_file_beats_defaults() {
    let file = format!("{MINIMAL}[reconciler]\nworkers = 8\n");
    assert_eq!(load_ok(MINIMAL).reconciler.workers, 4);
    assert_eq!(load_ok(&file).reconciler.workers, 8);
    let e = env(&[
        ("FORT_RECONCILER_WORKERS", "16"),
        ("FORT_LOG_LEVEL", "debug"),
        ("FORT_STEP_UP_OIDC_SEND_NONCE", "false"),
        ("FORT_OPENSHELL_REQUIRE_EXTENSIONS", "[\"fort\"]"),
        ("FORT_STORE_MAINTENANCE_VACUUM_FREELIST_RATIO", "0.5"),
        ("FORT_DAEMON_DATA_DIR", "/srv/fort"),
        ("FORT_TOKEN", "not-config"),
    ]);
    let cfg = match load_str(&file, "t", &e) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(cfg.reconciler.workers, 16);
    assert_eq!(cfg.log.level, daemon::LogLevel::Debug);
    assert!(!cfg.step_up.oidc.send_nonce);
    assert_eq!(cfg.openshell.require_extensions, vec!["fort".to_owned()]);
    assert!((cfg.store.maintenance.vacuum_freelist_ratio - 0.5).abs() < f64::EPSILON);
    assert_eq!(
        cfg.store.state_db,
        std::path::Path::new("/srv/fort/state.db")
    );
    assert_eq!(cfg.ledger.path, std::path::Path::new("/srv/fort/ledger.db"));
}

#[test]
fn env_typos_and_bad_values_are_errors() {
    for (k, v) in [
        ("FORT_GATE_JWT_REQUIRD", "true"),
        ("FORT_RECONCILER_WORKERS", "many"),
        ("FORT_GATE_JWT_REQUIRED", "yes"),
        ("FORT_STORE_MAINTENANCE_VACUUM_FREELIST_RATIO", "half"),
        ("FORT_OPENSHELL_REQUIRE_EXTENSIONS", "fort"),
    ] {
        let e = load_str(MINIMAL, "t", &env(&[(k, v)]));
        match e {
            Err(ConfigError::Env { var, .. }) => assert_eq!(var, k),
            other => panic!("{k}={v}: {other:?}"),
        }
    }
}

// SPA-620 (coordinator decision on #412): the uncertain settle window is internal. fortd.toml
// cannot set it (the key is refused like any unknown key), and the loaded config always has 60 s.
#[test]
fn uncertain_settle_window_is_not_user_config() {
    assert_eq!(
        load_ok(MINIMAL).reconciler.uncertain_settle_window,
        ConfigDuration::from_mins(1)
    );
    let text = format!("{MINIMAL}\n[reconciler]\nuncertain_settle_window = \"2s\"\n");
    match load_str(&text, "test.toml", &Env::new()) {
        Err(ConfigError::Parse { message, .. }) => {
            assert!(message.contains("uncertain_settle_window"), "{message}");
        }
        other => panic!("expected the key refused, got {other:?}"),
    }
}
