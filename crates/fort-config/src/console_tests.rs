use super::*;
use crate::error::{ConfigError, Violation};
use crate::load::{Env, load_str};
use crate::tests::{MINIMAL_WITHOUT_CONSOLE as MINIMAL, load_ok};

const ISSUER: &str = "[[auth.oidc.issuers]]\nname = \"corp\"\nissuer = \"https://idp.example\"\n\
                      client_id = \"fort\"\ndefault = true\n";

/// The `console.*` violations of `MINIMAL` + an issuer + `[console] enabled = true` + `extra`
/// (more `[console]` keys, then any other tables).
fn console_violations(console: &str, rest: &str) -> Vec<Violation> {
    let text = format!("{MINIMAL}{ISSUER}[console]\nenabled = true\n{console}{rest}");
    match load_str(&text, "t.toml", &Env::new()) {
        Ok(_) => Vec::new(),
        Err(ConfigError::Invalid(v)) => v
            .into_iter()
            .filter(|x| x.key.starts_with("console."))
            .collect(),
        Err(e) => panic!("{text}: {e}"),
    }
}

fn keys(console: &str) -> Vec<String> {
    console_violations(console, "")
        .into_iter()
        .map(|v| v.key)
        .collect()
}

fn has(console: &str, key: &str) -> bool {
    keys(console).iter().any(|k| k == key)
}

#[test]
fn explicitly_disabled_defaults_are_valid() {
    let cfg = load_ok(&format!("{MINIMAL}[console]\nenabled = false\n"));
    assert!(!cfg.console.enabled);
    assert_eq!(cfg.console.listen.to_string(), "127.0.0.1:7451");
    assert!(cfg.console.plain_http());
    assert!(!cfg.console.tls());
    assert!(keys("").is_empty(), "enabled defaults: {:?}", keys(""));
}

#[test]
fn spa_515_omitted_console_is_enabled_and_loopback_with_oidc() {
    // contract: CON-006
    // contract: API-001
    let cfg = load_ok(&format!("{MINIMAL}{ISSUER}"));
    assert!(ConsoleConfig::default().enabled);
    assert!(cfg.console.enabled);
    assert!(cfg.console.listen.ip().is_loopback());
    assert_eq!(cfg.console.listen.port(), 7451);
    assert_eq!(cfg.console.public_url, "http://127.0.0.1:7451");
    assert!(cfg.console.plain_http());
    assert!(!cfg.console.tls());
}

#[test]
fn spa_515_explicit_disabled_needs_no_issuer_and_env_override_stays_off() {
    let cfg = load_ok(&format!("{MINIMAL}[console]\nenabled = false\n"));
    assert!(!cfg.console.enabled);
    let mut env = Env::new();
    env.insert("FORT_CONSOLE_ENABLED".into(), "false".into());
    let cfg = load_str(MINIMAL, "t.toml", &env).unwrap();
    assert!(!cfg.console.enabled);
}

#[test]
fn spa_515_default_enabled_rejects_missing_oidc() {
    let err = load_str(MINIMAL, "t.toml", &Env::new()).unwrap_err();
    assert!(
        matches!(err, ConfigError::Invalid(ref v) if v.iter().any(|x| x.key == "console.oidc.issuer")),
        "{err}"
    );
}

#[test]
fn con_006_plain_not_loopback() {
    // contract: CON-006
    for listen in ["10.0.0.5:7451", "0.0.0.0:7451"] {
        let v = console_violations(
            &format!("listen = \"{listen}\"\npublic_url = \"https://fort.example\"\n"),
            "",
        );
        assert!(
            v.iter()
                .any(|x| x.key == "console.listen" && x.reason.contains("CON-006")),
            "{listen}: {v:?}"
        );
    }
    let tls = "listen = \"10.0.0.5:7451\"\npublic_url = \"https://fort.example\"\n\
               tls_cert = \"/etc/fort/console.pem\"\ntls_key = \"/etc/fort/console.key\"\n";
    assert!(keys(tls).is_empty(), "{:?}", keys(tls));
    // One TLS file is not TLS.
    let half = "listen = \"10.0.0.5:7451\"\npublic_url = \"https://fort.example\"\n\
                tls_cert = \"/etc/fort/console.pem\"\n";
    assert!(has(half, "console.listen") && has(half, "console.tls_cert"));
}

#[test]
fn console_is_checked_only_when_enabled() {
    let text = format!(
        "{MINIMAL}[console]\nenabled = false\nlisten = \"10.0.0.5:7443\"\npublic_url = \"x\"\n"
    );
    assert!(!load_ok(&text).console.enabled);
}

#[test]
fn public_url_forms() {
    let ok = [
        "https://fort.example",
        "https://fort.example:8443/",
        "http://localhost:7451",
        "http://127.0.0.1:7451/",
        "HTTPS://[2001:db8::1]:7451",
    ];
    for u in ok {
        assert!(keys(&format!("public_url = \"{u}\"\n")).is_empty(), "{u}");
    }
    let refused = [
        "http://fort.example",
        "http://10.0.0.5:7451",
        "https://fort.example/console",
        "https://fort.example/?a=1",
        "https://fort.example#x",
        "https://user@fort.example",
        "https://fort.example//",
        "https://fort.example:",
        "https://fort.example:0",
        "https://fort.example:99999",
        "ftp://fort.example",
        "fort.example",
        "https://",
        "https://fort example",
    ];
    for u in refused {
        assert!(
            has(&format!("public_url = \"{u}\"\n"), "console.public_url"),
            "{u}"
        );
    }
    let with_tls = "tls_cert = \"/c.pem\"\ntls_key = \"/c.key\"\n";
    assert!(has(
        &format!("{with_tls}public_url = \"http://localhost:7451\"\n"),
        "console.public_url"
    ));
    assert!(
        keys(&format!(
            "{with_tls}public_url = \"https://localhost:7451\"\n"
        ))
        .is_empty()
    );
}

#[test]
fn public_origin_normalises() {
    let origin = |u: &str| {
        ConsoleConfig {
            public_url: u.into(),
            ..ConsoleConfig::default()
        }
        .public_origin()
    };
    assert_eq!(
        origin("https://Fort.Example:443/").as_deref(),
        Some("https://fort.example")
    );
    assert_eq!(
        origin("http://127.0.0.1:7451").as_deref(),
        Some("http://127.0.0.1:7451")
    );
    assert_eq!(
        origin("HTTP://LocalHost:80").as_deref(),
        Some("http://localhost")
    );
    assert_eq!(
        origin("https://fort.example:80").as_deref(),
        Some("https://fort.example:80")
    );
    assert_eq!(origin("https://fort.example/x"), None);
    assert_eq!(
        origin("https://fort-2.example").as_deref(),
        Some("https://fort-2.example")
    );
    assert_eq!(origin("not a url"), None);
}

#[test]
fn ip_origins_match_browsers() {
    let origin = |u: &str| {
        ConsoleConfig {
            public_url: u.into(),
            ..ConsoleConfig::default()
        }
        .public_origin()
    };
    // IP literals are spelled as browsers write them in `Origin`.
    assert_eq!(
        origin("https://[0:0:0:0:0:0:0:1]:7451").as_deref(),
        Some("https://[::1]:7451")
    );
    assert_eq!(
        origin("https://[FD00:0::A]").as_deref(),
        Some("https://[fd00::a]")
    );
    // URL-standard serialisation, unlike `Ipv6Addr`'s `Display`.
    let cases = [
        (
            "https://[::ffff:127.0.0.1]:7451",
            "https://[::ffff:7f00:1]:7451",
        ),
        ("https://[1:0:0:2:0:0:0:3]", "https://[1:0:0:2::3]"),
        ("https://[0:0:1:0:0:1:0:0]", "https://[::1:0:0:1:0:0]"),
        ("https://[1:2:3:4:5:6:7:0]", "https://[1:2:3:4:5:6:7:0]"),
        ("https://[1:0:2:3:4:5:6:7]", "https://[1:0:2:3:4:5:6:7]"),
        ("https://[::]", "https://[::]"),
        ("https://[fe80::1:0:0]", "https://[fe80::1:0:0]"),
    ];
    for (url, want) in cases {
        assert_eq!(origin(url).as_deref(), Some(want), "{url}");
    }
    for odd in [
        "http://127.1:7451",
        "http://0x7f.0.0.1",
        "http://127.000.0.1",
        "http://1.2.3.4.5",
        "https://127.0.0.1.:7451",
        "https://fort.example.",
        "https://.fort.example",
        "https://fort..example",
    ] {
        assert_eq!(origin(odd), None, "{odd}");
    }
}

#[test]
fn ranges() {
    for (text, key) in [
        (
            "[console.oidc]\nhttp_timeout = \"0s\"\n",
            "console.oidc.http_timeout",
        ),
        (
            "[console.oidc]\nhttp_timeout = \"31s\"\n",
            "console.oidc.http_timeout",
        ),
        ("session_idle = \"4m\"\n", "console.session_idle"),
        (
            "session_idle = \"3h\"\nsession_max = \"4h\"\n",
            "console.session_idle",
        ),
        ("session_max = \"59m\"\n", "console.session_max"),
        ("session_max = \"25h\"\n", "console.session_max"),
        ("max_sessions = 9\n", "console.max_sessions"),
        ("max_sessions = 10001\n", "console.max_sessions"),
        (
            "max_sessions_per_principal = 0\n",
            "console.max_sessions_per_principal",
        ),
        (
            "max_sessions_per_principal = 1001\n",
            "console.max_sessions_per_principal",
        ),
        ("login_rate_limit = 4\n", "console.login_rate_limit"),
        ("login_rate_limit = 1001\n", "console.login_rate_limit"),
        ("max_pending_logins = 9\n", "console.max_pending_logins"),
        ("max_pending_logins = 10001\n", "console.max_pending_logins"),
        (
            &format!("environment_name = \"{}\"\n", "x".repeat(65)),
            "console.environment_name",
        ),
        ("environment_name = \"a\\nb\"\n", "console.environment_name"),
        (
            "tls_cert = \"rel.pem\"\ntls_key = \"/k\"\n",
            "console.tls_cert",
        ),
        ("tls_key = \"/k\"\n", "console.tls_cert"),
        (
            "[console.oidc]\nclient_id = \" \"\n",
            "console.oidc.client_id",
        ),
    ] {
        assert!(has(text, key), "{text}: {:?}", keys(text));
    }
    assert!(keys(&format!("environment_name = \"{}\"\n", "é".repeat(64))).is_empty());
    assert!(
        keys("session_idle = \"2h\"\nsession_max = \"1h\"\n")
            .iter()
            .any(|k| k == "console.session_max")
    );
    // The ranges hold even while the console is off.
    let off = format!("{MINIMAL}[console]\nenabled = false\nmax_sessions = 1\n");
    assert!(load_str(&off, "t", &Env::new()).is_err());
}

#[test]
fn listener_clash() {
    assert!(has("listen = \"127.0.0.1:7443\"\n", "console.listen"));
    assert!(has("listen = \"127.0.0.1:7417\"\n", "console.listen"));
    let v = console_violations("", "[api]\nlisten = \"0.0.0.0:7451\"\n");
    assert!(
        v.iter()
            .any(|x| x.key == "console.listen" && x.reason.contains("api.listen")),
        "{v:?}"
    );
    let auth = AuthConfig::default();
    let other = [("x.listen", SocketAddr::from(([127, 0, 0, 2], 7451)))];
    let mut c = Checker::default();
    ConsoleConfig {
        enabled: true,
        ..ConsoleConfig::default()
    }
    .validate(&mut c, &auth, &other);
    assert!(c.finish().iter().all(|v| v.key != "console.listen"));
}

#[test]
fn issuer_selection() {
    let text = format!("{MINIMAL}[console]\nenabled = true\n");
    let v = match load_str(&text, "t", &Env::new()) {
        Err(ConfigError::Invalid(v)) => v,
        other => panic!("{other:?}"),
    };
    assert!(v.iter().any(|x| x.key == "console.oidc.issuer"
        && x.reason == "no OIDC issuer configured; the console needs one, or auth.local.enabled"));
    assert!(has(
        "[console.oidc]\nissuer = \"other\"\n",
        "console.oidc.issuer"
    ));
    assert!(keys("[console.oidc]\nissuer = \"corp\"\n").is_empty());
    let no_default = format!(
        "{MINIMAL}[[auth.oidc.issuers]]\nname = \"corp\"\nissuer = \"https://idp.example\"\n\
         client_id = \"fort\"\n[console]\nenabled = true\n"
    );
    let e = load_str(&no_default, "t", &Env::new());
    assert!(
        matches!(e, Err(ConfigError::Invalid(v)) if v.iter().any(|x| x.key == "console.oidc.issuer"))
    );
    let cfg = load_ok(&format!("{MINIMAL}{ISSUER}"));
    let console = ConsoleConfig::default();
    assert_eq!(
        console.selected_issuer(&cfg.auth).map(|i| i.name.as_str()),
        Some("corp")
    );
    assert_eq!(console.client_id(&cfg.auth).as_deref(), Some("fort"));
    let own = ConsoleConfig {
        oidc: ConsoleOidc {
            client_id: Some("fort-console".into()),
            ..ConsoleOidc::default()
        },
        ..ConsoleConfig::default()
    };
    assert_eq!(own.client_id(&cfg.auth).as_deref(), Some("fort-console"));
}

#[test]
fn client_secret_needs_a_separate_client() {
    let secret = "client_secret_file = \"/etc/fort/console.secret\"\n";
    let key = "console.oidc.client_secret_file";
    assert!(has(&format!("[console.oidc]\n{secret}"), key));
    assert!(has(
        &format!("[console.oidc]\n{secret}client_id = \"fort\"\n"),
        key
    ));
    assert!(
        keys(&format!(
            "[console.oidc]\n{secret}client_id = \"fort-console\"\n"
        ))
        .is_empty()
    );
    assert!(has(
        "[console.oidc]\nclient_secret_file = \"rel\"\nclient_id = \"fort-console\"\n",
        key
    ));
}

// SPA-414
#[test]
fn spa_414_defaults_and_bounds() {
    let c = ConsoleConfig::default();
    assert_eq!((c.max_sessions_per_principal, c.login_rate_limit), (5, 60));
    for ok in [
        "max_sessions_per_principal = 1\n",
        "max_sessions_per_principal = 5\n",
        "login_rate_limit = 5\n",
        "login_rate_limit = 1000\n",
        "max_sessions = 1000\nmax_sessions_per_principal = 1000\n",
    ] {
        assert!(keys(ok).is_empty(), "{ok}: {:?}", keys(ok));
    }
}

// SPA-414: one principal must never be able to fill the store.
#[test]
fn per_principal_above_max_sessions_is_rejected() {
    let at = "max_sessions = 10\nmax_sessions_per_principal = 10\n";
    assert!(keys(at).is_empty(), "{:?}", keys(at));
    let over = "max_sessions = 10\nmax_sessions_per_principal = 11\n";
    assert!(has(over, "console.max_sessions_per_principal"), "{over}");
    // The default of 5 holds for every legal max_sessions.
    assert!(keys("max_sessions = 10\n").is_empty());
}
