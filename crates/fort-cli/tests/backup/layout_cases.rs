//! What the daemon is configured to use versus what the archive holds: units, environment,
//! relative paths, pinned gateway settings, and the owner of a relocated secret (OPS-015).

use super::*;

#[test]
fn runtime_exemption_is_for_sockets_and_the_run_dir_only() {
    // Only a socket or the run directory may live outside the archive, under /run or /var/run;
    // a key, certificate or token there would be missing from the archive.
    let sockets = "[daemon]\nrun_dir = \"/run/fort\"\nadmin_socket = \"${run_dir}/admin.sock\"\n\
                   [interceptor]\nsocket = \"/run/fort/icp/validate.sock\"\n\
                   audit_socket = \"/run/fort/icp/audit.sock\"\n\
                   [toolhost]\ndocker_socket = \"/var/run/docker.sock\"\n";
    for (toml, refused) in [
        (sockets, false),
        ("[ledger]\nkey_path = \"/run/fort/ledger.ed25519\"\n", true),
        ("[gate]\ntls_key_path = \"/var/run/fort/gate.key\"\n", true),
        (
            "[approvals.slack]\nbot_token_path = \"/run/fort/slack-bot\"\n",
            true,
        ),
        ("[toolhost]\nkek_path = \"/run/fort/kek\"\n", true),
    ] {
        let (root, fake) = installed();
        put(&root, "/etc/fort/fortd.toml", toml.as_bytes(), 0o640);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert_eq!(r.is_err(), refused, "{toml}: {r:?}");
    }
    // The gateway's config follows the same rule.
    for (extra, refused) in [
        ("[docker]\nsocket_path = \"/var/run/docker.sock\"\n", false),
        ("[tls]\nkey_path = \"/run/openshell/tls.key\"\n", true),
    ] {
        let (root, fake) = installed();
        let text = format!("{}{extra}", std::str::from_utf8(GATEWAY_TOML).unwrap());
        put(&root, "/etc/openshell/gateway.toml", text.as_bytes(), 0o640);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert_eq!(r.is_err(), refused, "{extra}: {r:?}");
    }
}

/// `create` against the host as `installed()` made it, with `unit` settings and files changed.
fn create_with_unit(setting: (&str, &str)) -> Result<PathBuf, BackupError> {
    let (root, fake) = installed();
    fake.host(|h| h.unit_env.insert(setting.0.into(), setting.1.into()));
    with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()))
}

#[test]
fn units_that_move_what_the_daemon_sees_refuse() {
    // contract: OPS-015 (backup holds what the daemon uses: only the shipped units are supported)
    let gw = "openshell-gateway.service";
    let moved = "{ path=/opt/fort/current/bin/fortd ; argv[]=/opt/fort/current/bin/fortd --config /srv/fortd.toml ; ignore_errors=no }";
    let two = "{ path=/opt/fort/current/bin/fortd ; argv[]=/opt/fort/current/bin/fortd --config /etc/fort/fortd.toml ; ignore_errors=no } { path=/bin/true ; argv[]=/bin/true ; ignore_errors=no }";
    for (key, value) in [
        ("fortd.service ExecStart".to_owned(), moved),
        ("fortd.service ExecStart".to_owned(), two),
        ("fortd.service ExecStart".to_owned(), ""),
        (
            "fortd.service BindPaths".to_owned(),
            "/srv/live:/var/lib/fort",
        ),
        (format!("{gw} BindReadOnlyPaths"), "/srv/etc:/etc/openshell"),
        (format!("{gw} TemporaryFileSystem"), "/var/lib/openshell"),
        (format!("{gw} WorkingDirectory"), "/srv/gateway"),
        (format!("{gw} RootDirectory"), "/srv/root"),
        (
            format!("{gw} ExecStart"),
            "{ path=/g ; argv[]=/g --db live.db ; ignore_errors=no }",
        ),
        (
            "fortd.service PassEnvironment".to_owned(),
            "FORT_LEDGER_CRITICAL_FREE_BYTES",
        ),
        (
            "fortd.service UnsetEnvironment".to_owned(),
            "FORT_LOG_LEVEL",
        ),
        (
            "fortd.service EnvironmentFiles".to_owned(),
            "/srv/fort/*.env (ignore_errors=no)",
        ),
        (
            format!("{gw} EnvironmentFiles"),
            "/srv/gw/[ab].env (ignore_errors=no)",
        ),
        // An environment file the backup does not hold keeps its values through a restore.
        (
            "fortd.service EnvironmentFiles".to_owned(),
            "/srv/fort.env (ignore_errors=no)",
        ),
        (
            format!("{gw} EnvironmentFiles"),
            "/srv/gateway.env (ignore_errors=no)",
        ),
        (
            format!("{gw} EnvironmentFiles"),
            "/etc/fort/other.env (ignore_errors=no)",
        ),
    ] {
        let r = create_with_unit((&key, value));
        assert!(
            matches!(r, Err(BackupError::Refused(_))),
            "{key}={value}: {r:?}"
        );
    }
    // The shipped units pass (every other test creates against them), including the gateway's
    // environment file, which is one the backup holds.
    let (root, fake) = installed();
    fake.host(|h| {
        h.unit_env.insert(
            format!("{gw} EnvironmentFiles"),
            "/etc/fort/openshell-gateway.env (ignore_errors=no)".into(),
        )
    });
    backup(&root, &fake);
}

#[test]
fn restore_refuses_the_same_units() {
    // contract: OPS-015 (restore checks the layout create does)
    let (root, fake, good, before) = super::restore_cases::changed();
    fake.host(|h| {
        h.unit_env.insert(
            "fortd.service BindPaths".into(),
            "/srv/live:/var/lib/fort".into(),
        )
    });
    let e = run_restore(&root, &fake, &FakeDisk::new(&fake), &Sink::default(), &good).unwrap_err();
    assert!(e.to_string().contains("BindPaths"), "{e}");
    assert_eq!(snapshot(&root), before, "nothing was touched");
    assert!(fake.host(services_active), "nothing was stopped");
}

#[test]
fn relative_paths_refuse() {
    // contract: OPS-015 (a relative path resolves against a directory the archive does not know)
    let gw = "openshell-gateway.service Environment";
    let rendered = "OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml XDG_STATE_HOME=/var/lib";
    let (root, fake) = installed();
    fake.host(|h| {
        h.unit_env.insert(
            gw.into(),
            format!("{rendered} OPENSHELL_DB_URL=sqlite:live.db"),
        )
    });
    let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
    assert!(matches!(r, Err(BackupError::Refused(_))), "{r:?}");
    let toml = std::str::from_utf8(GATEWAY_TOML).unwrap();
    for (from, to) in [
        ("/etc/openshell/tls/server.key", "server.key"),
        ("/etc/openshell/jwt/kid", "jwt/kid"),
        ("/etc/openshell/tls/ca.pem", "ca.pem"),
    ] {
        let (root, fake) = installed();
        let text = toml.replace(from, to);
        put(&root, "/etc/openshell/gateway.toml", text.as_bytes(), 0o640);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert!(matches!(r, Err(BackupError::Refused(_))), "{to}: {r:?}");
    }
    for text in [
        "[ledger]\nkey_path = \"ledger.ed25519\"\n",
        "[gate]\ntls_cert_path = \"keys/gate.pem\"\n",
    ] {
        let (root, fake) = installed();
        put(&root, "/etc/fort/fortd.toml", text.as_bytes(), 0o640);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert!(matches!(r, Err(BackupError::Refused(_))), "{text}: {r:?}");
    }
    // A relative value for a setting that is not a path is left alone.
    let (root, fake) = installed();
    put(
        &root,
        "/etc/fort/fortd.toml",
        b"[api]\nbind = \"127.0.0.1:7443\"\n[slack]\nchannel = \"ops-alerts\"\n",
        0o640,
    );
    backup(&root, &fake);
}

#[test]
fn gateway_tls_and_jwt_must_be_pinned_to_archived_files() {
    // contract: OPS-015 (a setting the gateway would default cannot be left to a location the
    // archive does not hold)
    let toml = std::str::from_utf8(GATEWAY_TOML).unwrap();
    for name in [
        "cert_path",
        "key_path",
        "client_ca_path",
        "signing_key_path",
        "public_key_path",
        "kid_path",
    ] {
        let kept: Vec<&str> = toml
            .lines()
            .filter(|l| !l.starts_with(&format!("{name} = ")))
            .collect();
        let text = kept.join("\n") + "\n";
        assert_ne!(text, toml, "{name} is in the fixture");
        let (root, fake) = installed();
        put(&root, "/etc/openshell/gateway.toml", text.as_bytes(), 0o640);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        let e = r.unwrap_err();
        assert!(e.to_string().contains(name), "{name}: {e}");
    }
}

#[test]
fn relocated_secrets_need_a_known_owner() {
    // contract: OPS-015 (the owner and mode of a setting's file come from the path table, never
    // from its directory)
    for (text, refused) in [
        ("[secrets]\nkek_path = \"/etc/fort/custom.key\"\n", true),
        (
            "[secrets]\nkek_path = \"/var/lib/fort/keys/custom.kek\"\n",
            true,
        ),
        (
            "[secrets]\nkek_path = \"/var/lib/fort/keys/toolsecrets.kek\"\n",
            false,
        ),
        (
            "[slack]\napp_token_file = \"/etc/fort/secrets/slack.app_token\"\n",
            false,
        ),
    ] {
        let (root, fake) = installed();
        put(&root, "/etc/fort/fortd.toml", text.as_bytes(), 0o640);
        let r = with_ctx(&fake, &root, |ctx| create(ctx, None, &mut Vec::new()));
        assert_eq!(r.is_err(), refused, "{text}: {r:?}");
    }
}
