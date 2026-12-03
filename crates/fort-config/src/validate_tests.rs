use super::key_layout_tests::env_of;
use super::tests::{MINIMAL, env, invalid_keys, load_ok};
use super::*;

#[test]
fn every_violation_is_reported_at_once() {
    let text = "[openshell]\n[gate]\nlisten = \"0.0.0.0:7444\"\n[api]\nlisten = \"0.0.0.0:7443\"\n\
                [ledger]\ntransparency = { url = \"x\" }\n[store]\nbackend = \"postgres\"\n";
    let keys = invalid_keys(text, &Env::new());
    for k in [
        "api.listen",
        "gate.listen",
        "ledger.transparency",
        "openshell.docker0_ip",
        "store.backend",
    ] {
        assert!(keys.iter().any(|x| x == k), "{k} missing from {keys:?}");
    }
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

#[test]
fn cross_section_checks() {
    for (extra, key) in [
        ("[ledger]\npath = \"/srv/ledger.db\"\n", "ledger.path"),
        (
            "[interceptor]\nmiddleware_name = \"x\"\n",
            "interceptor.middleware_name",
        ),
        (
            "[gate]\nregistration_name = \"x\"\n",
            "gate.registration_name",
        ),
        ("[interceptor]\ngateway_id = \"other\"\n", "gate.jwt.issuer"),
        ("[relay]\nmax_body_bytes = 5\n", "relay.max_body_bytes"),
        ("[relay]\nbind = \"docker0:7451\"\n", "relay.bind"),
        ("[disk]\nwarn_free_bytes = 1\n", "disk.warn_free_bytes"),
    ] {
        let keys = invalid_keys(&format!("{MINIMAL}{extra}"), &Env::new());
        assert!(keys.iter().any(|k| k == key), "{extra}: {keys:?}");
    }
}

/// design/04 §5: the OTLP durable-ack wait defaults to 4000 ms and stays at or below 4500 ms,
/// under the 5000 ms exporter timeout Fort renders (design/11 §3.8.2, M0 L-H2).
#[test]
fn ledger_otlp_ack_timeout_stays_below_the_exporter_timeout() {
    const KEY: &str = "ledger.otlp.durable_ack_timeout_ms";
    let with = |ms: u32| format!("{MINIMAL}[ledger.otlp]\ndurable_ack_timeout_ms = {ms}\n");
    assert_eq!(load_ok(MINIMAL).ledger.otlp.durable_ack_timeout_ms, 4000);
    for ok in [100, 4000, 4500] {
        assert_eq!(load_ok(&with(ok)).ledger.otlp.durable_ack_timeout_ms, ok);
    }
    for bad in [0, 99, 4501, 5000, 9000] {
        let keys = invalid_keys(&with(bad), &Env::new());
        assert!(keys.iter().any(|k| k == KEY), "{bad}: {keys:?}");
    }
}

/// One OTLP request must fit the ingest byte budget: its charge is the bodies plus 512 per
/// record (fort-ledger `ingest/job.rs`, D11). The defaults need 8,388,608 + 512 × 4,096 bytes.
#[test]
fn ledger_ingest_budget_must_hold_one_otlp_request() {
    const KEY: &str = "ledger.ingest_queue_max_bytes";
    let toml = |budget: u64, message: u64, records: u64| {
        format!(
            "{MINIMAL}[ledger]\ningest_queue_max_bytes = {budget}\n[ledger.otlp]\n\
             max_message_bytes = {message}\nmax_records_per_request = {records}\n"
        )
    };
    // Refused: one byte below the sum; the table's 8 MiB minimum with the default limits; a
    // message limit above the budget; a record limit whose 512 × records alone is above it.
    for (budget, message, records) in [
        (10_485_759, 8_388_608, 4096),
        (8_388_608, 8_388_608, 4096),
        (8_388_608, 16_777_216, 1),
        (8_388_608, 1, 100_000),
    ] {
        let keys = invalid_keys(&toml(budget, message, records), &Env::new());
        assert!(
            keys.iter().any(|k| k == KEY),
            "{budget} {message} {records}: {keys:?}"
        );
    }
    // The refusal names the number to reach.
    let Err(ConfigError::Invalid(all)) =
        load_str(&toml(10_485_759, 8_388_608, 4096), "t", &Env::new())
    else {
        panic!("expected a refusal");
    };
    let v = all.iter().find(|v| v.key == KEY).unwrap();
    assert!(v.reason.contains("10485760 bytes"), "{}", v.reason);
    // Accepted: exactly the sum; the defaults; the largest limits against 1 GiB.
    for (budget, message, records) in [
        (10_485_760, 8_388_608, 4096),
        (67_108_864, 8_388_608, 4096),
        (1_073_741_824, 16_777_216, 100_000),
    ] {
        let cfg = load_ok(&toml(budget, message, records));
        assert_eq!(cfg.ledger.ingest_queue_max_bytes, budget);
    }
    assert_eq!(load_ok(MINIMAL).ledger.ingest_queue_max_bytes, 67_108_864);
}

#[test]
fn variables_expand_and_bad_variables_fail() {
    let dev = env_of(&[("FORT_DEV", "1")]);
    let cfg = load_str(
        &format!("{MINIMAL}[daemon]\nkeys_dir = \"/k\"\n"),
        "t",
        &dev,
    )
    .unwrap();
    assert_eq!(cfg.attest.key_path, std::path::Path::new("/k/attest.key"));
    assert_eq!(
        cfg.api.admin_socket,
        std::path::Path::new("/run/fort/admin.sock")
    );
    for extra in [
        "[attest]\nkey_path = \"${home}/a\"\n",
        "[attest]\nkey_path = \"${keys_dir/a\"\n",
        "[daemon]\nkeys_dir = \"${data_dir}/keys\"\n",
    ] {
        let e = load_str(&format!("{MINIMAL}{extra}"), "t", &Env::new());
        assert!(matches!(e, Err(ConfigError::Invalid(_))), "{extra}: {e:?}");
    }
}

fn rejects(extra: &str, key: &str, e: &Env) {
    let keys = invalid_keys(&format!("{MINIMAL}{extra}"), e);
    assert!(keys.iter().any(|k| k == key), "{extra}: {keys:?}");
}

#[test]
fn no_wildcard_or_mapped_wildcard_binds() {
    // ARC-007: IPv4-mapped addresses are judged as their IPv4 form.
    for (extra, key) in [
        ("[api]\nlisten = \"[::ffff:0.0.0.0]:7443\"\n", "api.listen"),
        ("[api]\nlisten = \"[::]:7443\"\n", "api.listen"),
        ("[api]\nlisten = \"255.255.255.255:7443\"\n", "api.listen"),
        ("[api]\nlisten = \"224.0.0.1:7443\"\n", "api.listen"),
        ("[gate]\nlisten = \"10.0.0.1:7444\"\n", "gate.listen"),
        (
            "[metrics]\nlisten = \"[::ffff:10.0.0.1]:7449\"\n",
            "metrics.listen",
        ),
        (
            "[ledger.otlp]\nlisten = \"0.0.0.0:7417\"\n",
            "ledger.otlp.listen",
        ),
    ] {
        rejects(extra, key, &Env::new());
    }
    let cfg = load_ok(&format!(
        "{MINIMAL}[gate]\nlisten = \"[::ffff:127.0.0.1]:7444\"\n"
    ));
    assert_eq!(cfg.gate.listen.port(), 7444);
}

#[test]
fn non_finite_and_zero_values_are_rejected() {
    for (extra, key) in [
        (
            "[toolhost]\nmax_cpus = nan\ndefault_cpus = nan\n",
            "toolhost.max_cpus",
        ),
        ("[toolhost]\nmax_cpus = inf\n", "toolhost.max_cpus"),
        ("[toolhost]\ndefault_cpus = nan\n", "toolhost.default_cpus"),
        (
            "[reconciler]\nbackoff_jitter = nan\n",
            "reconciler.backoff_jitter",
        ),
        (
            "[store.maintenance]\nvacuum_freelist_ratio = nan\n",
            "store.maintenance.vacuum_freelist_ratio",
        ),
        (
            "[relay]\nconnect_timeout_ms = 0\n",
            "relay.connect_timeout_ms",
        ),
        ("[api]\nrequest_timeout = \"0s\"\n", "api.request_timeout"),
        (
            "[interceptor]\njwt_max_lifetime = \"0s\"\n",
            "interceptor.jwt_max_lifetime",
        ),
        (
            "[interceptor]\ncommitted_lookup_budget = \"1h\"\n",
            "interceptor.committed_lookup_budget",
        ),
        (
            "[secrets]\nmax_per_project = 0\n",
            "secrets.max_per_project",
        ),
    ] {
        rejects(extra, key, &Env::new());
    }
    let nan = env(&[("FORT_TOOLHOST_MAX_CPUS", "NaN")]);
    rejects("", "toolhost.max_cpus", &nan);
    let zero = env(&[("FORT_OPENSHELL_RPC_TIMEOUT", "0s")]);
    rejects("", "openshell.rpc_timeout", &zero);
}

#[test]
fn relay_bind_refuses_loopback_and_address_like_names() {
    for bind in [
        "eth0:7450",
        "ens5:7450",
        "docker1:7450",
        "Docker0:7450",
        "lo:7450",
        "lo0:7450",
        "0:7450",
        "127.1:7450",
        "0x7f.1:7450",
        "2130706433:7450",
        "224.0.0.1:7450",
        "255.255.255.255:7450",
        "127.0.0.1:7450",
        "0.0.0.0:7450",
        "docker0:0",
        "docker0",
    ] {
        rejects(
            &format!("[relay]\nbind = \"{bind}\"\n"),
            "relay.bind",
            &Env::new(),
        );
    }
    for bind in ["docker0:7450", "172.17.0.1:7450"] {
        load_ok(&format!("{MINIMAL}[relay]\nbind = \"{bind}\"\n"));
    }
}

const ISSUER: &str =
    "[[auth.oidc.issuers]]\nname = \"corp\"\nclient_id = \"fort\"\ndefault = true\n";

#[test]
fn issuer_urls_are_strict() {
    let key = "auth.oidc.issuers[corp].issuer";
    for url in [
        "https:// evil",
        "https://idp:abc",
        "https://[::1",
        "https://u@idp",
        "https://",
        "ftp://idp",
        "https://idp:0",
        "https://idp:99999",
        "http://idp.example",
    ] {
        rejects(&format!("{ISSUER}issuer = \"{url}\"\n"), key, &Env::new());
    }
    for url in [
        "https://login.example.com/realms/acme",
        "https://idp:8443/",
        "https://[::1]:8443",
    ] {
        load_ok(&format!("{MINIMAL}{ISSUER}issuer = \"{url}\"\n"));
    }
    let local = format!("{ISSUER}issuer = \"http://127.0.0.1:5556\"\nallow_insecure_http = true\n");
    rejects(
        &local,
        "auth.oidc.issuers[corp].allow_insecure_http",
        &Env::new(),
    );
    let dev = load_str(
        &format!("{MINIMAL}{local}"),
        "t",
        &env(&[("FORT_DEV", "1")]),
    );
    assert!(dev.is_ok(), "{dev:?}");
    let spoof = format!("{ISSUER}issuer = \"http://[::1]evil.com\"\nallow_insecure_http = true\n");
    rejects(&spoof, key, &env(&[("FORT_DEV", "1")]));
}

#[test]
fn step_up_params_cannot_override_fort_parameters() {
    let iss = format!("{ISSUER}issuer = \"https://idp\"\n");
    for k in ["client_id", "Scope", "NONCE"] {
        rejects(
            &format!("{iss}step_up_params = {{ {k} = \"x\" }}\n"),
            "auth.oidc.issuers[corp].step_up_params",
            &Env::new(),
        );
        rejects(
            &format!("[step_up.oidc.extra_params]\n{k} = \"x\"\n"),
            "step_up.oidc.extra_params",
            &Env::new(),
        );
    }
}

#[test]
fn config_rejects_empty_step_up_client_id() {
    let iss = format!("{ISSUER}issuer = \"https://idp\"\n");
    rejects(
        &format!("{iss}step_up_client_id = \"\"\n"),
        "auth.oidc.issuers[corp].step_up_client_id",
        &Env::new(),
    );
}

// contract: SEC-001
#[test]
fn config_checks_the_issuers_step_up_client_secret_path() {
    // SPA-456: absolute and non-empty, like the global key; a relative path is refused with the
    // key named.
    let iss = format!("{ISSUER}issuer = \"https://idp\"\n");
    let key = "auth.oidc.issuers[corp].step_up_client_secret_path";
    for bad in ["relative/secret", "", "./secret"] {
        rejects(
            &format!("{iss}step_up_client_secret_path = \"{bad}\"\n"),
            key,
            &Env::new(),
        );
    }
    let ok = load_ok(&format!(
        "{MINIMAL}{iss}step_up_client_secret_path = \"/etc/fort/secrets/corp.secret\"\n"
    ));
    assert_eq!(
        ok.auth.oidc.issuers[0]
            .step_up_client_secret_path
            .as_deref(),
        Some(std::path::Path::new("/etc/fort/secrets/corp.secret"))
    );
}

#[test]
fn step_up_freshness_defaults_to_device_code() {
    let iss = format!("{ISSUER}issuer = \"https://idp\"\n");
    let freshness =
        |text: &str| load_ok(&format!("{MINIMAL}{text}")).auth.oidc.issuers[0].step_up_freshness;
    assert_eq!(freshness(&iss), crate::auth::StepUpFreshness::DeviceCode);
    assert_eq!(
        freshness(&format!("{iss}step_up_freshness = \"auth_time\"\n")),
        crate::auth::StepUpFreshness::AuthTime
    );
    let bad = load_str(
        &format!("{MINIMAL}{iss}step_up_freshness = \"none\"\n"),
        "t",
        &Env::new(),
    );
    assert!(bad.is_err(), "an unknown mode is refused");
    // `require_auth_time` is accepted only where it agrees with the mode.
    let key = "auth.oidc.issuers[corp].require_auth_time";
    rejects(
        &format!("{iss}require_auth_time = true\n"),
        key,
        &Env::new(),
    );
    let strict = format!("{iss}step_up_freshness = \"auth_time\"\n");
    rejects(
        &format!("{strict}require_auth_time = false\n"),
        key,
        &Env::new(),
    );
    load_ok(&format!("{MINIMAL}{strict}require_auth_time = true\n"));
    load_ok(&format!("{MINIMAL}{iss}require_auth_time = false\n"));
}

#[test]
fn override_type_errors_name_the_variable() {
    let e = load_str(
        MINIMAL,
        "fortd.toml",
        &env(&[("FORT_GATE_DEADLINE", "soon")]),
    );
    match e {
        Err(ConfigError::Parse { origin, .. }) => {
            assert_eq!(origin, "fortd.toml or FORT_GATE_DEADLINE");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn only_path_like_values_expand() {
    let cfg = load_ok(&format!(
        "{MINIMAL}[step_up.oidc]\nacr_values = \"a ${{b}}\"\n"
    ));
    assert_eq!(cfg.step_up.oidc.acr_values, "a ${b}");
}

#[test]
fn docker0_neighbours_and_post_v0_sections() {
    for (extra, key) in [
        (
            "[toolhost]\nsubnet = \"172.17.0.0/16\"\n",
            "toolhost.subnet",
        ),
        ("[relay]\nbind = \"10.9.9.9:7450\"\n", "relay.bind"),
        (
            "[a2a]\nenabled = true\ngateway_service_addr = \"127.0.0.1:17670\"\n",
            "a2a.enabled",
        ),
        (
            "[interceptor]\naudit_instance_name = \"\"\n",
            "interceptor.audit_instance_name",
        ),
        (
            "[reconciler]\nready_timeout = \"0s\"\n",
            "reconciler.ready_timeout",
        ),
        ("[attest]\nmax_skew_past = \"0s\"\n", "attest.max_skew_past"),
    ] {
        rejects(extra, key, &Env::new());
    }
    for ip in ["224.0.0.1", "255.255.255.255", "127.0.0.1"] {
        let e = env(&[("FORT_OPENSHELL_DOCKER0_IP", ip)]);
        rejects("", "openshell.docker0_ip", &e);
    }
    let e = env(&[("FORT_OPENSHELL_ENDPOINT", "https://")]);
    rejects("", "openshell.endpoint", &e);
}

#[test]
fn expansion_errors_do_not_hide_other_violations() {
    let text =
        format!("{MINIMAL}[attest]\nkey_path = \"${{home}}/a\"\n[gate]\ndeadline = \"2s\"\n");
    let keys = invalid_keys(&text, &Env::new());
    assert!(keys.iter().any(|k| k == "attest.key_path"), "{keys:?}");
    assert!(keys.iter().any(|k| k == "gate.deadline"), "{keys:?}");
    let e = load_str(
        &format!("{MINIMAL}[daemon]\ndata_dir = 5\n"),
        "t",
        &Env::new(),
    );
    assert!(matches!(e, Err(ConfigError::Parse { .. })), "{e:?}");
}

#[test]
fn documented_non_config_variables_are_ignored() {
    let e = env(&[("FORT_RELAY_TOKEN", "x"), ("FORT_A2A_TOKEN", "y")]);
    assert!(load_str(MINIMAL, "t", &e).is_ok());
}

#[test]
fn issuer_names_cannot_forge_report_lines() {
    let text = format!(
        "{MINIMAL}[[auth.oidc.issuers]]\nname = \"a\\nfake.key: ok\"\nissuer = \"https://idp\"\n\
         client_id = \"c\"\ndefault = true\n"
    );
    let Err(e) = load_str(&text, "t", &Env::new()) else {
        panic!("invalid name accepted")
    };
    for line in e.to_string().lines().skip(1) {
        assert!(line.starts_with("  auth.oidc.issuers"), "{line}");
    }
}

#[test]
fn attest_window_is_bounded() {
    for (extra, key) in [
        (
            "[attest]\nmax_skew_past = \"3650d\"\n",
            "attest.max_skew_past",
        ),
        ("[attest]\nmax_skew_past = \"6m\"\n", "attest.max_skew_past"),
        (
            "[attest]\nmax_skew_future = \"3650d\"\n",
            "attest.max_skew_future",
        ),
    ] {
        rejects(extra, key, &Env::new());
    }
    let cfg = load_ok(&format!(
        "{MINIMAL}[attest]\nmax_skew_past = \"5m\"\nmax_skew_future = \"0s\"\n"
    ));
    assert_eq!(cfg.attest.max_skew_past, ConfigDuration::from_mins(5));
}

// contract: TLH-006 (the relay's clock marks live at an absolute path)
#[test]
fn attest_high_water_file_must_be_absolute() {
    rejects(
        "[attest]\nhigh_water_file = \"relay-high-water\"\n",
        "attest.high_water_file",
        &Env::new(),
    );
    let cfg = load_ok(&format!(
        "{MINIMAL}[attest]\nhigh_water_file = \"/var/lib/fort/marks\"\n"
    ));
    assert_eq!(
        cfg.attest.high_water_file,
        std::path::Path::new("/var/lib/fort/marks")
    );
}

#[test]
fn slack_guests_can_never_approve() {
    // APR-013: a Slack decision comes only from a non-guest user.
    rejects(
        "[slack]\nallow_guests = true\n",
        "slack.allow_guests",
        &Env::new(),
    );
    rejects(
        "",
        "slack.allow_guests",
        &env(&[("FORT_SLACK_ALLOW_GUESTS", "true")]),
    );
}

#[test]
fn jwks_max_stale_leaves_room_for_a_refresh() {
    // contract: AUTH-006 (the last-good JWKS must outlive a refresh of a healthy IdP: 1 min – 7 d
    // and at least 4 × http_timeout, refused at load like the other ranges; SPA-306)
    let key = "auth.oidc.issuers[corp].jwks_max_stale";
    let iss = format!("{ISSUER}issuer = \"https://idp\"\n");
    for extra in [
        "jwks_max_stale = \"0s\"\n",
        "jwks_max_stale = \"59s\"\n",
        "jwks_max_stale = \"8d\"\n",
        "http_timeout = \"30s\"\njwks_max_stale = \"119s\"\n",
    ] {
        rejects(&format!("{iss}{extra}"), key, &Env::new());
    }
    for extra in [
        "jwks_max_stale = \"1m\"\n",
        "jwks_max_stale = \"7d\"\n",
        "http_timeout = \"30s\"\njwks_max_stale = \"2m\"\n",
    ] {
        load_ok(&format!("{MINIMAL}{iss}{extra}"));
    }
}

// contract: APR-021
#[test]
fn config_required_approvals_range() {
    // R114: the install-wide minimum of approvers is 1..=5.
    for n in [0, 6] {
        let extra = format!("[approvals]\nrequired_approvals = {n}\n");
        rejects(&extra, "approvals.required_approvals", &Env::new());
    }
    for n in [1, 5] {
        let cfg = load_ok(&format!("{MINIMAL}[approvals]\nrequired_approvals = {n}\n"));
        assert_eq!(cfg.approvals.required_approvals, n);
    }
}
