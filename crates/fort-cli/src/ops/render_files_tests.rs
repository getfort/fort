use std::net::Ipv4Addr;

use fort_config::{ConfigDuration, Env, load_str};

use super::*;

fn install() -> InstallInputs {
    InstallInputs {
        api_addr: Ipv4Addr::new(10, 0, 0, 5),
        docker0_ip: Ipv4Addr::new(172, 17, 0, 1),
        oidc: None,
        slack: None,
        step_up_client_id: None,
        step_up_secret: false,
        ledger_retention_days: None,
        console: None,
        local: false,
    }
}

fn with_oidc() -> InstallInputs {
    InstallInputs {
        oidc: Some(OidcInputs {
            issuer: "https://idp.example.com".into(),
            client_id: "fort-cli".into(),
            audience: None,
            groups_claim: Some("roles".into()),
        }),
        slack: Some(SlackInputs {
            app_id: "A0123".into(),
            team_id: "T0123".into(),
            default_channel: "C0123".into(),
        }),
        ..install()
    }
}

#[test]
fn render_fortd_toml_snapshot() {
    let cfg = fortd_config(&install()).unwrap();
    insta::assert_snapshot!("fortd_toml", fortd_toml(&cfg).unwrap());
}

#[test]
fn render_fortd_toml_round_trips() {
    for i in [install(), with_oidc()] {
        let cfg = fortd_config(&i).unwrap();
        let out = fortd_toml(&cfg).unwrap();
        // Lossless: the `${data_dir}` templates come back as written.
        let back: DaemonConfig = toml::from_str(&out).unwrap();
        assert_eq!(back, cfg);
        // The daemon's own loader expands them and validates the whole file.
        let loaded = load_str(&out, "fortd.toml", &Env::default());
        assert!(loaded.is_ok(), "{loaded:?}");
    }
}

#[test]
fn render_fortd_toml_with_oidc_and_slack() {
    let cfg = fortd_config(&with_oidc()).unwrap();
    assert!(cfg.slack.enabled);
    assert_eq!(cfg.slack.team_id.as_deref(), Some("T0123"));
    let [issuer] = cfg.auth.oidc.issuers.as_slice() else {
        panic!("one issuer");
    };
    assert_eq!(issuer.name, "default");
    assert_eq!(issuer.issuer, "https://idp.example.com");
    assert_eq!(issuer.client_id, "fort-cli");
    assert_eq!(issuer.audience, None);
    assert_eq!(issuer.groups_claim, "roles");
    assert!(issuer.default);
    assert_eq!(cfg.api.listen.to_string(), "10.0.0.5:7443");
    assert_eq!(cfg.openshell.docker0_ip, "172.17.0.1");
    let plain = fortd_config(&install()).unwrap();
    assert!(plain.auth.oidc.issuers.is_empty());
    assert!(!plain.slack.enabled);
}

#[test]
fn render_fortd_service_start_limits_in_unit() {
    // systemd reads StartLimit* only in [Unit] (v255); in [Service] they would be ignored.
    let unit = fortd_service(&fortd_config(&install()).unwrap());
    let service = unit.find("[Service]").unwrap();
    for key in ["StartLimitIntervalSec=300", "StartLimitBurst=10"] {
        assert!(unit.find(key).is_some_and(|i| i < service), "{key}");
    }
}

#[test]
fn ops_003_shutdown_fits_timeout() {
    // contract: OPS-003
    let mut cfg = fortd_config(&install()).unwrap();
    let unit = fortd_service(&cfg);
    assert_eq!(cfg.daemon.shutdown_timeout, ConfigDuration::from_secs(25));
    assert!(unit.contains("\nTimeoutStopSec=30\n"));
    cfg.daemon.shutdown_timeout = ConfigDuration::from_secs(40);
    let unit = fortd_service(&cfg);
    assert!(unit.contains("\nTimeoutStopSec=45\n"));
    assert_eq!(unit.matches("TimeoutStopSec=").count(), 1);
}

#[test]
fn render_units_snapshot() {
    let cfg = fortd_config(&install()).unwrap();
    insta::assert_snapshot!("fortd_service", fortd_service(&cfg));
    insta::assert_snapshot!("openshell_gateway_service", OPENSHELL_GATEWAY_SERVICE);
    insta::assert_snapshot!("fort_firewall_service", FORT_FIREWALL_SERVICE);
}

#[test]
fn render_firewall_snapshot() {
    let cfg = fortd_config(&install()).unwrap();
    insta::assert_snapshot!("firewall_nft", firewall_nft(&cfg.toolhost).unwrap());
}

#[test]
fn render_firewall_uses_config() {
    let mut cfg = fortd_config(&install()).unwrap().toolhost;
    cfg.subnet = "10.99.0.0/16".into();
    cfg.bridge_name = "Fort-Br0".into();
    let nft = firewall_nft(&cfg).unwrap();
    assert!(nft.contains("ip daddr 10.99.0.0/16 ct state new"));
    assert_eq!(nft.matches("iifname \"Fort-Br0\"").count(), 2);
    assert!(!nft.contains('{') || !nft.contains("{bridge}"));
    assert!(!nft.contains("{tools_subnet}"));
}

#[test]
fn render_firewall_refuses_bad_subnet() {
    let mut cfg = fortd_config(&install()).unwrap().toolhost;
    for bad in [
        "172.30.0.1/24",
        "172.30.0.0/8",
        "172.30.0.0/29",
        "fd00::/64",
        "172.30.0.0",
        "x/24",
    ] {
        cfg.subnet = bad.into();
        assert_eq!(
            firewall_nft(&cfg),
            Err(RenderFileError::Invalid {
                key: "toolhost.subnet"
            }),
            "{bad}"
        );
    }
}

#[test]
fn render_firewall_refuses_bad_bridge() {
    let mut cfg = fortd_config(&install()).unwrap().toolhost;
    for bad in ["", "a-very-long-bridge0", "br\"0", "br_0", "br 0"] {
        cfg.bridge_name = bad.into();
        assert_eq!(
            firewall_nft(&cfg),
            Err(RenderFileError::Invalid {
                key: "toolhost.bridge_name"
            }),
            "{bad}"
        );
    }
}

#[test]
fn render_files_are_deterministic() {
    let cfg = fortd_config(&with_oidc()).unwrap();
    assert_eq!(fortd_toml(&cfg), fortd_toml(&cfg));
    assert_eq!(firewall_nft(&cfg.toolhost), firewall_nft(&cfg.toolhost));
}

#[test]
fn sec_009_fortd_toml_has_no_tag_image() {
    // contract: SEC-009
    let cfg = fortd_config(&with_oidc()).unwrap();
    let out = fortd_toml(&cfg).unwrap();
    for line in out.lines().filter(|l| l.contains("image")) {
        if let Some(value) = line.split('"').nth(1).filter(|v| v.contains('/')) {
            assert!(value.contains("@sha256:"), "{line}");
        }
    }
}

#[test]
fn rendered_fortd_toml_has_no_deny_mode() {
    // SPA-359: the rendered file never carries the removed `[gate] deny_mode`.
    for i in [install(), with_oidc()] {
        let out = fortd_toml(&fortd_config(&i).unwrap()).unwrap();
        assert!(!out.contains("deny_mode"), "{out}");
        assert!(load_str(&out, "fortd.toml", &Env::default()).is_ok());
    }
}
