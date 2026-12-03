use super::*;

/// design/11 §2.3's example, verbatim (no `inputs`).
const DESIGN_EXAMPLE: &str = r#"{
  "fort_version": "0.1.0", "openshell_version": "0.1.5",
  "previous": {"fort_version": null, "openshell_version": null},
  "docker0_ip": "172.17.0.1", "api_addr": "10.0.1.12", "tools_subnet": "172.30.0.0/24",
  "firewall": "nftables",
  "rendered": {
    "/etc/openshell/gateway.toml": "sha256:…",
    "/etc/fort/openshell-gateway.env": "sha256:…",
    "/etc/fort/fortd.toml": "sha256:…",
    "/etc/systemd/system/fortd.service": "sha256:…",
    "/etc/systemd/system/openshell-gateway.service": "sha256:…",
    "/etc/systemd/system/fort-firewall.service": "sha256:…",
    "/etc/fort/firewall.nft": "sha256:…",
    "/etc/systemd/system/systemd-time-wait-sync.service.d/fort.conf": "sha256:…"
  },
  "held_packages": ["docker-ce", "containerd.io"],
  "time_wait_unit": "chrony-wait.service",
  "overrides": [],
  "updated_at": "2026-10-22T10:00:00Z"
}"#;

#[test]
fn spa_515_console_enabled_marker_round_trips_without_changing_legacy_json() {
    // contract: OPS-001
    let mut old = InstallRecord::parse(DESIGN_EXAMPLE).unwrap();
    old.inputs = Some(RecordedInputs::default());
    let original = old.to_json().unwrap();
    assert!(!original.contains("console_enabled"));
    assert_eq!(
        InstallRecord::parse(&original).unwrap().to_json().unwrap(),
        original
    );
    for enabled in [true, false] {
        let mut value: serde_json::Value = serde_json::from_str(&original).unwrap();
        value["inputs"]["console_enabled"] = enabled.into();
        let text = serde_json::to_string(&value).unwrap();
        let parsed = InstallRecord::parse(&text).unwrap();
        let round_trip: serde_json::Value =
            serde_json::from_str(&parsed.to_json().unwrap()).unwrap();
        assert_eq!(round_trip["inputs"]["console_enabled"], enabled);
        assert!(parsed.inputs.unwrap().console.is_none());
    }
}

#[test]
fn install_record_without_slack_round_trips_unchanged() {
    // A record written before Slack existed has no `slack` key and writes back without one, so
    // an existing install's `install.json` does not change; with Slack it round-trips.
    let mut rec = InstallRecord::parse(DESIGN_EXAMPLE).unwrap();
    rec.inputs = Some(RecordedInputs::default());
    let json = rec.to_json().unwrap();
    assert!(!json.contains("slack"), "{json}");
    assert_eq!(InstallRecord::parse(&json).unwrap(), rec);
    rec.inputs.as_mut().unwrap().slack = Some(RecordedSlack {
        app_id: "A0FORT".into(),
        team_id: "T0FORT".into(),
        default_channel: "C0FORT".into(),
    });
    let json = rec.to_json().unwrap();
    assert!(json.contains("\"app_id\": \"A0FORT\""), "{json}");
    assert_eq!(InstallRecord::parse(&json).unwrap(), rec);
}

// contract: OPS-001 (SPA-435: an older record is unchanged; the new inputs round-trip)
#[test]
fn record_without_the_new_inputs_round_trips() {
    let mut rec = InstallRecord::parse(DESIGN_EXAMPLE).unwrap();
    rec.inputs = Some(RecordedInputs::default());
    let json = rec.to_json().unwrap();
    assert!(!json.contains("step_up"), "{json}");
    assert!(!json.contains("ledger_retention_days"), "{json}");
    assert_eq!(InstallRecord::parse(&json).unwrap(), rec);
    let inputs = rec.inputs.as_mut().unwrap();
    inputs.step_up = Some(RecordedStepUp {
        client_id: Some("device-client".into()),
        secret_installed: true,
    });
    inputs.ledger_retention_days = Some(30);
    let json = rec.to_json().unwrap();
    assert!(json.contains("\"secret_installed\": true"), "{json}");
    assert!(json.contains("\"ledger_retention_days\": 30"), "{json}");
    assert_eq!(InstallRecord::parse(&json).unwrap(), rec);
}

#[test]
fn install_record_without_console_round_trips_unchanged() {
    // A record written before the console flags existed has no `console` key and writes back
    // without one, so an existing install's `install.json` does not change.
    let mut rec = InstallRecord::parse(DESIGN_EXAMPLE).unwrap();
    rec.inputs = Some(RecordedInputs::default());
    let json = rec.to_json().unwrap();
    assert!(!json.contains("console"), "{json}");
    assert_eq!(InstallRecord::parse(&json).unwrap(), rec);
    rec.inputs.as_mut().unwrap().console = Some(RecordedConsole {
        listen: "10.0.1.20:7451".parse().unwrap(),
        public_url: "https://app.example.test".into(),
        tls_cert: Some("/etc/fort/console.pem".into()),
        tls_key: Some("/etc/fort/console.key".into()),
        environment_name: None,
        oidc_client_id: Some("console".into()),
        oidc_client_secret_file: Some("/etc/fort/secrets/console.secret".into()),
    });
    let json = rec.to_json().unwrap();
    assert!(json.contains("/etc/fort/console.key"), "{json}");
    assert_eq!(InstallRecord::parse(&json).unwrap(), rec);
}

#[test]
fn install_record_parses_design_example() {
    let rec = InstallRecord::parse(DESIGN_EXAMPLE).unwrap();
    assert_eq!(rec.firewall, FirewallMode::Nftables);
    assert_eq!(rec.rendered.len(), 8);
    assert_eq!(rec.inputs, None);
    assert_eq!(rec.previous, Previous::default());

    // Round trip, with `inputs` set.
    let mut with_inputs = rec.clone();
    with_inputs.inputs = Some(RecordedInputs {
        api_names: vec!["fort.internal".into()],
        oidc: Some(RecordedOidc {
            issuer: "https://idp.example.com".into(),
            client_id: "fort-cli".into(),
            audience: None,
            groups_claim: None,
        }),
        slack: None,
        step_up: None,
        ledger_retention_days: None,
        console_enabled: None,
        console: None,
        local_auth: Some(RecordedLocal {
            admin_username: "admin".into(),
        }),
    });
    // contract: OPS-001
    let json = with_inputs.to_json().unwrap();
    assert!(json.contains("\"local_auth\""), "recorded when on");
    with_inputs.inputs.as_mut().unwrap().local_auth = None;
    assert!(
        !with_inputs.to_json().unwrap().contains("local_auth"),
        "absent when off: an older record reads and writes back byte for byte"
    );
    with_inputs.inputs.as_mut().unwrap().local_auth = Some(RecordedLocal {
        admin_username: "admin".into(),
    });
    for r in [&rec, &with_inputs] {
        let json = r.to_json().unwrap();
        assert!(json.ends_with("}\n"));
        assert_eq!(&InstallRecord::parse(&json).unwrap(), r);
    }

    // Only `updated_at` differs.
    let mut later = rec.clone();
    later.updated_at = "2026-11-01T00:00:00.000Z".into();
    assert!(rec.same_except_time(&later));
    later.overrides = vec!["landlock".into()];
    assert!(!rec.same_except_time(&later));

    // An unknown field is refused, at the top and inside `inputs`.
    let unknown = DESIGN_EXAMPLE.replacen("\"firewall\"", "\"surprise\": 1, \"firewall\"", 1);
    assert!(InstallRecord::parse(&unknown).is_err());
    let json = with_inputs.to_json().unwrap();
    let nested = json.replacen("\"api_names\"", "\"token_file\": \"/x\", \"api_names\"", 1);
    assert!(InstallRecord::parse(&nested).is_err());
}
