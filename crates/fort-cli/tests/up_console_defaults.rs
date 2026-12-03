//! SPA-515: fresh default-on, durable off, conservative legacy migration and early refusal.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;

use console_host::{TOML, oidc, record, refused};
use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::up::{ConsoleFlags, StepReport, UpOptions};
use fort_config::install_record::INSTALL_RECORD;
use serde_json::{Value, json};

fn options() -> UpOptions {
    UpOptions {
        oidc: Some(oidc()),
        ..UpOptions::default()
    }
}

fn installed() -> (Root, FakeSys) {
    let root = Root::new();
    let host = FakeSys::fresh_ubuntu();
    run(&host, &root, &options()).0.unwrap();
    host.tick();
    (root, host)
}

fn enabled(root: &Root) -> bool {
    let config: toml::Value = toml::from_str(&root.read(TOML)).unwrap();
    config
        .get("console")
        .unwrap()
        .get("enabled")
        .unwrap()
        .as_bool()
        .unwrap()
}

fn raw_record(root: &Root) -> Value {
    serde_json::from_str(&root.read(INSTALL_RECORD)).unwrap()
}

fn write_record(root: &Root, value: &Value) {
    fs::write(
        root.0.path(INSTALL_RECORD),
        serde_json::to_string_pretty(value).unwrap(),
    )
    .unwrap();
}

#[test]
fn spa_515_fresh_plain_install_enables_safe_console_and_repeats() {
    // contract: OPS-001
    // contract: CON-006
    let (root, host) = installed();
    assert!(enabled(&root));
    let console = record(&root).inputs.unwrap().console.unwrap();
    assert_eq!(console.listen.to_string(), "127.0.0.1:7451");
    assert_eq!(console.public_url, "http://127.0.0.1:7451");
    assert!(console.tls_key.is_none());
    assert_eq!(raw_record(&root)["inputs"]["console_enabled"], true);
    let config = root.read(TOML);
    let reports = run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(reports.iter().all(StepReport::all_skip));
    assert_eq!(root.read(TOML), config);
}

#[test]
fn spa_515_opt_out_is_recorded_survives_rerun_and_can_be_reenabled() {
    // contract: OPS-001
    let (root, host) = installed();
    let off = UpOptions {
        console: ConsoleFlags {
            enable: Some(false),
            ..ConsoleFlags::default()
        },
        ..UpOptions::default()
    };
    run(&host, &root, &off).0.unwrap();
    assert!(!enabled(&root));
    assert_eq!(raw_record(&root)["inputs"]["console_enabled"], false);
    assert!(record(&root).inputs.unwrap().console.is_none());
    host.tick();
    run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(!enabled(&root));
    host.tick();
    let on = UpOptions {
        console: ConsoleFlags {
            enable: Some(true),
            ..ConsoleFlags::default()
        },
        ..UpOptions::default()
    };
    run(&host, &root, &on).0.unwrap();
    assert!(enabled(&root));
    assert_eq!(raw_record(&root)["inputs"]["console_enabled"], true);
}

#[test]
fn spa_515_legacy_absence_preserves_off_and_explicit_enable_works() {
    // contract: OPS-001
    let (root, host) = installed();
    let mut old = raw_record(&root);
    let inputs = old["inputs"].as_object_mut().unwrap();
    inputs.remove("console");
    inputs.remove("console_enabled");
    write_record(&root, &old);
    run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(!enabled(&root), "old absence may be a deliberate opt-out");
    host.tick();
    let on = console_host::cli(&["--console"]).unwrap();
    run(&host, &root, &on).0.unwrap();
    assert!(enabled(&root));
}

#[test]
fn spa_515_legacy_record_without_inputs_stays_off() {
    let (root, host) = installed();
    let mut old = raw_record(&root);
    old.as_object_mut().unwrap().remove("inputs");
    write_record(&root, &old);
    run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(!enabled(&root));
}

#[test]
fn spa_515_new_enabled_marker_without_settings_uses_defaults() {
    let (root, host) = installed();
    let mut value = raw_record(&root);
    value["inputs"]["console_enabled"] = true.into();
    value["inputs"].as_object_mut().unwrap().remove("console");
    write_record(&root, &value);
    run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(enabled(&root));
    assert_eq!(
        record(&root).inputs.unwrap().console.unwrap().listen.port(),
        7451
    );
}

#[test]
fn spa_515_legacy_enabled_settings_are_preserved_without_marker() {
    // contract: OPS-001
    let (root, host) = console_host::with_console();
    let before = record(&root).inputs.unwrap().console.unwrap();
    let mut value = raw_record(&root);
    value["inputs"]
        .as_object_mut()
        .unwrap()
        .remove("console_enabled");
    write_record(&root, &value);
    run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(enabled(&root));
    assert_eq!(record(&root).inputs.unwrap().console.unwrap(), before);
}

#[test]
fn spa_515_fresh_console_settings_do_not_need_redundant_enable() {
    let root = Root::new();
    let host = FakeSys::fresh_ubuntu();
    let mut opts = options();
    opts.console.environment_name = Some("onboarding".into());
    run(&host, &root, &opts).0.unwrap();
    assert!(enabled(&root));
    assert_eq!(
        record(&root)
            .inputs
            .unwrap()
            .console
            .unwrap()
            .environment_name,
        Some("onboarding".into())
    );
}

#[test]
fn spa_515_missing_oidc_refuses_before_mutation_including_dry_run() {
    // contract: OPS-005
    for dry_run in [false, true] {
        let root = Root::new();
        let host = FakeSys::fresh_ubuntu();
        let opts = UpOptions {
            dry_run,
            ..UpOptions::default()
        };
        let error = refused(&host, &root, &opts, 2);
        host.assert_read_only();
        assert!(host.mutating().is_empty());
        assert!(
            error.contains("OIDC") && error.contains("--no-console"),
            "{error}"
        );
    }
}

#[test]
fn spa_515_explicit_off_needs_no_oidc_and_stays_off() {
    let root = Root::new();
    let host = FakeSys::fresh_ubuntu();
    let off = console_host::cli(&["--no-console"]).unwrap();
    run(&host, &root, &off).0.unwrap();
    assert!(!enabled(&root));
    assert_eq!(raw_record(&root)["inputs"]["console_enabled"], false);
    host.tick();
    run(&host, &root, &UpOptions::default()).0.unwrap();
    assert!(!enabled(&root));
}

#[test]
fn spa_515_contradictory_record_refuses_without_mutation() {
    // contract: OPS-005
    let (root, host) = installed();
    let mut contradictory = raw_record(&root);
    contradictory["inputs"]["console_enabled"] = json!(false);
    // Keep the enabled settings beside the explicit false marker.
    contradictory["inputs"]["console"] =
        serde_json::to_value(record(&root).inputs.unwrap().console.unwrap_or_else(|| {
            fort_config::install_record::RecordedConsole {
                listen: "127.0.0.1:7451".parse().unwrap(),
                public_url: "http://127.0.0.1:7451".into(),
                tls_cert: None,
                tls_key: None,
                environment_name: None,
                oidc_client_id: None,
                oidc_client_secret_file: None,
            }
        }))
        .unwrap();
    write_record(&root, &contradictory);
    let error = refused(&host, &root, &UpOptions::default(), 3);
    assert!(
        error.contains("console_enabled") && error.contains("console"),
        "{error}"
    );
}

#[test]
fn spa_515_default_enabled_still_rejects_remote_plain_http_before_mutation() {
    // contract: CON-006
    // contract: API-001
    // contract: OPS-005
    let root = Root::new();
    let host = FakeSys::fresh_ubuntu();
    let mut opts = options();
    opts.console.listen = Some("10.0.1.20:7451".parse().unwrap());
    opts.console.public_url = Some("https://app.example.test".into());
    let error = refused(&host, &root, &opts, 2);
    assert!(error.contains("CON-006"), "{error}");
}
