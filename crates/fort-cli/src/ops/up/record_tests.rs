use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use fort_config::install_record::FirewallMode;

use super::super::super::keys::Ids;
use super::super::super::prereq::Ipv4Net;
use super::super::super::prereq::Source;
use super::*;

fn params(ids: HostIds) -> Params {
    Params {
        hostname: super::super::hostname::Hostname {
            name: "fort-test".into(),
            source: super::super::hostname::HostnameSource::Etc,
        },
        docker0_ip: Ipv4Addr::new(172, 17, 0, 1),
        api_addr: (Ipv4Addr::new(10, 0, 1, 12), Source::Recorded),
        api_names: vec![],
        tools_subnet: (Ipv4Net::parse("172.30.0.0/24").unwrap(), Source::Default),
        firewall: FirewallMode::Nftables,
        oidc: None,
        slack: None,
        slack_sources: None,
        step_up: super::super::step_up::StepUp::default(),
        ledger_retention_days: None,
        console: None,
        local: None,
        local_deferred: false,
        record: None,
        ids: Some(ids),
    }
}

#[test]
fn record_permission_drift_repaired() {
    let root = std::env::temp_dir().join(format!("rec{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("var/lib/fort")).unwrap();
    let layout = Layout::new(&root);
    let m = fs::metadata(&root).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    let ids = HostIds {
        root: me,
        fort: me,
        openshell: me,
        fort_icp_gid: me.gid,
    };
    let manifest = Manifest::embedded().unwrap();
    let p = params(ids);
    let backup = Backup {
        layout: &layout,
        owner: me,
        run: TimestampMs::from_millis(1),
    };
    let first = preliminary(
        &p,
        &manifest,
        &[CheckId::Landlock],
        TimestampMs::from_millis(1),
    );
    assert_eq!(first.overrides, ["landlock"]);
    assert_eq!(
        write_record(&backup, &layout, &ids, &first, None).unwrap(),
        Change::Create
    );
    let path = layout.path(INSTALL_RECORD);
    let bytes = fs::read(&path).unwrap();

    // The same contents, a later time, the mode loosened: only the mode is fixed.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let mtime = fs::metadata(&path).unwrap().mtime_nsec();
    let later = preliminary(
        &p,
        &manifest,
        &[CheckId::Landlock],
        TimestampMs::from_millis(9),
    );
    let change = write_record(&backup, &layout, &ids, &later, Some(&first)).unwrap();
    assert_eq!(change, Change::FixPerms);
    let meta = fs::metadata(&path).unwrap();
    assert_eq!((meta.mode() & 0o7777, meta.mtime_nsec()), (0o640, mtime));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let again = write_record(&backup, &layout, &ids, &later, Some(&first)).unwrap();
    assert_eq!(again, Change::Skip);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn record_two_writes_one_run() {
    let root = std::env::temp_dir().join(format!("rec2{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("var/lib/fort")).unwrap();
    let layout = Layout::new(&root);
    let m = fs::metadata(&root).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    let ids = HostIds {
        root: me,
        fort: me,
        openshell: me,
        fort_icp_gid: me.gid,
    };
    let manifest = Manifest::embedded().unwrap();
    let now = TimestampMs::from_millis(5);
    let backup = Backup {
        layout: &layout,
        owner: me,
        run: now,
    };
    let path = layout.path(INSTALL_RECORD);
    let saved = layout.path(&format!("/var/backups/fort/5{INSTALL_RECORD}"));
    let installed = |n: &str| Installed {
        rendered: [("/etc/fort/firewall.nft".to_owned(), format!("sha256:{n}"))].into(),
        ..Installed::default()
    };

    // A completed install, then a run with a changed `--firewall` at the same clock.
    let mut p = params(ids);
    let done = final_record(&preliminary(&p, &manifest, &[], now), &installed("a"));
    write_record(&backup, &layout, &ids, &done, None).unwrap();
    let completed = fs::read(&path).unwrap();
    p.record = Some(done.clone());
    p.firewall = FirewallMode::None;
    let pre = preliminary(&p, &manifest, &[], now);
    let written = pre.to_json().unwrap().into_bytes();
    write_record(&backup, &layout, &ids, &pre, Some(&done)).unwrap();
    let fin = final_record(&pre, &installed("b"));
    let change = write_final(&backup, &ids, &fin, Some(&done), Some(&written)).unwrap();
    assert_eq!(change, Change::Update { diff: None });
    assert_eq!(fs::read(&saved).unwrap(), completed);
    assert_eq!(
        InstallRecord::parse(&fs::read_to_string(&path).unwrap()).unwrap(),
        fin
    );
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o640);

    // S04 kept the file: S24 makes the one backup.
    fs::remove_dir_all(layout.path("/var/backups")).unwrap();
    let before = fs::read(&path).unwrap();
    let next = final_record(&fin, &installed("c"));
    write_final(&backup, &ids, &next, Some(&fin), None).unwrap();
    assert_eq!(fs::read(&saved).unwrap(), before);

    // The file changed between S04 and S24: exit 1, the file untouched.
    fs::write(&path, b"{}").unwrap();
    let e = write_final(&backup, &ids, &fin, Some(&done), Some(&written)).unwrap_err();
    assert_eq!(e.exit_code(), 1);
    assert_eq!(fs::read(&path).unwrap(), b"{}");
    let _ = fs::remove_dir_all(&root);
}

// The dry run predicts every field of `install.json` (impl-plan "Every InstallRecord field"):
// a field added to the record fails here until it has a row in that table and a prediction in
// `plan_final`.
#[test]
fn install_record_fields_are_all_in_the_prediction_table() {
    let rec = preliminary(
        &params(HostIds {
            root: Ids { uid: 0, gid: 0 },
            fort: Ids { uid: 1, gid: 1 },
            openshell: Ids { uid: 2, gid: 2 },
            fort_icp_gid: 3,
        }),
        &Manifest::embedded().unwrap(),
        &[],
        TimestampMs::from_millis(0),
    );
    let json = serde_json::to_value(&rec).unwrap();
    let mut keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "api_addr",
            "docker0_ip",
            "firewall",
            "fort_version",
            "held_packages",
            "inputs",
            "openshell_version",
            "overrides",
            "previous",
            "rendered",
            "time_wait_unit",
            "tools_subnet",
            "updated_at",
        ]
    );
}

/// A record whose every field holds `tag` (SPA-525's two-record fixture).
fn sample(tag: &str, firewall: FirewallMode) -> InstallRecord {
    use fort_config::install_record::{
        RecordedConsole, RecordedLocal, RecordedSlack, RecordedStepUp,
    };
    InstallRecord {
        fort_version: format!("{tag}-fort"),
        openshell_version: format!("{tag}-openshell"),
        previous: Previous {
            fort_version: Some(format!("{tag}-prev")),
            openshell_version: None,
        },
        docker0_ip: format!("{tag}-docker0"),
        api_addr: format!("{tag}-api"),
        tools_subnet: format!("{tag}-subnet"),
        firewall,
        rendered: [(format!("/{tag}"), format!("sha256:{tag}"))].into(),
        held_packages: vec![format!("{tag}-pkg")],
        time_wait_unit: Some(format!("{tag}-wait")),
        overrides: vec![format!("{tag}-override")],
        inputs: Some(RecordedInputs {
            api_names: vec![format!("{tag}.internal")],
            oidc: Some(RecordedOidc {
                issuer: format!("https://{tag}.example.test"),
                client_id: format!("{tag}-client"),
                audience: Some(format!("{tag}-aud")),
                groups_claim: None,
            }),
            console_enabled: Some(true),
            console: Some(RecordedConsole {
                listen: "127.0.0.1:7460".parse().unwrap(),
                public_url: format!("https://{tag}.console.test"),
                tls_cert: None,
                tls_key: None,
                environment_name: Some(tag.to_owned()),
                oidc_client_id: None,
                oidc_client_secret_file: None,
            }),
            slack: Some(RecordedSlack {
                app_id: format!("{tag}-app"),
                team_id: format!("{tag}-team"),
                default_channel: format!("{tag}-chan"),
            }),
            step_up: Some(RecordedStepUp {
                client_id: Some(format!("{tag}-step-up")),
                secret_installed: tag == "before",
            }),
            ledger_retention_days: Some(if tag == "before" { 30 } else { 45 }),
            local_auth: (tag == "before").then(|| RecordedLocal {
                admin_username: format!("{tag}-admin"),
            }),
        }),
        updated_at: format!("{tag}-time"),
    }
}

#[test]
fn restored_settings_takes_only_fortd_toml_inputs() {
    let this = sample("this", FirewallMode::Nftables);
    let before = sample("before", FirewallMode::None);
    let got = restored_settings(&this, &before);
    let (gi, bi, ti) = (
        got.inputs.clone().unwrap(),
        before.inputs.clone().unwrap(),
        this.inputs.clone().unwrap(),
    );
    // What `fortd.toml` is rendered from comes from `before`.
    assert_eq!(got.api_addr, before.api_addr);
    assert_eq!(gi.oidc, bi.oidc);
    assert_eq!(gi.slack, bi.slack);
    assert_eq!(gi.step_up, bi.step_up);
    assert_eq!(gi.ledger_retention_days, bi.ledger_retention_days);
    assert_eq!(gi.console, bi.console);
    assert_eq!(gi.console_enabled, bi.console_enabled);
    assert_eq!(gi.local_auth, bi.local_auth);
    // Everything else stays this run's.
    assert_eq!(gi.api_names, ti.api_names);
    let rest = InstallRecord {
        api_addr: this.api_addr.clone(),
        inputs: this.inputs.clone(),
        ..got.clone()
    };
    assert_eq!(rest, this);

    // An earlier record without `inputs` leaves those five unset.
    let bare = InstallRecord {
        inputs: None,
        ..before
    };
    let gi = restored_settings(&this, &bare).inputs.unwrap();
    assert_eq!(
        (
            gi.oidc,
            gi.slack,
            gi.step_up,
            gi.ledger_retention_days,
            gi.console,
            gi.console_enabled
        ),
        (None, None, None, None, None, None)
    );
    assert_eq!(gi.api_names, ti.api_names);
}

// contract: OPS-001
#[test]
fn restored_settings_restores_the_console_marker_with_the_console_settings() {
    use super::super::console::{ConsoleFlags, resolve};
    let mut on = sample("before", FirewallMode::Nftables);
    let mut off = sample("this", FirewallMode::Nftables);
    // An enabled installation, then a run that turned the console off.
    on.inputs.as_mut().unwrap().console_enabled = Some(true);
    {
        let i = off.inputs.as_mut().unwrap();
        (i.console, i.console_enabled) = (None, Some(false));
    }
    let back = restored_settings(&off, &on);
    let i = back.inputs.clone().unwrap();
    assert_eq!(i.console_enabled, Some(true));
    assert!(i.console.is_some());
    assert!(
        resolve(&ConsoleFlags::default(), Some(&back))
            .unwrap()
            .is_some(),
        "a plain rerun keeps it on"
    );
    // A console-off installation, then a run that turned it on and failed.
    let mut was_off = sample("before", FirewallMode::Nftables);
    {
        let i = was_off.inputs.as_mut().unwrap();
        (i.console, i.console_enabled) = (None, Some(false));
    }
    let mut tried = sample("this", FirewallMode::Nftables);
    tried.inputs.as_mut().unwrap().console_enabled = Some(true);
    let back = restored_settings(&tried, &was_off);
    let i = back.inputs.clone().unwrap();
    assert_eq!(
        (i.console.is_some(), i.console_enabled),
        (false, Some(false))
    );
    assert!(
        resolve(&ConsoleFlags::default(), Some(&back))
            .unwrap()
            .is_none(),
        "a plain rerun stays off"
    );
}
