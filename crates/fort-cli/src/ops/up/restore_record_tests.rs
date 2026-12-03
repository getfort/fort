use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use fort_config::console::ConsoleConfig;
use fort_config::install_record::{
    FirewallMode, Previous, RecordedConsole, RecordedInputs, RecordedOidc, RecordedSlack,
    RecordedStepUp,
};

use super::*;
use crate::ops::fsops::Change;
use crate::ops::keys::Ids;
use crate::ops::render_files::{InstallInputs, OidcInputs, fortd_config, fortd_toml};

/// The record S04 would leave for the plain install: an issuer with `audience` and
/// `groups_claim` unset and no retention, so the rendered defaults are what is compared.
fn base() -> InstallRecord {
    InstallRecord {
        fort_version: "0.1.0".into(),
        openshell_version: "0.1.5".into(),
        previous: Previous::default(),
        docker0_ip: "172.17.0.1".into(),
        api_addr: "10.0.1.12".into(),
        tools_subnet: "172.30.0.0/24".into(),
        firewall: FirewallMode::Nftables,
        rendered: std::collections::BTreeMap::new(),
        held_packages: vec![],
        time_wait_unit: None,
        overrides: vec![],
        inputs: Some(RecordedInputs {
            api_names: vec![],
            oidc: Some(RecordedOidc {
                issuer: "https://idp.example.test".into(),
                client_id: "fort-cli".into(),
                audience: None,
                groups_claim: None,
            }),
            console_enabled: Some(false),
            console: None,
            slack: None,
            step_up: None,
            ledger_retention_days: None,
            local_auth: None,
        }),
        updated_at: "2026-11-15T00:00:00Z".into(),
    }
}

/// `fortd.toml` as S13 renders it for [`base`], built without [`expected`].
fn rendered() -> Vec<u8> {
    let mut cfg = fortd_config(&InstallInputs {
        api_addr: "10.0.1.12".parse().unwrap(),
        docker0_ip: "172.17.0.1".parse().unwrap(),
        oidc: Some(OidcInputs {
            issuer: "https://idp.example.test".into(),
            client_id: "fort-cli".into(),
            audience: None,
            groups_claim: None,
        }),
        slack: None,
        step_up_client_id: None,
        step_up_secret: false,
        ledger_retention_days: None,
        console: None,
        local: false,
    })
    .unwrap();
    cfg.toolhost.subnet = "172.30.0.0/24".into();
    fortd_toml(&cfg).unwrap().into_bytes()
}

fn with(f: impl FnOnce(&mut InstallRecord, &mut RecordedInputs)) -> InstallRecord {
    let mut r = base();
    let mut i = r.inputs.take().unwrap();
    f(&mut r, &mut i);
    r.inputs = Some(i);
    r
}

/// Records that each differ from [`base`] in one setting, with the flag that setting names.
fn one_change_each() -> Vec<(InstallRecord, &'static str)> {
    vec![
        (with(|r, _| r.api_addr = "10.0.1.13".into()), API),
        (
            with(|_, i| {
                if let Some(o) = i.oidc.as_mut() {
                    o.groups_claim = Some("roles".into());
                }
            }),
            OIDC,
        ),
        (with(|_, i| i.oidc = None), OIDC),
        (
            with(|_, i| {
                i.slack = Some(RecordedSlack {
                    app_id: "A0".into(),
                    team_id: "T0".into(),
                    default_channel: "C0".into(),
                });
            }),
            SLACK,
        ),
        (
            with(|_, i| {
                i.step_up = Some(RecordedStepUp {
                    client_id: Some("step".into()),
                    secret_installed: false,
                });
            }),
            STEP_UP_ID,
        ),
        (
            with(|_, i| {
                i.step_up = Some(RecordedStepUp {
                    client_id: None,
                    secret_installed: true,
                });
            }),
            STEP_UP_SECRET,
        ),
        (with(|_, i| i.ledger_retention_days = Some(45)), RETENTION),
        (
            with(|_, i| {
                i.console = Some(RecordedConsole {
                    listen: "127.0.0.1:7460".parse().unwrap(),
                    public_url: "https://console.example.test".into(),
                    tls_cert: None,
                    tls_key: None,
                    environment_name: None,
                    oidc_client_id: None,
                    oidc_client_secret_file: None,
                });
            }),
            CONSOLE,
        ),
    ]
}

#[test]
fn stale_flags_names_each_differing_key() {
    let toml = rendered();
    assert_eq!(stale_flags(&base(), &toml), Some(vec![]), "defaults match");
    for (rec, flag) in one_change_each() {
        assert_eq!(stale_flags(&rec, &toml), Some(vec![flag]), "{flag}");
    }
    assert_eq!(stale_flags(&base(), b"not = [toml"), None);
    let bad_addr = with(|r, _| r.api_addr = "nowhere".into());
    assert_eq!(stale_flags(&bad_addr, &toml), None);
}

/// A temp layout holding `install.json` as `bytes` (`None`: no file), and its owner.
fn host(name: &str, bytes: Option<&[u8]>) -> (Layout, HostIds) {
    let root = std::env::temp_dir().join(format!("rfix{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("var/lib/fort")).unwrap();
    let layout = Layout::new(&root);
    if let Some(b) = bytes {
        fs::write(layout.path(INSTALL_RECORD), b).unwrap();
    }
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
    (layout, ids)
}

fn prelim(rec: InstallRecord, written: Option<Vec<u8>>) -> Prelim {
    Prelim {
        rec,
        written,
        change: Change::Skip,
    }
}

#[test]
fn fix_outcomes() {
    let before = base();
    let this = with(|r, i| {
        r.overrides = vec!["landlock".into()];
        i.ledger_retention_days = Some(45);
    });
    let written = this.to_json().unwrap().into_bytes();
    let fixed = super::super::super::record::restored_settings(&this, &before);
    let read = |l: &Layout| fs::read(l.path(INSTALL_RECORD)).unwrap();

    // No earlier record: nothing to put back.
    let (l, ids) = host("none", Some(&written));
    let p = prelim(this.clone(), Some(written.clone()));
    let state = RecordState {
        before: None,
        prelim: &p,
    };
    assert_eq!(
        fix(&l, &ids, &state),
        (RecordFix::NoEarlier, Some(this.clone()))
    );
    assert_eq!(read(&l), written);

    // S04 kept the earlier file: its settings already are the earlier ones.
    let (l, ids) = host("kept", Some(b"earlier"));
    let p = prelim(before.clone(), None);
    let state = RecordState {
        before: Some(&before),
        prelim: &p,
    };
    assert_eq!(
        fix(&l, &ids, &state),
        (RecordFix::Unchanged, Some(before.clone()))
    );
    assert_eq!(read(&l), b"earlier");

    // Someone else changed the file: left alone.
    let (l, ids) = host("changed", Some(b"someone else"));
    let p = prelim(this.clone(), Some(written.clone()));
    let state = RecordState {
        before: Some(&before),
        prelim: &p,
    };
    assert_eq!(fix(&l, &ids, &state), (RecordFix::Changed, None));
    assert_eq!(read(&l), b"someone else");

    // The file holds what S04 wrote: the settings go back, root:fort 0640.
    let (l, ids) = host("fixed", Some(&written));
    assert_eq!(
        fix(&l, &ids, &state),
        (RecordFix::Fixed, Some(fixed.clone()))
    );
    assert_eq!(read(&l), fixed.to_json().unwrap().into_bytes());
    let mode = fs::metadata(l.path(INSTALL_RECORD))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o640);

    // The file cannot be read: the fix fails and says why.
    let (l, ids) = host("failed", None);
    fs::create_dir(l.path(INSTALL_RECORD)).unwrap();
    let (got, rec) = fix(&l, &ids, &state);
    assert!(matches!(got, RecordFix::Failed(_)), "{got:?}");
    assert_eq!(rec, None);
}

#[test]
fn line_for_each_outcome() {
    let flags = [RETENTION];
    let got = |f: &RecordFix, s: Option<&[&'static str]>| line(f, s).unwrap_or_default();
    assert!(got(&RecordFix::Fixed, Some(&[])).contains("renders it again"));
    assert!(got(&RecordFix::Unchanged, Some(&flags)).contains("still records settings"));
    assert_eq!(line(&RecordFix::NoEarlier, Some(&[])), None);
    let no_earlier = got(&RecordFix::NoEarlier, Some(&flags));
    assert!(no_earlier.contains("no earlier"), "{no_earlier}");
    assert!(no_earlier.contains(RETENTION), "{no_earlier}");
    assert!(got(&RecordFix::NoEarlier, None).contains("could not be compared"));
    assert!(got(&RecordFix::Fixed, None).contains("could not be compared"));
    assert!(got(&RecordFix::Changed, None).contains("changed during this run"));
    assert!(got(&RecordFix::Failed("x".into()), None).contains("could not be corrected"));
}

// contract: OPS-001
#[test]
fn expected_console_follows_the_recorded_marker() {
    // An enabled marker with no stored settings stands for the safe defaults, as `fort up` resolves it.
    let on = with(|_, i| i.console_enabled = Some(true));
    let cfg = expected(&on).unwrap();
    assert!(
        cfg.console.enabled,
        "an enabled marker renders an enabled console"
    );
    assert_eq!(cfg.console.listen, ConsoleConfig::default().listen);
    // Recorded off, and an old record with neither marker nor settings (an ambiguous opt-out), stay off.
    let off = with(|_, i| i.console_enabled = Some(false));
    assert!(!expected(&off).unwrap().console.enabled);
    let legacy = with(|_, i| i.console_enabled = None);
    assert!(!expected(&legacy).unwrap().console.enabled);
}
