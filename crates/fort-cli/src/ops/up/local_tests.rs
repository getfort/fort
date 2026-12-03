//! `--local-auth` resolution (M25d): flags over the record, the console requirement in one
//! place, the recorded username, and the token path closed while local is on.

use fort_config::install_record::{
    FirewallMode, InstallRecord, Previous, RecordedInputs, RecordedLocal,
};

use super::*;
use crate::ops::up::{UpError, UpOptions};

fn opts(enable: Option<bool>, name: Option<&str>) -> UpOptions {
    UpOptions {
        local: LocalFlags {
            enable,
            admin_username: name.map(str::to_owned),
            ..LocalFlags::default()
        },
        ..UpOptions::default()
    }
}

fn recorded(name: &str) -> InstallRecord {
    InstallRecord {
        fort_version: "0.0.0".into(),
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
            local_auth: Some(RecordedLocal {
                admin_username: name.to_owned(),
            }),
            ..RecordedInputs::default()
        }),
        updated_at: "2026-11-16T00:00:00Z".into(),
    }
}

fn name(m: Local) -> String {
    m.mode().unwrap().admin_username.to_string()
}

// contract: OPS-001
#[test]
fn ops_001_local_flags_over_the_record() {
    // Off by default, and with nothing recorded.
    assert_eq!(resolve(&opts(None, None), true, None).unwrap(), Local::Off);
    // On with the default name; a recorded one is kept by a plain re-run; a flag wins.
    assert_eq!(
        name(resolve(&opts(Some(true), None), true, None).unwrap()),
        "admin"
    );
    let rec = recorded("founder");
    assert_eq!(
        name(resolve(&opts(None, None), true, Some(&rec)).unwrap()),
        "founder"
    );
    assert_eq!(
        name(resolve(&opts(None, Some("ops")), true, Some(&rec)).unwrap()),
        "ops"
    );
    // `--no-local-auth` turns it off and says what that means; a username beside it is refused.
    assert_eq!(
        resolve(&opts(Some(false), None), true, Some(&rec)).unwrap(),
        Local::Off
    );
    assert!(off_warning(&opts(Some(false), None), Some(&rec)).is_some());
    assert!(off_warning(&opts(None, None), Some(&rec)).is_none());
    assert!(matches!(
        resolve(&opts(Some(false), Some("ops")), true, Some(&rec)),
        Err(UpError::Usage(_))
    ));
    assert!(matches!(
        resolve(&opts(None, Some("ops")), true, None),
        Err(UpError::Usage(_))
    ));
}

// contract: OPS-019
#[test]
fn ops_019_up_local_requires_console() {
    // M25e: the first `--local-auth` without the console defers the administrator step instead of
    // refusing (the base install of a cloud launch); nothing local is rendered or recorded.
    assert_eq!(
        resolve(&opts(Some(true), None), false, None).unwrap(),
        Local::Deferred
    );
    // A recorded local install with the console now off is still refused, never ignored or
    // deferred, with or without the flag.
    let rec = recorded("admin");
    for o in [opts(None, None), opts(Some(true), None)] {
        assert!(matches!(
            resolve(&o, false, Some(&rec)),
            Err(UpError::Usage(m)) if m.contains("needs the console")
        ));
    }
    // Handoff delivery needs the console too: it never defers.
    let mut h = opts(Some(true), None);
    h.local.handoff = true;
    h.local.handoff_dir = Some("/var/lib/fort-onboarding/handoff".into());
    assert!(matches!(resolve(&h, false, None), Err(UpError::Usage(_))));
}

// contract: OPS-019
#[test]
fn ops_019_local_handoff_flags() {
    let mut h = opts(Some(true), None);
    h.local.handoff = true;
    // Handoff needs an absolute directory.
    assert!(matches!(resolve(&h, true, None), Err(UpError::Usage(_))));
    h.local.handoff_dir = Some("relative/dir".into());
    assert!(matches!(resolve(&h, true, None), Err(UpError::Usage(_))));
    h.local.handoff_dir = Some("/var/lib/fort-onboarding/handoff".into());
    let m = resolve(&h, true, None).unwrap().mode().unwrap();
    assert_eq!(
        m.delivery,
        LocalDelivery::Handoff("/var/lib/fort-onboarding/handoff".into())
    );
    // A directory without handoff, or either flag without local accounts, is refused.
    let mut d = opts(Some(true), None);
    d.local.handoff_dir = Some("/x".into());
    assert!(matches!(resolve(&d, true, None), Err(UpError::Usage(_))));
    let mut off = opts(None, None);
    off.local.handoff = true;
    assert!(matches!(resolve(&off, true, None), Err(UpError::Usage(_))));
    // The default stays M25d's file delivery.
    let file = resolve(&opts(Some(true), None), true, None)
        .unwrap()
        .mode()
        .unwrap();
    assert_eq!(file.delivery, LocalDelivery::File);
}

// contract: OPS-019
#[test]
fn ops_019_local_mode_refuses_the_bootstrap_token_and_bad_names() {
    let mut o = opts(Some(true), None);
    o.reissue_bootstrap_token = true;
    assert!(matches!(resolve(&o, true, None), Err(UpError::Usage(m)) if m.contains("local reset")));
    for bad in ["A", "x", "has space", "-lead", "UPPER", &"a".repeat(64)] {
        assert!(
            matches!(
                resolve(&opts(Some(true), Some(bad)), true, None),
                Err(UpError::Usage(_))
            ),
            "{bad}"
        );
    }
}
