//! `fort admin local finalize` after `fort up --local-delivery handoff` (M25e) on the scripted
//! host: the staged account stays pending until finalize, finalize is idempotent and root only,
//! a setup finished at a newer epoch is `superseded` with nothing activated, a pending account at
//! another epoch is never complete (another administrator or not), and the state call changes
//! nothing.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/local_host.rs"]
mod local_host;

use fake_sys::{FakeSys, Root, run, with_ctx};
use fort_cli::ops::up::local_finalize;
use fort_cli::ops::up::local_rpc::{DeliveryState, LocalRpc};
use fort_cli::ops::up::{UpError, UpOptions};
use fort_core::PrincipalId;
use local_host::{fresh, local_opts};

fn handoff_opts() -> UpOptions {
    let mut o = local_opts();
    o.local.handoff = true;
    o.local.handoff_dir = Some("/var/lib/fort-onboarding/handoff".into());
    o
}

/// A handoff install: the administrator staged at epoch 1, pending.
fn staged() -> (Root, FakeSys, PrincipalId) {
    let (root, fake) = fresh();
    run(&fake, &root, &handoff_opts()).0.unwrap();
    fake.tick();
    let id = fake
        .1
        .admin
        .state
        .lock()
        .unwrap()
        .local
        .accounts
        .first()
        .unwrap()
        .id;
    (root, fake, id)
}

fn finalize(fake: &FakeSys, root: &Root, id: &PrincipalId, epoch: i64) -> Result<String, UpError> {
    let mut out = Vec::new();
    with_ctx(fake, root, |ctx| {
        local_finalize::finalize(ctx, &id.to_string(), epoch, &mut out)
    })?;
    Ok(String::from_utf8(out).unwrap())
}

fn state(fake: &FakeSys, id: &PrincipalId) -> DeliveryState {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(fake.1.admin.delivery_state(id)).unwrap().state
}

// contract: AUTH-015
#[test]
fn local_no_usable_credential_until_finalize() {
    let (root, fake, id) = staged();
    // The handoff file exists by design, but the account is pending: its password cannot sign in.
    assert_eq!(state(&fake, &id), DeliveryState::DeliveryPending);
    assert!(!fake.1.admin.state.lock().unwrap().local.accounts[0].active);
    // A later plain `fort up` changes nothing about that.
    run(&fake, &root, &handoff_opts()).0.unwrap();
    assert_eq!(state(&fake, &id), DeliveryState::DeliveryPending);
    // Finalize activates it for its first sign-in.
    assert_eq!(finalize(&fake, &root, &id, 1).unwrap().trim(), "activated");
    assert_eq!(state(&fake, &id), DeliveryState::SetupRequired);
}

// contract: OPS-019
#[test]
fn local_finalize_is_idempotent_and_root_only_on_the_host() {
    let (root, fake, id) = staged();
    assert_eq!(finalize(&fake, &root, &id, 1).unwrap().trim(), "activated");
    assert_eq!(
        finalize(&fake, &root, &id, 1).unwrap().trim(),
        "already active"
    );
    assert_eq!(fake.1.admin.state.lock().unwrap().local.finalizes, 2);

    let (root, fake, id) = staged();
    let fake = fake.not_root();
    let e = finalize(&fake, &root, &id, 1).unwrap_err();
    assert!(e.to_string().contains("needs root"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.finalizes, 0);
    // A bad id or epoch is a usage error before anything runs.
    let (root, fake, _) = staged();
    let mut out = Vec::new();
    let bad = with_ctx(&fake, &root, |ctx| {
        local_finalize::finalize(ctx, "x", 1, &mut out)
    });
    assert_eq!(bad.unwrap_err().exit_code(), 2);
}

// contract: OPS-019
#[test]
fn local_finalize_superseded_after_setup_on_the_host() {
    let (root, fake, id) = staged();
    finalize(&fake, &root, &id, 1).unwrap();
    // The person signed in and chose a password: the account moved to a newer epoch.
    {
        let mut s = fake.1.admin.state.lock().unwrap();
        let a = &mut s.local.accounts[0];
        a.epoch = 2;
        a.completed = true;
    }
    let before = format!("{:?}", fake.1.admin.state.lock().unwrap().local.accounts);
    let out = finalize(&fake, &root, &id, 1).unwrap();
    assert_eq!(
        out.trim(),
        "superseded: the account is already past delivery"
    );
    let after = format!("{:?}", fake.1.admin.state.lock().unwrap().local.accounts);
    assert_eq!(before, after, "nothing activated or changed");
}

// contract: OPS-019
#[test]
fn local_finalize_not_superseded_while_pending_with_another_admin_on_the_host() {
    let (root, fake, id) = staged();
    // An interrupted root reset left the account pending at epoch 2; another administrator
    // exists on the install.
    {
        let mut s = fake.1.admin.state.lock().unwrap();
        s.local.foreign_admin = true;
        s.local.accounts[0].epoch = 2;
    }
    let e = finalize(&fake, &root, &id, 1).unwrap_err();
    assert!(
        e.to_string()
            .contains(&format!("fort admin local reset {id}")),
        "{e}"
    );
    assert!(e.to_string().contains("pending at another epoch"), "{e}");
    assert_eq!(state(&fake, &id), DeliveryState::DeliveryPending);
}

#[test]
fn local_finalize_state_call_has_no_side_effects() {
    // Every stale-epoch branch: pending elsewhere, superseded, reset required, not found.
    let (root, fake, id) = staged();
    let record = root.read("/var/lib/fort/install.json");
    let snapshot = || format!("{:?}", fake.1.admin.state.lock().unwrap().local.accounts);
    fake.1.admin.state.lock().unwrap().local.accounts[0].epoch = 2;
    for (completed, active, disabled) in [
        (false, false, false),
        (true, true, false),
        (false, false, true),
    ] {
        {
            let mut s = fake.1.admin.state.lock().unwrap();
            let a = &mut s.local.accounts[0];
            (a.completed, a.active, a.disabled) = (completed, active, disabled);
        }
        let before = snapshot();
        let _ = finalize(&fake, &root, &id, 1);
        assert_eq!(snapshot(), before);
    }
    let unknown: PrincipalId = "01H00000000000000000000099".parse().unwrap();
    let before = snapshot();
    assert!(finalize(&fake, &root, &unknown, 1).is_err());
    assert_eq!(snapshot(), before);
    assert_eq!(root.read("/var/lib/fort/install.json"), record);
    let s = fake.1.admin.state.lock().unwrap();
    assert!(
        s.local
            .calls
            .iter()
            .all(|c| !c.starts_with("stage:reissue"))
    );
}
