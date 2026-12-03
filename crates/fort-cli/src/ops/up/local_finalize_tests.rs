//! `fort admin local finalize`'s decision (M25e): activation and repeat finalization succeed, a
//! stale epoch asks the account's own state, and only `SETUP_REQUIRED` or `ACTIVE` above the
//! recorded epoch is `superseded`. Every other answer fails and activates nothing.

#![allow(clippy::unwrap_used, clippy::unnecessary_wraps)]

use std::sync::Mutex;

use tonic::Code;

use super::*;
use crate::ops::up::admin::AdminError;
use crate::ops::up::local_rpc::{STALE_EPOCH_REASON, StageRequest, Staged};

const EPOCH: i64 = 4;

/// A fake that answers finalize and the state call as scripted and counts every call.
struct Script {
    finalize: Result<Finalized, FinalizeError>,
    state: Result<Delivery, AdminError>,
    calls: Mutex<Vec<&'static str>>,
}

fn stale() -> FinalizeError {
    FinalizeError {
        code: Some(Code::FailedPrecondition),
        reason: STALE_EPOCH_REASON.into(),
        text: AdminError("FailedPrecondition: not pending".into()),
    }
}

fn script(
    finalize: Result<Finalized, FinalizeError>,
    state: Result<Delivery, AdminError>,
) -> Script {
    Script {
        finalize,
        state,
        calls: Mutex::new(Vec::new()),
    }
}

#[tonic::async_trait]
impl LocalRpc for Script {
    async fn stage(&self, _: StageRequest) -> Result<Staged, AdminError> {
        self.calls.lock().unwrap().push("stage");
        Err(AdminError("finalize never stages".into()))
    }
    async fn finalize(&self, _: &PrincipalId, _: i64) -> Result<Finalized, FinalizeError> {
        self.calls.lock().unwrap().push("finalize");
        self.finalize.clone()
    }
    async fn delivery_state(&self, _: &PrincipalId) -> Result<Delivery, AdminError> {
        self.calls.lock().unwrap().push("state");
        self.state.clone()
    }
}

fn id() -> PrincipalId {
    PrincipalId::parse_upper("01HAAAAAAAAAAAAAAAAAAAAAAA").unwrap()
}

fn run_on(s: &Script) -> Result<Done, UpError> {
    let rt = tokio::runtime::Runtime::new().unwrap();
    run(rt.handle(), s, &id(), EPOCH)
}

fn at(state: DeliveryState, epoch: i64) -> Result<Delivery, AdminError> {
    Ok(Delivery { state, epoch })
}

fn names_reset(r: &Result<Done, UpError>) -> bool {
    matches!(r, Err(UpError::Failed(m)) if m.contains("fort admin local reset"))
}

#[test]
fn local_finalize_is_idempotent_and_root_only() {
    // Activation, then the same call again: both succeed, neither asks the state.
    let first = script(Ok(Finalized::Activated), at(DeliveryState::Active, 9));
    assert_eq!(run_on(&first).unwrap(), Done::Activated);
    let again = script(Ok(Finalized::AlreadyActive), at(DeliveryState::Active, 9));
    assert_eq!(run_on(&again).unwrap(), Done::AlreadyActive);
    assert_eq!(*again.calls.lock().unwrap(), ["finalize"]);
    assert_eq!(Done::Activated.text(), "activated");
    assert_eq!(Done::AlreadyActive.text(), "already active");
}

#[test]
fn local_finalize_superseded_after_setup_activates_nothing() {
    for state in [DeliveryState::SetupRequired, DeliveryState::Active] {
        let s = script(Err(stale()), at(state, EPOCH + 1));
        assert_eq!(run_on(&s).unwrap(), Done::Superseded, "{state:?}");
        // Finalize was refused; the state call only read: nothing else ran.
        assert_eq!(*s.calls.lock().unwrap(), ["finalize", "state"]);
    }
    assert!(Done::Superseded.text().starts_with("superseded"));
}

#[test]
fn local_finalize_maps_every_state() {
    // Only SETUP_REQUIRED or ACTIVE above the recorded epoch is superseded.
    let refused = [
        at(DeliveryState::DeliveryPending, EPOCH + 1),
        at(DeliveryState::DeliveryPending, EPOCH),
        at(DeliveryState::ResetRequired, EPOCH + 1),
        at(DeliveryState::Disabled, EPOCH + 1),
        at(DeliveryState::NotFound, 0),
        at(DeliveryState::SetupRequired, EPOCH),
        at(DeliveryState::Active, EPOCH),
        at(DeliveryState::Active, EPOCH - 1),
        // An unknown future state reaches the CLI as an error from the state call.
        Err(AdminError(
            "the server returned an unknown delivery state".into(),
        )),
    ];
    for state in refused {
        let s = script(Err(stale()), state.clone());
        let r = run_on(&s);
        assert!(names_reset(&r), "{state:?} -> {r:?}");
    }
    // RESET_REQUIRED says the credentials were revoked.
    let s = script(Err(stale()), at(DeliveryState::ResetRequired, EPOCH + 1));
    assert!(matches!(run_on(&s), Err(UpError::Failed(m)) if m.contains("revoked")));
    // A failure that is not a stale epoch never reaches the state call and never succeeds.
    for e in [
        FinalizeError::other("fortd is not answering"),
        FinalizeError {
            code: Some(Code::FailedPrecondition),
            reason: "local_accounts_off".into(),
            text: AdminError("off".into()),
        },
        FinalizeError {
            code: Some(Code::NotFound),
            reason: String::new(),
            text: AdminError("NotFound".into()),
        },
    ] {
        let s = script(Err(e), at(DeliveryState::Active, EPOCH + 1));
        assert!(names_reset(&run_on(&s)));
        assert_eq!(*s.calls.lock().unwrap(), ["finalize"]);
    }
}

#[test]
fn local_finalize_not_superseded_while_pending_with_another_admin() {
    // An interrupted root reset left the target pending at another epoch; whether another
    // administrator exists is not asked and cannot make this complete.
    let s = script(Err(stale()), at(DeliveryState::DeliveryPending, EPOCH + 1));
    let r = run_on(&s);
    assert!(names_reset(&r), "{r:?}");
    assert!(!matches!(r, Ok(Done::Superseded)));
}
