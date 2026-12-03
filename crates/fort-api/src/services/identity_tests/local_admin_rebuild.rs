//! `LocalAdminService` against the live authorisation set (M25d, RBAC-012): a person's
//! permissions work the moment their provisioning returns, with no other identity change; a
//! failed rebuild answers `UNAVAILABLE` and returns no password; a failed finalise leaves the
//! delivery pending; and `reset` then `finalize` recover the person without any other change.

use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, Permission, PrincipalKind,
};
use fort_core::local_auth::{CredentialEpoch, LocalSessionId};
use fort_core::{OrgId, PrincipalId};
use fort_proto::v1 as pb;
use fort_proto::v1::get_local_delivery_state_response::State;
use fort_proto::v1::stage_local_account_request::Mode;
use fort_proto::v1::stage_local_account_response::Outcome;
use fort_store::repos::LocalAccountRepo;
use std::sync::atomic::Ordering;
use tonic::Code;

use super::local_admin::{bootstrap, finalize, ip, pw, stage, state_of, world};
use super::support::{BG, H};

/// A signed-in local person, as the console gives one to the API.
fn person(id: PrincipalId) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::LocalUser,
        },
        via: AuthVia::LocalSession {
            session: LocalSessionId::from_ulid(ulid::Ulid::generate()),
            credential_epoch: CredentialEpoch::new(1).unwrap(),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

/// Whether the live permission check lets `id` read the system now (`viewer` and `admin` both
/// hold it), as the API's own check answers.
fn can_read(h: &H, id: &str) -> bool {
    let id: PrincipalId = id.parse().unwrap();
    h.w.deps
        .authz
        .check(&person(id), Permission::SystemRead, AuthzTarget::System)
}

fn create(name: &str) -> pb::StageLocalAccountRequest {
    pb::StageLocalAccountRequest {
        mode: Mode::Create.into(),
        username: name.to_owned(),
        person: format!("{name}@example.com"),
        bindings: vec![pb::StageBinding {
            role: "viewer".to_owned(),
            scope: "global".to_owned(),
        }],
        ..pb::StageLocalAccountRequest::default()
    }
}

fn reissue(id: &str) -> pb::StageLocalAccountRequest {
    pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: id.to_owned(),
        ..pb::StageLocalAccountRequest::default()
    }
}

/// The next snapshot read fails once (the rebuild's read).
fn fail_next_rebuild(h: &H) {
    h.id.held.fail.store(true, Ordering::SeqCst);
}

async fn principal_of(h: &H, name: &str) -> String {
    let name = fort_core::local_auth::LocalUsername::new(name.to_owned()).unwrap();
    h.w.store
        .find_local(&OrgId::default(), &name)
        .await
        .unwrap()
        .expect("the account row exists")
        .principal_id
        .to_string()
}

// contract: RBAC-012
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
async fn rbac_012_local_provisioning_rebuilds_authorization() {
    let (h, local) = world().await;

    // Right after BOOTSTRAP and CREATE return, with no other identity change, the people's
    // permission checks already pass.
    let first = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    assert!(can_read(&h, &first.principal_id), "the administrator");
    let ok = stage(&h, BG, &create("dana")).await.unwrap();
    assert_eq!(ok.outcome(), Outcome::Staged);
    assert!(can_read(&h, &ok.principal_id), "a created viewer");

    // A failed rebuild after CREATE: UNAVAILABLE, no password; the account is written, pending
    // delivery, the previous set stays (the person holds nothing yet), and the service says so.
    fail_next_rebuild(&h);
    let st = stage(&h, BG, &create("erin")).await.unwrap_err();
    assert_eq!(st.code(), Code::Unavailable, "{st:?}");
    assert_eq!(
        crate::error::tests::detail_of(&st).reason,
        "authorization_rebuild"
    );
    let erin = principal_of(&h, "erin").await;
    assert_eq!(state_of(&h, &erin).await.state(), State::DeliveryPending);
    assert!(!can_read(&h, &erin), "the previous set stays");
    assert!(h.id.svc.degraded());

    // A failed rebuild at FINALIZE: UNAVAILABLE, and the delivery stays pending, so the first
    // password of a delivered account still does not sign in.
    fail_next_rebuild(&h);
    let st = finalize(&h, &ok.principal_id, ok.epoch).await.unwrap_err();
    assert_eq!(st.code(), Code::Unavailable, "{st:?}");
    assert_eq!(
        state_of(&h, &ok.principal_id).await.state(),
        State::DeliveryPending
    );
    let dead = local.login("dana", &pw(&ok.temporary_password), ip()).await;
    assert!(dead.is_err(), "a pending delivery cannot sign in");

    // Recovery by RESET: with the failure cleared it rebuilds before it returns the password,
    // and the person's permissions work at once, with no other identity change.
    let again = stage(&h, BG, &reissue(&erin)).await.unwrap();
    assert_eq!(again.outcome(), Outcome::Staged);
    assert!(!again.temporary_password.is_empty());
    assert!(can_read(&h, &erin), "reset rebuilt before returning");
    assert!(!h.id.svc.degraded());

    // A failure in the reset's own rebuild: UNAVAILABLE, no password, still pending.
    fail_next_rebuild(&h);
    let st = stage(&h, BG, &reissue(&erin)).await.unwrap_err();
    assert_eq!(st.code(), Code::Unavailable, "{st:?}");
    assert_eq!(state_of(&h, &erin).await.state(), State::DeliveryPending);
    let epoch =
        h.w.store
            .get_local(&OrgId::default(), &erin.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
            .credential_epoch
            .get();

    // Recovery by FINALIZE: once the rebuild works it activates, and the person signs in.
    finalize(&h, &erin, epoch).await.unwrap();
    assert_eq!(state_of(&h, &erin).await.state(), State::SetupRequired);
    assert!(can_read(&h, &erin));
    // The earlier delivered account recovers the same way, then its first password works.
    finalize(&h, &ok.principal_id, ok.epoch).await.unwrap();
    assert!(
        local
            .login("dana", &pw(&ok.temporary_password), ip())
            .await
            .is_ok(),
        "the first password signs in once finalised"
    );
}
