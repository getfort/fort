//! `LocalAdminService` audit and state (M25d): every root mutation lands in the ledger outbox as
//! `break-glass:0` and never carries a password or verifier (AUTH-013, SEC-002); the delivery
//! state names each state, and an unreadable store is an error, never `ACTIVE` (OPS-019); an
//! existing global administrator, of any kind, means no bootstrap (OPS-019).

use fort_proto::v1 as pb;
use fort_proto::v1::get_local_delivery_state_response::State;
use fort_proto::v1::stage_local_account_request::Mode;
use fort_proto::v1::stage_local_account_response::Outcome;
use fort_store::StoreError;
use tonic::Code;

use super::bootstrap::admin_account;
use super::local_admin::{bootstrap, disable, finalize, ip, pw, stage, state_of, world};
use super::support::{BG, call_at, harness, outbox};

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

// contract: AUTH-013
#[tokio::test]
async fn auth_013_local_root_mutation_audited() {
    let (h, _) = world().await;
    let first = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let dana = stage(&h, BG, &create("dana")).await.unwrap();
    finalize(&h, &first.principal_id, first.epoch)
        .await
        .unwrap();
    let again = pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: dana.principal_id.clone(),
        ..pb::StageLocalAccountRequest::default()
    };
    let second = stage(&h, BG, &again).await.unwrap();
    let rows = outbox(&h.w.store).await;
    assert!(!rows.is_empty(), "the mutations were recorded");
    let text = serde_json::to_string(&rows).unwrap();
    // Every recorded change names the root peer as the actor, and none names a person.
    for (change, payload) in &rows {
        let by = payload["by"].as_str().unwrap_or_default();
        assert_eq!(by, "break-glass:0", "{change}: {payload}");
    }
    // No password, verifier or hash is in any record.
    for password in [
        &first.temporary_password,
        &dana.temporary_password,
        &second.temporary_password,
    ] {
        assert!(
            !text.contains(password.as_str()),
            "a password is in a record"
        );
    }
    assert!(!text.contains("$argon2"), "a verifier is in a record");
}

// contract: OPS-019
#[tokio::test]
async fn ops_019_get_delivery_state_maps_states_and_fails_closed() {
    let (h, local) = world().await;
    let first = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let id = first.principal_id.clone();
    assert_eq!(state_of(&h, &id).await.state(), State::DeliveryPending);
    finalize(&h, &id, first.epoch).await.unwrap();
    assert_eq!(state_of(&h, &id).await.state(), State::SetupRequired);
    // After the person's own setup the account is active.
    let Ok(fort_authn::local::LoginOutcome::Setup(setup)) = local
        .login("admin", &pw(&first.temporary_password), ip())
        .await
    else {
        panic!("the first password starts setup");
    };
    let new = pw("a-long-chosen-passphrase-for-the-admin");
    local
        .setup(&setup.handle, &new, &new, ip())
        .await
        .expect("setup");
    assert_eq!(state_of(&h, &id).await.state(), State::Active);
    // A disabled person and an unknown id are named as such.
    let pid: fort_core::PrincipalId = id.parse().unwrap();
    disable(&h, pid, true).await;
    assert_eq!(state_of(&h, &id).await.state(), State::Disabled);
    disable(&h, pid, false).await;
    assert_eq!(
        state_of(&h, "00000000000000000000000000").await.state(),
        State::NotFound
    );
    // An unreadable store is an error, never a state (and never ACTIVE).
    h.w.store.fail_next(StoreError::Busy);
    let req = pb::GetLocalDeliveryStateRequest {
        principal_id: id.clone(),
    };
    let got = call_at::<pb::GetLocalDeliveryStateResponse>(
        &h.w.deps,
        BG,
        "/fort.v1.LocalAdminService/GetLocalDeliveryState",
        &req,
    )
    .await;
    let st = got.expect_err("an unreadable store is an error");
    assert_eq!(st.code(), Code::Unavailable, "{st:?}");
}

// contract: OPS-019
#[tokio::test]
async fn ops_019_existing_global_admin_no_rebootstrap() {
    // A direct administrator (the seeded install has them): nothing to bootstrap, nothing written.
    let (h, _) = {
        let h = harness().await;
        super::local_admin::world_of_seeded(h)
    };
    let before = outbox(&h.w.store).await.len();
    let got = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    assert_eq!(got.outcome(), Outcome::AdminExists);
    assert!(got.temporary_password.is_empty());
    assert_eq!(
        outbox(&h.w.store).await.len(),
        before,
        "nothing was written"
    );

    // A bootstrap service account holding `admin` globally counts as well.
    let (h, _) = world().await;
    let _ = admin_account(&h, BG, "bootstrap-admin").await;
    let got = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    assert_eq!(got.outcome(), Outcome::AdminExists);
    assert!(got.temporary_password.is_empty());
}
