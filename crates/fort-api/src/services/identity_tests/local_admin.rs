//! `LocalAdminService` (M25d) through the real router and authz layer over the identity world:
//! the root check on every method, the first administrator and its recovery, create, reissue,
//! the read-only state, the audit and the redaction.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use fort_authn::HashWorkers;
use fort_authn::local::{LocalAuth, LocalLimits, LoginOutcome, load_local_pepper};
use fort_core::ledger::payload::EntryBody;
use fort_core::local_auth::LocalPassword;
use fort_core::{ActorRef, OrgId, PrincipalId, SystemClock};
use fort_proto::v1 as pb;
use fort_proto::v1::get_local_delivery_state_response::State;
use fort_proto::v1::stage_local_account_request::Mode;
use fort_proto::v1::stage_local_account_response::Outcome;
use fort_store::repos::LocalAccountRepo;
use fort_store::types::LocalAccountState;
use tonic::Code;

use super::bootstrap::admin_account;
use super::support::{BG, H, Who, call_at, harness, harness_empty, outbox};
use crate::authz::denials::DenialLog;
use crate::authz::test_support::RecordingSink;
use crate::services::local_admin::LocalAdminApi;

pub(super) const SVC: &str = "/fort.v1.LocalAdminService/";

pub(super) fn pw(s: &str) -> LocalPassword {
    LocalPassword::new(s.to_owned()).unwrap()
}

pub(super) fn ip() -> std::net::IpAddr {
    "192.0.2.7".parse().unwrap()
}

/// The matrix world with local accounts on: a real `LocalAuth` over its store.
pub(super) async fn world() -> (H, Arc<LocalAuth>) {
    world_of(harness_empty().await)
}

/// The same over the seeded matrix, which already has administrators.
async fn seeded() -> (H, Arc<LocalAuth>) {
    world_of(harness().await)
}

pub(super) fn world_of_seeded(h: H) -> (H, Arc<LocalAuth>) {
    world_of(h)
}

fn world_of(mut h: H) -> (H, Arc<LocalAuth>) {
    let dir = std::env::temp_dir().join(format!("fort-api-localadmin-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("local-password.pepper");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    f.write_all(&[9; 32]).unwrap();
    let store = h.w.store.clone();
    let clock: Arc<dyn fort_core::Clock> = Arc::new(h.clock.clone());
    let local = Arc::new(LocalAuth::new(
        OrgId::default(),
        store.clone(),
        store.clone(),
        clock.clone(),
        load_local_pepper(&path).unwrap(),
        HashWorkers::new(2, Duration::from_secs(5)),
        LocalLimits {
            account_per_minute: 50,
            source_per_minute: 500,
            cooldown: Duration::from_mins(1),
            max_sessions: 10,
            max_sessions_per_principal: 5,
            session_max: Duration::from_hours(12),
        },
    ));
    h.w.deps.local_admin = Some(LocalAdminApi::new(
        OrgId::default(),
        store.clone(),
        store,
        local.clone(),
        h.id.svc.clone(),
        clock,
    ));
    (h, local)
}

pub(super) async fn stage(
    h: &H,
    who: Who<'_>,
    req: &pb::StageLocalAccountRequest,
) -> Result<pb::StageLocalAccountResponse, tonic::Status> {
    call_at(&h.w.deps, who, &format!("{SVC}StageLocalAccount"), req).await
}

pub(super) fn bootstrap(name: &str) -> pb::StageLocalAccountRequest {
    pb::StageLocalAccountRequest {
        mode: Mode::Bootstrap.into(),
        username: name.to_owned(),
        ..pb::StageLocalAccountRequest::default()
    }
}

pub(super) async fn finalize(
    h: &H,
    id: &str,
    epoch: i64,
) -> Result<pb::FinalizeLocalDeliveryResponse, tonic::Status> {
    let req = pb::FinalizeLocalDeliveryRequest {
        principal_id: id.to_owned(),
        epoch,
    };
    call_at(&h.w.deps, BG, &format!("{SVC}FinalizeLocalDelivery"), &req).await
}

/// `DisablePrincipal` or its undoing at the store only, as another path would leave it.
pub(super) async fn disable(h: &H, id: PrincipalId, disabled: bool) {
    use fort_core::Clock as _;
    use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
    use fort_core::ledger_payload::{IdentityChanged, PrincipalEnabled, PrincipalRef};
    use fort_store::repos::IdentityRepo as _;
    let now = h.clock.now();
    let by = ActorRef::system();
    let change = if disabled {
        IdentityChanged::PrincipalDisabled(PrincipalRef {
            by,
            principal_id: id,
        })
    } else {
        IdentityChanged::PrincipalEnabled(PrincipalEnabled {
            by,
            principal_id: id,
            target_roles: Vec::new(),
        })
    };
    let rec = LedgerDraft::new(
        StreamRef::System.id(),
        now,
        Actor::System {},
        None,
        EntryBody::IdentityChanged(change),
    )
    .unwrap();
    h.w.store
        .set_disabled(&id, disabled, now, rec)
        .await
        .unwrap();
}

pub(super) async fn state_of(h: &H, id: &str) -> pb::GetLocalDeliveryStateResponse {
    let req = pb::GetLocalDeliveryStateRequest {
        principal_id: id.to_owned(),
    };
    call_at(&h.w.deps, BG, &format!("{SVC}GetLocalDeliveryState"), &req)
        .await
        .unwrap()
}

// contract: OPS-019
#[tokio::test]
async fn ops_019_local_admin_every_method_requires_root() {
    let (h, _) = seeded().await;
    // The methods come from the generated rule table; each must be root-only below.
    let methods: Vec<&str> = fort_proto::permissions::METHOD_RULES
        .iter()
        .map(|r| r.path)
        .filter(|p| p.starts_with(SVC))
        .collect();
    assert_eq!(methods.len(), 4, "{methods:?}");
    // A service account holding admin (so `identities:manage`) over TCP, and a `fort`-group peer.
    let (_, token) = admin_account(&h, BG, "ops").await;
    // An OIDC user made a global admin: they hold `identities:manage` over TCP.
    let erin = pb::subject::Kind::UserId(h.id("erin").to_string());
    super::support::bind(&h.w.deps, BG, erin, "admin", "global").await;
    for path in methods {
        // An empty message is a valid encoding of every request type here.
        let req = pb::GetLocalDeliveryStateRequest::default();
        // The admin user really holds the role: an ordinary identity call is allowed for them, so
        // the refusals below come from the root check and from nothing else.
        let ok = h
            .call::<pb::ListPrincipalsResponse>(
                Who::Bearer("erin"),
                "ListPrincipals",
                &pb::ListPrincipalsRequest::default(),
            )
            .await;
        assert!(ok.is_ok(), "{ok:?}");
        // Over TCP: a service account holding admin, an OIDC user holding admin, and a local
        // person's console session; on the socket: a `fort`-group peer (uid 1001).
        for who in [
            Who::Bearer(&token.token),
            Who::Bearer("erin"),
            Who::Bearer("local-session"),
            Who::Socket(1001),
        ] {
            let st = call_at::<pb::GetLocalDeliveryStateResponse>(&h.w.deps, who, path, &req)
                .await
                .unwrap_err();
            assert_eq!(st.code(), Code::PermissionDenied, "{path} {who:?}");
        }
        // Root passes the check (the empty request then fails validation, which only root sees).
        let st = call_at::<pb::GetLocalDeliveryStateResponse>(&h.w.deps, BG, path, &req)
            .await
            .unwrap_err();
        assert_ne!(st.code(), Code::PermissionDenied, "{path}");
    }
}

// contract: AUTH-013
#[tokio::test]
async fn auth_013_a_refused_caller_is_recorded_as_who_it_is() {
    let (mut h, _) = world().await;
    let sink = Arc::new(RecordingSink::default());
    let per_minute = h.w.deps.config.api.access_denied_ledger_per_minute;
    let metrics = h.w.deps.metrics.clone();
    h.w.deps.denials = Arc::new(DenialLog::new(
        sink.clone(),
        Arc::new(SystemClock),
        per_minute,
        metrics,
    ));
    let st = stage(&h, Who::Socket(1001), &bootstrap("admin"))
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    let records = sink.records.lock().unwrap().clone();
    let [rec] = records.as_slice() else {
        panic!("{records:?}")
    };
    let EntryBody::ApiAccessDenied(d) = rec.body() else {
        panic!("{rec:?}")
    };
    assert_eq!(d.rpc, "LocalAdminService.StageLocalAccount");
    assert_eq!(d.actor, ActorRef::break_glass(1001), "never uid 0");
    // Nothing was created for the refused call.
    let name = fort_core::local_auth::LocalUsername::new("admin".to_owned()).unwrap();
    assert!(
        h.w.store
            .find_local(&OrgId::default(), &name)
            .await
            .unwrap()
            .is_none(),
        "nothing was created"
    );
}

// contract: OPS-019, AUTH-015
#[tokio::test]
async fn ops_019_bootstrap_stage_finalize_and_the_second_install() {
    let (h, local) = world().await;
    let staged = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    assert_eq!(staged.outcome(), Outcome::Staged);
    assert_eq!(staged.temporary_password.len(), 52);
    let id = staged.principal_id.clone();
    assert_eq!((staged.username.as_str(), staged.epoch), ("admin", 1));
    let state = state_of(&h, &id).await;
    assert_eq!((state.state(), state.epoch), (State::DeliveryPending, 1));
    // Not delivered yet: the password cannot sign in.
    let early = local
        .login("admin", &pw(&staged.temporary_password), ip())
        .await;
    assert!(early.is_err());
    // A second install now finds the interrupted one, and names it; nothing is written.
    let again = stage(&h, BG, &bootstrap("someone")).await.unwrap();
    assert_eq!(again.outcome(), Outcome::NeedsReissue);
    assert_eq!(again.principal_id, id);
    assert!(again.temporary_password.is_empty());
    assert_eq!(
        state_of(&h, "00000000000000000000000000").await.state(),
        State::NotFound
    );
    // Delivery acknowledged: the password works for setup; a replay is a no-op success.
    assert!(!finalize(&h, &id, 1).await.unwrap().already_active);
    assert!(finalize(&h, &id, 1).await.unwrap().already_active);
    assert!(matches!(
        local
            .login("admin", &pw(&staged.temporary_password), ip())
            .await,
        Ok(LoginOutcome::Setup(_))
    ));
    // Now there is a real administrator: nothing to recover.
    let after = stage(&h, BG, &bootstrap("someone")).await.unwrap();
    assert_eq!(after.outcome(), Outcome::AdminExists);
    // The wrong epoch never activates.
    let st = finalize(&h, &id, 99).await.unwrap_err();
    assert_eq!(st.code(), Code::FailedPrecondition);
}

// contract: AUTH-016
#[tokio::test]
async fn auth_016_reissue_kills_the_old_password_and_disabled_users_are_revoked_first() {
    let (h, local) = world().await;
    let first = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let id = first.principal_id.clone();
    let reissue = |id: &str| pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: id.to_owned(),
        ..pb::StageLocalAccountRequest::default()
    };
    let second = stage(&h, BG, &reissue(&id)).await.unwrap();
    assert_eq!(second.outcome(), Outcome::Staged);
    assert_eq!(second.epoch, 2);
    assert_ne!(first.temporary_password, second.temporary_password);
    finalize(&h, &id, 2).await.unwrap();
    // The first password is dead; the second one starts setup.
    assert!(
        local
            .login("admin", &pw(&first.temporary_password), ip())
            .await
            .is_err()
    );
    assert!(
        local
            .login("admin", &pw(&second.temporary_password), ip())
            .await
            .is_ok()
    );
    // A disabled person: revoked, not reissued, until enabled.
    let principal: PrincipalId = id.parse().unwrap();
    disable(&h, principal, true).await;
    let revoked = stage(&h, BG, &reissue(&id)).await.unwrap();
    assert_eq!(revoked.outcome(), Outcome::CredentialsRevoked);
    assert!(revoked.temporary_password.is_empty());
    assert_eq!(state_of(&h, &id).await.state(), State::Disabled);
    let account =
        h.w.store
            .get_local(&OrgId::default(), &principal)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(account.state, LocalAccountState::ResetRequired);
    disable(&h, principal, false).await;
    let third = stage(&h, BG, &reissue(&id)).await.unwrap();
    assert_eq!(third.outcome(), Outcome::Staged);
}

// contract: OPS-019
#[tokio::test]
async fn ops_019_create_binds_exactly_what_was_asked() {
    let (h, _) = world().await;
    let req = pb::StageLocalAccountRequest {
        mode: Mode::Create.into(),
        username: "dana".into(),
        person: "dana@example.com".into(),
        bindings: vec![pb::StageBinding {
            role: "viewer".into(),
            scope: "global".into(),
        }],
        ..pb::StageLocalAccountRequest::default()
    };
    let made = stage(&h, BG, &req).await.unwrap();
    assert_eq!(made.outcome(), Outcome::Staged);
    // A name in use, an unknown role and a missing binding are refused; none leaves a row.
    let dup = stage(&h, BG, &req).await.unwrap_err();
    assert_eq!(dup.code(), Code::AlreadyExists);
    let ghost = pb::StageLocalAccountRequest {
        bindings: vec![pb::StageBinding {
            role: "no-such-role".into(),
            scope: "global".into(),
        }],
        username: "erin2".into(),
        person: "erin2@example.com".into(),
        ..req.clone()
    };
    assert_eq!(
        stage(&h, BG, &ghost).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let none = pb::StageLocalAccountRequest {
        bindings: vec![],
        username: "frank".into(),
        ..req.clone()
    };
    assert_eq!(
        stage(&h, BG, &none).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    // The audit names uid 0 and holds no password.
    let rows = outbox(&h.w.store).await;
    let text = format!("{rows:?}");
    assert!(text.contains("local_account_created"), "{text}");
    assert!(!text.contains(&made.temporary_password), "{text}");
}

// contract: SEC-002
#[tokio::test]
async fn sec_002_the_password_is_in_no_debug_output() {
    let (h, _) = world().await;
    let staged = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let shown = format!("{staged:?}");
    assert!(!shown.contains(&staged.temporary_password), "{shown}");
    assert!(shown.contains("[redacted]"));
}

// contract: OPS-019
#[tokio::test]
async fn ops_019_get_delivery_state_is_read_only() {
    let (h, _) = world().await;
    let staged = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let before = outbox(&h.w.store).await.len();
    let principal: PrincipalId = staged.principal_id.parse().unwrap();
    let account =
        h.w.store
            .get_local(&OrgId::default(), &principal)
            .await
            .unwrap();
    for _ in 0..2 {
        assert_eq!(
            state_of(&h, &staged.principal_id).await.state(),
            State::DeliveryPending
        );
    }
    assert_eq!(outbox(&h.w.store).await.len(), before, "no entry");
    let now =
        h.w.store
            .get_local(&OrgId::default(), &principal)
            .await
            .unwrap();
    assert_eq!(now, account, "no row changed");
}
