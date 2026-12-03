//! More `LocalAdminService` checks (M25d): the ledger-backlog guard, a root reset against
//! everything issued before it, and SEC-002 end to end over a real unix socket.

use fort_authn::local::LoginOutcome;
use fort_core::{OrgId, PrincipalId};
use fort_proto::v1 as pb;
use fort_proto::v1::stage_local_account_request::Mode;
use fort_store::repos::{IdentityRepo as _, LocalAccountRepo};
use tonic::Code;

use super::local_admin::{bootstrap, disable, finalize, ip, pw, stage, world};
use super::support::{BG, break_glass, outbox};

// contract: OPS-019
#[tokio::test]
async fn ops_019_local_provisioning_refuses_while_the_ledger_is_behind() {
    let (h, _local) = world().await;
    let first = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let id: PrincipalId = first.principal_id.parse().unwrap();
    finalize(&h, &first.principal_id, first.epoch)
        .await
        .unwrap();
    // 1,001 outbox rows: the ledger writer has stopped draining.
    for _ in 0..1_001 {
        disable(&h, id, false).await;
    }
    let rows = outbox(&h.w.store).await.len();
    let create = pb::StageLocalAccountRequest {
        mode: Mode::Create.into(),
        username: "bob".to_owned(),
        person: "bob@example.com".to_owned(),
        bindings: vec![pb::StageBinding {
            role: "viewer".to_owned(),
            scope: "global".to_owned(),
        }],
        ..pb::StageLocalAccountRequest::default()
    };
    let reissue = pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: first.principal_id.clone(),
        ..pb::StageLocalAccountRequest::default()
    };
    for req in [&create, &reissue, &bootstrap("second")] {
        let st = stage(&h, BG, req).await.unwrap_err();
        assert_eq!(st.code(), Code::Unavailable, "{st:?}");
        assert_eq!(crate::error::tests::detail_of(&st).reason, "ledger_backlog");
    }
    let st = finalize(&h, &first.principal_id, first.epoch)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::Unavailable, "{st:?}");
    assert_eq!(outbox(&h.w.store).await.len(), rows, "nothing was written");
    let account =
        h.w.store
            .get_local(&OrgId::default(), &id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        account.credential_epoch.get(),
        first.epoch,
        "no reset happened"
    );
    // The ledger catches up: the same calls work.
    super::support::drain(&h.w.store).await;
    assert!(stage(&h, BG, &create).await.is_ok());
}

// contract: AUTH-016
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
async fn auth_016_root_reset_revokes_old_authority() {
    use fort_authn::local::LocalSessionVerifier as _;
    let (h, local) = world().await;
    let first = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    let id: PrincipalId = first.principal_id.parse().unwrap();
    finalize(&h, &first.principal_id, first.epoch)
        .await
        .unwrap();
    // The person signs in with the temporary password, chooses a permanent one and holds a
    // normal session.
    let LoginOutcome::Setup(ticket) = local
        .login("admin", &pw(&first.temporary_password), ip())
        .await
        .unwrap()
    else {
        panic!("a temporary password starts setup");
    };
    let good = pw("quiet orchard ladder 7 lantern");
    let session = local
        .setup(&ticket.handle, &good, &good, ip())
        .await
        .unwrap();
    assert!(local.verify(&session.handle).await.is_ok());
    let before =
        h.w.store
            .get_local(&OrgId::default(), &id)
            .await
            .unwrap()
            .unwrap();
    let bindings_before =
        h.w.store
            .authz_snapshot(&OrgId::default())
            .await
            .unwrap()
            .bindings;
    // A second reissue gives a new temporary password; sign in with it to hold a setup ticket.
    let reissue = pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: first.principal_id.clone(),
        ..pb::StageLocalAccountRequest::default()
    };
    let second = stage(&h, BG, &reissue).await.unwrap();
    // The reset ended the old session before it returned.
    assert!(session.ended.is_cancelled(), "the old session ended");
    assert!(local.verify(&session.handle).await.is_err());
    // The permanent password is dead too: the account is back in delivery.
    assert!(local.login("admin", &good, ip()).await.is_err());
    finalize(&h, &first.principal_id, second.epoch)
        .await
        .unwrap();
    let LoginOutcome::Setup(held) = local
        .login("admin", &pw(&second.temporary_password), ip())
        .await
        .unwrap()
    else {
        panic!("setup");
    };
    // Another reset ends the held setup ticket and kills the second password.
    let third = stage(&h, BG, &reissue).await.unwrap();
    let refused = local.setup(&held.handle, &good, &good, ip()).await;
    assert!(refused.is_err(), "the old setup ticket is refused");
    assert!(
        local
            .login("admin", &pw(&second.temporary_password), ip())
            .await
            .is_err(),
        "the old temporary password is refused"
    );
    // The principal id and its bindings are unchanged; only the credential epoch moved, which
    // is what voids a pending confirmation or an earlier quorum vote at the old epoch.
    let after =
        h.w.store
            .get_local(&OrgId::default(), &id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(after.principal_id, before.principal_id);
    assert_eq!(after.credential_epoch.get(), third.epoch);
    assert!(after.credential_epoch.get() > before.credential_epoch.get());
    let bindings_after =
        h.w.store
            .authz_snapshot(&OrgId::default())
            .await
            .unwrap()
            .bindings;
    assert_eq!(bindings_after, bindings_before);
}

/// An admin-socket authenticator that names the peer uid it is given (a test cannot be root).
struct Peer(u32);

#[async_trait::async_trait]
impl fort_authn::Authenticator for Peer {
    async fn authenticate(
        &self,
        _: &fort_authn::RequestCredentials<'_>,
    ) -> Result<fort_core::identity::Caller, fort_authn::AuthnError> {
        Ok(break_glass(self.0, 1))
    }
}

#[derive(Clone, Default)]
struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serves `deps` on a fresh unix socket that treats every peer as uid `uid`, and connects.
fn socket(
    deps: &crate::ApiDeps,
    uid: u32,
) -> (
    pb::local_admin_service_client::LocalAdminServiceClient<tonic::transport::Channel>,
    tokio_util::sync::CancellationToken,
) {
    use fort_authn::AdminPeers;
    use fort_authn::peercred::effective_gid;
    use fort_core::TimestampMs;
    use fort_testkit::{FakeLedger, TestClock};
    let mut deps = deps.clone();
    deps.authn = std::sync::Arc::new(Peer(uid));
    let path = std::env::temp_dir().join(format!("fa-{}.sock", ulid::Ulid::generate()));
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let peers = AdminPeers::new(
        effective_gid().unwrap(),
        std::sync::Arc::new(FakeLedger::new()),
        std::sync::Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000))),
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let t = stop.clone();
    tokio::spawn(async move {
        crate::server::serve_admin(&deps, listener, std::sync::Arc::new(peers), t)
            .await
            .unwrap();
    });
    let ch = tonic::transport::Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect_lazy();
    (
        pb::local_admin_service_client::LocalAdminServiceClient::new(ch),
        stop,
    )
}

// contract: SEC-002
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
async fn sec_002_local_admin_real_router_and_socket() {
    let logs = Buf::default();
    let w = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (h, _local) = world().await;
    let (mut root, stop) = socket(&h.w.deps, 0);
    let mut seen = Vec::new();
    // BOOTSTRAP, CREATE and REISSUE over the real socket and router.
    let first = root
        .stage_local_account(bootstrap("admin"))
        .await
        .unwrap()
        .into_inner();
    let create = |name: &str| pb::StageLocalAccountRequest {
        mode: Mode::Create.into(),
        username: name.to_owned(),
        person: format!("{name}@example.com"),
        bindings: vec![pb::StageBinding {
            role: "viewer".to_owned(),
            scope: "global".to_owned(),
        }],
        ..pb::StageLocalAccountRequest::default()
    };
    let bob = root
        .stage_local_account(create("bob"))
        .await
        .unwrap()
        .into_inner();
    let reissue = pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: bob.principal_id.clone(),
        ..pb::StageLocalAccountRequest::default()
    };
    let again = root
        .stage_local_account(reissue)
        .await
        .unwrap()
        .into_inner();
    for r in [&first, &bob, &again] {
        assert_eq!(
            r.outcome(),
            pb::stage_local_account_response::Outcome::Staged
        );
        assert!(!r.temporary_password.is_empty());
        seen.push(r.temporary_password.clone());
    }
    // An error forced after the password exists: the name is taken, so the store refuses it.
    let dup = root.stage_local_account(create("bob")).await.unwrap_err();
    assert_eq!(dup.code(), Code::AlreadyExists, "{dup:?}");
    let fin = pb::FinalizeLocalDeliveryRequest {
        principal_id: bob.principal_id.clone(),
        epoch: again.epoch,
    };
    root.finalize_local_delivery(fin).await.unwrap();
    // A refused caller (uid 1001) on its own socket: denied, with no password in the answer.
    let (mut other, stop2) = socket(&h.w.deps, 1001);
    let denied = other.stage_local_account(create("eve")).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied, "{denied:?}");
    stop.cancel();
    stop2.cancel();
    // Nowhere does a password appear: the answers' errors, the log at TRACE, the outbox.
    let log = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let rows = format!("{:?}", outbox(&h.w.store).await);
    let errors = format!("{dup:?} {denied:?}");
    for pw in &seen {
        assert!(!log.contains(pw.as_str()), "a password is in the log");
        assert!(!rows.contains(pw.as_str()), "a password is in the outbox");
        assert!(!errors.contains(pw.as_str()), "a password is in an error");
    }
    assert!(!log.contains("$argon2"), "no verifier in the log");
    assert!(!rows.contains("$argon2"), "no verifier in the outbox");
}

// contract: OPS-019
#[tokio::test]
async fn ops_019_local_bootstrap_once_and_concurrent() {
    use pb::stage_local_account_response::Outcome;
    let (h, _local) = world().await;
    // Two installs at once: one account is staged, the other is told what exists.
    let (first, second) = (bootstrap("admin"), bootstrap("owner"));
    let (a, b) = tokio::join!(stage(&h, BG, &first), stage(&h, BG, &second));
    let (a, b) = (a.unwrap(), b.unwrap());
    let mut outcomes = [a.outcome(), b.outcome()];
    outcomes.sort_by_key(|o| *o as i32);
    assert_eq!(outcomes[0], Outcome::Staged, "{outcomes:?}");
    assert!(
        matches!(outcomes[1], Outcome::AdminExists | Outcome::NeedsReissue),
        "{outcomes:?}"
    );
    let staged = if a.outcome() == Outcome::Staged {
        &a
    } else {
        &b
    };
    // A re-run changes nothing: the pending administrator is named, nothing new is written.
    let rows = outbox(&h.w.store).await.len();
    let again = stage(&h, BG, &bootstrap("admin")).await.unwrap();
    assert_eq!(again.outcome(), Outcome::NeedsReissue);
    assert_eq!(again.principal_id, staged.principal_id);
    assert!(again.temporary_password.is_empty());
    assert_eq!(outbox(&h.w.store).await.len(), rows);
    // Once delivered, a further bootstrap says an administrator exists and writes nothing.
    finalize(&h, &staged.principal_id, staged.epoch)
        .await
        .unwrap();
    let rows = outbox(&h.w.store).await.len();
    let later = stage(&h, BG, &bootstrap("third")).await.unwrap();
    assert_eq!(later.outcome(), Outcome::AdminExists);
    assert_eq!(outbox(&h.w.store).await.len(), rows);
}
