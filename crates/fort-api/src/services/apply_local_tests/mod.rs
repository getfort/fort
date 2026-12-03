//! A local approver for the apply step-up (O1, M08h5, AUTH-019): a service account or
//! break-glass caller begins a pre-approval naming a local person, who confirms it with their
//! password through the real `LocalApplyConfirmService`; the apply then spends it. Every proof
//! here comes from the real begin and the real confirmation, never from a stand-in row.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::format_collect,
    clippy::too_many_lines,
    reason = "test fixture: one person or one scenario, set up in order"
)]

mod begin;
mod confirm;
mod table;
mod usage;
mod wait;

use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fort_authn::HashWorkers;
use fort_authn::local::{
    LocalAuth, LocalChallengeProvider, LocalLimits, LocalSessionVerifier, LoginOutcome,
    load_local_pepper,
};
use fort_core::identity::{
    AuthzTarget, Caller, CallerPrincipal, Permission, PermissionCheck, PrincipalId, ProjectSet,
};
use fort_core::local_auth::{CredentialEpoch, LocalPassword, LocalSessionHandle, LocalUsername};
use fort_core::{ActorRef, ChallengeId};
use fort_proto::v1 as pb;
use fort_store::repos::IdentityRepo as _;
use fort_store::repos::LocalAccountRepo;
use fort_store::types::{
    LocalDelivery, LocalEpochGuard, LocalTemporaryReset, NewLocalAccount, OrgId,
};
use tonic::Status;

use super::apply_confirm::LocalApplyConfirmService;
use super::apply_stepup_tests::{Sw, Who, begin_req, sw_checked, widened};
use super::approval_tests::local::{KEY, TEMP, phc};
use super::test_world::Files;

/// The permanent password of every local approver here.
pub(super) const GOOD: &str = "quiet orchard ladder 7 lantern";

pub(super) fn pw(s: &str) -> LocalPassword {
    LocalPassword::new(s.to_owned()).unwrap()
}

pub(super) fn source() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

/// `FakeAuthz`, except that break-glass is let through, as the real authoriser does (root on the
/// admin socket holds every permission: AUTH-004).
#[derive(Default)]
pub(super) struct RootToo(OnceLock<Arc<dyn PermissionCheck>>);

impl RootToo {
    fn inner(&self) -> &Arc<dyn PermissionCheck> {
        self.0.get().expect("the world's authoriser is set")
    }
}

impl PermissionCheck for RootToo {
    fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> bool {
        matches!(caller.principal, CallerPrincipal::BreakGlass)
            || self.inner().check(caller, perm, target)
    }

    fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet {
        if matches!(caller.principal, CallerPrincipal::BreakGlass) {
            ProjectSet::All
        } else {
            self.inner().allowed_projects(caller, perm)
        }
    }
}

/// The step-up world where break-glass also holds every permission.
pub(super) async fn local_world() -> Sw {
    local_world_with(None).await
}

pub(super) async fn local_world_with(clock: Option<Arc<dyn fort_core::Clock>>) -> Sw {
    let s = local_world_blank(clock).await;
    super::apply_tests::apply(&s.w, &super::apply_tests::bundle(&["a"]), "")
        .await
        .unwrap();
    s
}

/// The step-up world with no bundle applied yet, where break-glass also holds every permission and
/// caller 1 holds everything: the first apply of an install is the next one.
pub(super) async fn local_world_blank(clock: Option<Arc<dyn fort_core::Clock>>) -> Sw {
    let root = Arc::new(RootToo::default());
    let s = sw_checked(clock, Some(root.clone()), |_| {}).await;
    root.0.set(s.w.authz.clone()).ok();
    super::apply_tests::grant_all(&s.w, 1);
    s
}

/// One signed-in local approver.
pub(super) struct Approver {
    pub(super) auth: Arc<LocalAuth>,
    pub(super) service: LocalApplyConfirmService,
    pub(super) provider: Arc<LocalChallengeProvider>,
    pub(super) id: PrincipalId,
    pub(super) epoch: CredentialEpoch,
    pub(super) login: String,
    secret: [u8; 32],
}

impl Approver {
    /// A handle on the person's session (the console holds one per request).
    pub(super) fn handle(&self) -> LocalSessionHandle {
        LocalSessionHandle::from_bytes(self.secret)
    }
}

impl Sw {
    /// Local approver `n` (a digit above 6, so `FakeAuthz` can grant them): signed in, with an
    /// active account, holding every permission at global scope.
    pub(super) async fn local_approver(&self, n: u8) -> Approver {
        let dir = std::env::temp_dir().join(format!("fort-api-apply-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("local-password.pepper");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        f.write_all(&KEY).unwrap();
        let id = PrincipalId::from_ulid(ulid::Ulid::from(u128::from(n)));
        let login = format!("person-{n}");
        let name = LocalUsername::new(login.clone()).unwrap();
        let clock = self.w.deps.clock.clone();
        let now = clock.now();
        let (temp, pepper_id) = phc(TEMP);
        let a = self
            .store
            .provision_local(&NewLocalAccount {
                id,
                org_id: OrgId::default(),
                username: name.clone(),
                person: Some(format!("{name}@example.com").parse().unwrap()),
                display: format!("Person {n}"),
                phc_hash: temp,
                pepper_id,
                expires_at: now.saturating_add(Duration::from_hours(24)),
                bindings: vec![],
                bootstrap_group_seen_after: None,
                created_by: ActorRef::break_glass(0),
                now,
            })
            .await
            .unwrap();
        let guard = LocalEpochGuard {
            org_id: a.org_id.clone(),
            principal_id: id,
            expected_epoch: a.credential_epoch,
            by: ActorRef::principal(id),
            now,
        };
        self.store
            .activate_delivery(&LocalDelivery { guard })
            .await
            .unwrap();
        let limits = LocalLimits {
            account_per_minute: 50,
            source_per_minute: 500,
            cooldown: Duration::from_mins(1),
            max_sessions: 10,
            max_sessions_per_principal: 5,
            session_max: Duration::from_hours(12),
        };
        let auth = Arc::new(LocalAuth::new(
            OrgId::default(),
            self.store.clone(),
            self.store.clone(),
            clock.clone(),
            load_local_pepper(&path).unwrap(),
            HashWorkers::new(2, Duration::from_secs(5)),
            limits,
        ));
        let LoginOutcome::Setup(s) = auth
            .login(name.as_str(), &pw(TEMP), source())
            .await
            .unwrap()
        else {
            panic!("setup only");
        };
        let login_out = auth
            .setup(&s.handle, &pw(GOOD), &pw(GOOD), source())
            .await
            .unwrap();
        let provider = Arc::new(LocalChallengeProvider::new(auth.clone(), clock));
        let sessions: Arc<dyn LocalSessionVerifier> = auth.clone();
        let api = self.w.deps.apply_step_up.as_ref().unwrap();
        let service = LocalApplyConfirmService::new(api, provider.clone(), sessions);
        super::apply_tests::grant_all(&self.w, n);
        Approver {
            auth,
            service,
            provider,
            id,
            epoch: login_out.status.credential_epoch,
            login,
            secret: *login_out.handle.as_bytes(),
        }
    }

    /// An active local account `n` with every permission and no session or password hashing: a
    /// begin can name it, but nobody can confirm for it (the wait tests run on paused time).
    pub(super) async fn local_account_only(&self, n: u8) -> String {
        let login = format!("person-{n}");
        let person = Some(format!("{login}@example.com").parse().unwrap());
        self.local_account_as(n, person).await
    }

    /// [`Self::local_account_only`] with `person` recorded, or none (an account made before
    /// SPA-636 that root has not attested yet).
    pub(super) async fn local_account_as(
        &self,
        n: u8,
        person: Option<fort_core::local_auth::LocalPerson>,
    ) -> String {
        use fort_store::types::{
            LocalPasswordActivation, LocalTemporaryExchange, PhcHash, SetupTicketHash,
        };
        let org = OrgId::default();
        let id = PrincipalId::from_ulid(ulid::Ulid::from(u128::from(n)));
        let login = format!("person-{n}");
        let now = self.w.deps.clock.now();
        let made = self
            .store
            .provision_local(&NewLocalAccount {
                id,
                org_id: org.clone(),
                username: LocalUsername::new(login.clone()).unwrap(),
                person,
                display: format!("Person {n}"),
                phc_hash: PhcHash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into()),
                pepper_id: "local-password-v1".into(),
                expires_at: now.saturating_add(Duration::from_hours(24)),
                bindings: vec![],
                bootstrap_group_seen_after: None,
                created_by: ActorRef::break_glass(0),
                now,
            })
            .await
            .unwrap();
        let guard = |epoch| LocalEpochGuard {
            org_id: org.clone(),
            principal_id: id,
            expected_epoch: epoch,
            by: ActorRef::principal(id),
            now,
        };
        let made = self
            .store
            .activate_delivery(&LocalDelivery {
                guard: guard(made.credential_epoch),
            })
            .await
            .unwrap();
        let ticket = SetupTicketHash([n; 32]);
        self.store
            .exchange_temporary(&LocalTemporaryExchange {
                guard: guard(made.credential_epoch),
                ticket_hash: ticket,
                expires_at: now.saturating_add(Duration::from_mins(10)),
            })
            .await
            .unwrap();
        self.store
            .activate_password(&LocalPasswordActivation {
                guard: guard(made.credential_epoch),
                ticket_hash: ticket,
                phc_hash: PhcHash("permanent".into()),
                pepper_id: made.pepper_id.clone(),
            })
            .await
            .unwrap();
        super::apply_tests::grant_all(&self.w, n);
        login
    }

    /// A password reset of `a` by an administrator: the credential epoch moves on and every
    /// session of theirs ends.
    pub(super) async fn reset(&self, a: &Approver) {
        let org = OrgId::default();
        let now = self.w.deps.clock.now();
        let cur = self.store.get_local(&org, &a.id).await.unwrap().unwrap();
        let (phc, pepper_id) = phc(TEMP);
        self.store
            .reset_temporary(&LocalTemporaryReset {
                guard: LocalEpochGuard {
                    org_id: org,
                    principal_id: a.id,
                    expected_epoch: cur.credential_epoch,
                    by: ActorRef::break_glass(0),
                    now,
                },
                phc_hash: phc,
                pepper_id,
                expires_at: now.saturating_add(Duration::from_hours(24)),
            })
            .await
            .unwrap();
    }

    /// `a` is disabled.
    pub(super) async fn disable(&self, a: &Approver) {
        let now = self.w.deps.clock.now();
        self.store
            .set_disabled(&a.id, true, now, super::test_world::system_draft(now))
            .await
            .unwrap();
    }

    /// `BeginApplyStepUp` of `files` over the active bundle as `who`, naming `approver`.
    pub(super) async fn begin_naming(
        &self,
        who: Who,
        files: &Files,
        approver: &str,
        purpose: pb::ApplyStepUpPurpose,
    ) -> Result<pb::BeginApplyStepUpResponse, Status> {
        let mut req = begin_req(files, &self.active().await, purpose);
        req.approver = approver.to_owned();
        self.call(who, super::apply_stepup_tests::BEGIN, &req).await
    }

    /// A pre-approval begun by `who` for `a`, not yet confirmed.
    pub(super) async fn begun_for(&self, who: Who, a: &Approver) -> ChallengeId {
        let r = self
            .begin_naming(
                who,
                &widened(),
                &a.login,
                pb::ApplyStepUpPurpose::Preapprove,
            )
            .await
            .unwrap();
        r.challenge_id.parse().unwrap()
    }

    /// A pre-approval confirmed by `a` with their password.
    pub(super) async fn confirmed_for(&self, who: Who, a: &Approver) -> ChallengeId {
        let id = self.begun_for(who, a).await;
        a.service.confirm_ok(&a.handle(), id).await;
        id
    }
}

use fort_authn::local::{ApplyConfirmOutcome, LocalApplyConfirmation as _};

impl LocalApplyConfirmService {
    /// Confirms with the right password; panics unless it is recorded.
    pub(super) async fn confirm_ok(&self, h: &LocalSessionHandle, id: ChallengeId) {
        let got = self.confirm(h, id, &pw(GOOD), source()).await;
        assert!(
            matches!(got, Ok(ApplyConfirmOutcome::Confirmed { .. })),
            "{got:?}"
        );
    }
}
