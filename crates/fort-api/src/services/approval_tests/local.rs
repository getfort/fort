//! A signed-in local person in the approval world: `LocalAuth` over the world's store (a real
//! pepper, a real Argon2 verifier, sign-in and setup), and the confirmation service over the
//! world's book (design/18 §4, M25c). People 5 and 6: `FakeAuthz` keys grants by the last digit
//! of the principal id.

#![allow(clippy::format_collect, reason = "test fixture")]

use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::try_generate_salt;
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, Version};
use fort_authn::HashWorkers;
use fort_authn::local::{
    LocalAuth, LocalChallengeProvider, LocalLimits, LocalSessionVerifier, LoginOutcome,
    VerifiedLocalCaller, load_local_pepper,
};
use fort_core::ActorRef;
use fort_core::identity::{Permission, PrincipalId};
use fort_core::local_auth::{CredentialEpoch, LocalPassword, LocalSessionHandle, LocalUsername};
use fort_store::repos::LocalAccountRepo;
use fort_store::types::{LocalDelivery, LocalEpochGuard, NewLocalAccount, OrgId, PhcHash};
use sha2::{Digest, Sha256};

use super::support::World;
use crate::services::local_confirm::LocalConfirmService;

pub(crate) const KEY: [u8; 32] = [5; 32];
pub(crate) const TEMP: &str = "temporary-password-for-the-approval-test";
/// The permanent password of every local person here.
pub(crate) const GOOD: &str = "quiet orchard ladder 7 lantern";

pub(crate) fn pw(s: &str) -> LocalPassword {
    LocalPassword::new(s.to_owned()).unwrap()
}

pub(crate) fn source() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

pub(crate) fn phc(password: &str) -> (PhcHash, String) {
    let params = Params::new(19_456, 2, 1, Some(32)).unwrap();
    let a = Argon2::new_with_secret(&KEY, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let salt = try_generate_salt().unwrap();
    let hash = a
        .hash_password_with_salt(password.as_bytes(), &salt)
        .unwrap()
        .to_string();
    let id = Sha256::digest(KEY)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    (PhcHash(hash), id)
}

/// One signed-in local person.
pub(crate) struct Local {
    pub(crate) auth: Arc<LocalAuth>,
    pub(crate) service: LocalConfirmService,
    pub(crate) provider: Arc<LocalChallengeProvider>,
    pub(crate) verified: Arc<VerifiedLocalCaller>,
    pub(crate) id: PrincipalId,
    pub(crate) epoch: CredentialEpoch,
    secret: [u8; 32],
}

impl Local {
    /// A handle on the person's session (the console holds one per request).
    pub(crate) fn handle(&self) -> LocalSessionHandle {
        LocalSessionHandle::from_bytes(self.secret)
    }
}

impl World {
    /// Local person `n` (a digit, so `FakeAuthz` can grant them): signed in, holding
    /// `approvals:decide` and `approvals:read` on agent 0's project.
    #[allow(clippy::too_many_lines, reason = "one person, set up in order")]
    pub(crate) async fn local_person(&self, n: u8) -> Local {
        let dir =
            std::env::temp_dir().join(format!("fort-api-approval-{}", ulid::Ulid::generate()));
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
        let name = LocalUsername::new(format!("person-{n}")).unwrap();
        let now = self.now();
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
        let clock: Arc<dyn fort_core::Clock> = self.clock.clone();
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
        let login = auth
            .setup(&s.handle, &pw(GOOD), &pw(GOOD), source())
            .await
            .unwrap();
        let verified = Arc::new(auth.verify(&login.handle).await.unwrap());
        let provider = Arc::new(LocalChallengeProvider::new(auth.clone(), clock));
        let sessions: Arc<dyn LocalSessionVerifier> = auth.clone();
        let service = LocalConfirmService::new(&self.api, provider.clone(), sessions);
        self.grant(n, Permission::ApprovalsDecide, 0);
        self.grant(n, Permission::ApprovalsRead, 0);
        Local {
            auth,
            service,
            provider,
            verified,
            id,
            epoch: login.status.credential_epoch,
            secret: *login.handle.as_bytes(),
        }
    }
}
