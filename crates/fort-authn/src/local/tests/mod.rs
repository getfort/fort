//! Local-account tests: `fort-testkit`'s `FakeStore` for accounts and principals, a
//! `TestClock`, a local pepper in a temp dir, and people provisioned with a temporary password.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::format_collect,
    reason = "test fixture failures stop the test; contract tests walk one scenario end to end"
)]

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fort_core::ActorRef;
use fort_core::identity::PrincipalId;
use fort_core::local_auth::{LocalPassword, LocalSessionAuthority, LocalUsername};
use fort_core::time::TimestampMs;
use fort_store::repos::{IdentityRepo, LocalAccountRepo};
use fort_store::types::{LocalDelivery, NewLocalAccount, OrgId};
use fort_testkit::{FakeStore, TestClock};

use super::*;
use crate::tokens::tests::{setup_rec, tmp_dir};
use crate::tokens::{HashWorkers, phc_hash};

mod challenge;
mod lifecycle;
mod limits;
mod park;
mod policy;
mod secrets;
mod temporary;

pub(crate) const T0: i64 = 1_800_000_000_000;
/// A delivered temporary password (the installer's 256-bit value in production).
pub(crate) const TEMP: &str = "tmp-7Kq2mXr9vB4nW8sL1pZ6yT3hJ5cF0dGa";
/// A permanent password that passes every rule.
pub(crate) const GOOD: &str = "quiet orchard ladder 7 lantern";
/// Another one.
pub(crate) const NEXT: &str = "brass meadow kettle 9 harbour";

pub(crate) fn pw(s: &str) -> LocalPassword {
    LocalPassword::new(s.to_owned()).unwrap()
}

pub(crate) fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
}

pub(crate) fn limits() -> LocalLimits {
    LocalLimits {
        account_per_minute: 5,
        source_per_minute: 30,
        cooldown: Duration::from_mins(1),
        max_sessions: 100,
        max_sessions_per_principal: 5,
        session_max: Duration::from_hours(12),
    }
}

/// Writes a 32-byte, 0600 pepper; returns its path.
pub(crate) fn pepper_file(dir: &std::path::Path, byte: u8) -> PathBuf {
    let path = dir.join("local-password.pepper");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    f.write_all(&[byte; 32]).unwrap();
    path
}

pub(crate) struct H {
    pub(crate) store: Arc<FakeStore>,
    pub(crate) clock: Arc<TestClock>,
    pub(crate) workers: HashWorkers,
    pub(crate) auth: Arc<LocalAuth>,
    pub(crate) pepper: PathBuf,
}

/// The provider over `accounts` (the fake store unless a test wraps it).
pub(crate) fn harness_over(
    store: Arc<FakeStore>,
    accounts: Option<Arc<dyn LocalAccountRepo>>,
) -> H {
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(T0)));
    let pepper = pepper_file(&tmp_dir("local"), 7);
    let workers = HashWorkers::new(4, Duration::from_secs(2));
    let auth = Arc::new(LocalAuth::new(
        OrgId::default(),
        accounts.unwrap_or_else(|| store.clone()),
        store.clone(),
        clock.clone(),
        load_local_pepper(&pepper).unwrap(),
        workers.clone(),
        limits(),
    ));
    H {
        store,
        clock,
        workers,
        auth,
        pepper,
    }
}

pub(crate) fn harness() -> H {
    harness_over(Arc::new(FakeStore::new()), None)
}

impl H {
    pub(crate) fn now(&self) -> TimestampMs {
        fort_core::Clock::now(&*self.clock)
    }

    /// Person `n` (`person-<n>`), delivered and waiting for setup with [`TEMP`].
    pub(crate) async fn person(&self, n: u128) -> (PrincipalId, LocalUsername) {
        let pepper = load_local_pepper(&self.pepper).unwrap();
        let username = LocalUsername::new(format!("person-{n}")).unwrap();
        let id = PrincipalId::from_ulid(ulid::Ulid::from(n + 1000));
        let a = self
            .store
            .provision_local(&NewLocalAccount {
                id,
                org_id: OrgId::default(),
                username: username.clone(),
                person: Some(format!("{username}@example.com").parse().unwrap()),
                display: String::new(),
                phc_hash: phc_hash(&pepper, TEMP).unwrap(),
                pepper_id: pepper.id().to_owned(),
                expires_at: self.now().saturating_add(Duration::from_hours(24)),
                bindings: vec![],
                bootstrap_group_seen_after: None,
                created_by: ActorRef::break_glass(0),
                now: self.now(),
            })
            .await
            .unwrap();
        self.store
            .activate_delivery(&LocalDelivery {
                guard: service::guard(&a, self.now()),
            })
            .await
            .unwrap();
        (id, username)
    }

    /// Person `n` with the permanent password [`GOOD`] and no session left.
    pub(crate) async fn active(&self, n: u128) -> (PrincipalId, LocalUsername) {
        let (id, name) = self.person(n).await;
        let LoginOutcome::Setup(s) = self
            .auth
            .login(name.as_str(), &pw(TEMP), ip(200))
            .await
            .unwrap()
        else {
            panic!("a temporary password grants setup only");
        };
        let login = self
            .auth
            .setup(&s.handle, &pw(GOOD), &pw(GOOD), ip(200))
            .await
            .unwrap();
        LocalSessionAuthority::end(&*self.auth, &login.handle)
            .await
            .unwrap();
        (id, name)
    }

    /// Signs `name` in with [`GOOD`] from source `from`.
    pub(crate) async fn session(&self, name: &LocalUsername, from: u8) -> LocalLogin {
        match self
            .auth
            .login(name.as_str(), &pw(GOOD), ip(from))
            .await
            .unwrap()
        {
            LoginOutcome::Session(s) => s,
            LoginOutcome::Setup(_) => panic!("an active account gets a session"),
        }
    }

    /// `DisablePrincipal` at the store only (not through `LocalAuth`).
    pub(crate) async fn disable(&self, id: PrincipalId, disabled: bool) {
        let rec = setup_rec(self.now(), id);
        self.store
            .set_disabled(&id, disabled, self.now(), rec)
            .await
            .unwrap();
    }
}
