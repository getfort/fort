//! A world's local accounts (design/18): `LocalAuth` over the world's fake store with a pepper
//! in its directory, accounts provisioned with a temporary password, and the browser's side of
//! the local pages (context cookie and CSRF from the page, then a scripted POST).

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::try_generate_salt;
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, Version};
use async_trait::async_trait;
use fort_authn::local::{LocalAuth, LocalLimits, load_local_pepper};
use fort_authn::{Authenticator, AuthnError, HashWorkers, RequestCredentials};
use fort_core::ActorRef;
use fort_core::clock::Clock as _;
use fort_core::identity::{Caller, PrincipalId};
use fort_core::local_auth::LocalUsername;
use fort_store::repos::LocalAccountRepo;
use fort_store::types::{LocalDelivery, LocalEpochGuard, NewLocalAccount, OrgId, PhcHash};
use fort_testkit::{FakeStore, TestClock};
use sha2::{Digest, Sha256};
use tonic::codegen::http::{Method, StatusCode};

use super::flow::{ORIGIN, Signed};
use super::harness::World;
use super::web::{Answer, request, send};
use crate::auth_routes::SESSION_COOKIE;
use crate::local::{LOGIN_CONTEXT_COOKIE, SETUP_COOKIE};

const KEY: [u8; 32] = [6; 32];
/// Every person's delivered temporary password.
pub(crate) const TEMP: &str = "temporary-password-for-the-console";
/// A permanent password that passes every rule.
pub(crate) const GOOD: &str = "quiet orchard ladder 7 lantern";
/// Another.
pub(crate) const NEXT: &str = "brass meadow kettle 9 harbour";

/// No API bearer authenticates (a local-only world has no OIDC).
pub(crate) struct Nobody;

#[async_trait]
impl Authenticator for Nobody {
    async fn authenticate(&self, _req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        Err(AuthnError::Invalid)
    }
}

/// `LocalAuth` over `store`, with the pepper written into `dir`, its caps twice the
/// console's (`max`, `per_principal`), as fortd sets them.
pub(crate) fn local_auth(
    dir: &Path,
    store: Arc<FakeStore>,
    clock: Arc<TestClock>,
    (max, per_principal): (u32, u32),
) -> Arc<LocalAuth> {
    let path = dir.join("local-password.pepper");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    f.write_all(&KEY).unwrap();
    let limits = LocalLimits {
        account_per_minute: 50,
        source_per_minute: 500,
        cooldown: Duration::from_mins(1),
        max_sessions: max as usize * 2,
        max_sessions_per_principal: per_principal as usize * 2,
        session_max: Duration::from_hours(12),
    };
    Arc::new(LocalAuth::new(
        OrgId::default(),
        store.clone(),
        store,
        clock,
        load_local_pepper(&path).unwrap(),
        HashWorkers::new(4, Duration::from_secs(2)),
        limits,
    ))
}

/// The verifier fort-authn would store for `password` under `KEY`, and the pepper id.
fn phc(password: &str) -> (PhcHash, String) {
    let params = Params::new(19_456, 2, 1, Some(32)).unwrap();
    let a = Argon2::new_with_secret(&KEY, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let salt = try_generate_salt().unwrap();
    let hash = a
        .hash_password_with_salt(password.as_bytes(), &salt)
        .unwrap();
    let id = Sha256::digest(KEY)
        .iter()
        .take(8)
        .fold(String::new(), |mut s, b| {
            s.push_str(&format!("{b:02x}"));
            s
        });
    (PhcHash(hash.to_string()), id)
}

/// The cookie and CSRF a local page hands out.
pub(crate) struct PageContext {
    pub(crate) cookie: Option<String>,
    pub(crate) csrf: String,
}

fn csrf_of(page: &Answer) -> String {
    let text = page.text();
    let tag = "name=\"fort-csrf\" content=\"";
    let at = text.find(tag).unwrap() + tag.len();
    text[at..].split('"').next().unwrap().to_owned()
}

impl World {
    /// Person `n` (`person-<n>`), delivered, waiting for setup with [`TEMP`].
    pub(crate) async fn local_person(&self, n: u128) -> (PrincipalId, LocalUsername) {
        let id = PrincipalId::from_ulid(ulid::Ulid::from(n));
        let username = LocalUsername::new(format!("person-{n}")).unwrap();
        let now = self.clock.now();
        let (phc_hash, pepper_id) = phc(TEMP);
        let a = self
            .store
            .provision_local(&NewLocalAccount {
                id,
                org_id: OrgId::default(),
                username: username.clone(),
                person: Some(format!("{username}@example.com").parse().unwrap()),
                display: String::new(),
                phc_hash,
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
        (id, username)
    }

    /// `GET` of a local page.
    pub(crate) async fn local_page(
        &self,
        path: &str,
        cookie: Option<&str>,
    ) -> (Answer, PageContext) {
        let mut headers = Vec::new();
        if let Some(c) = cookie {
            headers.push(("cookie", c));
        }
        let page = send(&self.console, request(Method::GET, path, &headers, vec![])).await;
        let csrf = if page.status == StatusCode::OK {
            csrf_of(&page)
        } else {
            String::new()
        };
        let ctx = PageContext {
            cookie: page.cookie(LOGIN_CONTEXT_COOKIE),
            csrf,
        };
        (page, ctx)
    }

    /// A scripted local POST of `form` with exactly `extra` headers plus the form's own.
    pub(crate) async fn local_post(
        &self,
        path: &str,
        extra: &[(&str, &str)],
        form: &str,
    ) -> Answer {
        let len = form.len().to_string();
        let mut headers = vec![
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", len.as_str()),
        ];
        headers.extend_from_slice(extra);
        let req = request(Method::POST, path, &headers, form.as_bytes().to_vec());
        send(&self.console, req).await
    }

    /// The login page, then the scripted POST of `username`/`password`.
    pub(crate) async fn local_login(&self, username: &str, password: &str) -> Answer {
        let (_, ctx) = self.local_page("/auth/local/login", None).await;
        let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
        let form = format!("username={}&password={}", enc(username), enc(password));
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", ctx.csrf.as_str()),
        ];
        self.local_post("/auth/local/login", &headers, &form).await
    }

    /// Setup with `new` after a temporary sign-in answer `temp`.
    pub(crate) async fn local_setup(&self, temp: &Answer, new: &str) -> Answer {
        let setup = temp.cookie(SETUP_COOKIE).unwrap();
        let cookie = format!("{SETUP_COOKIE}={setup}");
        let (page, _) = self.local_page("/auth/local/setup", Some(&cookie)).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        let csrf = csrf_of(&page);
        let form = format!("new={}&confirm={}", enc(new), enc(new));
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", csrf.as_str()),
        ];
        self.local_post("/auth/local/setup", &headers, &form).await
    }

    /// The signed-in session behind a successful answer.
    pub(crate) async fn local_signed(&self, done: &Answer) -> Signed {
        assert_eq!(done.status, StatusCode::OK, "{}", done.text());
        let cookie = done.cookie(SESSION_COOKIE).unwrap();
        let info = self.session_info(&cookie).await;
        assert_eq!(info.status, StatusCode::OK, "{}", info.text());
        let v: serde_json::Value = serde_json::from_slice(&info.body).unwrap();
        Signed {
            cookie,
            csrf: v["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    /// Person `n` through setup with [`GOOD`], signed in.
    pub(crate) async fn local_active(&self, n: u128) -> (PrincipalId, LocalUsername, Signed) {
        let (id, name) = self.local_person(n).await;
        let temp = self.local_login(name.as_str(), TEMP).await;
        assert_eq!(temp.status, StatusCode::OK, "{}", temp.text());
        let done = self.local_setup(&temp, GOOD).await;
        let s = self.local_signed(&done).await;
        (id, name, s)
    }

    /// `POST /auth/local/setup` with a setup cookie value and no page visit.
    pub(crate) async fn local_setup_raw(&self, setup: &str, new: &str) -> Answer {
        let cookie = format!("{SETUP_COOKIE}={setup}");
        let form = format!("new={}&confirm={}", enc(new), enc(new));
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", "none"),
        ];
        self.local_post("/auth/local/setup", &headers, &form).await
    }

    /// `DisablePrincipal` at the store only, as another path would leave it.
    pub(crate) async fn disable_principal(&self, id: PrincipalId) {
        use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
        use fort_core::ledger_payload::{EntryBody, IdentityChanged, PrincipalRef};
        use fort_store::repos::IdentityRepo as _;
        let now = self.clock.now();
        let change = IdentityChanged::PrincipalDisabled(PrincipalRef {
            by: ActorRef::system(),
            principal_id: id,
        });
        let body = EntryBody::IdentityChanged(change);
        let rec =
            LedgerDraft::new(StreamRef::System.id(), now, Actor::System {}, None, body).unwrap();
        self.store.set_disabled(&id, true, now, rec).await.unwrap();
    }

    /// `POST /auth/local/password` on `s`.
    pub(crate) async fn local_change(&self, s: &Signed, current: &str, new: &str) -> Answer {
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let form = format!(
            "current={}&new={}&confirm={}",
            enc(current),
            enc(new),
            enc(new)
        );
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", s.csrf.as_str()),
        ];
        self.local_post("/auth/local/password", &headers, &form)
            .await
    }
}

/// Percent-encodes everything but unreserved characters.
pub(crate) fn enc(s: &str) -> String {
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        out
    })
}
