//! The bootstrap admin: OPS-013 (only without an admin, resumable, reissue) and AUTH-009 (the
//! token only in the invoking user's private file). `FakeApi` stands in for the admin-socket
//! RPCs over `FakeStore` and `LocalTokens::issue`.

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fort_core::ActorRef;
use fort_core::identity::{BindingId, PrincipalKind, RoleName, Scope};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{BindingFilter, BindingSubject, NewBinding, OrgId, Page, PrincipalFilter};
use fort_store::types::{PageOf, TokenInfo, UserSeen};

use super::*;
use crate::client::{CredentialStore, current_uid};
use crate::peercred::effective_gid;
use crate::tokens::tests::{H, h, new_service_account, setup_rec, tmp_dir};

struct FakeApi {
    h: H,
    fail_bind: AtomicBool,
}

fn api_err(e: impl std::fmt::Display) -> BootstrapError {
    BootstrapError::Api(e.to_string())
}

fn admin() -> RoleName {
    RoleName::new("admin").unwrap()
}

impl FakeApi {
    async fn tokens(&self, id: Option<&PrincipalId>) -> PageOf<TokenInfo> {
        let (s, org) = (&self.h.store, OrgId::default());
        s.list_tokens(&org, id, Page::default()).await.unwrap()
    }
}

#[async_trait]
impl BootstrapApi for FakeApi {
    async fn global_admin_bindings(&self) -> Result<Vec<AdminBinding>, BootstrapError> {
        let (s, org) = (&self.h.store, OrgId::default());
        let all = BindingFilter {
            org,
            subject: None,
            role: None,
            scope: None,
        };
        let mut out = vec![];
        for b in s.list_bindings(&all).await.map_err(api_err)? {
            if b.role != admin() || b.scope != Scope::Global {
                continue;
            }
            out.push(match b.subject {
                BindingSubject::Principal { id, .. } => {
                    let p = s.get_principal(&id).await.map_err(api_err)?;
                    let enabled = p.is_none_or(|p| p.disabled_at.is_none());
                    AdminBinding::Principal { id, enabled }
                }
                BindingSubject::Group(g) => AdminBinding::Group(g),
            });
        }
        Ok(out)
    }

    async fn find_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Option<PrincipalId>, BootstrapError> {
        let (org, kind) = (OrgId::default(), Some(PrincipalKind::ServiceAccount));
        let f = PrincipalFilter {
            org,
            kind,
            include_disabled: true,
        };
        let page = self.h.store.list_principals(&f, Page::default()).await;
        let mut found = page.map_err(api_err)?.items.into_iter();
        Ok(found.find(|p| p.name.as_ref() == Some(name)).map(|p| p.id))
    }

    async fn create_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Created, BootstrapError> {
        match new_service_account(&self.h.store, self.h.now(), name).await {
            Ok(p) => Ok(Created::New(p.id)),
            Err(StoreError::Constraint("principals_sa_name")) => Ok(Created::NameTaken),
            Err(e) => Err(api_err(e)),
        }
    }

    async fn bind_admin_global(&self, id: &PrincipalId) -> Result<(), BootstrapError> {
        if self.fail_bind.swap(false, Ordering::SeqCst) {
            return Err(api_err("injected: connection lost"));
        }
        let kind = PrincipalKind::ServiceAccount;
        let subject = BindingSubject::Principal { id: *id, kind };
        bind(&self.h, subject, Scope::Global).await;
        Ok(())
    }

    async fn issue_token(
        &self,
        id: &PrincipalId,
        ttl: Duration,
        description: &str,
    ) -> Result<(Zeroizing<String>, TimestampMs), BootstrapError> {
        assert_eq!(description, "bootstrap");
        let p = self.h.store.get_principal(id).await.map_err(api_err)?;
        let p = p.ok_or_else(|| api_err("no principal"))?;
        let t = self.h.try_issue(&p, Some(ttl)).await.map_err(api_err)?;
        Ok((t.token, t.info.expires_at))
    }

    async fn revoke_tokens(&self, id: &PrincipalId) -> Result<u32, BootstrapError> {
        let mut n = 0;
        for t in self.tokens(Some(id)).await.items {
            if t.revoked_at.is_none() {
                self.h.revoke(&t).await;
                n += 1;
            }
        }
        Ok(n)
    }
}

/// Binds `admin` to `subject` at `scope`.
async fn bind(h: &H, subject: BindingSubject, scope: Scope) {
    let b = NewBinding {
        id: BindingId::from_ulid(ulid::Ulid::generate()),
        org_id: OrgId::default(),
        role: admin(),
        scope,
        subject,
        created_by: ActorRef::system(),
        now: h.now(),
    };
    let rec = setup_rec(h.now(), h.alice.id);
    h.store.insert_binding(&b, rec).await.unwrap();
}

async fn api() -> FakeApi {
    FakeApi {
        h: h().await,
        fail_bind: AtomicBool::new(false),
    }
}

fn user() -> InvokingUser {
    let config_dir = tmp_dir("boot").join(".config").join("fort");
    InvokingUser {
        uid: current_uid().unwrap(),
        gid: effective_gid().unwrap(),
        config_dir,
    }
}

fn ctx() -> LocalContext {
    let ca_fingerprint = Fingerprint::of_der(b"ca");
    LocalContext {
        server: "127.0.0.1:7443".into(),
        ca_fingerprint,
    }
}

/// The token in `local.json`.
fn delivered(u: &InvokingUser) -> String {
    match CredentialStore::new(&u.config_dir).load(CONTEXT).unwrap() {
        Credential::Token { token } => token.as_str().to_owned(),
        other @ Credential::Oidc { .. } => panic!("token credential expected, got {other:?}"),
    }
}

#[tokio::test]
async fn ops_013_bootstrap_only_without_admin() {
    // contract: OPS-013
    let group = GroupKey {
        issuer: "https://login.example.com".parse().unwrap(),
        name: "fort-admins".into(),
    };
    for case in [
        "direct",
        "disabled",
        "group-recent",
        "group-stale",
        "project",
    ] {
        let a = api().await;
        let id = a.h.alice.id;
        let alice = BindingSubject::Principal {
            id,
            kind: PrincipalKind::User,
        };
        match case {
            "direct" | "disabled" => bind(&a.h, alice, Scope::Global).await,
            "project" => {
                let mut only = fort_testkit::rbac_matrix().unwrap();
                let sre = only.sre().unwrap();
                (only.roles, only.principals) = (vec![], vec![]);
                a.h.store.seed(&only).unwrap();
                bind(&a.h, alice, Scope::Project(sre)).await;
            }
            _ => bind(&a.h, BindingSubject::Group(group.clone()), Scope::Global).await,
        }
        if case == "disabled" {
            a.h.disable(id).await;
        }
        if case == "group-recent" {
            let seen = UserSeen {
                at: a.h.now(),
                groups: Some(vec![group.clone()]),
            };
            a.h.store.touch_user(&id, &seen).await.unwrap();
        }
        let u = user();
        let out = bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
        let issued = matches!(out, Outcome::Issued { .. });
        assert_eq!(issued, matches!(case, "disabled" | "project"), "{case}");
        assert_eq!(
            a.tokens(None).await.items.len(),
            usize::from(issued),
            "{case}"
        );
        let cred = u.config_dir.join("credentials").join("local.json");
        assert_eq!(cred.exists(), issued, "{case}");
    }
}

#[tokio::test]
async fn ops_013_resumes_after_partial_bootstrap() {
    // contract: OPS-013
    let (a, u) = (api().await, user());
    a.fail_bind.store(true, Ordering::SeqCst);
    let first = bootstrap(&a, &u, &ctx(), Mode::Install).await;
    assert!(matches!(first, Err(BootstrapError::Api(_))));
    let name = ServiceAccountName::new(ACCOUNT).unwrap();
    let id = a.find_service_account(&name).await.unwrap().unwrap();
    let bindings = a.global_admin_bindings().await.unwrap();
    assert!(bindings.is_empty(), "stopped before bind");
    assert!(a.tokens(None).await.items.is_empty());
    let second = bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    assert!(matches!(second, Outcome::Issued { .. }), "not admin exists");
    let found = a.find_service_account(&name).await.unwrap();
    assert_eq!(found, Some(id), "one account");
    let bindings = a.global_admin_bindings().await.unwrap();
    assert_eq!(bindings, [AdminBinding::Principal { id, enabled: true }]);
    assert!(a.h.tokens.verify(&delivered(&u)).await.is_ok());
    let third = bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    assert_eq!(third, Outcome::AdminExists);
}

#[tokio::test]
async fn ops_013_reissue_revokes_old() {
    // contract: OPS-013
    let (a, u) = (api().await, user());
    let none = bootstrap(&a, &u, &ctx(), Mode::Reissue).await;
    assert!(matches!(none, Err(BootstrapError::NoBootstrapAccount)));
    bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    let old = delivered(&u);
    assert!(a.h.tokens.verify(&old).await.is_ok());
    let out = bootstrap(&a, &u, &ctx(), Mode::Reissue).await.unwrap();
    assert!(matches!(out, Outcome::Issued { .. }));
    let new = delivered(&u);
    assert_ne!(old, new);
    let refused = a.h.tokens.verify(&old).await;
    assert_eq!(refused, Err(crate::AuthnError::Invalid));
    assert!(a.h.tokens.verify(&new).await.is_ok());
}

/// Captured `tracing` output.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn auth_009_bs01_token_only_in_private_file() {
    // contract: AUTH-009
    let logs = Capture::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (a, u) = (api().await, user());
    let out = bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    let Outcome::Issued {
        credential_path,
        expires_at,
    } = &out
    else {
        panic!("issued");
    };
    let m = std::fs::symlink_metadata(credential_path).unwrap();
    assert_eq!((m.mode() & 0o777, m.uid()), (0o600, u.uid));
    assert!(*expires_at <= a.h.now().saturating_add(Duration::from_hours(24)));
    let token = delivered(&u);
    assert!(a.h.tokens.verify(&token).await.is_ok(), "the file holds it");
    let again = bootstrap(&a, &u, &ctx(), Mode::Reissue).await.unwrap();
    let err = bootstrap(&api().await, &user(), &ctx(), Mode::Reissue).await;
    let err = err.unwrap_err();
    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!logs.is_empty(), "the capture works");
    let secret = &token[19..];
    let shown = [logs, format!("{out:?} {again:?} {err:?} {err} {u:?}")];
    for s in shown {
        assert!(!s.contains(secret), "token leaked: {s}");
    }
}

#[tokio::test]
async fn auth_009_refuses_symlinked_credentials_dir() {
    // contract: AUTH-009
    let (a, u) = (api().await, user());
    std::fs::create_dir_all(&u.config_dir).unwrap();
    let elsewhere = tmp_dir("elsewhere");
    symlink(&elsewhere, u.config_dir.join("credentials")).unwrap();
    let out = bootstrap(&a, &u, &ctx(), Mode::Install).await;
    assert!(matches!(out, Err(BootstrapError::Unsafe { .. })), "{out:?}");
    assert!(
        a.tokens(None).await.items.is_empty(),
        "refused before a token"
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[tokio::test]
async fn auth_009_refuses_unsafe_config() {
    // contract: AUTH-009 (an oversized or symlinked config.toml is refused, never rewritten)
    let big = format!(
        "[contexts.prod]\nserver = \"p:7443\"\n#{}\n",
        "x".repeat(70_000)
    );
    for case in ["oversized", "symlink"] {
        let (a, u) = (api().await, user());
        std::fs::create_dir_all(&u.config_dir).unwrap();
        let (cfg, target) = (
            u.config_dir.join("config.toml"),
            tmp_dir("cfg").join("t.toml"),
        );
        std::fs::write(&target, &big).unwrap();
        if case == "oversized" {
            std::fs::copy(&target, &cfg).unwrap();
        } else {
            symlink(&target, &cfg).unwrap();
        }
        let out = bootstrap(&a, &u, &ctx(), Mode::Install).await;
        assert!(
            matches!(out, Err(BootstrapError::Unsafe { .. })),
            "{case}: {out:?}"
        );
        assert!(
            a.tokens(None).await.items.is_empty(),
            "{case}: refused before a token"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), big, "{case}");
    }
}

#[tokio::test]
async fn auth_009_delivered_credential_loads() {
    // contract: AUTH-009
    let (a, u) = (api().await, user());
    std::fs::create_dir_all(&u.config_dir).unwrap();
    std::fs::set_permissions(&u.config_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let prod = "[contexts.prod]\nserver = \"p:7443\"\n";
    std::fs::write(u.config_dir.join("config.toml"), prod).unwrap();
    bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    let dir_mode = std::fs::metadata(&u.config_dir).unwrap().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "an existing 0755 directory is narrowed");
    assert!(a.h.tokens.verify(&delivered(&u)).await.is_ok());
    let (_, ca) = CredentialStore::new(&u.config_dir)
        .load_bound(CONTEXT)
        .unwrap();
    assert_eq!(
        ca,
        Some(ctx().ca_fingerprint),
        "the credential is bound to the local CA"
    );
    let cfg = CredentialStore::new(&u.config_dir).load_config().unwrap();
    assert_eq!(cfg.contexts["prod"].server, "p:7443", "other contexts kept");
    let local = &cfg.contexts["local"];
    assert_eq!(local.server, "127.0.0.1:7443");
    assert_eq!(local.ca_fingerprint, Some(ctx().ca_fingerprint.to_string()));
}

#[test]
fn invoking_user_reads_passwd() {
    let text = "root:x:0:0:root:/root:/bin/bash\n\
                alice:x:1000:1001:Alice:/home/alice:/bin/bash\n\
                short:x:1002:1002\n\
                rel:x:1003:1003::home/rel:/bin/sh\n\
                badgid:x:1004:g::/home/b:/bin/sh\n\
                bob:********:501:20::0:0:Bob:/Users/bob:/bin/zsh\n";
    let alice = passwd_entry(text, 1000);
    assert_eq!(
        passwd_entry(text, 501),
        Some((20, PathBuf::from("/Users/bob")))
    );
    assert_eq!(alice, Some((1001, PathBuf::from("/home/alice"))));
    assert_eq!(passwd_entry(text, 0), Some((0, PathBuf::from("/root"))));
    for uid in [1002, 1003, 1004, 4242] {
        assert_eq!(passwd_entry(text, uid), None, "{uid}");
    }
    // The real account database knows the running user, wherever its account lives (NSS,
    // Open Directory), which `/etc/passwd` alone may not.
    let me = crate::client::current_uid().unwrap();
    assert!(passwd_entry(&account_line(me).unwrap(), me).is_some());
}

#[path = "bootstrap_flush_tests.rs"]
mod flush;

#[path = "bootstrap_reissue_tests.rs"]
mod reissue;
