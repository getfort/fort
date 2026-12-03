//! M07e: the SQLite `IdentityRepo` (design/05 §6, design/15 §2.2): the conformance suites,
//! and the same-transaction rule (RBAC-006) checked on disk, including a failing outbox write.
#![allow(
    clippy::disallowed_methods,
    reason = "tests read and fault the tables with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::identity::{
    BindingId, GroupKey, IssuerUrl, Permission, PrincipalKind, RoleName, Scope, ServiceAccountName,
    SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::{ActorRef, OrgId, PrincipalId};
use fort_store::StoreError;
use fort_store::conformance::{identity, identity_bindings, identity_roles, identity_tokens};
use fort_store::repos::IdentityRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{
    BindingSubject, NewBinding, NewServiceAccount, NewToken, NewUser, PhcHash, Role, TimestampMs,
    UserSeen,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use ulid::Ulid;

static STATE: sqlx::migrate::Migrator = sqlx::migrate!("migrations/state");
const T0: i64 = 1_700_000_000_000;
/// The tables an identity write touches, and the outbox.
const TABLES: [&str; 7] = [
    "principals",
    "principal_groups",
    "tokens",
    "roles",
    "role_bindings",
    "slack_links",
    "ledger_outbox",
];

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Migrated databases in their own directory, the store, and a raw connection.
struct Harness {
    store: SqliteStore,
    raw: SqlitePool,
    dir: Scratch,
}

/// A store for one conformance case. The suite owns only the store, so its directory is
/// left under `CARGO_TARGET_TMPDIR`, which `cargo clean` removes.
async fn fresh() -> SqliteStore {
    let Harness { store, dir, .. } = Harness::new().await;
    std::mem::forget(dir);
    store
}

impl Harness {
    async fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("fort-m07e-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let options = SqliteOptions::default();
        let state = SqliteDb::open(Db::State, &dir.join("state.db"), &options)
            .await
            .unwrap();
        let ledger = SqliteDb::open(Db::Ledger, &dir.join("ledger.db"), &options)
            .await
            .unwrap();
        let connect = SqliteConnectOptions::new()
            .filename(dir.join("state.db"))
            .foreign_keys(true);
        let raw = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(connect)
            .await
            .unwrap();
        STATE.run(&raw).await.unwrap();
        let store = SqliteStore::new(Arc::new(state), Arc::new(ledger)).unwrap();
        Self {
            store,
            raw,
            dir: Scratch(dir),
        }
    }

    async fn exec(&self, sql: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&self.raw)
            .await
            .unwrap();
    }

    /// Every row of [`TABLES`], as text.
    async fn dump(&self) -> Vec<String> {
        let mut out = Vec::new();
        for table in TABLES {
            let sql = format!("SELECT * FROM {table} ORDER BY 1, 2");
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
                .fetch_all(&self.raw)
                .await
                .unwrap();
            for row in rows {
                let cells: Vec<String> = (0..row.len())
                    .map(|i| {
                        row.try_get::<Option<String>, _>(i)
                            .map(Option::unwrap_or_default)
                            .or_else(|_| row.try_get::<Option<i64>, _>(i).map(|v| format!("{v:?}")))
                            .unwrap_or_else(|_| "?".to_owned())
                    })
                    .collect();
                out.push(format!("{table}: {}", cells.join("|")));
            }
        }
        out
    }

    async fn outbox_kinds(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM ledger_outbox ORDER BY id")
            .fetch_all(&self.raw)
            .await
            .unwrap()
    }
}

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").unwrap();
    LedgerDraft::new(
        stream,
        TimestampMs::from_millis(T0),
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

fn ulid(n: u128) -> Ulid {
    Ulid::from_parts(u64::try_from(T0).unwrap(), n)
}

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

#[tokio::test]
async fn conformance_identity_sqlite() {
    // contract: conformance (engineering-standards §2)
    assert_eq!(identity::run(async || fresh().await).await, Ok(()));
}

#[tokio::test]
async fn conformance_token_sqlite() {
    assert_eq!(identity_tokens::run(async || fresh().await).await, Ok(()));
}

#[tokio::test]
async fn conformance_role_sqlite() {
    // contract: RBAC-001, RBAC-011
    assert_eq!(identity_roles::run(async || fresh().await).await, Ok(()));
}

#[tokio::test]
async fn conformance_binding_sqlite() {
    // contract: RBAC-007, RBAC-010
    assert_eq!(identity_bindings::run(async || fresh().await).await, Ok(()));
}

fn account(n: u128, name: &str) -> NewServiceAccount {
    NewServiceAccount {
        id: PrincipalId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        name: ServiceAccountName::new(name).unwrap(),
        display: String::new(),
        created_by: ActorRef::system(),
        now: at(T0),
    }
}

fn token(n: u128, owner: PrincipalId, prefix: &str) -> NewToken {
    NewToken {
        id: TokenId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        principal_id: owner,
        prefix: TokenPrefix::new(prefix).unwrap(),
        phc_hash: PhcHash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned()),
        pepper_id: "p1".to_owned(),
        description: String::new(),
        created_by: ActorRef::system(),
        now: at(T0),
        expires_at: at(T0 + 1_000),
    }
}

fn user(n: u128, sub: &str) -> NewUser {
    NewUser {
        id: PrincipalId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").unwrap(),
        sub: sub.to_owned(),
        display: String::new(),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0),
    }
}

fn binding(n: u128, role: &str, subject: BindingSubject) -> NewBinding {
    NewBinding {
        id: BindingId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        role: RoleName::new(role).unwrap(),
        scope: Scope::Global,
        subject,
        created_by: ActorRef::system(),
        now: at(T0),
    }
}

fn group() -> GroupKey {
    GroupKey::new(IssuerUrl::new("https://idp.example.com").unwrap(), "ops").unwrap()
}

fn ops_role() -> Role {
    Role {
        name: RoleName::new("ops").unwrap(),
        description: String::new(),
        permissions: vec![Permission::AgentsRead],
        builtin: false,
    }
}

/// An account with a token and a binding, a user, a custom role and a Slack link.
async fn seeded() -> (Harness, PrincipalId, PrincipalId) {
    let h = Harness::new().await;
    let s = &h.store;
    let sa = s
        .create_service_account(&account(1, "deployer"), draft())
        .await
        .unwrap()
        .id;
    s.insert_token(&token(10, sa, "abcdefgh23"), draft())
        .await
        .unwrap();
    let alice = s.create_user(&user(2, "alice"), draft()).await.unwrap().id;
    s.put_role(&OrgId::default(), &ops_role(), draft())
        .await
        .unwrap();
    let subject = BindingSubject::Principal {
        id: sa,
        kind: PrincipalKind::ServiceAccount,
    };
    s.insert_binding(&binding(20, "ops", subject), draft())
        .await
        .unwrap();
    let (team, member) = (
        SlackTeamId::new("T0123").unwrap(),
        SlackUserId::new("U0456").unwrap(),
    );
    s.link_slack(&alice, &team, &member, draft()).await.unwrap();
    (h, sa, alice)
}

#[tokio::test]
async fn rbac_006_change_and_outbox_same_tx() {
    // contract: RBAC-006 (each ✉ write adds one outbox row; a refused one changes nothing)
    let (h, sa, alice) = seeded().await;
    assert_eq!(h.outbox_kinds().await.len(), 6);
    let before = h.dump().await;
    let s = &h.store;
    let refusals: Vec<Result<(), StoreError>> = vec![
        s.create_service_account(&account(3, "deployer"), draft())
            .await
            .map(drop),
        s.insert_token(&token(11, sa, "abcdefgh23"), draft())
            .await
            .map(drop),
        s.delete_role(&OrgId::default(), &RoleName::new("ops").unwrap(), draft())
            .await,
        s.create_service_account(
            &NewServiceAccount {
                display: "x".repeat(129),
                ..account(4, "other")
            },
            draft(),
        )
        .await
        .map(drop),
        s.create_user(&user(5, "alice"), draft()).await.map(drop),
        s.unlink_slack(&sa, draft()).await,
    ];
    assert!(refusals.iter().all(Result::is_err), "{refusals:?}");
    assert_eq!(h.dump().await, before);
    s.set_disabled(&alice, true, at(T0 + 1), draft())
        .await
        .unwrap();
    assert_eq!(h.outbox_kinds().await.len(), 7);
}

#[tokio::test]
async fn rbac_006_outbox_failure_rolls_back() {
    // contract: RBAC-006 (the change and its record commit together or not at all)
    let (h, sa, alice) = seeded().await;
    let s = &h.store;
    let org = OrgId::default();
    let before = h.dump().await;
    h.exec("CREATE TRIGGER fail_outbox BEFORE INSERT ON ledger_outbox BEGIN SELECT RAISE(ABORT, 'injected'); END")
        .await;
    let mut viewer = s.list_roles(&org).await.unwrap().pop().unwrap();
    viewer.permissions.retain(|p| *p != Permission::LedgerRead);
    let rec = |_: &Role| draft();
    let (team, member) = (
        SlackTeamId::new("T0999").unwrap(),
        SlackUserId::new("U0999").unwrap(),
    );
    let seen = UserSeen {
        at: at(T0 + 3),
        groups: Some(vec![group()]),
    };
    let failed: Vec<bool> = vec![
        s.create_service_account(&account(3, "builder"), draft())
            .await
            .is_err(),
        s.create_user(&user(4, "bob"), draft()).await.is_err(),
        s.delete_service_account(&sa, draft()).await.is_err(),
        s.set_disabled(&alice, true, at(T0 + 1), draft())
            .await
            .is_err(),
        s.insert_token(&token(12, sa, "abcdefgh24"), draft())
            .await
            .is_err(),
        s.revoke_token(&TokenId::from_ulid(ulid(10)), at(T0 + 1), draft())
            .await
            .is_err(),
        s.put_role(
            &org,
            &Role {
                description: "changed".to_owned(),
                ..ops_role()
            },
            draft(),
        )
        .await
        .is_err(),
        s.delete_binding(&BindingId::from_ulid(ulid(20)), draft())
            .await
            .is_err(),
        s.insert_binding(&binding(21, "ops", BindingSubject::Group(group())), draft())
            .await
            .is_err(),
        s.sync_builtin_roles(&org, &[viewer], &rec).await.is_err(),
        s.link_slack(&sa, &team, &member, draft()).await.is_err(),
        s.unlink_slack(&alice, draft()).await.is_err(),
    ];
    assert!(failed.iter().all(|f| *f), "{failed:?}");
    // `touch_user` writes no record, so it is the one write that still lands.
    assert_eq!(h.dump().await, before);
    s.touch_user(&alice, &seen).await.unwrap();
    assert_ne!(h.dump().await, before);
}

#[tokio::test]
async fn builtin_roles_sync_sqlite() {
    // contract: RBAC-001 (the migration's built-ins are kept in sync with one row per change)
    let h = Harness::new().await;
    let (s, org) = (&h.store, OrgId::default());
    let cat = s.list_roles(&org).await.unwrap();
    let rec = |_: &Role| draft();
    assert_eq!(s.sync_builtin_roles(&org, &cat, &rec).await, Ok(0));
    h.exec("UPDATE roles SET permissions_json = '[\"agents:read\"]' WHERE name = 'viewer'")
        .await;
    assert_eq!(s.sync_builtin_roles(&org, &cat, &rec).await, Ok(1));
    assert_eq!(s.list_roles(&org).await.unwrap(), cat);
    assert_eq!(s.sync_builtin_roles(&org, &cat, &rec).await, Ok(0));
    assert_eq!(h.outbox_kinds().await.len(), 1);
}

#[tokio::test]
async fn rbac_010_binding_stored_as_issuer_and_name() {
    // contract: RBAC-010 (a group subject is stored with its issuer URL)
    let h = Harness::new().await;
    h.store
        .insert_binding(
            &binding(30, "viewer", BindingSubject::Group(group())),
            draft(),
        )
        .await
        .unwrap();
    let row: (String, String, String, String) = sqlx::query_as(
        "SELECT subject_kind, group_issuer, group_name, subject_key FROM role_bindings",
    )
    .fetch_one(&h.raw)
    .await
    .unwrap();
    let key = r#"{"issuer":"https://idp.example.com","name":"ops"}"#.to_owned();
    let want = (
        "group".to_owned(),
        "https://idp.example.com".to_owned(),
        "ops".to_owned(),
        key,
    );
    assert_eq!(row, want);
}
