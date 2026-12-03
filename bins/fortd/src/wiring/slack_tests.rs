use super::*;

#[test]
fn disabled_or_unwired_starts_nothing() {
    let mut c = DaemonConfig::default();
    assert!(!starts(&c, true), "disabled");
    c.slack.enabled = true;
    assert!(!starts(&c, false), "enabled but not wired (5a)");
    assert!(starts(&c, true));
}

#[test]
fn every_other_key_is_named() {
    // contract: SEC-010
    let c = DaemonConfig::default();
    let others = other_keys(&c);
    assert!(!others.contains(&c.slack.action_key_path), "not its own");
    for p in KeyPurpose::ALL
        .iter()
        .filter(|p| **p != KeyPurpose::SlackActionMac)
    {
        assert!(others.contains(&PathBuf::from(p.path())), "{p:?}");
    }
    for p in [
        &c.attest.key_path,
        &c.ledger.key_path,
        &c.secrets.kek_path,
        &c.slack.bot_token_path,
    ] {
        assert!(others.contains(p), "{}", p.display());
    }
}

#[test]
fn token_files_must_be_private_regular_files() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("fortd-slack-token-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, mode: u32| {
        let p = dir.join(name);
        std::fs::write(&p, "xoxb-token\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    };
    assert!(token(&file("ok", 0o600), "t").is_ok());
    assert!(token(&file("group", 0o640), "t").is_err(), "group-readable");
    assert!(token(&file("world", 0o644), "t").is_err(), "world-readable");
    let fifo = dir.join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        token(&fifo, "t").is_err(),
        "a FIFO is refused without blocking"
    );
    assert!(token(&dir.join("missing"), "t").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A system-stream draft for a ✉ write (the shape the store conformance uses).
fn draft() -> fort_core::ledger::LedgerDraft {
    use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
    use fort_core::ledger::{Actor, LedgerDraft, StreamId};
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let at = fort_core::TimestampMs::from_millis(1_700_000_000_000);
    LedgerDraft::new(
        StreamId::new("system").unwrap(),
        at,
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

fn id(f: &fort_testkit::RbacFixture, name: &str) -> PrincipalId {
    f.get(name).unwrap().principal.as_ref().unwrap().id
}

fn user(u: &str) -> SlackUserId {
    SlackUserId::new(u).unwrap()
}

/// The fixture's principals, with `alice` linked in this workspace and `bob` in another.
async fn linked() -> (Arc<fort_testkit::FakeStore>, fort_testkit::RbacFixture) {
    let f = fort_testkit::rbac_matrix().unwrap();
    let store = Arc::new(fort_testkit::FakeStore::new());
    store.seed(&f).unwrap();
    for (name, team, u) in [("alice", "T0FORT", "UALICE"), ("bob", "T0OTHER", "UBOB")] {
        let team = fort_core::identity::SlackTeamId::new(team).unwrap();
        let p = id(&f, name);
        store
            .link_slack(&p, &team, &user(u), draft())
            .await
            .unwrap();
    }
    (store, f)
}

#[tokio::test]
async fn slack_users_reads_the_link_in_this_workspace() {
    let (store, f) = linked().await;
    let users = LinkedSlackUsers {
        identities: store.clone(),
        team: "T0FORT".into(),
    };
    let alice = id(&f, "alice");
    assert_eq!(users.slack_user_of(&alice).await, Ok(Some(user("UALICE"))));
    let bob = users.slack_user_of(&id(&f, "bob")).await;
    assert_eq!(bob, Ok(None), "a link in another workspace is no user");
    let carol = users.slack_user_of(&id(&f, "carol")).await;
    assert_eq!(carol, Ok(None), "not linked");
    store.unlink_slack(&alice, draft()).await.unwrap();
    assert_eq!(users.slack_user_of(&alice).await, Ok(None), "unlinked");
    store.fail_next(fort_store::StoreError::Io);
    assert_eq!(users.slack_user_of(&alice).await, Err(()), "fails closed");
}

/// Denies everything: the card tests decide nothing.
struct DenyAll;

impl fort_core::identity::PermissionCheck for DenyAll {
    fn check(
        &self,
        _: &fort_core::identity::Caller,
        _: fort_core::identity::Permission,
        _: fort_core::identity::AuthzTarget,
    ) -> bool {
        false
    }

    fn allowed_projects(
        &self,
        _: &fort_core::identity::Caller,
        _: fort_core::identity::Permission,
    ) -> fort_core::identity::ProjectSet {
        fort_core::identity::ProjectSet::Some(std::collections::BTreeSet::new())
    }
}

/// A `SlackWiring` over `store`, as daemon composition builds it, from fakes.
fn wiring(store: &Arc<fort_testkit::FakeStore>) -> SlackWiring {
    use fort_authn::SlackLinks;
    let clock: Arc<dyn Clock> = Arc::new(fort_core::clock::SystemClock);
    let day = std::time::Duration::from_hours(24);
    let notifier = SlackNotifier::new(16, true);
    let book = Arc::new(ApprovalBook::new(fort_warden_approvals::BookDeps {
        permissions: Arc::new(DenyAll),
        notifier: notifier.clone(),
        clock: clock.clone(),
        approval_repo: store.clone(),
        grant_repo: store.clone(),
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        local_accounts: Some(store.clone() as _),
        ledger: Arc::new(fort_testkit::FakeLedger::new()),
        config: DaemonConfig::default().approvals,
        group_max_age: day,
    }));
    let linker: Arc<dyn SlackLinker> = Arc::new(SlackLinks::new(store.clone(), clock.clone()));
    let verifier = SlackVerifier::new(linker.clone(), store.clone(), clock.clone(), day);
    SlackWiring {
        book,
        approvals: store.clone(),
        identities: store.clone(),
        verifier: Arc::new(verifier),
        linker,
        stop: None,
        clock,
        shutdown: CancellationToken::new(),
        notifier,
        agents: store.clone(),
    }
}

#[tokio::test]
async fn slack_card_deps_wire_slack_users() {
    let (store, f) = linked().await;
    let mut c = DaemonConfig::default();
    c.slack.default_channel = Some("C0FORT".into());
    let cards = card_deps(&c, &wiring(&store), "T0FORT").unwrap();
    let users = cards
        .slack_users
        .expect("the step-up echo has its Slack users");
    let alice = users.slack_user_of(&id(&f, "alice")).await;
    assert_eq!(alice, Ok(Some(user("UALICE"))));
    let bob = users.slack_user_of(&id(&f, "bob")).await;
    assert_eq!(bob, Ok(None), "only the configured workspace");
}
