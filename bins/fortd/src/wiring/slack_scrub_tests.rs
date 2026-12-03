//! SEC-002 for the Slack token files (M18d threat 52, at testkit level): marker tokens in `0600`
//! files, read by fortd's real loader (`runtime`), drive a card and a press against the fake
//! Slack under a TRACE subscriber with fortd's caps; no marker reaches the log, the ledger or a
//! body Slack received, and the fake saw the bot marker as the bearer, so the files were loaded.

use std::io::Write;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;
use std::time::Duration;

use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalId, ApprovalOrigin, ApprovalState, SlackRef,
};
use fort_core::ids::{AgentId, AgentRef};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::{AgentName, ProjectName, StepUpRequirement};
use fort_core::{BundleHash, DecisionId, Generation, OrgId, ProjectId, SandboxId, TimestampMs};
use fort_notify_slack::{Card, CardStore, Cards};
use fort_testkit::slack::{APP_ID, FakeSlack, TEAM_ID, press};
use tracing::Level;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use ulid::Ulid;

use super::*;

const CHANNEL: &str = "C0SCRUB";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One pending approval and its agent: the card the notifier posts at start-up and the press
/// handler reads back.
struct Mem {
    approval: Mutex<Approval>,
    agent: AgentRef,
}

#[async_trait::async_trait]
impl CardStore for Mem {
    async fn approval(&self, id: ApprovalId) -> Result<Option<Approval>, ()> {
        let a = self.approval.lock().unwrap();
        Ok((a.id == id).then(|| a.clone()))
    }
    async fn decisions(&self, _: ApprovalId) -> Result<Vec<ApprovalDecisionRecord>, ()> {
        Ok(vec![])
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), ()> {
        let mut a = self.approval.lock().unwrap();
        if a.id != id {
            return Err(());
        }
        a.slack = Some(r.clone());
        Ok(())
    }
    async fn agent(&self, id: AgentId) -> Result<Option<AgentRef>, ()> {
        Ok((self.agent.id == id).then(|| self.agent.clone()))
    }
    async fn display(&self, _: &PrincipalId) -> Result<Option<String>, ()> {
        Ok(None)
    }
    async fn pending(&self) -> Result<Vec<Approval>, ()> {
        Ok(vec![self.approval.lock().unwrap().clone()])
    }
}

#[async_trait::async_trait]
impl Cards for Mem {
    async fn card(&self, id: ApprovalId) -> Result<Option<Card>, ()> {
        let a = self.approval.lock().unwrap();
        Ok((a.id == id).then(|| Card {
            grant_hash: a.grant_hash,
            slack: a.slack.clone(),
            agent_id: a.agent_id,
            project_id: a.project_id,
        }))
    }
}

fn mem() -> Arc<Mem> {
    let now = fort_core::clock::SystemClock.now();
    let project_id = ProjectId::from_ulid(Ulid::generate());
    let agent_id = AgentId::from_ulid(Ulid::generate());
    let approval = Approval {
        id: ApprovalId::from_ulid(Ulid::generate()),
        org_id: OrgId::default(),
        project_id,
        agent_id,
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([7; 32]),
        opening_apply: None,
        grant_hash: GrantHash::from_bytes([0x16; 32]),
        server: ServerRef {
            scheme: "http".into(),
            host: "host.openshell.internal".into(),
            port: 7450,
            path: "/tools/ops/mcp".into(),
        },
        tool: "restart".into(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: false,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: now,
        expires_at: TimestampMs::from_millis(now.as_millis() + 600_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::generate()),
            request_id: "r".into(),
        },
        slack: None,
        caller_chain: vec![],
    };
    let agent = AgentRef {
        id: agent_id,
        project_id,
        project_name: ProjectName::new("ops").unwrap(),
        name: AgentName::new("sre").unwrap(),
    };
    Arc::new(Mem {
        approval: Mutex::new(approval),
        agent,
    })
}

/// Denies everything: the press is refused at the book.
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

/// A `SlackWiring` over `store`, as daemon composition builds it, and the book's ledger.
fn wiring(store: &Arc<fort_testkit::FakeStore>) -> (SlackWiring, Arc<fort_testkit::FakeLedger>) {
    use fort_authn::SlackLinks;
    let clock: Arc<dyn Clock> = Arc::new(fort_core::clock::SystemClock);
    let day = Duration::from_hours(24);
    let notifier = SlackNotifier::new(16, true);
    let ledger = Arc::new(fort_testkit::FakeLedger::new());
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
        ledger: ledger.clone(),
        config: DaemonConfig::default().approvals,
        group_max_age: day,
    }));
    let linker: Arc<dyn SlackLinker> = Arc::new(SlackLinks::new(store.clone(), clock.clone()));
    let verifier = SlackVerifier::new(linker.clone(), store.clone(), clock.clone(), day);
    let w = SlackWiring {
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
    };
    (w, ledger)
}

/// The fixture's principals, with `alice` linked to `UALICE` in this workspace.
async fn store() -> Arc<fort_testkit::FakeStore> {
    use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
    use fort_core::ledger::{Actor, LedgerDraft, StreamId};
    let f = fort_testkit::rbac_matrix().unwrap();
    let store = Arc::new(fort_testkit::FakeStore::new());
    store.seed(&f).unwrap();
    let alice = f.get("alice").unwrap().principal.as_ref().unwrap().id;
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let at = TimestampMs::from_millis(1_700_000_000_000);
    let system = StreamId::new("system").unwrap();
    let draft = LedgerDraft::new(system, at, Actor::System {}, None, body).unwrap();
    let team = fort_core::identity::SlackTeamId::new(TEAM_ID).unwrap();
    let user = SlackUserId::new("UALICE").unwrap();
    store.link_slack(&alice, &team, &user, draft).await.unwrap();
    store
}

/// Writes `body` to `dir/name`, mode 0600, as an operator provisions a key file.
fn private(dir: &Path, name: &str, body: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// `[slack]` with marker tokens and an action key in fresh `0600` files under `dir`; the bot
/// and app markers.
fn config(dir: &Path) -> (DaemonConfig, String, String) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let bot = format!("xoxb-{}-FORTSCRUBBOT", Ulid::generate());
    let app = format!("xapp-1-{}-FORTSCRUBAPP", Ulid::generate());
    let mut c = DaemonConfig::default();
    c.slack.enabled = true;
    c.slack.app_id = Some(APP_ID.into());
    c.slack.team_id = Some(TEAM_ID.into());
    c.slack.default_channel = Some(CHANNEL.into());
    c.slack.bot_token_path = private(dir, "bot", format!("{bot}\n").as_bytes());
    c.slack.app_token_path = private(dir, "app", format!("{app}\n").as_bytes());
    c.slack.action_key_path = private(dir, "action", &[0x42; 32]);
    (c, bot, app)
}

/// Waits up to five seconds for `f` to hold.
async fn until(f: impl Fn() -> bool) -> bool {
    for _ in 0..250 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Waits for the card, presses its first button as `UALICE` and waits for the private reply.
async fn press_the_card(slack: &FakeSlack, cards: &Mem) {
    let posted = || cards.approval.lock().unwrap().slack.clone();
    assert!(until(|| posted().is_some()).await, "card posted");
    let at = posted().unwrap();
    let card = &slack.messages()[0];
    let blocks = card["blocks"].as_array().unwrap();
    let button = &blocks.last().unwrap()["elements"][0];
    let (action, value) = (
        button["action_id"].as_str().unwrap(),
        button["value"].as_str().unwrap(),
    );
    assert!(slack.send(&press(
        "p1",
        action,
        value,
        "UALICE",
        (at.channel_id.as_str(), at.message_ts.as_str())
    )));
    assert!(slack.ack_of("p1", Duration::from_secs(3)).await.is_some());
    let answered = until(|| !slack.ephemerals().is_empty()).await;
    assert!(answered, "press answered");
}

/// Every body Slack received: messages, private replies, updates and command responses.
fn received(slack: &FakeSlack) -> String {
    let bodies = [
        slack.messages(),
        slack.ephemerals(),
        slack.updates(),
        slack.responses(),
    ];
    serde_json::to_string(&bodies.concat()).unwrap()
}

#[tokio::test]
async fn sec_002_slack_token_files_scrubbed() {
    // contract: SEC-002
    let out = Captured::default();
    let writer = out.clone();
    let _guard = tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish()
        .with(crate::log_filter().with_default(Level::TRACE))
        .set_default();
    let dir = std::env::temp_dir().join(format!("fortd-slack-scrub-{}", std::process::id()));
    let (c, bot, app) = config(&dir);
    let slack = FakeSlack::start().await.unwrap();
    slack.user("UALICE", TEAM_ID, false, false);
    let store = store().await;
    let (w, ledger) = wiring(&store);
    let mut rt = runtime(&c, &w).unwrap();
    // The card and the press read one in-memory approval; tokens, key and ids stay the loader's.
    let cards = mem();
    rt.press.cards = cards.clone() as Arc<dyn Cards>;
    if let Some(d) = rt.cards.as_mut() {
        d.store = cards.clone() as Arc<dyn CardStore>;
    }
    let tasks = TaskTracker::new();
    let _handle = fort_notify_slack::start_with(slack.connector(), rt, &tasks);
    assert!(slack.wait_connections(1, Duration::from_secs(5)).await);
    press_the_card(&slack, &cards).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.shutdown.cancel();
    tasks.close();
    let _ = tokio::time::timeout(Duration::from_secs(5), tasks.wait()).await;

    let logged = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    assert!(!logged.is_empty(), "the subscriber captured the run");
    let entries = format!("{:?}", ledger.records());
    let received = received(&slack);
    for marker in [bot.as_str(), app.as_str()] {
        assert!(!logged.contains(marker), "a token marker was logged");
        assert!(!entries.contains(marker), "a token marker is in the ledger");
        assert!(!received.contains(marker), "Slack received a token marker");
    }
    // The files were loaded: the fake saw each marker as a bearer, and only there.
    let auths = slack.authorizations();
    assert!(
        auths.contains(&format!("Bearer {bot}")),
        "bot token not used"
    );
    assert!(
        auths.contains(&format!("Bearer {app}")),
        "app token not used"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
