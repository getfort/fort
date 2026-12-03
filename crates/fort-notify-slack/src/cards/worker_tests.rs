#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ActorRef;
use fort_core::Clock as _;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalId, ApprovalState, Decision, GrantScope, SlackRef,
};
use fort_core::identity::{PrincipalId, SlackUserId};
use fort_core::ids::{AgentId, AgentRef, ProjectId};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::{AgentName, ProjectName};
use fort_core::time::TimestampMs;
use fort_testkit::TestClock;
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ulid::Ulid;

use super::super::notifier::{SlackNotifier, SlackUsers};
use super::{CardStore, Ctx, Memo, Settings, run};
use crate::mac::ActionKey;
use crate::rate::{Channels, Posted, SendError, SlackSend};
use crate::test_fixtures::{NOW, approval};

/// Approvals, agents and display names in memory; agents in `broken` fail to read. `pending`
/// answers only when `startup` is set (some tests store approvals before `run`); it fails
/// `pending_fails` times first, and waits for `gate` when one is set.
#[derive(Default)]
struct Store {
    approvals: Mutex<HashMap<ApprovalId, Approval>>,
    decisions: Mutex<HashMap<ApprovalId, Vec<ApprovalDecisionRecord>>>,
    names: Mutex<HashMap<PrincipalId, String>>,
    agents: Mutex<HashMap<AgentId, AgentRef>>,
    broken: Mutex<HashSet<AgentId>>,
    startup: Mutex<bool>,
    pending_fails: Mutex<u32>,
    gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    refuse_refs: Mutex<bool>,
}

#[async_trait]
impl CardStore for Store {
    async fn approval(&self, id: ApprovalId) -> Result<Option<Approval>, ()> {
        Ok(self.approvals.lock().unwrap().get(&id).cloned())
    }
    async fn decisions(&self, id: ApprovalId) -> Result<Vec<ApprovalDecisionRecord>, ()> {
        Ok(self
            .decisions
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .unwrap_or_default())
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), ()> {
        if *self.refuse_refs.lock().unwrap() {
            return Err(());
        }
        let mut g = self.approvals.lock().unwrap();
        g.get_mut(&id).ok_or(())?.slack = Some(r.clone());
        Ok(())
    }
    async fn agent(&self, id: AgentId) -> Result<Option<AgentRef>, ()> {
        if self.broken.lock().unwrap().contains(&id) {
            return Err(());
        }
        Ok(self.agents.lock().unwrap().get(&id).cloned())
    }
    async fn display(&self, id: &PrincipalId) -> Result<Option<String>, ()> {
        let named = self.names.lock().unwrap().get(id).cloned();
        Ok(Some(named.unwrap_or_else(|| "Alice".into())))
    }
    async fn pending(&self) -> Result<Vec<Approval>, ()> {
        let gate = self.gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        {
            let mut fails = self.pending_fails.lock().unwrap();
            if *fails > 0 {
                *fails -= 1;
                return Err(());
            }
        }
        if !*self.startup.lock().unwrap() {
            return Ok(Vec::new());
        }
        let g = self.approvals.lock().unwrap();
        Ok(g.values()
            .filter(|a| a.state == ApprovalState::Pending)
            .cloned()
            .collect())
    }
}

/// One Slack call the worker made.
#[derive(Clone, Debug)]
struct Call {
    method: &'static str,
    channel: String,
    at: Instant,
    body: Value,
}

/// Records every call; channels in `limited` always answer 429 with `Retry-After: 120`.
#[derive(Default)]
struct Slack {
    calls: Mutex<Vec<Call>>,
    limited: Mutex<HashSet<String>>,
}

impl Slack {
    fn record(&self, method: &'static str, body: &Value) -> Result<String, SendError> {
        let channel = body["channel"].as_str().unwrap().to_owned();
        if self.limited.lock().unwrap().contains(&channel) {
            return Err(SendError::RateLimited(Some(Duration::from_mins(2))));
        }
        let mut calls = self.calls.lock().unwrap();
        calls.push(Call {
            method,
            channel: channel.clone(),
            at: Instant::now(),
            body: body.clone(),
        });
        Ok(format!("1.{}", calls.len()))
    }
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl SlackSend for Slack {
    async fn post(&self, body: &Value) -> Result<Posted, SendError> {
        let ts = self.record("post", body)?;
        let channel = body["channel"].as_str().unwrap().to_owned();
        Ok(Posted { channel, ts })
    }
    async fn update(&self, body: &Value) -> Result<(), SendError> {
        self.record("update", body).map(|_| ())
    }
}

struct Users;

#[async_trait]
impl SlackUsers for Users {
    async fn slack_user_of(&self, _: &PrincipalId) -> Result<Option<SlackUserId>, ()> {
        Ok(Some(SlackUserId::new("UALICE").unwrap()))
    }
}

struct World {
    ctx: Arc<Ctx>,
    store: Arc<Store>,
    slack: Arc<Slack>,
    clock: Arc<TestClock>,
    notifier: Arc<SlackNotifier>,
    tasks: TaskTracker,
}

fn world(cap: usize) -> World {
    let w = unstarted(cap);
    start(&w);
    w
}

/// Starts the worker of `w`.
fn start(w: &World) {
    w.tasks.spawn(run(w.ctx.clone(), w.tasks.clone()));
}

/// A world whose worker has not started, so its store can be seeded first.
fn unstarted(cap: usize) -> World {
    let store = Arc::new(Store::default());
    let slack = Arc::new(Slack::default());
    let clock = Arc::new(TestClock::new(NOW));
    let notifier = SlackNotifier::new(cap, true);
    let settings = Settings {
        channels: BTreeMap::from([("pa".into(), "CA".into()), ("pb".into(), "CB".into())]),
        default_channel: "CDEFAULT".into(),
        render_max_chars: 2_500,
        confirm_dialog: false,
    };
    let ctx = Arc::new(Ctx {
        notifier: notifier.clone(),
        store: store.clone(),
        slack_users: Some(Arc::new(Users)),
        settings,
        send: slack.clone(),
        key: Arc::new(ActionKey::from_bytes([0x11; 32])),
        clock: clock.clone(),
        channels: Channels::new(1),
        memo: Mutex::new(Memo::default()),
        cap,
        shutdown: CancellationToken::new(),
    });
    let tasks = TaskTracker::new();
    World {
        ctx,
        store,
        slack,
        clock,
        notifier,
        tasks,
    }
}

/// A pending approval `n` of an agent in project `project`, stored; `broken` agents fail.
fn add(w: &World, n: u64, project: &str, broken: bool) -> Arc<Approval> {
    let mut a = approval(n, "restart_deployment", &json!({"n": n}));
    a.agent_id = AgentId::from_ulid(Ulid::from_parts(9, u128::from(n)));
    a.requested_at = w.clock.now();
    a.expires_at = TimestampMs::from_millis(w.clock.now().as_millis() + 600_000);
    let agent = AgentRef {
        id: a.agent_id,
        project_id: ProjectId::from_ulid(Ulid::from_parts(8, 1)),
        project_name: ProjectName::new(project).unwrap(),
        name: AgentName::new("sre").unwrap(),
    };
    w.store.agents.lock().unwrap().insert(a.agent_id, agent);
    if broken {
        w.store.broken.lock().unwrap().insert(a.agent_id);
    }
    w.store.approvals.lock().unwrap().insert(a.id, a.clone());
    Arc::new(a)
}

fn decided(a: &Arc<Approval>) -> ApprovalEvent {
    // The book publishes the approval as the decision left it: approved, no longer pending.
    let mut ended = (**a).clone();
    ended.state = ApprovalState::Approved;
    ApprovalEvent::Decided {
        approval: Arc::new(ended),
        decided_by: ActorRef::principal(PrincipalId::from_ulid(Ulid::from_parts(5, 1))),
        via: fort_core::approval::StepUpVia::Oidc,
        decision: Decision::Approve,
        scope: GrantScope::Once,
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(900)).await;
}

#[tokio::test(start_paused = true)]
async fn rate_channels_do_not_block_each_other() {
    let w = world(100);
    w.slack.limited.lock().unwrap().insert("CA".into());
    let start = Instant::now();
    let stuck = add(&w, 1, "pa", false);
    let failing = add(&w, 2, "pb", true);
    let free = add(&w, 3, "pb", false);
    // Channel A's bucket is empty too: three quick posts use its burst.
    for n in 10..13 {
        w.notifier
            .notify(ApprovalEvent::Opened(add(&w, n, "pa", false)));
    }
    w.notifier.notify(ApprovalEvent::Opened(stuck));
    w.notifier.notify(ApprovalEvent::Opened(failing));
    w.notifier.notify(ApprovalEvent::Opened(free.clone()));
    w.notifier.notify(decided(&free));
    w.notifier.notify(ApprovalEvent::StepUpStarted {
        approval: free.id,
        principal: PrincipalId::from_ulid(Ulid::from_parts(5, 1)),
        decision: Decision::Approve,
    });
    settle().await;
    let calls = w.slack.calls();
    let on = |m: &str, ch: &str| {
        calls
            .iter()
            .find(|c| c.method == m && c.channel == ch)
            .cloned()
    };
    let post = on("post", "CB").expect("channel B's card went out");
    let update = on("update", "CB").expect("and its update");
    let dm = on("post", "UALICE").expect("and the DM");
    for c in [&post, &update, &dm] {
        assert!(c.at.duration_since(start) < Duration::from_secs(1));
    }
    assert!(
        post.at <= update.at,
        "one approval's jobs run in event order"
    );
    assert!(update.body.to_string().contains("Approved once by Alice"));
    assert!(dm.body.to_string().contains("APPROVE: sre"));
    assert!(
        calls.iter().all(|c| c.channel != "CA"),
        "channel A is still held"
    );
    w.ctx.shutdown.cancel();
    w.tasks.close();
    w.tasks.wait().await;
}

#[tokio::test(start_paused = true)]
async fn rate_queue_bound_is_global() {
    let w = world(10);
    w.slack
        .limited
        .lock()
        .unwrap()
        .extend(["CA".to_owned(), "CB".to_owned()]);
    let running: Vec<_> = (1..=5)
        .map(|n| add(&w, n, if n % 2 == 0 { "pa" } else { "pb" }, false))
        .collect();
    for a in &running {
        w.notifier.notify(ApprovalEvent::Opened(a.clone()));
    }
    settle().await;
    assert_eq!(w.notifier.outbox.len(), 5, "five posts held by 429s");
    // Their later jobs queue behind them; the oldest queued are dropped first.
    for a in &running {
        w.notifier.notify(ApprovalEvent::Expired(a.id));
        assert!(w.notifier.outbox.len() <= 10);
    }
    for a in &running {
        w.notifier.notify(ApprovalEvent::StepUpStarted {
            approval: a.id,
            principal: PrincipalId::from_ulid(Ulid::from_parts(5, 1)),
            decision: Decision::Deny,
        });
        assert!(w.notifier.outbox.len() <= 10);
    }
    assert_eq!(w.notifier.outbox.len(), 10);
    let kinds = w.notifier.outbox.queued_kinds();
    assert_eq!(kinds.len(), 5);
    assert!(
        kinds.iter().all(|k| *k == "echo"),
        "the last pushed survive: {kinds:?}"
    );
    w.ctx.shutdown.cancel();
}

#[tokio::test(start_paused = true)]
async fn posted_cache_bounded_after_dropped_final() {
    let w = world(2);
    let first = add(&w, 1, "pa", false);
    w.notifier.notify(ApprovalEvent::Opened(first.clone()));
    settle().await;
    assert_eq!(w.ctx.memo().posted_len(), 1);
    // Its final update never came (dropped). An hour after it expired, the next post
    // prunes it.
    w.clock.advance(Duration::from_mins(71));
    w.notifier
        .notify(ApprovalEvent::Opened(add(&w, 2, "pa", false)));
    settle().await;
    assert_eq!(w.ctx.memo().posted_len(), 1, "the expired card is pruned");
    // A late update still finds the card through the store and removes its buttons.
    w.notifier.notify(ApprovalEvent::Expired(first.id));
    settle().await;
    let calls = w.slack.calls();
    let update = calls.iter().find(|c| c.method == "update").unwrap();
    assert_eq!(update.channel, "CA");
    assert!(!update.body.to_string().contains("arc_approve_once"));
    // Over capacity, the oldest cached card is evicted.
    for n in 3..6 {
        w.notifier
            .notify(ApprovalEvent::Opened(add(&w, n, "pb", false)));
        settle().await;
        settle().await;
    }
    assert!(w.ctx.memo().posted_len() <= 2);
    w.ctx.shutdown.cancel();
}

#[test]
fn notifier_ignores_used_grants_and_resync() {
    let n = SlackNotifier::new(10, false);
    n.notify(ApprovalEvent::Resync);
    n.notify(ApprovalEvent::GrantConsumed {
        grant: fort_core::approval::GrantId::from_ulid(Ulid::from_parts(6, 1)),
        approval: ApprovalId::from_ulid(Ulid::from_parts(6, 2)),
        remaining: 0,
    });
    n.notify(ApprovalEvent::StepUpStarted {
        approval: ApprovalId::from_ulid(Ulid::from_parts(6, 2)),
        principal: PrincipalId::from_ulid(Ulid::from_parts(6, 3)),
        decision: Decision::Approve,
    });
    assert_eq!(
        n.outbox.len(),
        0,
        "the echo is off and the rest change no card"
    );
}

#[path = "worker_progress_tests.rs"]
mod progress;

#[path = "worker_startup_tests.rs"]
mod startup;
