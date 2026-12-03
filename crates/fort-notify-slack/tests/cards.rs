//! Approval cards end to end (M14b): through M14a's runtime and Slack client to the fake Slack.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalId, ApprovalOrigin, ApprovalState, Decision,
    GrantScope, RefusalReason, SlackRef, StepUpVia,
};
use fort_core::identity::{PrincipalId, SlackUserId};
use fort_core::ids::{AgentId, AgentRef};
use fort_core::mcp::{CanonicalCall, ServerRef};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::{AgentName, ProjectName, RuleId, StepUpRequirement};
use fort_core::{
    ActorRef, BundleHash, Clock, DecisionId, Generation, OrgId, ProjectId, SandboxId, SystemClock,
    TimestampMs,
};
use fort_notify_slack::mac::{self, ActionKey};
use fort_notify_slack::{CardDeps, CardStore, SlackAction, SlackNotifier, SlackUsers};
use fort_testkit::slack::press;
use serde_json::Value;
use support::{APPROVAL, CHANNEL, KEY, MESSAGE_TS, World, claims, grant_hash, reply, user, value};
use ulid::Ulid;

/// Approvals, agents and names in memory.
#[derive(Default)]
struct Mem {
    approvals: Mutex<HashMap<ApprovalId, Approval>>,
    agents: Mutex<HashMap<AgentId, AgentRef>>,
    refuse_refs: Mutex<bool>,
}

#[async_trait]
impl CardStore for Mem {
    async fn approval(&self, id: ApprovalId) -> Result<Option<Approval>, ()> {
        Ok(self.approvals.lock().unwrap().get(&id).cloned())
    }
    async fn decisions(&self, _: ApprovalId) -> Result<Vec<ApprovalDecisionRecord>, ()> {
        Ok(vec![])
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
        Ok(self.agents.lock().unwrap().get(&id).cloned())
    }
    async fn display(&self, _: &PrincipalId) -> Result<Option<String>, ()> {
        Ok(Some("Alice".into()))
    }
    async fn pending(&self) -> Result<Vec<Approval>, ()> {
        let g = self.approvals.lock().unwrap();
        Ok(g.values()
            .filter(|a| a.state == ApprovalState::Pending)
            .cloned()
            .collect())
    }
}

/// Principal 1 is linked to `UALICE`; nobody else is.
struct Users;

#[async_trait]
impl SlackUsers for Users {
    async fn slack_user_of(&self, p: &PrincipalId) -> Result<Option<SlackUserId>, ()> {
        Ok((*p == principal(1)).then(|| SlackUserId::new("UALICE").unwrap()))
    }
}

fn principal(n: u128) -> PrincipalId {
    PrincipalId::from_ulid(Ulid::from_parts(5, n))
}

struct Cards {
    w: World,
    mem: Arc<Mem>,
    notifier: Arc<SlackNotifier>,
}

async fn cards(echo: bool, users: bool) -> Cards {
    cards_over(Arc::new(Mem::default()), echo, users).await
}

/// A world over `mem`, which may hold approvals from before the start.
async fn cards_over(mem: Arc<Mem>, echo: bool, users: bool) -> Cards {
    let notifier = SlackNotifier::new(16, echo);
    let deps = CardDeps {
        notifier: notifier.clone(),
        store: mem.clone(),
        slack_users: users.then(|| Arc::new(Users) as Arc<dyn SlackUsers>),
        channels: BTreeMap::from([("ops".into(), "COPS".into())]),
        default_channel: "CDEFAULT".into(),
        render_max_chars: 2_500,
        confirm_dialog: true,
        rate_per_channel_per_sec: 5,
    };
    let w = support::world_with_cards(deps).await;
    Cards { w, mem, notifier }
}

/// A pending approval `n` (APPROVAL for `n == 0`) of agent `sre` in `project`, stored.
fn add(c: &Cards, n: u128, project: &str) -> Arc<Approval> {
    add_to(&c.mem, n, project)
}

/// As [`add`], into `mem`.
fn add_to(mem: &Mem, n: u128, project: &str) -> Arc<Approval> {
    let now = SystemClock.now();
    let id = if n == 0 {
        APPROVAL.parse().unwrap()
    } else {
        ApprovalId::from_ulid(Ulid::from_parts(1, n))
    };
    let agent_id = AgentId::from_ulid(Ulid::from_parts(3, n));
    let call = format!(r#"{{"arguments":{{"n":{n}}},"server":"ops","tool":"restart"}}"#);
    let a = Approval {
        id,
        org_id: OrgId::default(),
        project_id: ProjectId::from_ulid(Ulid::from_parts(2, 1)),
        agent_id,
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([7; 32]),
        opening_apply: None,
        grant_hash: grant_hash(),
        server: ServerRef {
            scheme: "http".into(),
            host: "host.openshell.internal".into(),
            port: 7450,
            path: "/tools/ops/mcp".into(),
        },
        tool: "restart".into(),
        canonical_call: CanonicalCall::from_jcs(call.into_bytes()).unwrap(),
        rule_ids: vec![RuleId::new("ops/agents/sre#restart").unwrap()],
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
            decision_id: DecisionId::from_ulid(Ulid::from_parts(4, n)),
            request_id: "r".into(),
        },
        slack: None,
        caller_chain: Vec::new(),
    };
    let agent = AgentRef {
        id: agent_id,
        project_id: a.project_id,
        project_name: ProjectName::new(project).unwrap(),
        name: AgentName::new("sre").unwrap(),
    };
    mem.agents.lock().unwrap().insert(agent_id, agent);
    mem.approvals.lock().unwrap().insert(id, a.clone());
    Arc::new(a)
}

/// Waits up to `secs` for `f` to hold.
async fn until(secs: u64, f: impl Fn() -> bool) {
    for _ in 0..secs * 50 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out");
}

fn has_buttons(body: &Value) -> bool {
    body["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["type"] == "actions")
}

fn decided(a: &Arc<Approval>, via: StepUpVia, decision: Decision) -> ApprovalEvent {
    // The book publishes the approval as the decision left it: no longer pending.
    let mut ended = (**a).clone();
    ended.state = match decision {
        Decision::Approve => ApprovalState::Approved,
        Decision::Deny => ApprovalState::Denied,
    };
    ApprovalEvent::Decided {
        approval: Arc::new(ended),
        decided_by: ActorRef::principal(principal(1)),
        via,
        decision,
        scope: GrantScope::Once,
    }
}

#[tokio::test]
async fn card_posted_and_reference_stored() {
    let c = cards(false, false).await;
    let a = add(&c, 1, "ops");
    c.notifier.notify(ApprovalEvent::Opened(a.clone()));
    until(5, || c.mem.approvals.lock().unwrap()[&a.id].slack.is_some()).await;
    let msgs = c.w.slack.messages();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["channel"], "COPS", "the project's channel");
    assert!(has_buttons(&msgs[0]));
    let stored = c.mem.approvals.lock().unwrap()[&a.id]
        .slack
        .clone()
        .unwrap();
    assert_eq!(stored.channel_id, "COPS");
    assert_eq!(stored.message_ts, "1792656000.000001");
    let first = &msgs[0]["blocks"].as_array().unwrap().last().unwrap()["elements"][0];
    let key = ActionKey::from_bytes(KEY);
    let now = SystemClock.now().as_millis();
    let claims = mac::verify_value(first["value"].as_str().unwrap(), &key, now).unwrap();
    assert_eq!(claims.nonce.as_bytes(), stored.card_nonce.as_slice());
    // Another project uses the default channel; an unknown agent gets no card.
    let b = add(&c, 2, "dev");
    c.notifier.notify(ApprovalEvent::Opened(b));
    until(5, || c.w.slack.messages().len() == 2).await;
    assert_eq!(c.w.slack.messages()[1]["channel"], "CDEFAULT");
    let ghost = add(&c, 3, "ops");
    c.mem.agents.lock().unwrap().remove(&ghost.agent_id);
    c.notifier.notify(ApprovalEvent::Opened(ghost));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.w.slack.messages().len(), 2);
}

#[tokio::test]
async fn card_updated_after_slack_press_decision() {
    let c = cards(false, false).await;
    let a = add(&c, 0, "ops");
    c.notifier.notify(ApprovalEvent::Opened(a.clone()));
    until(5, || c.w.slack.messages().len() == 1).await;
    // M14a's press handler decides and replies privately; it never updates the card.
    user(&c.w, "alice", Some("UALICE")).await;
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    assert!(c.w.slack.send(&press(
        "p1",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS)
    )));
    assert_eq!(reply(&c.w, 0).await, "Approved once.");
    assert!(
        c.w.slack.updates().is_empty(),
        "the press handler sends no chat.update"
    );
    // The book's `Decided` for that press updates the card and removes its buttons.
    c.notifier
        .notify(decided(&a, StepUpVia::Slack, Decision::Approve));
    until(5, || c.w.slack.updates().len() == 1).await;
    let up = &c.w.slack.updates()[0];
    assert_eq!(up["channel"], "COPS");
    assert_eq!(up["ts"], "1792656000.000001");
    assert!(!has_buttons(up));
    assert!(up.to_string().contains("Approved once by Alice"));
}

#[tokio::test]
async fn card_updated_after_cli_decision_expiry_and_stop() {
    let c = cards(false, false).await;
    let ids: Vec<_> = (1..=3).map(|n| add(&c, n, "ops")).collect();
    for a in &ids {
        c.notifier.notify(ApprovalEvent::Opened(a.clone()));
    }
    until(5, || c.w.slack.messages().len() == 3).await;
    c.notifier
        .notify(decided(&ids[0], StepUpVia::Oidc, Decision::Deny));
    c.notifier.notify(ApprovalEvent::Expired(ids[1].id));
    c.notifier.notify(ApprovalEvent::Refused {
        id: ids[2].id,
        reason: RefusalReason::AgentStopped,
    });
    until(5, || c.w.slack.updates().len() == 3).await;
    let ups = c.w.slack.updates();
    let text: Vec<String> = ups.iter().map(Value::to_string).collect();
    assert!(ups.iter().all(|u| !has_buttons(u)));
    assert!(text.iter().any(|t| t.contains("Denied by Alice")));
    assert!(text.iter().any(|t| t.contains("Expired at")));
    assert!(
        text.iter()
            .any(|t| t.contains("Refused: the agent was stopped"))
    );
}

#[tokio::test]
async fn card_not_posted_when_terminal_arrives_first() {
    let c = cards(false, false).await;
    let a = add(&c, 1, "ops");
    c.notifier.notify(ApprovalEvent::Refused {
        id: a.id,
        reason: RefusalReason::AgentStopped,
    });
    c.notifier.notify(ApprovalEvent::Opened(a));
    // An approval already decided when its post runs gets no card either.
    let b = add(&c, 2, "ops");
    c.mem
        .approvals
        .lock()
        .unwrap()
        .get_mut(&b.id)
        .unwrap()
        .state = ApprovalState::Approved;
    c.notifier.notify(ApprovalEvent::Opened(b));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(c.w.slack.messages().is_empty());
    assert!(c.w.slack.updates().is_empty());
}

#[tokio::test]
async fn card_unusable_when_reference_not_stored() {
    let c = cards(false, false).await;
    *c.mem.refuse_refs.lock().unwrap() = true;
    let a = add(&c, 1, "ops");
    c.notifier.notify(ApprovalEvent::Opened(a.clone()));
    // The store write is retried (1 + 2 + 4 s) before the card is changed.
    until(15, || c.w.slack.updates().len() == 1).await;
    let up = &c.w.slack.updates()[0];
    assert!(!has_buttons(up));
    let line = format!("Decide this with `fort approval approve {}`", a.id);
    assert!(up.to_string().contains(&line));
}

#[tokio::test]
async fn echo_dm_sent_only_when_linked_and_on() {
    let step_up = |a: &Arc<Approval>, n| ApprovalEvent::StepUpStarted {
        approval: a.id,
        principal: principal(n),
        decision: Decision::Approve,
    };
    let c = cards(true, true).await;
    let a = add(&c, 1, "ops");
    c.notifier.notify(step_up(&a, 2));
    c.notifier.notify(step_up(&a, 1));
    until(5, || !c.w.slack.messages().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let msgs = c.w.slack.messages();
    assert_eq!(msgs.len(), 1, "only the linked challenger gets a DM");
    assert_eq!(msgs[0]["channel"], "UALICE");
    let text = msgs[0].to_string();
    assert!(text.contains("APPROVE: sre"));
    assert!(text.contains(&a.grant_hash.to_string()[..16]));
    for (echo, users) in [(false, true), (true, false)] {
        let c = cards(echo, users).await;
        let a = add(&c, 1, "ops");
        c.notifier.notify(step_up(&a, 1));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            c.w.slack.messages().is_empty(),
            "echo {echo}, users {users}"
        );
    }
}

#[tokio::test]
async fn startup_posts_missing_cards() {
    // SPA-415: an approval opened before the restart gets its card; one with a card, one in
    // the probe project and an expired one get none.
    let mem = Arc::new(Mem::default());
    let missing = add_to(&mem, 1, "ops");
    let carded = add_to(&mem, 2, "ops");
    mem.approvals
        .lock()
        .unwrap()
        .get_mut(&carded.id)
        .unwrap()
        .slack = Some(SlackRef {
        channel_id: "COPS".into(),
        message_ts: "1.0".into(),
        card_nonce: [b'n'; 16],
    });
    add_to(&mem, 3, "fort-probe");
    let expired = add_to(&mem, 4, "ops");
    mem.approvals
        .lock()
        .unwrap()
        .get_mut(&expired.id)
        .unwrap()
        .expires_at = TimestampMs::from_millis(SystemClock.now().as_millis() - 1);
    let c = cards_over(mem.clone(), false, false).await;
    until(5, || {
        mem.approvals.lock().unwrap()[&missing.id].slack.is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let msgs = c.w.slack.messages();
    assert_eq!(msgs.len(), 1, "one card, for the approval that had none");
    assert_eq!(msgs[0]["channel"], "COPS");
    assert!(has_buttons(&msgs[0]));
    // Another start over the same store: every pending approval now has its card.
    let again = cards_over(mem, false, false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(again.w.slack.messages().is_empty());
}

#[tokio::test]
async fn startup_cards_not_doubled() {
    // The start-up post and the live `Opened` post of one approval make one card.
    let mem = Arc::new(Mem::default());
    let a = add_to(&mem, 1, "ops");
    let c = cards_over(mem.clone(), false, false).await;
    c.notifier.notify(ApprovalEvent::Opened(a.clone()));
    until(5, || mem.approvals.lock().unwrap()[&a.id].slack.is_some()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(c.w.slack.messages().len(), 1);
}
