//! A running notifier against the fake Slack, with recording fakes for the approvals it reads
//! and the decisions it makes, and real `SlackVerifier` and `FakeStore` identities.

#![allow(clippy::unwrap_used, clippy::panic, dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_authn::{LinkCode, LinkError, SlackLinker, SlackVerifier};
use fort_core::approval::{ApprovalId, GrantScope, SlackRef};
use fort_core::identity::{IssuerUrl, PrincipalId, SlackTeamId, SlackUserId};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::ledger_payload::{EntryBody, IdentityChanged, PrincipalRef};
use fort_core::mcp::GrantHash;
use fort_core::{ActorRef, Clock, OrgId, SystemClock};
use fort_notify_slack::mac::{self, ActionKey};
use fort_notify_slack::{
    Card, CardDeps, Cards, Decide, PressDeps, RuntimeDeps, SlackAction, SlackActionClaims,
    SlackHandle, SlackStop, StopRefused,
};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{NewUser, Principal, UserSeen};
use fort_testkit::FakeStore;
use fort_testkit::slack::{FakeSlack, TEAM_ID};
use fort_warden_approvals::book::{BookError, DecideOutcome, DecisionInput};
use slack_morphism::prelude::SlackClientHyperConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

pub const APPROVAL: &str = "01JBB3X7K2M9Q4R8S6T0V1W2Y3";
pub const CHANNEL: &str = "C0APPROVALS";
pub const MESSAGE_TS: &str = "1792656000.000100";
pub const NONCE: &str = "q9Zk3vT1bX0yR2pL";
pub const KEY: [u8; 32] = [0x20; 32];

/// Links by (team, user), codes that link once.
#[derive(Default)]
pub struct Links {
    pub linked: Mutex<HashMap<String, PrincipalId>>,
    pub codes: Mutex<HashMap<String, PrincipalId>>,
}

#[async_trait]
impl SlackLinker for Links {
    async fn begin(&self, _: &fort_core::identity::Caller) -> Result<LinkCode, LinkError> {
        Err(LinkError::Storage)
    }
    async fn complete(
        &self,
        code: &str,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<PrincipalId, LinkError> {
        let id = self
            .codes
            .lock()
            .unwrap()
            .remove(code)
            .ok_or(LinkError::CodeInvalid)?;
        let key = format!("{}/{}", team.as_str(), user.as_str());
        let mut linked = self.linked.lock().unwrap();
        if linked.contains_key(&key) {
            return Err(LinkError::AlreadyLinked);
        }
        linked.insert(key, id);
        Ok(id)
    }
    async fn resolve(
        &self,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Ok(self
            .linked
            .lock()
            .unwrap()
            .get(&format!("{}/{}", team.as_str(), user.as_str()))
            .copied())
    }
}

/// The approval's card, by id.
#[derive(Default)]
pub struct FakeCards(pub Mutex<HashMap<ApprovalId, Card>>);

#[async_trait]
impl Cards for FakeCards {
    async fn card(&self, id: ApprovalId) -> Result<Option<Card>, ()> {
        Ok(self.0.lock().unwrap().get(&id).cloned())
    }
}

/// Records each decision; checks the binding as the book does. While the second field is
/// `Some((have, need))`, an approve is recorded below the quorum (the approval stays pending).
#[derive(Default)]
pub struct Decisions(pub Mutex<Vec<DecisionInput>>, pub Mutex<Option<(u8, u8)>>);

#[async_trait]
impl Decide for Decisions {
    async fn decide(&self, input: DecisionInput) -> Result<DecideOutcome, BookError> {
        if input.expected != input.proof.binding_digest {
            return Err(BookError::BindingMismatch);
        }
        let mut all = self.0.lock().unwrap();
        if let Some((have, need)) = *self.1.lock().unwrap() {
            all.push(input);
            return Ok(DecideOutcome::Recorded { have, need });
        }
        if all.iter().any(|d| d.approval_id == input.approval_id) {
            return Err(BookError::NotPending(
                fort_core::approval::ApprovalState::Approved,
            ));
        }
        let denied = input.decision == fort_core::approval::Decision::Deny;
        all.push(input);
        Ok(if denied {
            DecideOutcome::Denied
        } else {
            DecideOutcome::Approved {
                grant: fort_core::approval::GrantId::from_ulid(ulid::Ulid::generate()),
            }
        })
    }
}

/// A stop hook: allows only the principals listed.
#[derive(Default)]
pub struct Stops {
    pub allowed: Mutex<Vec<PrincipalId>>,
    pub calls: Mutex<Vec<PrincipalId>>,
}

#[async_trait]
impl SlackStop for Stops {
    async fn stop(&self, p: &Principal, _: &Card) -> Result<(), StopRefused> {
        self.calls.lock().unwrap().push(p.id);
        if self.allowed.lock().unwrap().contains(&p.id) {
            Ok(())
        } else {
            Err(StopRefused::Denied)
        }
    }
}

/// Everything a test drives.
pub struct World {
    pub slack: FakeSlack,
    pub store: Arc<FakeStore>,
    pub links: Arc<Links>,
    pub cards: Arc<FakeCards>,
    pub decisions: Arc<Decisions>,
    pub stops: Arc<Stops>,
    pub handle: SlackHandle,
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
}

pub fn grant_hash() -> GrantHash {
    GrantHash::from_bytes([0x16; 32])
}

/// A signed-in user with fresh groups, linked to Slack `slack_user` unless `None`.
pub async fn user(w: &World, sub: &str, slack_user: Option<&str>) -> PrincipalId {
    let now = SystemClock.now();
    let id = PrincipalId::from_ulid(ulid::Ulid::generate());
    let u = NewUser {
        id,
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://login.example.com").unwrap(),
        sub: sub.into(),
        display: format!("{sub} display"),
        placeholder: false,
        created_by: ActorRef::system(),
        now,
    };
    let change = IdentityChanged::PrincipalDisabled(PrincipalRef {
        by: ActorRef::system(),
        principal_id: id,
    });
    let rec = LedgerDraft::new(
        StreamRef::System.id(),
        now,
        Actor::System {},
        None,
        EntryBody::IdentityChanged(change),
    )
    .unwrap();
    w.store.create_user(&u, rec).await.unwrap();
    w.store
        .touch_user(
            &id,
            &UserSeen {
                at: now,
                groups: Some(Vec::new()),
            },
        )
        .await
        .unwrap();
    if let Some(s) = slack_user {
        w.links
            .linked
            .lock()
            .unwrap()
            .insert(format!("{TEAM_ID}/{s}"), id);
        w.slack.user(s, TEAM_ID, false, false);
    }
    id
}

/// The claims of the button `action` on the test card.
pub fn claims(action: SlackAction, scope: GrantScope) -> SlackActionClaims {
    SlackActionClaims {
        version: 1,
        approval_id: APPROVAL.parse().unwrap(),
        action,
        scope,
        grant_hash_prefix: grant_hash().to_string()[..16].to_owned(),
        expires_at_ms: SystemClock.now().as_millis() + 600_000,
        nonce: NONCE.into(),
    }
}

pub fn value(c: &SlackActionClaims) -> String {
    mac::mint(&ActionKey::from_bytes(KEY), c).unwrap()
}

/// Starts the notifier against a fresh fake, with the test card registered, once connected.
pub async fn world(with_stop: bool) -> World {
    let w = world_with(with_stop, |_| {}).await;
    assert!(
        w.slack.wait_connections(1, Duration::from_secs(5)).await,
        "connected"
    );
    w
}

/// [`world`] with `setup` applied to the fake before the notifier starts; it may not connect.
pub async fn world_with(with_stop: bool, setup: impl FnOnce(&FakeSlack)) -> World {
    world_full(with_stop, setup, None).await
}

/// [`world`] that also posts approval cards from `cards` (M14b), once connected.
pub async fn world_with_cards(cards: CardDeps) -> World {
    let w = world_full(false, |_| {}, Some(cards)).await;
    assert!(
        w.slack.wait_connections(1, Duration::from_secs(5)).await,
        "connected"
    );
    w
}

async fn world_full(
    with_stop: bool,
    setup: impl FnOnce(&FakeSlack),
    card_deps: Option<CardDeps>,
) -> World {
    let slack = FakeSlack::start().await.unwrap();
    setup(&slack);
    let store = Arc::new(FakeStore::new());
    let links = Arc::new(Links::default());
    let cards = test_card();
    let decisions = Arc::new(Decisions::default());
    let stops = Arc::new(Stops::default());
    let shutdown = CancellationToken::new();
    let parts = Parts {
        store: store.clone(),
        links: links.clone(),
        cards: cards.clone(),
        decisions: decisions.clone(),
        stops: with_stop.then(|| stops.clone()),
    };
    let mut deps = deps_of(&parts, slack.response_prefix(), shutdown.clone());
    deps.cards = card_deps;
    let connector = SlackClientHyperConnector::with_connector(
        hyper_util::client::legacy::connect::HttpConnector::new(),
    )
    .with_slack_api_url(&slack.api_url());
    let tasks = TaskTracker::new();
    let handle = fort_notify_slack::start_with(connector, deps, &tasks);
    World {
        slack,
        store,
        links,
        cards,
        decisions,
        stops,
        handle,
        tasks,
        shutdown,
    }
}

/// The fakes a runtime is built from.
struct Parts {
    store: Arc<FakeStore>,
    links: Arc<Links>,
    cards: Arc<FakeCards>,
    decisions: Arc<Decisions>,
    stops: Option<Arc<Stops>>,
}

/// The runtime's dependencies over `p`.
fn deps_of(p: &Parts, response_prefix: String, shutdown: CancellationToken) -> RuntimeDeps {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let identities: Arc<dyn IdentityRepo> = p.store.clone();
    let linker: Arc<dyn SlackLinker> = p.links.clone();
    let verifier = Arc::new(SlackVerifier::new(
        linker.clone(),
        identities.clone(),
        clock.clone(),
        Duration::from_hours(24),
    ));
    let press = PressDeps {
        key: ActionKey::from_bytes(KEY),
        cards: p.cards.clone(),
        decide: p.decisions.clone(),
        verifier,
        linker,
        identities,
        stop: p.stops.clone().map(|s| s as Arc<dyn SlackStop>),
        clock,
        team_id: TEAM_ID.into(),
        allow_guests: false,
    };
    RuntimeDeps {
        press,
        cards: None,
        app_id: fort_testkit::slack::APP_ID.into(),
        app_token: Zeroizing::new("xapp-test".into()),
        bot_token: Zeroizing::new("xoxb-test".into()),
        queue_capacity: 16,
        api_timeout: Duration::from_secs(2),
        shutdown,
        response_prefix,
    }
}

/// Fresh runtime dependencies over `w`'s fakes, ended by `w.shutdown`.
pub fn runtime_deps(w: &World) -> RuntimeDeps {
    let parts = Parts {
        store: w.store.clone(),
        links: w.links.clone(),
        cards: w.cards.clone(),
        decisions: w.decisions.clone(),
        stops: None,
    };
    deps_of(&parts, w.slack.response_prefix(), w.shutdown.clone())
}

/// The approvals with the test card registered.
fn test_card() -> Arc<FakeCards> {
    let cards = Arc::new(FakeCards::default());
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(NONCE.as_bytes());
    cards.0.lock().unwrap().insert(
        APPROVAL.parse().unwrap(),
        Card {
            grant_hash: grant_hash(),
            slack: Some(SlackRef {
                channel_id: CHANNEL.into(),
                message_ts: MESSAGE_TS.into(),
                card_nonce: nonce,
            }),
            agent_id: fort_core::ids::AgentId::from_ulid(ulid::Ulid::generate()),
            project_id: fort_core::ids::ProjectId::from_ulid(ulid::Ulid::generate()),
        },
    );
    cards
}

/// Waits for the `n`th ephemeral reply and returns its text.
pub async fn reply(w: &World, n: usize) -> String {
    for _ in 0..300 {
        if let Some(e) = w.slack.ephemerals().get(n) {
            return e["text"].as_str().unwrap_or_default().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no reply {n}: {:?}", w.slack.ephemerals());
}
