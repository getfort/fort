//! The person checks of a press (design/03 §3.7): who the Slack user is (bot, deactivated,
//! guest) before any action, and for a Stop press the Fort principal behind it (disabled,
//! stale groups) before the stop hook is called.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::time::Duration;

use fort_core::approval::GrantScope;
use fort_core::{Clock as _, SystemClock};
use fort_notify_slack::SlackAction;
use fort_store::repos::IdentityRepo as _;
use fort_store::types::UserSeen;
use fort_testkit::slack::{TEAM_ID, press};
use support::{CHANNEL, MESSAGE_TS, claims, reply, user, value, world};

/// The world's `group_max_age` is 24 h; this is past it.
const STALE: Duration = Duration::from_hours(25);

fn disabled(id: fort_core::identity::PrincipalId) -> fort_core::ledger::SystemRecord {
    use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
    use fort_core::ledger_payload::{EntryBody, IdentityChanged, PrincipalRef};
    let change = IdentityChanged::PrincipalDisabled(PrincipalRef {
        by: fort_core::ActorRef::system(),
        principal_id: id,
    });
    let body = EntryBody::IdentityChanged(change);
    let now = SystemClock.now();
    LedgerDraft::new(StreamRef::System.id(), now, Actor::System {}, None, body).unwrap()
}

#[tokio::test]
async fn stop_press_refuses_disabled_and_stale_users() {
    // contract: APR-001 (the Stop branch runs the same person checks as a decision)
    let w = world(true).await;
    let v = value(&claims(SlackAction::Stop, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    let alice = user(&w, "alice", Some("UALICE")).await;
    let bob = user(&w, "bob", Some("UBOB")).await;
    w.stops.allowed.lock().unwrap().extend([alice, bob]);

    // Disabled: refused before the hook.
    let now = SystemClock.now();
    w.store
        .set_disabled(&alice, true, now, disabled(alice))
        .await
        .unwrap();
    assert!(
        w.slack
            .send(&press("p1", "arc_stop_agent", &v, "UALICE", card))
    );
    assert!(reply(&w, 0).await.contains("disabled"));

    // Groups last seen 25 h ago (backdated, the clock unchanged, so the button is still valid):
    // every earlier check passes and the freshness check refuses.
    let seen = UserSeen {
        at: now.saturating_sub(STALE),
        groups: Some(Vec::new()),
    };
    w.store.touch_user(&bob, &seen).await.unwrap();
    assert!(
        w.slack
            .send(&press("p2", "arc_stop_agent", &v, "UBOB", card))
    );
    let stale = reply(&w, 1).await;
    assert!(stale.contains("Sign in to Fort again"), "{stale}");
    assert!(
        w.stops.calls.lock().unwrap().is_empty(),
        "the hook was not called"
    );

    // Control: the same press with groups seen now reaches the hook.
    let fresh = UserSeen {
        at: SystemClock.now(),
        groups: Some(Vec::new()),
    };
    w.store.touch_user(&bob, &fresh).await.unwrap();
    assert!(
        w.slack
            .send(&press("p3", "arc_stop_agent", &v, "UBOB", card))
    );
    assert!(reply(&w, 2).await.contains("stopping"));
    assert_eq!(*w.stops.calls.lock().unwrap(), [bob]);
}

#[tokio::test]
async fn press_refuses_bot_deleted_and_guest_slack_users() {
    // contract: APR-001 (only a member of this workspace may press, whatever the button)
    let w = world(true).await;
    let stop = value(&claims(SlackAction::Stop, GrantScope::Once));
    let approve = value(&claims(SlackAction::Approve, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    for (sub, slack) in [("bot", "UBOT"), ("gone", "UGONE"), ("guest", "UGUEST")] {
        let id = user(&w, sub, Some(slack)).await;
        w.stops.allowed.lock().unwrap().push(id);
    }
    w.slack.user("UBOT", TEAM_ID, true, false);
    w.slack
        .with(|s| s.users.get_mut("UGONE").unwrap()["deleted"] = true.into());
    w.slack.user("UGUEST", TEAM_ID, false, true);
    let presses = [
        ("s1", "arc_stop_agent", &stop, "UBOT"),
        ("s2", "arc_stop_agent", &stop, "UGONE"),
        ("s3", "arc_stop_agent", &stop, "UGUEST"),
        ("s4", "arc_approve_once", &approve, "UGONE"),
    ];
    for (i, (env, action, v, u)) in presses.iter().enumerate() {
        assert!(w.slack.send(&press(env, action, v, u, card)));
        let text = reply(&w, i).await;
        assert!(
            text.contains("Only members of this workspace"),
            "{env}: {text}"
        );
    }
    assert!(w.stops.calls.lock().unwrap().is_empty());
    assert!(w.decisions.0.lock().unwrap().is_empty());
}
