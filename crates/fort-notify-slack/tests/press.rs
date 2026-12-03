//! Button presses against the fake Slack (design/03 §3.7): only a linked, active human pressing
//! a genuine button on its own card decides, once (APR-001); every other press decides nothing
//! and gets an ephemeral refusal; acks never wait for the work.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_core::Clock as _;
use fort_core::approval::GrantScope;
use fort_notify_slack::SlackAction;
use fort_store::repos::IdentityRepo as _;
use fort_testkit::slack::{TEAM_ID, press};
use support::{CHANNEL, MESSAGE_TS, claims, reply, user, value, world};

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one table of refusals, one row per case"
)]
async fn apr_001_slack_press_requires_linked_user_and_mac() {
    // contract: APR-001
    let w = world(false).await;
    let good = value(&claims(SlackAction::Approve, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    // Each of these decides nothing.
    let owner = user(&w, "botowner", None).await;
    w.slack.user("UBOT", TEAM_ID, true, false);
    w.links
        .linked
        .lock()
        .unwrap()
        .insert(format!("{TEAM_ID}/UBOT"), owner);
    user(&w, "guest", Some("UGUEST")).await;
    w.slack.user("UGUEST", TEAM_ID, false, true);
    w.slack.user("UNOLINK", TEAM_ID, false, false);
    user(&w, "other", Some("UOTHER")).await;
    w.slack.user("UOTHER", "T0ELSEWHERE", false, false);
    let mut tampered = good.clone();
    tampered.push('A');
    let run = value(&claims(SlackAction::Approve, GrantScope::Run));
    // Validly signed, but naming another card's nonce, or another call's hash prefix.
    let mut c = claims(SlackAction::Approve, GrantScope::Once);
    c.nonce = "ZZZZZZZZZZZZZZZZ".into();
    let other_nonce = value(&c);
    let mut c = claims(SlackAction::Approve, GrantScope::Once);
    c.grant_hash_prefix = "0000000000000000".into();
    let other_hash = value(&c);
    let refusals = [
        (
            "e1",
            "arc_approve_once",
            good.as_str(),
            "UNOLINK",
            card,
            "not linked",
        ),
        (
            "e2",
            "arc_approve_once",
            good.as_str(),
            "UBOT",
            card,
            "Only members",
        ),
        (
            "e3",
            "arc_approve_once",
            good.as_str(),
            "UGUEST",
            card,
            "Only members",
        ),
        (
            "e4",
            "arc_approve_once",
            good.as_str(),
            "UOTHER",
            card,
            "Only members",
        ),
        (
            "e5",
            "arc_approve_once",
            tampered.as_str(),
            "UNOLINK",
            card,
            "not valid",
        ),
        (
            "e6",
            "arc_approve_once",
            good.as_str(),
            "UNOLINK",
            ("C0ELSEWHERE", MESSAGE_TS),
            "does not belong",
        ),
        (
            "e7",
            "arc_approve_once",
            good.as_str(),
            "UNOLINK",
            (CHANNEL, "1792656000.000999"),
            "does not belong",
        ),
        (
            "e8",
            "arc_approve_once",
            run.as_str(),
            "UNOLINK",
            card,
            "not valid",
        ),
        (
            "e9",
            "arc_approve_once",
            other_nonce.as_str(),
            "UNOLINK",
            card,
            "does not belong",
        ),
        (
            "e10",
            "arc_approve_once",
            other_hash.as_str(),
            "UNOLINK",
            card,
            "does not belong",
        ),
    ];
    for (i, (env, action, v, u, at, want)) in refusals.iter().enumerate() {
        assert!(w.slack.send(&press(env, action, v, u, *at)));
        let text = reply(&w, i).await;
        assert!(text.contains(want), "{env}: {text}");
    }
    assert!(w.decisions.0.lock().unwrap().is_empty(), "nothing decided");
}

#[tokio::test]
async fn apr_001_a_linked_press_decides_once() {
    // contract: APR-001
    let w = world(false).await;
    let good = value(&claims(SlackAction::Approve, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    // A disabled principal is refused by the verifier.
    let off = user(&w, "off", Some("UOFF")).await;
    let now = fort_core::SystemClock.now();
    w.store
        .set_disabled(&off, true, now, support_rec(off))
        .await
        .unwrap();
    assert!(
        w.slack
            .send(&press("eoff", "arc_approve_once", &good, "UOFF", card))
    );
    assert!(reply(&w, 0).await.contains("disabled"));
    assert!(w.decisions.0.lock().unwrap().is_empty(), "nothing decided");

    // The good press decides once, with the designed step-up reference (owner decision 2a).
    let alice = user(&w, "alice", Some("UALICE")).await;
    assert!(
        w.slack
            .send(&press("e9", "arc_approve_once", &good, "UALICE", card))
    );
    let n = 1;
    assert_eq!(reply(&w, n).await, "Approved once.");
    let d = w.decisions.0.lock().unwrap().clone();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].proof.principal, alice);
    let action_ts = "1792656000.e9";
    assert_eq!(
        d[0].proof.step_up_ref(),
        format!("slack:{action_ts}:UALICE:{MESSAGE_TS}")
    );
    // The same press again (Slack's own retry) is dropped silently; a new press of the same
    // button is refused as already decided.
    assert!(
        w.slack
            .send(&press("e9", "arc_approve_once", &good, "UALICE", card))
    );
    assert!(
        w.slack
            .send(&press("e10", "arc_approve_once", &good, "UALICE", card))
    );
    assert!(reply(&w, n + 1).await.contains("already decided"));
    assert_eq!(w.slack.ephemerals().len(), n + 2, "the repeat got no reply");
    assert_eq!(w.decisions.0.lock().unwrap().len(), 1);
}

fn support_rec(id: fort_core::identity::PrincipalId) -> fort_core::ledger::SystemRecord {
    use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
    use fort_core::ledger_payload::{EntryBody, IdentityChanged, PrincipalRef};
    let change = IdentityChanged::PrincipalDisabled(PrincipalRef {
        by: fort_core::ActorRef::system(),
        principal_id: id,
    });
    LedgerDraft::new(
        StreamRef::System.id(),
        fort_core::SystemClock.now(),
        Actor::System {},
        None,
        EntryBody::IdentityChanged(change),
    )
    .unwrap()
}

#[tokio::test]
async fn press_acks_within_3s() {
    // Slack's `users.info` takes 4 s, yet the ack goes out at once (L-K5).
    let w = world(false).await;
    w.slack
        .with(|s| s.users_info_delay = Some(Duration::from_secs(4)));
    let v = value(&claims(SlackAction::Deny, GrantScope::Once));
    assert!(w.slack.send(&press(
        "slow",
        "arc_deny",
        &v,
        "UANY",
        (CHANNEL, MESSAGE_TS)
    )));
    let ack = w
        .slack
        .ack_of("slow", Duration::from_secs(3))
        .await
        .unwrap();
    assert!(ack < Duration::from_millis(500), "{ack:?}");
}

#[tokio::test]
async fn press_dropped_for_other_app_or_team() {
    let w = world(false).await;
    user(&w, "alice", Some("UALICE")).await;
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    let mut other_app = press(
        "a1",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS),
    );
    other_app["payload"]["api_app_id"] = "A0OTHER".into();
    let mut other_team = press(
        "a2",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS),
    );
    other_team["payload"]["team"]["id"] = "T0OTHER".into();
    let unknown = press(
        "a3",
        "arc_launch_missiles",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS),
    );
    for e in [&other_app, &other_team, &unknown] {
        assert!(w.slack.send(e));
    }
    // Acked (so Slack never resends them), answered with nothing, deciding nothing.
    for id in ["a1", "a2", "a3"] {
        assert!(
            w.slack.ack_of(id, Duration::from_secs(2)).await.is_some(),
            "{id}"
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(w.slack.ephemerals().is_empty());
    assert!(w.decisions.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stop_press_without_hook_stops_nothing() {
    let w = world(false).await;
    user(&w, "alice", Some("UALICE")).await;
    let v = value(&claims(SlackAction::Stop, GrantScope::Once));
    assert!(w.slack.send(&press(
        "s1",
        "arc_stop_agent",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS)
    )));
    assert!(reply(&w, 0).await.contains("fort agent stop"));
}

#[tokio::test]
async fn stop_press_checks_the_person_then_the_hook() {
    let w = world(true).await;
    let v = value(&claims(SlackAction::Stop, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    // Unlinked: refused before the hook.
    w.slack.user("UNOLINK", TEAM_ID, false, false);
    assert!(
        w.slack
            .send(&press("s1", "arc_stop_agent", &v, "UNOLINK", card))
    );
    assert!(reply(&w, 0).await.contains("not linked"));
    // Linked but without agents:stop: the hook says no.
    let bob = user(&w, "bob", Some("UBOB")).await;
    assert!(
        w.slack
            .send(&press("s2", "arc_stop_agent", &v, "UBOB", card))
    );
    assert!(reply(&w, 1).await.contains("not allowed"));
    // Allowed: the hook is called once and the agent stops.
    let alice = user(&w, "alice", Some("UALICE")).await;
    w.stops.allowed.lock().unwrap().push(alice);
    assert!(
        w.slack
            .send(&press("s3", "arc_stop_agent", &v, "UALICE", card))
    );
    assert!(reply(&w, 2).await.contains("stopping"));
    assert_eq!(*w.stops.calls.lock().unwrap(), [bob, alice]);
}

#[tokio::test]
async fn incomplete_user_info_refuses_and_is_not_cached() {
    // A users.info answer without the guest flags proves nothing: refused, nothing decided.
    let w = world(false).await;
    user(&w, "alice", Some("UALICE")).await;
    w.slack.with(|s| {
        s.users
            .get_mut("UALICE")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("is_restricted");
    });
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    assert!(
        w.slack
            .send(&press("i1", "arc_approve_once", &v, "UALICE", card))
    );
    assert!(reply(&w, 0).await.contains("didn't answer"));
    assert!(w.decisions.0.lock().unwrap().is_empty());
    // Once Slack answers in full, the next press decides: the incomplete answer was not cached.
    w.slack.user("UALICE", TEAM_ID, false, false);
    assert!(
        w.slack
            .send(&press("i2", "arc_approve_once", &v, "UALICE", card))
    );
    assert_eq!(reply(&w, 1).await, "Approved once.");
}

#[tokio::test]
async fn apr_025_press_below_quorum_says_what_is_left() {
    // contract: APR-025
    let w = world(false).await;
    user(&w, "alice", Some("UALICE")).await;
    *w.decisions.1.lock().unwrap() = Some((1, 2));
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    assert!(w.slack.send(&press(
        "q1",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS)
    )));
    assert_eq!(
        reply(&w, 0).await,
        "Your approval is recorded (1 of 2). It needs 1 more approver."
    );
}
