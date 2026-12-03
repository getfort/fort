//! The Slack side of linking (design/05 §2.10, SL-01): `link <code>` by DM or `/fort link`
//! links once; anything from a bot, an edit, another app or another workspace links nothing.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_testkit::slack::{command, dm};
use support::{user, world};

/// Waits for the `n`th bot message and returns its text.
async fn said(w: &support::World, n: usize) -> String {
    for _ in 0..300 {
        if let Some(m) = w.slack.messages().get(n) {
            return m["text"].as_str().unwrap_or_default().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no message {n}: {:?}", w.slack.messages());
}

#[tokio::test]
async fn auth_011_slack_link_dm_completes_once() {
    // contract: AUTH-011
    let w = world(false).await;
    let alice = user(&w, "alice", None).await;
    let bob = user(&w, "bob", None).await;
    w.links
        .codes
        .lock()
        .unwrap()
        .insert("ABCD2345".into(), alice);
    w.links.codes.lock().unwrap().insert("WXYZ6789".into(), bob);

    // A DM with the code links, and the reply names the principal.
    assert!(w.slack.send(&dm("d1", "UALICE", "link ABCD2345")));
    assert_eq!(said(&w, 0).await, "Linked to alice display.");
    let linked = w.links.linked.lock().unwrap().clone();
    assert_eq!(linked.get("T0FORT/UALICE"), Some(&alice));
    // The same code again is refused; so is a wrong one.
    assert!(w.slack.send(&dm("d2", "UCAROL", "link ABCD2345")));
    assert!(said(&w, 1).await.contains("not valid"));
    assert!(w.slack.send(&dm("d3", "UCAROL", "link NOPE0000")));
    assert!(said(&w, 2).await.contains("not valid"));
    // `/fort link <code>` links too, answered through its response_url.
    assert!(w.slack.send(&command("c1", "UBOB", "link WXYZ6789")));
    assert_eq!(responded(&w, 0).await, "Linked to bob display.");

    // Ignored: another workspace, a bot's message, an edit, another app's command.
    let mut other_team = dm("x1", "UEVE", "link ABCD2345");
    other_team["payload"]["team_id"] = "T0OTHER".into();
    let mut bot = dm("x2", "UEVE", "link ABCD2345");
    bot["payload"]["event"]["bot_id"] = "B1".into();
    let mut edit = dm("x3", "UEVE", "link ABCD2345");
    edit["payload"]["event"]["subtype"] = "message_changed".into();
    let mut other_app = command("x4", "UEVE", "link ABCD2345");
    other_app["payload"]["api_app_id"] = "A0OTHER".into();
    let mut no_app = command("x5", "UEVE", "link ABCD2345");
    no_app["payload"]
        .as_object_mut()
        .unwrap()
        .remove("api_app_id");
    for e in [&other_team, &bot, &edit, &other_app, &no_app] {
        assert!(w.slack.send(e));
    }
    for id in ["x1", "x2", "x3", "x4", "x5"] {
        assert!(
            w.slack.ack_of(id, Duration::from_secs(2)).await.is_some(),
            "{id}"
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(w.slack.messages().len(), 3, "nothing more was said");
    assert_eq!(w.slack.responses().len(), 1);
    assert_eq!(w.links.linked.lock().unwrap().len(), 2);

    // Any other text gets one help line.
    assert!(w.slack.send(&dm("h1", "UALICE", "hello")));
    assert!(said(&w, 3).await.contains("link <code>"));
}

#[tokio::test]
async fn a_command_in_a_channel_is_answered_privately() {
    // `/fort link` typed in a private channel the bot is not in: the result reaches the person
    // through the command's response_url (ephemeral by default), and nothing is posted.
    let w = world(false).await;
    let alice = user(&w, "alice", None).await;
    w.links
        .codes
        .lock()
        .unwrap()
        .insert("ABCD2345".into(), alice);
    let mut c = command("c1", "UALICE", "link ABCD2345");
    c["payload"]["channel_id"] = "G0PRIVATE".into();
    assert!(w.slack.send(&c));
    assert_eq!(responded(&w, 0).await, "Linked to alice display.");
    assert!(w.slack.messages().is_empty() && w.slack.ephemerals().is_empty());
    // A response_url outside Slack's hooks is never used: the command is dropped.
    let mut evil = command("c2", "UALICE", "link ABCD2345");
    evil["payload"]["response_url"] = "http://evil.example/hook".into();
    assert!(w.slack.send(&evil));
    assert!(w.slack.ack_of("c2", Duration::from_secs(2)).await.is_some());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(w.slack.responses().len(), 1);
}

/// Waits for the `n`th command response and returns its text.
async fn responded(w: &support::World, n: usize) -> String {
    for _ in 0..300 {
        if let Some(m) = w.slack.responses().get(n) {
            return m["text"].as_str().unwrap_or_default().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no response {n}: {:?}", w.slack.responses());
}

#[tokio::test]
async fn link_prefix_any_case() {
    // `link <code>` links whatever the letter case of `link`; another word does not.
    let w = world(false).await;
    let codes = [
        ("Link", "ABCD2345"),
        ("lInK", "BCDE3456"),
        ("LINK", "CDEF4567"),
    ];
    for (n, (word, code)) in codes.iter().enumerate() {
        let id = user(&w, &format!("u{n}"), None).await;
        w.links.codes.lock().unwrap().insert((*code).into(), id);
        let text = format!("{word} {code}");
        assert!(
            w.slack
                .send(&dm(&format!("k{n}"), &format!("UCASE{n}"), &text))
        );
        assert_eq!(said(&w, n).await, format!("Linked to u{n} display."));
    }
    let carol = user(&w, "carol", None).await;
    w.links
        .codes
        .lock()
        .unwrap()
        .insert("DEFG5678".into(), carol);
    assert!(w.slack.send(&dm("k9", "UCAROL", "Linker DEFG5678")));
    assert!(said(&w, 3).await.contains("Send `link <code>`"));
    assert!(
        w.links
            .linked
            .lock()
            .unwrap()
            .get("T0FORT/UCAROL")
            .is_none()
    );
}
