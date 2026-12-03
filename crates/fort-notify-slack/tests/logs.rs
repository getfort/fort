//! SEC-002 for Slack: under a TRACE subscriber with fortd's caps (the Slack client stack at
//! WARN), no link code, button value or token reaches the log.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::approval::GrantScope;
use fort_notify_slack::{SLACK_CLIENT_LOG_TARGETS, SlackAction};
use fort_testkit::slack::{dm, press};
use support::{CHANNEL, MESSAGE_TS, claims, user, value, world};
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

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

#[tokio::test]
async fn sec_002_slack_secrets_never_logged() {
    // contract: SEC-002
    let out = Captured::default();
    let writer = out.clone();
    let caps = SLACK_CLIENT_LOG_TARGETS
        .iter()
        .chain(&["hyper", "hyper_util", "h2"])
        .map(|t| (*t, Level::WARN));
    tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .finish()
        .with(Targets::new().with_default(Level::TRACE).with_targets(caps))
        .init();
    let w = world(false).await;
    let alice = user(&w, "alice", Some("UALICE")).await;
    w.links
        .codes
        .lock()
        .unwrap()
        .insert("SECRETC0DE".into(), alice);
    assert!(w.slack.send(&dm("d1", "UBOB", "link SECRETC0DE")));
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    assert!(w.slack.send(&press(
        "p1",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS)
    )));
    assert!(w.slack.ack_of("p1", Duration::from_secs(3)).await.is_some());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let logged = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    for secret in ["SECRETC0DE", v.as_str(), "xoxb-test", "xapp-test"] {
        assert!(!logged.contains(secret), "{secret} logged");
    }
}

#[tokio::test]
async fn refusals_warn_with_reason_only() {
    // contract: SEC-002 (design/03 §3.7 "drop + warn": the warning carries only its reason)
    let out = Captured::default();
    let writer = out.clone();
    let _guard = tracing_subscriber::fmt()
        .with_max_level(Level::WARN)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .set_default();
    let w = world(false).await;
    user(&w, "forger", Some("UFORGER")).await;
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    let card = (CHANNEL, MESSAGE_TS);
    let mut other_app = press("w1", "arc_approve_once", &v, "UFORGER", card);
    other_app["payload"]["api_app_id"] = "A0OTHER".into();
    let mut other_team = press("w2", "arc_approve_once", &v, "UFORGER", card);
    other_team["payload"]["team"]["id"] = "T0OTHER".into();
    let mut forged = v.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'B' } else { 'A' });
    let bad_mac = press("w3", "arc_approve_once", &forged, "UFORGER", card);
    for (env, e) in [("w1", &other_app), ("w2", &other_team), ("w3", &bad_mac)] {
        assert!(w.slack.send(e));
        assert!(w.slack.ack_of(env, Duration::from_secs(3)).await.is_some());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let logged = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    let warns: Vec<&str> = logged.lines().filter(|l| l.contains(" WARN ")).collect();
    for reason in ["foreign app", "foreign team", "button value did not verify"] {
        let n = warns
            .iter()
            .filter(|l| l.contains(&format!("reason=\"{reason}\"")))
            .count();
        assert_eq!(n, 1, "{reason}: {logged}");
    }
    for secret in [v.as_str(), forged.as_str(), "UFORGER"] {
        assert!(!logged.contains(secret), "{secret} logged");
    }
}
