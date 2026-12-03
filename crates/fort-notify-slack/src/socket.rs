//! The Socket Mode connection (design/03 §3.7). slack-morphism's listener cannot be watched (in
//! 2.31.1 `start()` returns at once, it retries on a fixed timer and acks only when its
//! callback returns), so this loop runs the WebSocket itself: open a URL over the Web API, dial
//! it, check each envelope on the raw JSON, enqueue it and ack it at once (L-K5: Slack wants the
//! ack within 3 s), and reconnect with back-off. The workers do everything slow.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use slack_morphism::prelude::SlackClientHttpConnector;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::web::Web;

/// The buttons a card has (design/03 §3.7).
pub(crate) const ACTIONS: [&str; 4] = [
    "arc_approve_once",
    "arc_approve_run",
    "arc_deny",
    "arc_stop_agent",
];

/// Slack pings about every 15 s; three times that silence means the socket is gone.
const SILENCE: Duration = Duration::from_secs(45);
/// The back-off's floor and ceiling (design/03 §5).
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_mins(1);
/// How long a connection must live, after `hello`, to reset the back-off.
const STABLE: Duration = Duration::from_mins(1);

/// The app and workspace every envelope must name.
#[derive(Clone, Debug)]
pub(crate) struct Ids {
    pub(crate) app_id: String,
    pub(crate) team_id: String,
    /// A command's `response_url` must start with this (`https://hooks.slack.com/`).
    pub(crate) response_prefix: String,
}

/// One button press, as checked before it is queued. It derives `Debug` and carries the button
/// value (the MAC'd claims): never log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Press {
    pub(crate) action_id: String,
    pub(crate) value: String,
    pub(crate) action_ts: String,
    pub(crate) user: String,
    pub(crate) team: String,
    pub(crate) channel_id: String,
    pub(crate) message_ts: String,
}

/// Where a link text came from, and so how it is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    /// A DM: answered in the DM.
    Dm,
    /// `/fort`: answered through its `response_url` (ephemeral by default), which reaches the
    /// person even in a channel the bot is not in.
    Command,
}

/// One DM or `/fort` command text, for the link worker. It derives `Debug` and carries the
/// text, which holds a link code: never log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LinkText {
    pub(crate) user: String,
    pub(crate) team: String,
    pub(crate) channel: String,
    pub(crate) text: String,
    pub(crate) via: Via,
    /// A command's `response_url`.
    pub(crate) response_url: Option<String>,
}

/// What an envelope carries, once it passed its type's check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Inbound {
    Press(Press),
    Link(LinkText),
}

/// Whether the socket is up, for health and doctor D17.
#[derive(Debug, Default)]
pub struct Health {
    connected: AtomicBool,
    last_hello: Mutex<Option<Instant>>,
}

impl Health {
    /// Connected now (a `hello` came and the socket has not dropped since).
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// When the last `hello` came.
    pub fn last_hello(&self) -> Option<Instant> {
        self.last_hello.lock().ok().and_then(|h| *h)
    }

    fn set(&self, up: bool) {
        self.connected.store(up, Ordering::SeqCst);
        if up && let Ok(mut h) = self.last_hello.lock() {
            *h = Some(Instant::now());
        }
    }
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

/// Our app and our workspace, or `None` with a warning that names only the reason (design/03
/// §3.7 "drop + warn"; never the payload, SEC-002).
fn ours(app: bool, team: Option<&str>, ids: &Ids) -> Option<()> {
    let why = if !app {
        "foreign app"
    } else if team != Some(ids.team_id.as_str()) {
        "foreign team"
    } else {
        return Some(());
    };
    tracing::warn!(reason = why, "Slack payload dropped");
    None
}

/// The check for one envelope's payload, on the raw JSON (a typed parse would drop fields we
/// check, such as a command's `api_app_id`). `None` drops it.
pub(crate) fn check(envelope: &Value, ids: &Ids) -> Option<Inbound> {
    let p = envelope.get("payload")?;
    let app = s(p, &["api_app_id"]) == Some(ids.app_id.as_str());
    match s(envelope, &["type"])? {
        "interactive" => press_of(p, ids, app),
        "events_api" => {
            let e = p.get("event")?;
            ours(app, s(p, &["team_id"]), ids)?;
            let ok = s(e, &["type"]) == Some("message")
                && s(e, &["channel_type"]) == Some("im")
                && e.get("bot_id").is_none()
                && e.get("subtype").is_none();
            ok.then(|| {
                Some(link(
                    &ids.team_id,
                    (s(e, &["user"])?, s(e, &["channel"])?),
                    s(e, &["text"])?,
                    Via::Dm,
                ))
            })?
        }
        "slash_commands" => {
            let response_url =
                s(p, &["response_url"]).filter(|u| u.starts_with(&ids.response_prefix));
            ours(app, s(p, &["team_id"]), ids)?;
            let ok = s(p, &["command"]) == Some("/fort") && response_url.is_some();
            ok.then(|| {
                Some(
                    link(
                        &ids.team_id,
                        (s(p, &["user_id"])?, s(p, &["channel_id"])?),
                        s(p, &["text"])?,
                        Via::Command,
                    )
                    .with_response(response_url),
                )
            })?
        }
        _ => None,
    }
}

/// A `block_actions` press: our app and team, exactly one action, one of our buttons.
fn press_of(p: &Value, ids: &Ids, app: bool) -> Option<Inbound> {
    let team = s(p, &["team", "id"])?;
    let [action] = p.get("actions")?.as_array()?.as_slice() else {
        return None;
    };
    let action_id = s(action, &["action_id"])?;
    ours(app, Some(team), ids)?;
    let ok = s(p, &["type"]) == Some("block_actions") && ACTIONS.contains(&action_id);
    ok.then(|| {
        Some(Inbound::Press(Press {
            action_id: action_id.to_owned(),
            value: s(action, &["value"])?.to_owned(),
            action_ts: s(action, &["action_ts"])?.to_owned(),
            user: s(p, &["user", "id"])?.to_owned(),
            team: team.to_owned(),
            channel_id: s(p, &["container", "channel_id"])?.to_owned(),
            message_ts: s(p, &["container", "message_ts"])?.to_owned(),
        }))
    })?
}

fn link(team: &str, (user, channel): (&str, &str), text: &str, via: Via) -> Inbound {
    Inbound::Link(LinkText {
        user: user.to_owned(),
        team: team.to_owned(),
        channel: channel.to_owned(),
        text: text.to_owned(),
        via,
        response_url: None,
    })
}

/// An ephemeral reply to post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) channel: String,
    pub(crate) user: String,
    pub(crate) text: String,
}

impl Inbound {
    fn with_response(mut self, url: Option<&str>) -> Self {
        if let Self::Link(l) = &mut self {
            l.response_url = url.map(str::to_owned);
        }
        self
    }
}

/// Where checked envelopes go.
pub(crate) struct Queues {
    pub(crate) presses: mpsc::Sender<Press>,
    pub(crate) links: mpsc::Sender<LinkText>,
    pub(crate) replies: mpsc::Sender<Reply>,
}

/// How a socket ended.
enum End {
    /// Slack asked us to reconnect (`disconnect`): at once.
    Refresh,
    /// Closed, failed or silent; `hello` came this long before.
    Lost(Option<Duration>),
    /// Shutdown.
    Shutdown,
}

/// The delay before the next attempt: `base` ±20%.
fn jittered(base: Duration) -> Duration {
    let mut b = [0u8; 1];
    let r = getrandom::fill(&mut b).map_or(128, |()| b[0]);
    let ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let spread = ms / 5;
    let low = ms.saturating_sub(spread);
    Duration::from_millis(low + spread.saturating_mul(2).saturating_mul(u64::from(r)) / 255)
}

/// The wait before the next attempt and the delay after it: doubling from 1 s to 60 s, reset
/// only once a connection lived [`STABLE`] after its `hello` (not on every `hello`).
pub(crate) fn backoff(delay: Duration, alive: Option<Duration>) -> (Duration, Duration) {
    let wait = if alive.is_some_and(|a| a >= STABLE) {
        BACKOFF_MIN
    } else {
        delay
    };
    (wait, (wait * 2).min(BACKOFF_MAX))
}

/// Runs the connection until `shutdown`.
pub(crate) async fn run<SCHC: SlackClientHttpConnector + Send + Sync>(
    web: Arc<Web<SCHC>>,
    ids: Ids,
    queues: Queues,
    health: Arc<Health>,
    (timeout, shutdown): (Duration, CancellationToken),
) {
    let (web, ids, queues, token) = (&*web, &ids, &queues, &shutdown);
    let h = &*health;
    let connect = || connect_and_read(web, ids, queues, h, timeout, token);
    run_loop(connect, &health, &shutdown).await;
}

/// The reconnect loop around `connect`, which is [`connect_and_read`] outside tests.
async fn run_loop<F, Fut>(mut connect: F, health: &Health, shutdown: &CancellationToken)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = End>,
{
    let mut delay = BACKOFF_MIN;
    loop {
        // Cancellation first: a shutdown already signalled starts no connection work.
        let end = tokio::select! {
            biased;
            () = shutdown.cancelled() => End::Shutdown,
            end = connect() => end,
        };
        health.set(false);
        match end {
            End::Shutdown => return,
            End::Refresh => {}
            End::Lost(alive) => {
                let (wait, next) = backoff(delay, alive);
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(jittered(wait)) => {}
                }
                delay = next;
            }
        }
    }
}

async fn connect_and_read<SCHC: SlackClientHttpConnector + Send + Sync>(
    web: &Web<SCHC>,
    ids: &Ids,
    queues: &Queues,
    health: &Health,
    timeout: Duration,
    shutdown: &CancellationToken,
) -> End {
    let Ok(url) = web.open_socket().await else {
        return End::Lost(None);
    };
    let Ok(Ok((mut ws, _))) =
        tokio::time::timeout(timeout, tokio_tungstenite::connect_async(url.as_str())).await
    else {
        return End::Lost(None);
    };
    let mut hello: Option<Instant> = None;
    let lost = |hello: Option<Instant>| End::Lost(hello.map(|h| h.elapsed()));
    loop {
        let frame = tokio::select! {
            () = shutdown.cancelled() => {
                let _ = ws.close(None).await;
                return End::Shutdown;
            }
            f = tokio::time::timeout(SILENCE, ws.next()) => f,
        };
        let text = match frame {
            Ok(Some(Ok(Message::Text(t)))) => t,
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) | Err(_) => return lost(hello),
            Ok(Some(Ok(_))) => continue,
        };
        let Ok(envelope) = serde_json::from_str::<Value>(text.as_str()) else {
            continue;
        };
        match envelope.get("type").and_then(Value::as_str) {
            Some("hello") => {
                hello = Some(Instant::now());
                health.set(true);
                continue;
            }
            Some("disconnect") => return End::Refresh,
            _ => {}
        }
        route(check(&envelope, ids), queues);
        // Acked whatever the check said, at once: a dropped envelope must not be redelivered.
        if let Some(id) = envelope.get("envelope_id").and_then(Value::as_str) {
            let ack = json!({"envelope_id": id}).to_string();
            // Bounded: a peer that stops reading must not hold the loop (and `connected`).
            let sent = tokio::time::timeout(timeout, ws.send(Message::Text(ack.into()))).await;
            if !matches!(sent, Ok(Ok(()))) {
                return lost(hello);
            }
        }
    }
}

/// Queues a checked envelope; a full press queue gets a "busy" reply instead (never a wait).
fn route(inbound: Option<Inbound>, queues: &Queues) {
    match inbound {
        Some(Inbound::Press(p)) => {
            if let Err(mpsc::error::TrySendError::Full(p)) = queues.presses.try_send(p) {
                let _ = queues.replies.try_send(Reply {
                    channel: p.channel_id,
                    user: p.user,
                    text: crate::actions::BUSY.to_owned(),
                });
            }
        }
        Some(Inbound::Link(l)) => {
            let _ = queues.links.try_send(l);
        }
        None => {}
    }
}

#[cfg(test)]
#[path = "socket_tests.rs"]
mod tests;
