//! A fake Slack for the notifier (M14a, M14b): the Web API methods a press and a card need
//! (`apps.connections.open`, `users.info`, `chat.postEphemeral`, `chat.postMessage`,
//! `chat.update`), with failures a test can script, and the Socket Mode WebSocket, which sends
//! `hello` and then whatever the test pushes, and records every ack with its delay, and the
//! `Authorization` header of every request.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use hyper_util::client::legacy::connect::HttpConnector;
use serde_json::{Value, json};
use slack_morphism::prelude::SlackClientHyperConnector;
use tokio::sync::mpsc;

/// The app the fake belongs to.
pub const APP_ID: &str = "A0FORTAPP";
/// The workspace.
pub const TEAM_ID: &str = "T0FORT";

/// What the fake answers and what it saw.
#[derive(Default)]
pub struct SlackState {
    /// `users.info` answers by user id; a missing user is `user_not_found`.
    pub users: HashMap<String, Value>,
    /// `users.info` waits this long first.
    pub users_info_delay: Option<Duration>,
    /// `apps.connections.open` waits this long first (each call).
    pub open_delay: Option<Duration>,
    /// The next this many WebSocket upgrades stall for `handshake_delay` first.
    pub handshake_stalls: u32,
    /// How long a stalled handshake waits.
    pub handshake_delay: Duration,
    /// The next this many sockets are closed right after `hello`.
    pub drop_after_hello: u32,
    /// `apps.connections.open` calls, and when.
    pub opens: Vec<Instant>,
    /// Sockets that sent `hello`.
    pub connections: u32,
    /// Envelope ids sent, with when.
    pub sent: HashMap<String, Instant>,
    /// Acks received: envelope id and the delay since it was sent.
    pub acks: Vec<(String, Duration)>,
    /// `chat.postEphemeral` bodies, in order.
    pub ephemerals: Vec<Value>,
    /// `chat.postMessage` bodies, in order.
    pub messages: Vec<Value>,
    /// Bodies posted to a command's `response_url`, in order.
    pub responses: Vec<Value>,
    /// `chat.update` bodies, in order.
    pub updates: Vec<Value>,
    /// Scripted failures by Web API method, answered in order before any success.
    pub failures: VecDeque<(String, Failure)>,
    /// Every request's `Authorization` header value, in order (requests without one add none).
    pub authorizations: Vec<String>,
    /// The live socket's sender.
    socket: Option<mpsc::UnboundedSender<Message>>,
}

/// A scripted Web API failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// HTTP 429 with `Retry-After` seconds.
    RateLimited(u64),
    /// `{"ok": false, "error": <code>}`.
    Error(String),
    /// HTTP 500.
    Server,
}

/// A running fake Slack.
pub struct FakeSlack {
    /// Where it listens.
    pub addr: SocketAddr,
    /// Its state.
    pub state: Arc<Mutex<SlackState>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeSlack {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Shared = Arc<Mutex<SlackState>>;

fn lock(s: &Shared) -> std::sync::MutexGuard<'_, SlackState> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl FakeSlack {
    /// Starts the fake on a free port.
    pub async fn start() -> std::io::Result<Self> {
        let state: Shared = Arc::new(Mutex::new(SlackState {
            handshake_delay: Duration::from_secs(30),
            ..SlackState::default()
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let app = Router::new()
            .route("/api/apps.connections.open", post(open))
            .route("/api/users.info", get(users_info).post(users_info))
            .route("/api/chat.postEphemeral", post(ephemeral))
            .route("/api/chat.postMessage", post(message))
            .route("/api/chat.update", post(update))
            .route("/respond", post(respond))
            .route("/ws", any(ws))
            .layer(middleware::from_fn_with_state(state.clone(), authorization))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { addr, state, task })
    }

    /// The Web API base URL, for slack-morphism's `with_slack_api_url`.
    pub fn api_url(&self) -> String {
        format!("http://{}/api", self.addr)
    }

    /// A plain-HTTP Slack client connector pointed at [`Self::api_url`], for
    /// `fort_notify_slack::start_with`.
    pub fn connector(&self) -> SlackClientHyperConnector<HttpConnector> {
        SlackClientHyperConnector::with_connector(HttpConnector::new())
            .with_slack_api_url(&self.api_url())
    }

    /// Every `Authorization` header value received so far, in order.
    pub fn authorizations(&self) -> Vec<String> {
        self.with(|s| s.authorizations.clone())
    }

    /// The next call of `method` (e.g. `chat.postMessage`) fails with `f`; failures queue up.
    pub fn fail_next(&self, method: &str, f: Failure) {
        self.with(|s| s.failures.push_back((method.to_owned(), f)));
    }

    /// `chat.update` bodies so far.
    pub fn updates(&self) -> Vec<Value> {
        self.with(|s| s.updates.clone())
    }

    /// Edits or reads the state.
    pub fn with<R>(&self, f: impl FnOnce(&mut SlackState) -> R) -> R {
        f(&mut lock(&self.state))
    }

    /// Adds a user `users.info` knows, with the flags L-K5 saw.
    pub fn user(&self, id: &str, team: &str, bot: bool, restricted: bool) {
        let user = json!({"id": id, "team_id": team, "name": id, "deleted": false,
            "is_bot": bot, "is_app_user": false, "is_restricted": restricted,
            "is_ultra_restricted": false});
        self.with(|s| s.users.insert(id.to_owned(), user));
    }

    /// Sends one Socket Mode envelope on the live socket; `false` when none is open.
    pub fn send(&self, envelope: &Value) -> bool {
        // A `response_url` of `http://fake/…` is pointed at this fake.
        let text = envelope
            .to_string()
            .replace("http://fake/", &self.response_prefix());
        let id = envelope["envelope_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        self.with(|s| {
            s.sent.insert(id, Instant::now());
            s.socket
                .as_ref()
                .is_some_and(|tx| tx.send(Message::Text(text.into())).is_ok())
        })
    }

    /// Closes the live socket.
    pub fn drop_socket(&self) {
        self.with(|s| {
            if let Some(tx) = s.socket.take() {
                let _ = tx.send(Message::Close(None));
            }
        });
    }

    /// Waits until `n` sockets in all have said `hello` and one is live, or `limit` passes.
    pub async fn wait_connections(&self, n: u32, limit: Duration) -> bool {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if self.with(|s| s.connections >= n && s.socket.is_some()) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The delay of `envelope_id`'s ack, once it came (polling up to `limit`).
    pub async fn ack_of(&self, envelope_id: &str, limit: Duration) -> Option<Duration> {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            let got = self.with(|s| {
                s.acks
                    .iter()
                    .find(|(id, _)| id == envelope_id)
                    .map(|(_, d)| *d)
            });
            if got.is_some() {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    }

    /// Ephemeral replies sent so far.
    pub fn ephemerals(&self) -> Vec<Value> {
        self.with(|s| s.ephemerals.clone())
    }

    /// The prefix a command's `response_url` has here.
    pub fn response_prefix(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Command responses sent so far.
    pub fn responses(&self) -> Vec<Value> {
        self.with(|s| s.responses.clone())
    }

    /// Messages sent so far.
    pub fn messages(&self) -> Vec<Value> {
        self.with(|s| s.messages.clone())
    }
}

/// A `block_actions` press envelope.
pub fn press(
    envelope_id: &str,
    action_id: &str,
    value: &str,
    user: &str,
    (channel, message_ts): (&str, &str),
) -> Value {
    let action_ts = format!(
        "{}.{envelope_id}",
        message_ts.split('.').next().unwrap_or("1")
    );
    json!({"envelope_id": envelope_id, "type": "interactive", "accepts_response_payload": false,
        "payload": {"type": "block_actions", "api_app_id": APP_ID, "team": {"id": TEAM_ID},
            "user": {"id": user, "team_id": TEAM_ID},
            "container": {"type": "message", "channel_id": channel, "message_ts": message_ts,
                "is_ephemeral": false},
            "channel": {"id": channel}, "trigger_id": "1.2.3",
            "actions": [{"action_id": action_id, "block_id": "fort", "value": value,
                "type": "button", "action_ts": action_ts}]}})
}

/// An `events_api` DM (`message.im`) envelope.
pub fn dm(envelope_id: &str, user: &str, text: &str) -> Value {
    json!({"envelope_id": envelope_id, "type": "events_api", "accepts_response_payload": false,
        "payload": {"type": "event_callback", "api_app_id": APP_ID, "team_id": TEAM_ID,
            "event_id": format!("Ev{envelope_id}"), "event_time": 1,
            "event": {"type": "message", "channel_type": "im", "channel": format!("D{user}"),
                "user": user, "text": text, "ts": "1792656000.000100"}}})
}

/// A `slash_commands` envelope for `/fort <text>`.
pub fn command(envelope_id: &str, user: &str, text: &str) -> Value {
    json!({"envelope_id": envelope_id, "type": "slash_commands", "accepts_response_payload": true,
        "payload": {"api_app_id": APP_ID, "team_id": TEAM_ID, "command": "/fort", "text": text,
            "user_id": user, "channel_id": format!("D{user}"), "trigger_id": "1.2.3",
            "response_url": "http://fake/respond"}})
}

/// Records the request's `Authorization` header, then serves it.
async fn authorization(
    State(s): State<Shared>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let got = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    if let Some(v) = got {
        lock(&s).authorizations.push(v);
    }
    next.run(req).await
}

fn slack_ok(body: Value) -> Response {
    let mut v = body;
    if let Some(m) = v.as_object_mut() {
        m.insert("ok".to_owned(), json!(true));
    }
    axum::Json(v).into_response()
}

fn slack_err(error: &str) -> Response {
    axum::Json(json!({"ok": false, "error": error})).into_response()
}

async fn open(State(s): State<Shared>, req: axum::extract::Request) -> Response {
    let host = req
        .headers()
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let delay = {
        let mut st = lock(&s);
        st.opens.push(Instant::now());
        st.open_delay
    };
    if let Some(d) = delay {
        tokio::time::sleep(d).await;
    }
    slack_ok(json!({"url": format!("ws://{host}/ws")}))
}

async fn users_info(State(s): State<Shared>, Query(q): Query<HashMap<String, String>>) -> Response {
    let delay = lock(&s).users_info_delay;
    if let Some(d) = delay {
        tokio::time::sleep(d).await;
    }
    let user = q.get("user").and_then(|u| lock(&s).users.get(u).cloned());
    match user {
        Some(u) => slack_ok(json!({"user": u})),
        None => slack_err("user_not_found"),
    }
}

async fn ephemeral(State(s): State<Shared>, body: axum::Json<Value>) -> Response {
    lock(&s).ephemerals.push(body.0);
    slack_ok(json!({"message_ts": "1792656000.000200"}))
}

async fn respond(State(s): State<Shared>, body: axum::Json<Value>) -> Response {
    lock(&s).responses.push(body.0);
    slack_ok(json!({}))
}

/// The scripted failure for `method`, if one is queued.
fn failure(s: &Shared, method: &str) -> Option<Response> {
    let mut st = lock(s);
    let at = st.failures.iter().position(|(m, _)| m == method)?;
    let (_, f) = st.failures.remove(at)?;
    Some(match f {
        Failure::RateLimited(secs) => (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", secs.to_string())],
            axum::Json(json!({"ok": false, "error": "ratelimited"})),
        )
            .into_response(),
        Failure::Error(code) => slack_err(&code),
        Failure::Server => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    })
}

async fn message(State(s): State<Shared>, body: axum::Json<Value>) -> Response {
    if let Some(r) = failure(&s, "chat.postMessage") {
        return r;
    }
    let channel = body.0.get("channel").cloned().unwrap_or(json!("D1"));
    let mut st = lock(&s);
    st.messages.push(body.0);
    let ts = format!("1792656000.{:06}", st.messages.len());
    slack_ok(json!({"channel": channel, "ts": ts}))
}

async fn update(State(s): State<Shared>, body: axum::Json<Value>) -> Response {
    if let Some(r) = failure(&s, "chat.update") {
        return r;
    }
    let (channel, ts) = (body.0.get("channel").cloned(), body.0.get("ts").cloned());
    lock(&s).updates.push(body.0);
    slack_ok(json!({"channel": channel, "ts": ts}))
}

async fn ws(State(s): State<Shared>, up: WebSocketUpgrade) -> Response {
    let stall = {
        let mut st = lock(&s);
        let stall = st.handshake_stalls > 0;
        st.handshake_stalls = st.handshake_stalls.saturating_sub(1);
        stall.then_some(st.handshake_delay)
    };
    if let Some(d) = stall {
        tokio::time::sleep(d).await;
    }
    up.on_upgrade(move |socket| serve_socket(s, socket))
}

async fn serve_socket(s: Shared, mut socket: WebSocket) {
    let hello = json!({"type": "hello", "num_connections": 1,
        "connection_info": {"app_id": APP_ID}, "debug_info": {"host": "fake"}});
    if socket
        .send(Message::Text(hello.to_string().into()))
        .await
        .is_err()
    {
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let drop_now = {
        let mut st = lock(&s);
        st.connections += 1;
        let drop_now = st.drop_after_hello > 0;
        st.drop_after_hello = st.drop_after_hello.saturating_sub(1);
        if !drop_now {
            st.socket = Some(tx);
        }
        drop_now
    };
    if drop_now {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }
    loop {
        tokio::select! {
            out = rx.recv() => match out {
                Some(Message::Close(c)) => {
                    let _ = socket.send(Message::Close(c)).await;
                    return;
                }
                Some(m) => {
                    if socket.send(m).await.is_err() {
                        return;
                    }
                }
                None => return,
            },
            got = socket.recv() => match got {
                Some(Ok(Message::Text(t))) => record_ack(&s, &t),
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
        }
    }
}

fn record_ack(s: &Shared, text: &str) {
    if let Ok(v) = serde_json::from_str::<Value>(text)
        && let Some(id) = v.get("envelope_id").and_then(Value::as_str)
    {
        let mut st = lock(s);
        let delay = st.sent.get(id).map_or(Duration::ZERO, Instant::elapsed);
        st.acks.push((id.to_owned(), delay));
    }
}
