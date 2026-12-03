//! Starts Slack: the Socket Mode connection and its workers (presses, link texts, replies, and
//! the approval cards), all on the caller's `TaskTracker` and all ended by its `shutdown` token. Once the
//! token is cancelled the queues close, so no decision starts after shutdown has begun.

use std::sync::Arc;
use std::time::Duration;

use slack_morphism::prelude::{SlackClientHttpConnector, SlackClientHyperConnector};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::actions::{self, Dedupe, PressDeps};
use crate::cards::{self, CardDeps, Ctx, KeySource};
use crate::rate::SlackSend;
use crate::socket::{self, Health, Ids, LinkText, Press, Queues, Reply, Via};
use crate::web::Web;
use crate::{SlackError, link};

/// Everything Slack runs on.
pub struct RuntimeDeps {
    /// What a press needs (key, approvals, decide path, verifier, links, identities, stop).
    pub press: PressDeps,
    /// The approval cards (M14b); `None` posts none.
    pub cards: Option<CardDeps>,
    /// `slack.app_id`.
    pub app_id: String,
    /// The app-level token (`connections:write`).
    pub app_token: Zeroizing<String>,
    /// The bot token.
    pub bot_token: Zeroizing<String>,
    /// `slack.queue_capacity`.
    pub queue_capacity: usize,
    /// `slack.api_timeout`.
    pub api_timeout: Duration,
    /// The daemon's shutdown.
    pub shutdown: CancellationToken,
    /// A command's `response_url` must start with this: `https://hooks.slack.com/` (tests: the
    /// fake's address).
    pub response_prefix: String,
}

/// The running notifier: its connection state.
#[derive(Clone, Debug)]
pub struct SlackHandle {
    /// Connected or not, for health and doctor D17.
    pub health: Arc<Health>,
}

/// Starts Slack against slack.com (`https` only, the system's roots).
pub fn start(deps: RuntimeDeps, tasks: &TaskTracker) -> Result<SlackHandle, SlackError> {
    // The workspace builds rustls with two providers, so none is the default until one is
    // installed; without this the connector (and the WebSocket's TLS) would panic. Installing
    // is idempotent: an existing default (fortd's, set earlier) is kept.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let connector = SlackClientHyperConnector::new().map_err(|_| SlackError::Unavailable)?;
    Ok(start_with(connector, deps, tasks))
}

/// Starts Slack over `connector` (tests point it at the fake).
pub fn start_with<SCHC>(connector: SCHC, deps: RuntimeDeps, tasks: &TaskTracker) -> SlackHandle
where
    SCHC: SlackClientHttpConnector + Send + Sync + 'static,
{
    let web = Arc::new(Web::new(
        connector,
        (&deps.app_token, &deps.bot_token),
        deps.api_timeout,
    ));
    let health = Arc::new(Health::default());
    let cap = deps.queue_capacity.max(1);
    let (press_tx, press_rx) = mpsc::channel::<Press>(cap);
    let (link_tx, link_rx) = mpsc::channel::<LinkText>(cap);
    let (reply_tx, reply_rx) = mpsc::channel::<Reply>(cap);
    let ids = Ids {
        app_id: deps.app_id,
        team_id: deps.press.team_id.clone(),
        response_prefix: deps.response_prefix,
    };
    let queues = Queues {
        presses: press_tx,
        links: link_tx,
        replies: reply_tx,
    };
    let shutdown = deps.shutdown;
    tasks.spawn(socket::run(
        web.clone(),
        ids,
        queues,
        health.clone(),
        (deps.api_timeout, shutdown.clone()),
    ));
    let press = Arc::new(deps.press);
    tasks.spawn(presses(
        press.clone(),
        web.clone(),
        press_rx,
        shutdown.clone(),
    ));
    if let Some(card_deps) = deps.cards {
        let send: Arc<dyn SlackSend> = web.clone();
        let key: Arc<dyn KeySource> = press.clone();
        let ctx = Ctx::new(
            card_deps,
            send,
            (key, press.clock.clone()),
            (cap, shutdown.clone()),
        );
        tasks.spawn(cards::run(Arc::new(ctx), tasks.clone()));
    }
    tasks.spawn(links(press, web.clone(), link_rx, shutdown.clone()));
    tasks.spawn(replies(web, reply_rx, shutdown));
    SlackHandle { health }
}

/// The next item, or `None` once shut down or the queue closed.
async fn next<T>(rx: &mut mpsc::Receiver<T>, shutdown: &CancellationToken) -> Option<T> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        item = rx.recv() => item,
    }
}

async fn presses<SCHC: SlackClientHttpConnector + Send + Sync>(
    d: Arc<PressDeps>,
    web: Arc<Web<SCHC>>,
    mut rx: mpsc::Receiver<Press>,
    shutdown: CancellationToken,
) {
    let mut dedupe = Dedupe::default();
    while let Some(p) = next(&mut rx, &shutdown).await {
        if let Some(text) = actions::handle(&d, &web, (&mut dedupe, &shutdown), &p).await {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = web.ephemeral(&p.channel_id, &p.user, &text) => {}
            }
        }
    }
}

async fn links<SCHC: SlackClientHttpConnector + Send + Sync>(
    d: Arc<PressDeps>,
    web: Arc<Web<SCHC>>,
    mut rx: mpsc::Receiver<LinkText>,
    shutdown: CancellationToken,
) {
    while let Some(t) = next(&mut rx, &shutdown).await {
        let text = tokio::select! {
            () = shutdown.cancelled() => return,
            text = link::handle(&d.linker, &d.identities, &t) => text,
        };
        // A DM gets a DM; a command gets an ephemeral reply, so `/fort link` in a channel
        // shows no one else the result.
        let sent = match t.via {
            Via::Dm => web.message(&t.channel, &text).await,
            Via::Command => match &t.response_url {
                Some(url) => web.respond(url, &text).await,
                None => Ok(()),
            },
        };
        let _ = sent;
    }
}

async fn replies<SCHC: SlackClientHttpConnector + Send + Sync>(
    web: Arc<Web<SCHC>>,
    mut rx: mpsc::Receiver<Reply>,
    shutdown: CancellationToken,
) {
    while let Some(r) = next(&mut rx, &shutdown).await {
        let _ = web.ephemeral(&r.channel, &r.user, &r.text).await;
    }
}
