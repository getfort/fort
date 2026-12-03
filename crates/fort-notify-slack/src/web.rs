//! The Web API calls Slack needs, over slack-morphism's client: open a Socket Mode connection,
//! look a user up, reply, and post and update cards (raw Block Kit JSON, M14b). Every call is bounded by
//! `slack.api_timeout`; tokens are never logged.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::Value;
use slack_morphism::errors::SlackClientError;
use slack_morphism::prelude::*;
use zeroize::Zeroizing;

use crate::SlackError;
use crate::rate::{self, Posted, SendError, SlackSend};

/// How long a `users.info` answer is reused (design/03 §3.7).
const USER_TTL: Duration = Duration::from_mins(10);

/// What a press's checks need from `users.info` (L-K5: these fields are present).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserInfo {
    /// A bot or app user.
    pub is_bot: bool,
    /// Deactivated.
    pub deleted: bool,
    /// A guest (single- or multi-channel).
    pub guest: bool,
    /// The user's home workspace.
    pub team_id: String,
}

/// The client, both tokens and the user cache.
pub struct Web<SCHC: SlackClientHttpConnector + Send + Sync> {
    client: SlackClient<SCHC>,
    app_token: SlackApiToken,
    bot_token: SlackApiToken,
    timeout: Duration,
    users: Mutex<HashMap<String, (Instant, UserInfo)>>,
}

fn token(raw: &Zeroizing<String>) -> SlackApiToken {
    SlackApiToken::new(SlackApiTokenValue(raw.trim().to_owned()))
}

impl<SCHC: SlackClientHttpConnector + Send + Sync> Web<SCHC> {
    /// A client over `connector`, with the app-level and bot tokens.
    pub fn new(
        connector: SCHC,
        (app_token, bot_token): (&Zeroizing<String>, &Zeroizing<String>),
        timeout: Duration,
    ) -> Self {
        Self {
            client: SlackClient::new(connector),
            app_token: token(app_token),
            bot_token: token(bot_token),
            timeout,
            users: Mutex::new(HashMap::new()),
        }
    }

    async fn bounded<T>(
        &self,
        call: impl Future<Output = ClientResult<T>>,
    ) -> Result<T, SlackError> {
        tokio::time::timeout(self.timeout, call)
            .await
            .map_err(|_| SlackError::Unavailable)?
            .map_err(|_| SlackError::Unavailable)
    }

    /// `apps.connections.open`: the WebSocket URL to dial.
    pub async fn open_socket(&self) -> Result<String, SlackError> {
        let session = self.client.open_session(&self.app_token);
        let req = SlackApiAppsConnectionOpenRequest::new();
        let got = self.bounded(session.apps_connections_open(&req)).await?;
        Ok(got.url.0.to_string())
    }

    /// `users.info`, cached for 10 min. Only an answer is cached; an error is never cached, so
    /// it never reads as "no such flag" later (design/03 §5).
    pub async fn user(&self, user: &str) -> Result<UserInfo, SlackError> {
        if let Ok(cache) = self.users.lock()
            && let Some((at, info)) = cache.get(user)
            && at.elapsed() < USER_TTL
        {
            return Ok(info.clone());
        }
        let session = self.client.open_session(&self.bot_token);
        let req = SlackApiUsersInfoRequest::new(SlackUserId(user.to_owned()));
        let got = self.bounded(session.users_info(&req)).await?.user;
        // Every field the checks read must be present (L-K5 saw all of them): an answer missing
        // one proves nothing, so it refuses and is not cached. Only `is_app_user` may be absent.
        let f = &got.flags;
        let (Some(is_bot), Some(deleted), Some(restricted), Some(ultra), Some(team)) = (
            f.is_bot,
            got.deleted,
            f.is_restricted,
            f.is_ultra_restricted,
            got.team_id,
        ) else {
            return Err(SlackError::Unavailable);
        };
        let info = UserInfo {
            is_bot: is_bot || f.is_app_user.unwrap_or(false),
            deleted,
            guest: restricted || ultra,
            team_id: team.0,
        };
        if let Ok(mut cache) = self.users.lock() {
            cache.insert(user.to_owned(), (Instant::now(), info.clone()));
        }
        Ok(info)
    }

    /// An ephemeral reply only `user` sees, in `channel`.
    pub async fn ephemeral(&self, channel: &str, user: &str, text: &str) -> Result<(), SlackError> {
        let session = self.client.open_session(&self.bot_token);
        let req = SlackApiChatPostEphemeralRequest::new(
            SlackChannelId(channel.to_owned()),
            SlackUserId(user.to_owned()),
            SlackMessageContent::new().with_text(text.to_owned()),
        );
        self.bounded(session.chat_post_ephemeral(&req))
            .await
            .map(|_| ())
    }

    /// The reply to a `/fort` command, through its `response_url` (ephemeral by default).
    pub async fn respond(&self, url: &str, text: &str) -> Result<(), SlackError> {
        let url = SlackResponseUrl(url.parse().map_err(|_| SlackError::Unavailable)?);
        let req = SlackApiPostWebhookMessageRequest::new(
            SlackMessageContent::new().with_text(text.to_owned()),
        );
        self.bounded(self.client.respond_to_event(&url, &req))
            .await
            .map(|_| ())
    }

    /// A message in `channel` (the reply in a link DM).
    pub async fn message(&self, channel: &str, text: &str) -> Result<(), SlackError> {
        let session = self.client.open_session(&self.bot_token);
        let req = SlackApiChatPostMessageRequest::new(
            SlackChannelId(channel.to_owned()),
            SlackMessageContent::new().with_text(text.to_owned()),
        );
        self.bounded(session.chat_post_message(&req))
            .await
            .map(|_| ())
    }
}

/// What a failed card call means for the retry (design/03 §3.11).
fn classify(e: &SlackClientError) -> SendError {
    match e {
        SlackClientError::RateLimitError(r) => SendError::RateLimited(r.retry_after),
        SlackClientError::ApiError(a) => match a.code.as_str() {
            "ratelimited" => SendError::RateLimited(None),
            "internal_error" | "fatal_error" | "service_unavailable" | "request_timeout" => {
                SendError::Transient
            }
            other => SendError::Permanent(rate::code(other)),
        },
        _ => SendError::Transient,
    }
}

impl<SCHC: SlackClientHttpConnector + Send + Sync> Web<SCHC> {
    /// One Web API `method` with the bot token and a JSON `body`, bounded by the timeout.
    async fn call(&self, method: &str, body: &Value) -> Result<Value, SendError> {
        let session = self.client.open_session(&self.bot_token);
        match tokio::time::timeout(
            self.timeout,
            session.http_session_api.http_post(method, body, None),
        )
        .await
        {
            Err(_) => Err(SendError::Transient),
            Ok(Err(e)) => Err(classify(&e)),
            Ok(Ok(v)) => Ok(v),
        }
    }
}

#[async_trait]
impl<SCHC: SlackClientHttpConnector + Send + Sync> SlackSend for Web<SCHC> {
    async fn post(&self, body: &Value) -> Result<Posted, SendError> {
        let got = self.call("chat.postMessage", body).await?;
        let text = |k: &str| got.get(k).and_then(Value::as_str).map(str::to_owned);
        match (text("channel"), text("ts")) {
            (Some(channel), Some(ts)) => Ok(Posted { channel, ts }),
            _ => Err(SendError::Permanent("bad_response".to_owned())),
        }
    }

    async fn update(&self, body: &Value) -> Result<(), SendError> {
        self.call("chat.update", body).await.map(|_| ())
    }
}
