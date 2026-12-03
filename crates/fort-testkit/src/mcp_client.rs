//! An MCP test client for the operator MCP server (M11a): rmcp's client over any byte stream,
//! with configurable elicitation support and scripted answers, and a tap that records every
//! byte the server writes.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, ClientConfig, ClientRequest,
    ElicitRequestParams, ElicitResult, ElicitationAction, ElicitationCapability,
    FormElicitationCapability, ProtocolVersion, Tool, UrlElicitationCapability,
};
use rmcp::service::{PeerRequestOptions, RequestContext, RunningService, ServiceError};
use rmcp::{ClientHandler, ErrorData, RoleClient, ServiceExt};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

/// Which elicitation modes the client declares in `initialize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElicitSupport {
    /// No `elicitation` capability.
    None,
    /// `{form: {}}`.
    Form,
    /// `{url: {}}`.
    Url,
    /// `{form: {}, url: {}}`.
    FormAndUrl,
    /// `{}` (counts as form, for backward compatibility).
    Bare,
}

/// How the client answers every elicitation.
#[derive(Clone, Debug)]
pub enum ElicitAnswer {
    /// Accept, with this content.
    Accept(Value),
    /// Decline.
    Decline,
    /// Cancel.
    Cancel,
}

/// The client's `initialize` parameters and elicitation behaviour.
#[derive(Clone, Debug)]
pub struct ClientOptions {
    /// `clientInfo.name`.
    pub name: String,
    /// `clientInfo.version`.
    pub version: String,
    /// The protocol version asked for.
    pub protocol_version: ProtocolVersion,
    /// Declared elicitation modes.
    pub elicit: ElicitSupport,
    /// The answer to every elicitation.
    pub answer: ElicitAnswer,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            name: "fort-test".into(),
            version: "1.0".into(),
            protocol_version: ProtocolVersion::V_2025_11_25,
            elicit: ElicitSupport::None,
            answer: ElicitAnswer::Decline,
        }
    }
}

/// A client call failed.
#[derive(thiserror::Error, Debug)]
pub enum McpClientError {
    /// The server answered with a JSON-RPC error.
    #[error("JSON-RPC error {code}: {message}")]
    Rpc {
        /// The JSON-RPC error code.
        code: i32,
        /// Its message.
        message: String,
    },
    /// The connection or the protocol failed.
    #[error("MCP client: {0}")]
    Service(String),
}

impl From<ServiceError> for McpClientError {
    fn from(e: ServiceError) -> Self {
        match e {
            ServiceError::McpError(d) => Self::Rpc {
                code: d.code.0,
                message: d.message.into_owned(),
            },
            other => Self::Service(other.to_string()),
        }
    }
}

#[derive(Clone)]
struct Handler {
    info: ClientConfig,
    answer: ElicitAnswer,
    seen: Arc<Mutex<Vec<Value>>>,
}

impl ClientHandler for Handler {
    fn get_info(&self) -> ClientConfig {
        self.info.clone()
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        if let Ok(v) = serde_json::to_value(&request) {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(v);
        }
        Ok(match &self.answer {
            ElicitAnswer::Accept(v) => {
                ElicitResult::new(ElicitationAction::Accept).with_content(v.clone())
            }
            ElicitAnswer::Decline => ElicitResult::new(ElicitationAction::Decline),
            ElicitAnswer::Cancel => ElicitResult::new(ElicitationAction::Cancel),
        })
    }
}

/// A connected MCP test client.
pub struct McpTestClient {
    running: RunningService<RoleClient, Handler>,
    seen: Arc<Mutex<Vec<Value>>>,
}

impl McpTestClient {
    /// Runs `initialize` over `stream` with `opts`.
    pub async fn connect<S>(stream: S, opts: ClientOptions) -> Result<Self, McpClientError>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let mut info = ClientConfig::default();
        info.protocol_version = opts.protocol_version;
        info.client_info.name = opts.name;
        info.client_info.version = opts.version;
        let caps = ElicitationCapability::new();
        info.capabilities.elicitation = match opts.elicit {
            ElicitSupport::None => None,
            ElicitSupport::Form => Some(caps.with_form(FormElicitationCapability::default())),
            ElicitSupport::Url => Some(caps.with_url(UrlElicitationCapability::default())),
            ElicitSupport::FormAndUrl => Some(
                caps.with_form(FormElicitationCapability::default())
                    .with_url(UrlElicitationCapability::default()),
            ),
            ElicitSupport::Bare => Some(caps),
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler = Handler {
            info,
            answer: opts.answer,
            seen: seen.clone(),
        };
        let running = handler
            .serve(tokio::io::split(stream))
            .await
            .map_err(|e| McpClientError::Service(e.to_string()))?;
        Ok(Self { running, seen })
    }

    /// The server's `initialize` result, as JSON.
    pub fn server_info(&self) -> Option<Value> {
        serde_json::to_value(self.running.peer_info()?).ok()
    }

    /// `tools/list`.
    pub async fn list_tools(&self) -> Result<Vec<Tool>, McpClientError> {
        Ok(self.running.list_all_tools().await?)
    }

    /// `tools/call`; a JSON-RPC error comes back as [`McpClientError::Rpc`].
    pub async fn call(&self, name: &str, args: Value) -> Result<CallToolResult, McpClientError> {
        Ok(self.running.call_tool(params(name, args)).await?)
    }

    /// Sends `tools/call`, waits `after`, then sends `notifications/cancelled` for it, without
    /// waiting for an answer.
    pub async fn call_then_cancel(
        &self,
        name: &str,
        args: Value,
        after: Duration,
    ) -> Result<(), McpClientError> {
        let req = ClientRequest::CallToolRequest(CallToolRequest::new(params(name, args)));
        let handle = self
            .running
            .send_cancellable_request(req, PeerRequestOptions::no_options())
            .await?;
        tokio::time::sleep(after).await;
        Ok(handle.cancel(None).await?)
    }

    /// Every elicitation request received, as JSON.
    pub fn elicitations(&self) -> Vec<Value> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<(), McpClientError> {
        self.running
            .close()
            .await
            .map(|_| ())
            .map_err(|e| McpClientError::Service(e.to_string()))
    }
}

fn params(name: &str, args: Value) -> CallToolRequestParams {
    let p = CallToolRequestParams::new(name.to_owned());
    match args {
        Value::Object(map) => p.with_arguments(map),
        _ => p,
    }
}

/// Everything a [`Tap`] has seen, shared.
#[derive(Clone, Debug, Default)]
pub struct FrameLog(Arc<Mutex<Vec<u8>>>);

impl FrameLog {
    /// The bytes so far, as text (lossy).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// A writer that records every byte written through it.
#[derive(Debug)]
pub struct Tap<W> {
    inner: W,
    log: FrameLog,
}

/// Wraps `w`; the log sees every byte it accepts.
pub fn tap<W>(w: W) -> (Tap<W>, FrameLog) {
    let log = FrameLog::default();
    (
        Tap {
            inner: w,
            log: log.clone(),
        },
        log,
    )
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Tap<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &polled
            && let Some(written) = buf.get(..*n)
        {
            let mut log = self.log.0.lock().unwrap_or_else(PoisonError::into_inner);
            log.extend_from_slice(written);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
