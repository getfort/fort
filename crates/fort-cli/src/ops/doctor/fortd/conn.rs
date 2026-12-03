//! [`DoctorApi`] over the CLI's own connection (`crate::client::Conn`): the admin socket as
//! root, the context's cached credential otherwise. Every list reads all its pages.

use fort_proto::v1::identity_service_client::IdentityServiceClient;
use fort_proto::v1::ledger_service_client::LedgerServiceClient;
use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::tool_service_client::ToolServiceClient;
use fort_proto::v1::{
    GetAuthConfigRequest, GetAuthConfigResponse, GetRuntimeInfoRequest, GetRuntimeInfoResponse,
    HealthRequest, HealthResponse, ListStreamsRequest, ListTokensRequest, ListToolServersRequest,
    QueryLedgerRequest, QueryLedgerResponse, StreamSummary, TokenInfo, ToolServer,
    VerifyRangeRequest, VerifyReport,
};
use tokio::sync::Mutex;
use tonic::async_trait;

use super::DoctorApi;
use crate::client::Conn;
use crate::trust::Mode;
use crate::{CliError, Ctx, GlobalArgs, Settings};

/// The most pages one list reads; a server that never ends a list is an error, not a hang.
const MAX_PAGES: usize = 1000;

/// fortd over one connection; calls are serialised (`Conn` refreshes its credential).
pub struct ConnApi(Mutex<Conn>);

/// Whether the connection goes over the admin socket: `--socket`, or root with the socket there.
pub fn use_socket(flag: bool, root: bool, socket_exists: bool) -> bool {
    flag || (root && socket_exists)
}

/// Connects as root over the admin socket when it exists, otherwise with the context's
/// credential. The error says why there is no connection and how to get one.
pub async fn connect(g: &GlobalArgs, ctx: &Ctx, root: bool) -> Result<ConnApi, String> {
    Ok(ConnApi(Mutex::new(open(g, ctx, root).await?)))
}

/// The connection of [`connect`], for the calls that are not `DoctorApi`'s (`doctor --probe`'s
/// `RunProbe`): the same choice of socket or credential, so `sudo fort doctor --probe` needs
/// no login.
pub(crate) async fn open(g: &GlobalArgs, ctx: &Ctx, root: bool) -> Result<Conn, String> {
    let why = |e: CliError| format!("fortd is not reachable: {e} (run as root, or `fort login`)");
    let socket = root && ctx.admin_socket.exists();
    let settings = match crate::cmd::login::settings(g, ctx) {
        Ok(s) => s,
        // As root over the socket no saved context is needed.
        Err(_) if socket => {
            Settings::resolve(g, &fort_config::CliConfig::default(), ctx.is_tty).map_err(why)?
        }
        Err(e) => return Err(why(e)),
    };
    let settings = Settings {
        socket: use_socket(settings.socket, root, socket),
        ..settings
    };
    let (conn, _) = Conn::open(ctx, &settings, &Mode::Verify)
        .await
        .map_err(why)?;
    conn.with_cached(ctx, &settings).await.map_err(why)
}

/// A list page's items and the next token ("" at the end).
fn more(token: &str, pages: usize) -> Result<bool, CliError> {
    if pages >= MAX_PAGES {
        return Err(CliError::Internal("the server did not end a list"));
    }
    Ok(!token.is_empty())
}

#[async_trait]
impl DoctorApi for ConnApi {
    async fn health(&self) -> Result<HealthResponse, CliError> {
        let mut c = self.0.lock().await;
        c.unary(HealthRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).health(req).await
        })
        .await
    }

    async fn runtime_info(&self) -> Result<GetRuntimeInfoResponse, CliError> {
        let mut c = self.0.lock().await;
        c.unary(GetRuntimeInfoRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).get_runtime_info(req).await
        })
        .await
    }

    async fn auth_config(&self) -> Result<GetAuthConfigResponse, CliError> {
        let mut c = self.0.lock().await;
        c.unary(GetAuthConfigRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).get_auth_config(req).await
        })
        .await
    }

    async fn tool_servers(&self) -> Result<Vec<ToolServer>, CliError> {
        let (mut c, mut out, mut token, mut pages) =
            (self.0.lock().await, vec![], String::new(), 0);
        loop {
            let req = ListToolServersRequest {
                page_token: token,
                ..ListToolServersRequest::default()
            };
            let page = c
                .unary(req, |ch, req| async move {
                    ToolServiceClient::new(ch).list_tool_servers(req).await
                })
                .await?;
            out.extend(page.tool_servers);
            pages += 1;
            if !more(&page.next_page_token, pages)? {
                return Ok(out);
            }
            token = page.next_page_token;
        }
    }

    async fn tokens(&self) -> Result<Vec<TokenInfo>, CliError> {
        let (mut c, mut out, mut token, mut pages) =
            (self.0.lock().await, vec![], String::new(), 0);
        loop {
            let req = ListTokensRequest {
                page_token: token,
                ..ListTokensRequest::default()
            };
            let page = c
                .unary(req, |ch, req| async move {
                    IdentityServiceClient::new(ch).list_tokens(req).await
                })
                .await?;
            out.extend(page.tokens);
            pages += 1;
            if !more(&page.next_page_token, pages)? {
                return Ok(out);
            }
            token = page.next_page_token;
        }
    }

    async fn streams(&self) -> Result<Vec<StreamSummary>, CliError> {
        let (mut c, mut out, mut token, mut pages) =
            (self.0.lock().await, vec![], String::new(), 0);
        loop {
            let req = ListStreamsRequest {
                page_token: token,
                ..ListStreamsRequest::default()
            };
            let page = c
                .unary(req, |ch, req| async move {
                    LedgerServiceClient::new(ch).list_streams(req).await
                })
                .await?;
            out.extend(page.streams);
            pages += 1;
            if !more(&page.next_page_token, pages)? {
                return Ok(out);
            }
            token = page.next_page_token;
        }
    }

    async fn verify_range(
        &self,
        stream_id: &str,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<VerifyReport, CliError> {
        let req = VerifyRangeRequest {
            stream_id: stream_id.to_owned(),
            from_seq,
            to_seq,
        };
        let mut c = self.0.lock().await;
        let resp = c
            .unary(req, |ch, req| async move {
                LedgerServiceClient::new(ch).verify_range(req).await
            })
            .await?;
        resp.report
            .ok_or(CliError::Internal("VerifyRange returned no report"))
    }

    async fn query_ledger(&self, req: QueryLedgerRequest) -> Result<QueryLedgerResponse, CliError> {
        let mut c = self.0.lock().await;
        c.unary(req, |ch, req| async move {
            LedgerServiceClient::new(ch).query_ledger(req).await
        })
        .await
    }
}
