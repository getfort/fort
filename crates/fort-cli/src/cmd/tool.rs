//! `fort tool …` (design/06 §2.11, design/10 §2.4). A secret value is never an argument (shell
//! history, PRV-004): it is read from a file, a variable or a pipe into a buffer that is wiped
//! on drop, streamed in chunks, and never printed.

use std::path::PathBuf;

use clap::{ArgGroup, Subcommand, ValueEnum};
use fort_config::ConfigDuration;
use fort_proto::v1::tool_service_client::ToolServiceClient;
use fort_proto::v1::{
    DeleteToolSecretRequest, GetToolLogsRequest, GetToolServerRequest, ListToolSecretsRequest,
    ListToolServersRequest, ListToolServersResponse, PutToolSecretRequest, RestartToolRequest,
    ToolSecretHeader, ToolSecretKind, ToolSecretMeta, ToolServer, ToolServerState,
    put_tool_secret_request::Part,
};
use tonic::Code;
use tonic::codegen::tokio_stream;
use tonic::transport::Channel;
use zeroize::Zeroizing;

use crate::client::Conn;
use crate::cmd::agent::split_spec;
use crate::cmd::bundle::{connect, request_id, short};
use crate::cmd::login::{printer, settings};
use crate::cmd::secret::{Chunks, Source, read_value};
use crate::output::{Printer, Table};
use crate::{CliError, Ctx, GlobalArgs};

/// `fort tool …`.
#[derive(Subcommand, Debug)]
pub enum ToolCmd {
    /// List tool servers.
    List,
    /// Show one tool server.
    Get {
        /// `project/server` or its id.
        #[arg(value_name = "TOOL-SERVER")]
        tool_server: String,
    },
    /// Tool secrets.
    #[command(subcommand)]
    Secret(SecretCmd),
    /// Show a tool server's container logs.
    Logs {
        /// Read the retained failed startup, even while the previous revision serves.
        #[arg(long)]
        failed_startup: bool,
        /// `project/server` or its id.
        #[arg(value_name = "TOOL-SERVER")]
        tool_server: String,
        /// Keep following.
        #[arg(long)]
        follow: bool,
        /// Only lines newer than this (e.g. 10m).
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
    },
    /// Replace a tool server's container with the same spec.
    Restart {
        /// `project/server` or its id.
        #[arg(value_name = "TOOL-SERVER")]
        tool_server: String,
    },
}

/// `fort tool secret …`.
#[derive(Subcommand, Debug)]
pub enum SecretCmd {
    /// Store a new version of a secret.
    #[command(group(ArgGroup::new("source").required(true).args(["from_file", "from_stdin", "from_env"])))]
    Set {
        /// `project/name`.
        #[arg(value_name = "PROJECT/NAME")]
        secret: String,
        /// What it holds.
        #[arg(long, value_enum, default_value_t = SecretKindArg::Opaque)]
        kind: SecretKindArg,
        /// Read the value from this file.
        #[arg(long, value_name = "FILE")]
        from_file: Option<PathBuf>,
        /// Read the value from stdin until EOF, without echo.
        #[arg(long)]
        from_stdin: bool,
        /// Read the value from this environment variable.
        #[arg(long, value_name = "VAR")]
        from_env: Option<String>,
    },
    /// List a project's secrets (metadata only).
    List {
        /// The project.
        #[arg(value_name = "PROJECT")]
        project: String,
    },
    /// Delete a secret.
    Rm {
        /// `project/name`.
        #[arg(value_name = "PROJECT/NAME")]
        secret: String,
    },
}

/// `fort tool secret set --kind`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKindArg {
    /// Injected as an environment variable.
    Opaque,
    /// Registry credentials, JSON `{"server","username","password"}`.
    Registry,
}

impl ToolCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::List => "tool list",
            Self::Get { .. } => "tool get",
            Self::Secret(SecretCmd::Set { .. }) => "tool secret set",
            Self::Secret(SecretCmd::List { .. }) => "tool secret list",
            Self::Secret(SecretCmd::Rm { .. }) => "tool secret rm",
            Self::Logs { .. } => "tool logs",
            Self::Restart { .. } => "tool restart",
        }
    }
}

fn client(ch: Channel) -> ToolServiceClient<Channel> {
    ToolServiceClient::new(ch)
}

/// Runs `fort tool …`.
pub async fn run(c: &ToolCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    check(c)?;
    let value = secret_value(c, ctx).await?;
    let mut conn = connect(&s, ctx).await?;
    match c {
        ToolCmd::List => {
            let all = list(&mut conn, s.project.clone().unwrap_or_default()).await?;
            p.message(&all, |r| servers(&r.tool_servers))
        }
        ToolCmd::Get { tool_server } => {
            let msg = GetToolServerRequest {
                tool_server_id: resolve(&mut conn, tool_server).await?,
            };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).get_tool_server(r).await },
                )
                .await?;
            p.message(&got, |r| servers(r.tool_server.as_slice()))
        }
        ToolCmd::Logs {
            tool_server,
            follow,
            since,
            failed_startup,
        } => {
            let since = since.as_deref().map(parse_since).transpose()?;
            let msg = GetToolLogsRequest {
                tool_server_id: resolve(&mut conn, tool_server).await?,
                follow: *follow,
                since,
                tail_lines: 0,
                failed_startup: *failed_startup,
            };
            super::tool_logs::logs(&mut conn, msg, &p, (s.format, s.quiet), ctx).await
        }
        ToolCmd::Restart { tool_server } => {
            let msg = RestartToolRequest {
                tool_server_id: resolve(&mut conn, tool_server).await?,
                request_id: request_id()?,
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).restart_tool(r).await })
                .await?;
            p.message(&got, |r| servers(r.tool_server.as_slice()))
        }
        ToolCmd::Secret(sc) => secret(sc, value, &mut conn, &p).await,
    }
}

/// Input checked before connecting, so a bad value is exit 2 with no server at all.
fn check(c: &ToolCmd) -> Result<(), CliError> {
    match c {
        ToolCmd::Get { tool_server } | ToolCmd::Restart { tool_server } => {
            split_spec(tool_server).map(|_| ())
        }
        ToolCmd::Logs {
            tool_server, since, ..
        } => {
            split_spec(tool_server)?;
            since.as_deref().map(parse_since).transpose().map(|_| ())
        }
        ToolCmd::Secret(SecretCmd::Rm { secret }) => split(secret).map(|_| ()),
        _ => Ok(()),
    }
}

/// `secret set`'s value, read and its name checked before connecting.
async fn secret_value(c: &ToolCmd, ctx: &Ctx) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    let ToolCmd::Secret(SecretCmd::Set {
        secret,
        from_file,
        from_stdin,
        from_env,
        ..
    }) = c
    else {
        return Ok(None);
    };
    split(secret)?;
    let source = Source::of(from_file.as_deref(), *from_stdin, from_env.as_deref());
    let value = read_value(ctx, source, "--from-stdin").await?;
    Ok(Some(value))
}

/// `tool secret …`; `value` is what `set` read before connecting.
async fn secret(
    c: &SecretCmd,
    value: Option<Zeroizing<Vec<u8>>>,
    conn: &mut Conn,
    p: &Printer,
) -> Result<(), CliError> {
    match c {
        SecretCmd::List { project } => {
            let msg = ListToolSecretsRequest {
                project: project.clone(),
            };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).list_tool_secrets(r).await },
                )
                .await?;
            p.message(&got, |r| secrets(&r.secrets))
        }
        SecretCmd::Rm { secret } => {
            let (project, name) = split(secret)?;
            let msg = DeleteToolSecretRequest { project, name };
            let got = conn
                .unary(msg, |ch, r| async move {
                    client(ch).delete_tool_secret(r).await
                })
                .await?;
            p.line_or(&format!("deleted {secret}"), &got)
        }
        SecretCmd::Set { secret, kind, .. } => {
            let (project, name) = split(secret)?;
            let value = value.ok_or(CliError::Internal("secret value not read"))?;
            let kind = match kind {
                SecretKindArg::Opaque => ToolSecretKind::Opaque,
                SecretKindArg::Registry => ToolSecretKind::Registry,
            };
            let header = ToolSecretHeader {
                project,
                name,
                kind: kind.into(),
                request_id: request_id()?,
            };
            put(conn, header, value, p).await
        }
    }
}

/// `secret set`: the header, then the value in chunks; only the metadata is printed.
async fn put(
    conn: &mut Conn,
    header: ToolSecretHeader,
    value: Zeroizing<Vec<u8>>,
    p: &Printer,
) -> Result<(), CliError> {
    let first = PutToolSecretRequest {
        part: Some(Part::Header(header)),
    };
    let chunk = |_, c| PutToolSecretRequest {
        part: Some(Part::Chunk(c)),
    };
    let parts = Chunks::new(first, vec![(0, value)], chunk);
    let got = conn
        .unary(parts, |ch, r| async move {
            client(ch).put_tool_secret(r.map(tokio_stream::iter)).await
        })
        .await?;
    p.message(&got, |r| secrets(r.secret.as_slice()))
}

/// Every tool server, page by page (`project` filters when set).
async fn list(conn: &mut Conn, project: String) -> Result<ListToolServersResponse, CliError> {
    let mut all = ListToolServersResponse::default();
    loop {
        let msg = ListToolServersRequest {
            project: project.clone(),
            page_size: 0,
            page_token: std::mem::take(&mut all.next_page_token),
        };
        let page = conn
            .unary(
                msg,
                |ch, r| async move { client(ch).list_tool_servers(r).await },
            )
            .await?;
        all.tool_servers.extend(page.tool_servers);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            return Ok(all);
        }
    }
}

/// `project/name`.
fn split(spec: &str) -> Result<(String, String), CliError> {
    spec.split_once('/')
        .filter(|(p, n)| !p.is_empty() && !n.is_empty())
        .map(|(p, n)| (p.to_owned(), n.to_owned()))
        .ok_or_else(|| CliError::Usage(format!("expected PROJECT/NAME, got `{spec}`")))
}

/// A tool server id, or `project/server` looked up with `ListToolServers`.
async fn resolve(conn: &mut Conn, spec: &str) -> Result<String, CliError> {
    let Some((project, name)) = split_spec(spec)? else {
        return Ok(spec.to_owned());
    };
    let all = list(conn, project.to_owned()).await?;
    all.tool_servers
        .into_iter()
        .find(|t| t.name == name)
        .map(|t| t.id)
        .ok_or_else(|| CliError::Rpc {
            code: Code::NotFound,
            message: format!("no tool server `{spec}`"),
        })
}

/// `--since 10m`.
fn parse_since(t: &str) -> Result<prost_types::Duration, CliError> {
    let d = t
        .parse::<ConfigDuration>()
        .map(ConfigDuration::get)
        .map_err(|_| CliError::Usage(format!("invalid --since `{t}`: e.g. `10m`, `2h`, `30s`")))?;
    Ok(prost_types::Duration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
    })
}

fn servers(list: &[ToolServer]) -> Table {
    list.iter().fold(
        Table::new(&["NAME", "STATE", "REASON", "TOOLS", "ID"]),
        |t, s| {
            let state = ToolServerState::try_from(s.state).map_or("?", |x| x.as_str_name());
            t.row([
                s.name.clone(),
                short(state),
                s.state_reason.clone(),
                s.tools.len().to_string(),
                s.id.clone(),
            ])
        },
    )
}

fn secrets(list: &[ToolSecretMeta]) -> Table {
    list.iter()
        .fold(Table::new(&["NAME", "KIND", "VERSION"]), |t, s| {
            let kind = ToolSecretKind::try_from(s.kind).map_or("?", |k| k.as_str_name());
            t.row([
                s.name.clone(),
                kind.trim_start_matches("TOOL_SECRET_KIND_")
                    .to_ascii_lowercase(),
                s.version.to_string(),
            ])
        })
}
