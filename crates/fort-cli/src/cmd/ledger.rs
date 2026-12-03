//! `fort ledger …` (design/04 §2.11, design/06 §2.11; R44). `verify PATH` is the offline
//! verifier and needs no daemon, no config and no network (LED-003); `verify --online` asks the
//! server (`VerifyRange`).

mod accept;
mod export;
mod verify;

use std::path::PathBuf;
use std::str::FromStr as _;

use clap::{Subcommand, ValueEnum};
use fort_config::ConfigDuration;
use fort_proto::v1::ledger_service_client::LedgerServiceClient;
use fort_proto::v1::project_service_client::ProjectServiceClient;
use fort_proto::v1::{
    GetCheckpointRequest, GetProjectRequest, LedgerEntry, ListStreamsRequest, ListStreamsResponse,
    QueryLedgerRequest, QueryLedgerResponse, StreamSummary,
};
use tonic::transport::Channel;

use crate::client::Conn;
use crate::cmd::agent::{resolve, split_spec};
use crate::cmd::bundle::connect;
use crate::cmd::login::{printer, settings};
use crate::output::{Printer, Table};
use crate::{CliError, Ctx, GlobalArgs};

/// `fort ledger …`.
#[derive(Subcommand, Debug)]
pub enum LedgerCmd {
    /// Query entries.
    Query {
        /// Streams (`system`, `agent:<id>`, `tools:<id>`, `gateway`).
        #[arg(long, value_name = "STREAM")]
        stream: Vec<String>,
        /// An agent's stream, by id or `project/name`.
        #[arg(long, value_name = "AGENT")]
        agent: Option<String>,
        /// Entry kinds.
        #[arg(long, value_name = "KIND")]
        kind: Vec<String>,
        /// From this time.
        #[arg(long, value_name = "TIME")]
        since: Option<String>,
        /// Until this time.
        #[arg(long, value_name = "TIME")]
        until: Option<String>,
        /// Only entries with this reason code.
        #[arg(long, value_name = "CODE")]
        reason_code: Option<String>,
        /// Only entries of this approval.
        #[arg(long, value_name = "ID")]
        approval: Option<String>,
        /// At most this many entries (default 50).
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
    },
    /// List the streams you may read.
    Streams,
    /// Show a stream's latest (or a given) checkpoint.
    Checkpoint {
        /// The stream.
        #[arg(value_name = "STREAM")]
        stream: String,
        /// The checkpoint covering this sequence number.
        #[arg(long, value_name = "N")]
        seq: Option<u64>,
    },
    /// Verify an exported ledger offline, or a range on the server with --online.
    Verify {
        /// The export (directory or tar).
        #[arg(
            value_name = "PATH",
            required_unless_present = "online",
            conflicts_with = "online"
        )]
        path: Option<PathBuf>,
        /// Trusted checkpoint keys (hex or @file).
        #[arg(long, value_name = "HEX|@FILE", conflicts_with = "online")]
        key: Vec<String>,
        /// An earlier export the new one must extend.
        #[arg(long, value_name = "PATH", conflicts_with = "online")]
        baseline: Option<PathBuf>,
        /// Streams to check (offline: a subset; online: exactly one).
        #[arg(long, value_name = "STREAM")]
        stream: Vec<String>,
        /// Exit 3 when there is any warning.
        #[arg(long, conflicts_with = "online")]
        strict: bool,
        /// Verify on the server (`VerifyRange`) instead of a local export.
        #[arg(long, requires = "stream")]
        online: bool,
        /// First sequence number (online).
        #[arg(long, value_name = "N", requires = "online")]
        from: Option<u64>,
        /// Last sequence number (online).
        #[arg(long, value_name = "N", requires = "online")]
        to: Option<u64>,
    },
    /// Export a verifiable copy of the ledger.
    Export {
        /// Streams (default: all you may export).
        #[arg(long, value_name = "STREAM")]
        stream: Vec<String>,
        /// Agents' streams, by id or `project/name`.
        #[arg(long, value_name = "AGENT")]
        agent: Vec<String>,
        /// From this time.
        #[arg(long, value_name = "TIME")]
        since: Option<String>,
        /// Until this time.
        #[arg(long, value_name = "TIME")]
        until: Option<String>,
        /// Where to write it.
        #[arg(long, value_name = "PATH", required = true)]
        out: PathBuf,
        /// A directory or a tar archive (default dir).
        #[arg(long, value_enum)]
        format: Option<ExportFormat>,
    },
    /// Accept the ledger as it is after a suspected rollback (admin socket only).
    AcceptHeads,
}

/// `fort ledger export --format`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// A directory.
    Dir,
    /// One ustar archive.
    Tar,
}

impl LedgerCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Query { .. } => "ledger query",
            Self::Streams => "ledger streams",
            Self::Checkpoint { .. } => "ledger checkpoint",
            Self::Verify { online: false, .. } => "ledger verify",
            Self::Verify { online: true, .. } => "ledger verify --online",
            Self::Export { .. } => "ledger export",
            Self::AcceptHeads => "ledger accept-heads",
        }
    }
}

/// What `fort ledger accept-heads` prints for an answer.
pub fn render_accept_heads(r: &fort_proto::v1::AcceptHeadsResponse) -> String {
    accept::render(r)
}

/// The largest response the ledger API sends (design/04 §3.11: 16 MiB), with room for framing.
const MAX_RESPONSE: usize = 17 * 1024 * 1024;

/// The most entries one `QueryLedger` page returns (design/04 §2.9).
const MAX_PAGE: u32 = 1000;

pub(crate) fn client(ch: Channel) -> LedgerServiceClient<Channel> {
    LedgerServiceClient::new(ch).max_decoding_message_size(MAX_RESPONSE)
}

/// Runs `fort ledger …`.
pub async fn run(c: &LedgerCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let r = match c {
        // The offline verifier reads nothing but its arguments: no config, no server (LED-003).
        LedgerCmd::Verify { online: false, .. } => verify::offline(c, g, ctx),
        _ => connected(c, g, ctx).await,
    };
    if matches!(c, LedgerCmd::Verify { .. }) {
        verify::own(r)
    } else {
        r
    }
}

async fn connected(c: &LedgerCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    check(c, ctx)?;
    if matches!(c, LedgerCmd::AcceptHeads) {
        accept::needs_the_socket(g)?;
    }
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    // --project, or the context's project (design/06 §2.11), for the requests that carry one;
    // a stream id alone names what `checkpoint` and `verify --online` read.
    // An explicit --project always applies; the context's only when no stream is named, since
    // the filters are ANDed and would hide `--stream system` (design/04 §3.11).
    let project = match c {
        LedgerCmd::Query { stream, agent, .. } => g.project.as_ref().or(s
            .project
            .as_ref()
            .filter(|_| stream.is_empty() && agent.is_none())),
        LedgerCmd::Export { stream, agent, .. } => g.project.as_ref().or(s
            .project
            .as_ref()
            .filter(|_| stream.is_empty() && agent.is_empty())),
        LedgerCmd::Streams => s.project.as_ref(),
        _ => None,
    };
    let project_id = match project {
        Some(project) => project_id(&mut conn, project).await?,
        None => String::new(),
    };
    match c {
        LedgerCmd::Query { .. } => query(c, project_id, &mut conn, &p, ctx).await,
        LedgerCmd::Streams => streams(project_id, &mut conn, &p).await,
        LedgerCmd::Checkpoint { stream, seq } => {
            let msg = GetCheckpointRequest {
                stream_id: stream.clone(),
                seq: seq.unwrap_or(0),
            };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).get_checkpoint(r).await },
                )
                .await?;
            let cp = got.checkpoint.clone().unwrap_or_default();
            let text = format!(
                "checkpoint  {}\nkey         {}\nsignature   {}",
                cp.checkpoint_json, cp.key_id, cp.signature
            );
            p.line_or(&text, &got)
        }
        LedgerCmd::Verify { .. } => verify::online(c, &mut conn, &p).await,
        LedgerCmd::Export { .. } => export::run(c, project_id, &mut conn, &s, ctx).await,
        LedgerCmd::AcceptHeads => accept::run(&mut conn, &p).await,
    }
}

/// Input checked before connecting, so a bad value is exit 2 with no server at all.
fn check(c: &LedgerCmd, ctx: &Ctx) -> Result<(), CliError> {
    let (agents, since, until): (Vec<&String>, _, _) = match c {
        LedgerCmd::Query {
            agent,
            since,
            until,
            ..
        } => (agent.iter().collect(), since, until),
        LedgerCmd::Export {
            agent,
            since,
            until,
            ..
        } => (agent.iter().collect(), since, until),
        _ => return Ok(()),
    };
    for a in agents {
        split_spec(a)?;
    }
    time(since.as_deref(), ctx)?;
    time(until.as_deref(), ctx).map(|_| ())
}

/// `--since` and `--until`: RFC 3339, or a duration meaning that long ago (`1h`).
pub(crate) fn time(t: Option<&str>, ctx: &Ctx) -> Result<Option<prost_types::Timestamp>, CliError> {
    let Some(t) = t else {
        return Ok(None);
    };
    if let Ok(at) = prost_types::Timestamp::from_str(t) {
        return Ok(Some(at));
    }
    let ago = t
        .parse::<ConfigDuration>()
        .map(ConfigDuration::get)
        .map_err(|_| {
            CliError::Usage(format!(
                "invalid time `{t}`: RFC 3339 (2026-11-01T10:00:00Z) or a duration ago (`1h`)"
            ))
        })?;
    let ms = ctx
        .clock
        .now()
        .as_millis()
        .saturating_sub(i64::try_from(ago.as_millis()).unwrap_or(i64::MAX));
    Ok(Some(prost_types::Timestamp {
        seconds: ms.div_euclid(1000),
        nanos: i32::try_from(ms.rem_euclid(1000) * 1_000_000).unwrap_or(0),
    }))
}

/// A project's id: an id as it is, a name looked up with `GetProject`.
pub(crate) async fn project_id(conn: &mut Conn, project: &str) -> Result<String, CliError> {
    // An id needs no lookup: `GetProject` takes `projects:read`, which a ledger auditor lacks.
    if let Some(id) = crate::cmd::identity::canonical_id(project) {
        return Ok(id);
    }
    let msg = GetProjectRequest {
        project: project.to_owned(),
    };
    let got = conn
        .unary(msg, |ch, r| async move {
            ProjectServiceClient::new(ch).get_project(r).await
        })
        .await?;
    got.project
        .map(|p| p.id)
        .ok_or(CliError::Internal("GetProject answered no project"))
}

/// The streams `--stream` and `--agent` name; an agent is its `agent:<id>` stream.
pub(crate) async fn stream_ids(
    conn: &mut Conn,
    streams: &[String],
    agents: &[&String],
) -> Result<Vec<String>, CliError> {
    let mut ids = streams.to_vec();
    for a in agents {
        ids.push(format!("agent:{}", resolve(conn, a).await?));
    }
    Ok(ids)
}

async fn query(
    c: &LedgerCmd,
    project_id: String,
    conn: &mut Conn,
    p: &Printer,
    ctx: &Ctx,
) -> Result<(), CliError> {
    let LedgerCmd::Query {
        stream,
        agent,
        kind,
        since,
        until,
        reason_code,
        approval,
        limit,
    } = c
    else {
        return Err(CliError::Internal("not a query"));
    };
    let stream_ids = stream_ids(conn, stream, &agent.iter().collect::<Vec<_>>()).await?;
    let limit = limit.unwrap_or(50);
    // Fixed once: a page token is bound to the filters of the first page (design/04 §3.11).
    let (from_ts, to_ts) = (time(since.as_deref(), ctx)?, time(until.as_deref(), ctx)?);
    let mut all = QueryLedgerResponse::default();
    loop {
        let left = limit.saturating_sub(u32::try_from(all.entries.len()).unwrap_or(u32::MAX));
        if left == 0 {
            break;
        }
        let msg = QueryLedgerRequest {
            stream_ids: stream_ids.clone(),
            kinds: kind.clone(),
            from_ts,
            to_ts,
            project_id: project_id.clone(),
            approval_id: approval.clone().unwrap_or_default(),
            reason_code: reason_code.clone().unwrap_or_default(),
            page_size: left.min(MAX_PAGE),
            page_token: std::mem::take(&mut all.next_page_token),
            ..QueryLedgerRequest::default()
        };
        let page = conn
            .unary(msg, |ch, r| async move { client(ch).query_ledger(r).await })
            .await?;
        all.entries.extend(page.entries);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            break;
        }
    }
    all.entries
        .truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    p.message(&all, |r| entries(&r.entries))
}

async fn streams(project_id: String, conn: &mut Conn, p: &Printer) -> Result<(), CliError> {
    let mut all = ListStreamsResponse::default();
    loop {
        let msg = ListStreamsRequest {
            project_id: project_id.clone(),
            page_size: 0,
            page_token: std::mem::take(&mut all.next_page_token),
        };
        let page = conn
            .unary(msg, |ch, r| async move { client(ch).list_streams(r).await })
            .await?;
        all.streams.extend(page.streams);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            break;
        }
    }
    p.message(&all, |r| summaries(&r.streams))
}

fn entries(list: &[LedgerEntry]) -> Table {
    list.iter()
        .fold(Table::new(&["STREAM", "SEQ", "TS", "KIND"]), |t, e| {
            t.row([
                e.stream_id.clone(),
                e.seq.to_string(),
                e.ts.clone(),
                e.kind.clone(),
            ])
        })
}

fn summaries(list: &[StreamSummary]) -> Table {
    list.iter().fold(
        Table::new(&[
            "STREAM",
            "FIRST",
            "LAST",
            "LAST TS",
            "CHECKPOINT",
            "LOSS RECORDS",
        ]),
        |t, s| {
            t.row([
                s.stream_id.clone(),
                s.first_seq.to_string(),
                s.last_seq.to_string(),
                s.last_ts.clone(),
                s.last_checkpoint_seq.to_string(),
                s.loss_records.to_string(),
            ])
        },
    )
}
