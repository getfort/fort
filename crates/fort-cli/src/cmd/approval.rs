//! `fort approval …` (design/03 §2.7, design/06 §2.11). `approve` and `deny` only start a
//! step-up; a human finishes it in their own browser or in Slack.
//!
//! The arguments an agent supplied are shown as the server renders them (`arguments_json`,
//! design/03 §3.12, APR-008), after the fixed notice and the grant hash prefix (APR-017); every
//! text the server sends goes through [`clean`] on its way to the terminal as well.

mod decide;

use clap::Subcommand;
use fort_proto::v1::approval_service_client::ApprovalServiceClient;
use fort_proto::v1::watch_approvals_response::Event;
use fort_proto::v1::{
    Approval, ApprovalState, Decision, DecisionView, GetApprovalRequest, ListApprovalsRequest,
    ListApprovalsResponse, WatchApprovalsRequest,
};
use tonic::transport::Channel;

use crate::client::{Conn, status_error};
use crate::cmd::agent::{resolve, split_spec, within_idle};
use crate::cmd::bundle::{connect, failed};
use crate::cmd::login::{printer, settings};
use crate::cmd::system::when;
use crate::output::{Printer, Table, clean, clean_line};
use crate::{CliError, Ctx, GlobalArgs, OutputFormat, exit};

/// `fort approval …`.
#[derive(Subcommand, Debug)]
pub enum ApprovalCmd {
    /// List approvals.
    List {
        /// Only approvals in this state.
        #[arg(long, value_name = "pending|approved|denied|expired|refused")]
        state: Option<String>,
        /// Only this agent's approvals.
        #[arg(long, value_name = "AGENT")]
        agent: Option<String>,
    },
    /// Show one approval.
    Get {
        /// The approval id.
        #[arg(value_name = "ID")]
        id: String,
        /// Print the canonical JSON bytes (for hash verification).
        #[arg(long)]
        raw: bool,
    },
    /// Follow approvals as they change.
    Watch {
        /// Only this agent's approvals.
        #[arg(long, value_name = "AGENT")]
        agent: Option<String>,
    },
    /// Approve: shows the call and a sign-in code, then waits for your step-up.
    Approve {
        /// The approval id.
        #[arg(value_name = "ID")]
        id: String,
        /// Grant it for the rest of the run, not only this call.
        #[arg(long)]
        for_run: bool,
        /// A comment, recorded in the ledger.
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,
    },
    /// Deny: waits for your step-up like approve.
    Deny {
        /// The approval id.
        #[arg(value_name = "ID")]
        id: String,
        /// A comment, recorded in the ledger.
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,
    },
}

impl ApprovalCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::List { .. } => "approval list",
            Self::Get { .. } => "approval get",
            Self::Watch { .. } => "approval watch",
            Self::Approve { .. } => "approval approve",
            Self::Deny { .. } => "approval deny",
        }
    }
}

/// Approvals per `ListApprovals` page: each carries up to `approvals.render.api_max_bytes`
/// (at most 256 KiB) of rendered arguments, so 20 fit well inside [`MAX_RESPONSE`].
const PAGE: i32 = 20;

/// The largest approval response decoded: a full page of the largest approvals, or one
/// approval with its canonical bytes (`get --raw`), with room to spare.
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

pub(crate) fn client(ch: Channel) -> ApprovalServiceClient<Channel> {
    ApprovalServiceClient::new(ch).max_decoding_message_size(MAX_RESPONSE)
}

/// Runs `fort approval …`.
pub async fn run(c: &ApprovalCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let states = check(c)?;
    let s = settings(g, ctx)?;
    let out = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    let project = s.project.clone().unwrap_or_default();
    match c {
        ApprovalCmd::List { agent, .. } => {
            let agent_id = match agent {
                Some(a) => resolve(&mut conn, a).await?,
                None => String::new(),
            };
            let all = list(&mut conn, project, states, agent_id).await?;
            out.message(&all, |r| table(&r.approvals))
        }
        ApprovalCmd::Get { id, raw } => {
            let msg = GetApprovalRequest {
                approval_id: id.clone(),
                raw: *raw,
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).get_approval(r).await })
                .await?;
            let approval = got.approval.clone().unwrap_or_default();
            // The canonical bytes, unless JSON or YAML was asked for by name: redirected,
            // `--raw > call.json` must hold exactly what the grant hash covers (R63).
            let structured =
                g.json || matches!(g.output, Some(OutputFormat::Json | OutputFormat::Yaml));
            if *raw && approval.canonical_jcs.is_empty() {
                // Nothing to hash: never let `--raw | sha256sum` hash empty input.
                return Err(failed(exit::ERROR, "the server sent no canonical bytes"));
            }
            if *raw && !structured {
                return raw_jcs(&approval.canonical_jcs, s.quiet, ctx);
            }
            out.line_or(&display(&approval), &got)
        }
        ApprovalCmd::Watch { agent } => {
            let agent_id = match agent {
                Some(a) => Some(resolve(&mut conn, a).await?),
                None => None,
            };
            watch(&mut conn, project, agent_id.as_deref(), &out).await
        }
        ApprovalCmd::Approve { .. } | ApprovalCmd::Deny { .. } => {
            decide::run(c, &mut conn, &s, &out, ctx).await
        }
    }
}

/// Every approval that matches, page by page.
async fn list(
    conn: &mut Conn,
    project: String,
    states: Vec<i32>,
    agent_id: String,
) -> Result<ListApprovalsResponse, CliError> {
    let mut all = ListApprovalsResponse::default();
    loop {
        let msg = ListApprovalsRequest {
            project: project.clone(),
            states: states.clone(),
            agent_id: agent_id.clone(),
            page_size: PAGE,
            page_token: std::mem::take(&mut all.next_page_token),
        };
        let page = conn
            .unary(
                msg,
                |ch, r| async move { client(ch).list_approvals(r).await },
            )
            .await?;
        all.approvals.extend(page.approvals);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            return Ok(all);
        }
    }
}

/// Input checked before connecting, so a bad value is exit 2 with no server at all; the
/// `--state` filter of `list`.
fn check(c: &ApprovalCmd) -> Result<Vec<i32>, CliError> {
    match c {
        ApprovalCmd::List { state, agent } => {
            agent.as_deref().map(split_spec).transpose()?;
            state.iter().map(|s| parse_state(s)).collect()
        }
        ApprovalCmd::Watch { agent: Some(a) } => split_spec(a).map(|_| Vec::new()),
        _ => Ok(Vec::new()),
    }
}

fn parse_state(s: &str) -> Result<i32, CliError> {
    let name = format!("APPROVAL_STATE_{}", s.to_ascii_uppercase());
    ApprovalState::from_str_name(&name)
        .filter(|s| *s != ApprovalState::Unspecified)
        .map(i32::from)
        .ok_or_else(|| CliError::Usage(format!("unknown approval state `{s}`")))
}

fn state_name(a: &Approval) -> String {
    ApprovalState::try_from(a.state)
        .map_or("?", |s| s.as_str_name())
        .trim_start_matches("APPROVAL_STATE_")
        .to_ascii_lowercase()
}

/// `get --raw` on stdout: the exact JCS bytes for `sha256sum`, nothing added; on a terminal,
/// shown (not obeyed) and ended with a newline.
fn raw_jcs(jcs: &str, quiet: bool, ctx: &Ctx) -> Result<(), CliError> {
    if quiet {
        return Ok(());
    }
    let text = if ctx.is_tty {
        format!("{}\n", clean(jcs))
    } else {
        jcs.to_owned()
    };
    let mut out = ctx
        .out
        .lock()
        .map_err(|_| CliError::Internal("output lock poisoned"))?;
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| CliError::Internal("cannot write output"))
}

/// One approval as a person reads it: who asks for what, the hash prefix to compare, then the
/// notice and the arguments as the server rendered them.
pub(crate) fn display(a: &Approval) -> String {
    // Each header field stays on its line (a newline in a server field cannot fake a `hash`
    // line); only the rendered arguments span lines.
    let mut lines = vec![
        format!("approval  {}  {}", a.id, state_name(a)),
        format!(
            "agent     {} ({}), generation {}",
            a.agent_name, a.agent_id, a.generation
        ),
        format!("tool      {}/{}", a.tool_server, a.tool),
        format!("hash      {}", a.grant_hash_prefix),
        format!("rule      {}", a.rule_ids.join(", ")),
        format!("expires   {}", when(a.expires_time.as_ref())),
    ];
    lines.push(progress(a));
    for d in a.decisions.iter().filter(|d| d.voided) {
        lines.push(format!(
            "voided    {} no longer counts: {}",
            who(d),
            d.void_reason
        ));
    }
    if !a.refusal_reason.is_empty() {
        lines.push(format!("refused   {}", a.refusal_reason));
    }
    let mut text: Vec<String> = lines.iter().map(|l| clean_line(l).into_owned()).collect();
    text.push(String::new());
    text.push(clean_line(&a.arguments_notice).into_owned());
    text.push(clean(&a.arguments_json).into_owned());
    if a.arguments_truncated {
        text.push("(arguments truncated)".to_owned());
    }
    text.join("\n")
}

/// The decider's display name, else its id.
fn who(d: &DecisionView) -> String {
    d.principal.as_ref().map_or_else(String::new, |p| {
        if p.display.is_empty() {
            p.id.clone()
        } else {
            p.display.clone()
        }
    })
}

/// `approvals  1/2 (Alice)`: the approves that count, of those needed, and by whom. A voided
/// approve is never counted or named here (APR-025).
fn progress(a: &Approval) -> String {
    let names: Vec<String> = a
        .decisions
        .iter()
        .filter(|d| d.decision == i32::from(Decision::Approve) && !d.voided)
        .map(who)
        .collect();
    let by = if names.is_empty() {
        String::new()
    } else {
        format!(" ({})", names.join(", "))
    };
    format!(
        "approvals  {}/{}{by}",
        a.approvals_counted, a.required_approvals
    )
}

/// The people still needed, as a sentence ending the `approve` output.
pub(crate) fn needs_more(a: &Approval) -> Option<String> {
    let more = a.required_approvals.checked_sub(a.approvals_counted)?;
    if more == 0 || a.state != i32::from(ApprovalState::Pending) {
        return None;
    }
    let people = if more == 1 { "approver" } else { "approvers" };
    Some(format!(
        "Approval recorded: {} of {}. It needs {more} more {people}.",
        a.approvals_counted, a.required_approvals
    ))
}

fn row(a: &Approval) -> [String; 7] {
    [
        a.id.clone(),
        a.agent_name.clone(),
        format!("{}/{}", a.tool_server, a.tool),
        state_name(a),
        format!("{}/{}", a.approvals_counted, a.required_approvals),
        a.grant_hash_prefix.clone(),
        when(a.expires_time.as_ref()),
    ]
}

fn table(list: &[Approval]) -> Table {
    list.iter().fold(
        Table::new(&[
            "ID",
            "AGENT",
            "TOOL",
            "STATE",
            "APPROVALS",
            "HASH",
            "EXPIRES",
        ]),
        |t, a| t.row(row(a)),
    )
}

/// `watch`: one line per change; `agent` keeps only that agent's (the request has no agent
/// field). Ends with exit 7 when the stream ends or falls silent.
async fn watch(
    conn: &mut Conn,
    project: String,
    agent: Option<&str>,
    p: &Printer,
) -> Result<(), CliError> {
    let msg = WatchApprovalsRequest {
        project,
        resume_token: String::new(),
    };
    let mut stream = conn
        .unary(
            msg,
            |ch, r| async move { client(ch).watch_approvals(r).await },
        )
        .await?;
    loop {
        let m = within_idle(stream.message())
            .await?
            .map_err(|s| status_error(&s))?
            .ok_or_else(|| CliError::Connect("the approval watch ended".to_owned()))?;
        let Some(Event::Upsert(a)) = &m.event else {
            continue;
        };
        if agent.is_some_and(|id| id != a.agent_id) {
            continue;
        }
        p.stream_item(&m, |_| row(a).join("  "))?;
    }
}
