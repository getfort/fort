//! `fort agent …` (design/06 §2.11, design/03 §2.7). Each mutation sends a fresh request id
//! (API-007); `PERMISSION_DENIED` is exit 4 (STP-004).

use clap::Subcommand;
use fort_proto::v1::agent_service_client::AgentServiceClient;
use fort_proto::v1::watch_agents_response::Event;
use fort_proto::v1::{
    Agent, AgentState, GetAgentRequest, ListAgentsRequest, ListAgentsResponse, ReleaseAgentRequest,
    ReleaseAllRequest, RestartAgentRequest, RestartMode, StopAgentRequest, StopAllRequest,
    WatchAgentsRequest, WatchAgentsResponse,
};
use tonic::{Code, Streaming};

use crate::client::{Conn, status_error};
use crate::cmd::bundle::{confirm, connect, failed, request_id, short};
use crate::cmd::login::{printer, settings};
use crate::output::{Printer, Table};
use crate::{CliError, Ctx, GlobalArgs, exit};

mod wait;

pub(crate) use wait::{next_event, open_watch, watch_ended, within_idle};

/// `fort agent …`.
#[derive(Subcommand, Debug)]
pub enum AgentCmd {
    /// List agents.
    List {
        /// Only agents in these states.
        #[arg(long, value_name = "STATE")]
        state: Vec<String>,
        /// Include deleted agents.
        #[arg(long)]
        include_deleted: bool,
    },
    /// Show one agent.
    Get {
        /// Agent id or `project/name`.
        #[arg(value_name = "AGENT")]
        agent: String,
    },
    /// Follow agents' state changes.
    Watch {
        /// Only these agents (default: all).
        #[arg(value_name = "AGENT")]
        agents: Vec<String>,
    },
    /// Restart an agent's sandbox.
    Restart {
        /// Agent id or `project/name`.
        #[arg(value_name = "AGENT")]
        agent: String,
        /// Restart the existing sandbox instead of recreating it.
        #[arg(long)]
        in_place: bool,
        /// Wait until it is running again.
        #[arg(long)]
        wait: bool,
    },
    /// Stop an agent, or every agent with --all.
    Stop {
        /// Agent id or `project/name`.
        #[arg(
            value_name = "AGENT",
            required_unless_present = "all",
            conflicts_with = "all"
        )]
        agent: Option<String>,
        /// Stop every agent.
        #[arg(long)]
        all: bool,
        /// Why, recorded in the ledger.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
        /// Wait until the sandbox has stopped.
        #[arg(long, conflicts_with = "all")]
        wait: bool,
        /// Stop every agent without asking.
        #[arg(long, requires = "all")]
        yes: bool,
    },
    /// Release a stopped agent, or every agent with --all.
    Release {
        /// Agent id or `project/name`.
        #[arg(
            value_name = "AGENT",
            required_unless_present = "all",
            conflicts_with = "all"
        )]
        agent: Option<String>,
        /// Release every agent.
        #[arg(long)]
        all: bool,
        /// Why, recorded in the ledger.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
}

impl AgentCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::List { .. } => "agent list",
            Self::Get { .. } => "agent get",
            Self::Watch { .. } => "agent watch",
            Self::Restart { .. } => "agent restart",
            Self::Stop { all: false, .. } => "agent stop",
            Self::Stop { all: true, .. } => "agent stop --all",
            Self::Release { all: false, .. } => "agent release",
            Self::Release { all: true, .. } => "agent release --all",
        }
    }
}

/// Runs `fort agent …`.
pub async fn run(c: &AgentCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let project = s.project.clone().unwrap_or_default();
    let states = check(c)?;
    if let AgentCmd::Stop {
        all: true,
        yes: false,
        ..
    } = c
        && !confirm(ctx, "stop every agent?").await?
    {
        return Err(failed(exit::ERROR, "cancelled"));
    }
    let mut conn = connect(&s, ctx).await?;
    match c {
        AgentCmd::List {
            include_deleted, ..
        } => {
            let all = list(&mut conn, project, states, *include_deleted).await?;
            p.message(&all, |r| table(&r.agents))
        }
        AgentCmd::Get { agent } => {
            let agent_id = resolve(&mut conn, agent).await?;
            let msg = GetAgentRequest { agent_id };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).get_agent(r).await })
                .await?;
            p.message(&got, |r| table(r.agent.as_slice()))
        }
        AgentCmd::Watch { agents } => {
            let mut agent_ids = Vec::new();
            for a in agents {
                agent_ids.push(resolve(&mut conn, a).await?);
            }
            let msg = WatchAgentsRequest {
                project,
                agent_ids,
                resume_token: String::new(),
            };
            let mut stream = conn
                .unary(msg, |ch, r| async move { client(ch).watch_agents(r).await })
                .await?;
            watch(&mut stream, &p).await
        }
        AgentCmd::Restart {
            agent,
            in_place,
            wait,
        } => {
            let id = resolve(&mut conn, agent).await?;
            restart(&mut conn, &p, id, *in_place, *wait).await
        }
        AgentCmd::Stop { .. } | AgentCmd::Release { .. } => stop_or_release(c, &mut conn, &p).await,
    }
}

/// Every agent, page by page.
async fn list(
    conn: &mut Conn,
    project: String,
    states: Vec<i32>,
    include_deleted: bool,
) -> Result<ListAgentsResponse, CliError> {
    let mut all = ListAgentsResponse::default();
    loop {
        let msg = ListAgentsRequest {
            project: project.clone(),
            states: states.clone(),
            page_size: 0,
            page_token: std::mem::take(&mut all.next_page_token),
            include_deleted,
        };
        let page = conn
            .unary(msg, |ch, r| async move { client(ch).list_agents(r).await })
            .await?;
        all.agents.extend(page.agents);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            return Ok(all);
        }
    }
}

/// `stop` and `release`, of one agent or all.
async fn stop_or_release(c: &AgentCmd, conn: &mut Conn, p: &Printer) -> Result<(), CliError> {
    let reason = |r: &Option<String>| r.clone().unwrap_or_default();
    match c {
        AgentCmd::Stop {
            agent: Some(agent),
            reason: why,
            wait,
            ..
        } => {
            let agent_id = resolve(conn, agent).await?;
            let msg = StopAgentRequest {
                agent_id: agent_id.clone(),
                reason: reason(why),
                request_id: request_id()?,
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).stop_agent(r).await })
                .await?;
            p.message(&got, |r| table(r.agent.as_slice()))?;
            // Nothing to wait for unless the sandbox has yet to stop (design/06 §3.14).
            if *wait && got.runtime_stop_pending {
                wait::until_stopped(conn, agent_id).await?;
            }
            Ok(())
        }
        AgentCmd::Stop { reason: why, .. } => {
            let msg = StopAllRequest {
                reason: reason(why),
                request_id: request_id()?,
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).stop_all(r).await })
                .await?;
            p.message(&got, |r| {
                Table::new(&["STOP", "AGENTS", "APPROVALS REFUSED"]).row([
                    r.stop_id.clone(),
                    r.affected_agents.to_string(),
                    r.approvals_refused.to_string(),
                ])
            })
        }
        AgentCmd::Release { agent, reason, .. } => {
            release(conn, agent.as_deref(), reason.as_ref(), p).await
        }
        _ => Err(CliError::Internal("not a stop or release")),
    }
}

/// `release`: one agent, or the global stop with `--all`.
async fn release(
    conn: &mut Conn,
    agent: Option<&str>,
    why: Option<&String>,
    p: &Printer,
) -> Result<(), CliError> {
    let reason = why.cloned().unwrap_or_default();
    let request_id = request_id()?;
    let released = if let Some(agent) = agent {
        let msg = ReleaseAgentRequest {
            agent_id: resolve(conn, agent).await?,
            reason,
            request_id,
        };
        let got = conn
            .unary(
                msg,
                |ch, r| async move { client(ch).release_agent(r).await },
            )
            .await?;
        return p.line_or(&format!("released {}", got.released), &got);
    } else {
        let msg = ReleaseAllRequest { reason, request_id };
        conn.unary(msg, |ch, r| async move { client(ch).release_all(r).await })
            .await?
    };
    p.line_or(&format!("released {}", released.released), &released)
}

fn client(ch: tonic::transport::Channel) -> AgentServiceClient<tonic::transport::Channel> {
    AgentServiceClient::new(ch)
}

fn parse_state(s: &str) -> Result<i32, CliError> {
    let name = format!("AGENT_STATE_{}", s.to_ascii_uppercase());
    AgentState::from_str_name(&name)
        .filter(|s| *s != AgentState::Unspecified)
        .map(i32::from)
        .ok_or_else(|| CliError::Usage(format!("unknown agent state `{s}`")))
}

/// Input checked before anything else, so a bad value is exit 2 with no server at all; the
/// `--state` filter of `list`.
fn check(c: &AgentCmd) -> Result<Vec<i32>, CliError> {
    for spec in specs(c) {
        split_spec(spec)?;
    }
    match c {
        AgentCmd::List { state, .. } => state.iter().map(|s| parse_state(s)).collect(),
        _ => Ok(Vec::new()),
    }
}

/// The agents a command names, as typed.
fn specs(c: &AgentCmd) -> Vec<&str> {
    match c {
        AgentCmd::Get { agent } | AgentCmd::Restart { agent, .. } => vec![agent.as_str()],
        AgentCmd::Watch { agents } => agents.iter().map(String::as_str).collect(),
        AgentCmd::Stop { agent, .. } | AgentCmd::Release { agent, .. } => {
            agent.iter().map(String::as_str).collect()
        }
        AgentCmd::List { .. } => Vec::new(),
    }
}

/// `project/name`, or `None` for an id; an empty project or name is a usage error.
pub(crate) fn split_spec(spec: &str) -> Result<Option<(&str, &str)>, CliError> {
    match spec.split_once('/') {
        None => Ok(None),
        Some((p, n)) if !p.is_empty() && !n.is_empty() => Ok(Some((p, n))),
        Some(_) => Err(CliError::Usage(format!(
            "expected an id or PROJECT/NAME, got `{spec}`"
        ))),
    }
}

/// An agent id, or `project/name` looked up with `ListAgents`.
pub(crate) async fn resolve(conn: &mut Conn, spec: &str) -> Result<String, CliError> {
    let Some((project, name)) = split_spec(spec)? else {
        return Ok(spec.to_owned());
    };
    let mut page_token = String::new();
    loop {
        let msg = ListAgentsRequest {
            project: project.to_owned(),
            page_token,
            ..ListAgentsRequest::default()
        };
        let page = conn
            .unary(msg, |ch, r| async move { client(ch).list_agents(r).await })
            .await?;
        if let Some(a) = page.agents.iter().find(|a| a.name == name) {
            return Ok(a.id.clone());
        }
        if page.next_page_token.is_empty() {
            return Err(CliError::Rpc {
                code: Code::NotFound,
                message: format!("no agent `{spec}`"),
            });
        }
        page_token = page.next_page_token;
    }
}

fn state_of(a: &Agent) -> AgentState {
    AgentState::try_from(a.state).unwrap_or(AgentState::Unspecified)
}

fn table(agents: &[Agent]) -> Table {
    agents.iter().fold(
        Table::new(&["AGENT", "STATE", "GENERATION", "SANDBOX", "ID"]),
        |t, a| {
            t.row([
                format!("{}/{}", a.project_name, a.name),
                short(state_of(a).as_str_name()),
                a.generation.to_string(),
                a.sandbox_name.clone(),
                a.id.clone(),
            ])
        },
    )
}

/// `watch`: one item per event, heartbeats skipped, until the stream ends.
async fn watch(stream: &mut Streaming<WatchAgentsResponse>, p: &Printer) -> Result<(), CliError> {
    loop {
        // Printed as received, resume token included.
        let msg = match within_idle(stream.message()).await? {
            Ok(Some(m)) => m,
            Ok(None) => return Err(watch_ended()),
            Err(st) => return Err(status_error(&st)),
        };
        if matches!(msg.event, None | Some(Event::Heartbeat(_))) {
            continue;
        }
        p.stream_item(&msg, |m| match &m.event {
            Some(Event::Upsert(a)) => format!(
                "{}/{}  {}  generation {}",
                a.project_name,
                a.name,
                short(state_of(a).as_str_name()),
                a.generation
            ),
            Some(Event::RemovedAgentId(id)) => format!("removed {id}"),
            _ => "--- current state above".to_owned(),
        })?;
    }
}

/// `restart [--wait]`. The watch opens before the request, and its events are read in order:
/// RECREATE settles on RUNNING at a higher generation; IN_PLACE on RUNNING after a move into
/// STOPPING at the same generation seen after the snapshot (design/06 §3.5 rows 13, 28).
async fn restart(
    conn: &mut Conn,
    p: &Printer,
    id: String,
    in_place: bool,
    wait: bool,
) -> Result<(), CliError> {
    let filter = WatchAgentsRequest {
        agent_ids: vec![id.clone()],
        ..WatchAgentsRequest::default()
    };
    let watching = if wait {
        Some(open_watch(conn, filter).await?)
    } else {
        None
    };
    let msg = RestartAgentRequest {
        agent_id: id.clone(),
        mode: if in_place {
            RestartMode::InPlace
        } else {
            RestartMode::Recreate
        }
        .into(),
        request_id: request_id()?,
    };
    let got = conn
        .unary(
            msg,
            |ch, r| async move { client(ch).restart_agent(r).await },
        )
        .await?;
    p.message(&got, |r| table(r.agent.as_slice()))?;
    let Some((mut stream, snapshot)) = watching else {
        return Ok(());
    };
    // The agent as it was before the request (the response's if the snapshot lacks it).
    let before = snapshot
        .into_iter()
        .find(|a| a.id == id)
        .or(got.agent)
        .unwrap_or_default();
    wait::restarted(&mut stream, &id, before, in_place).await
}
