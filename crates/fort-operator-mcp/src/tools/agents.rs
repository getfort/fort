//! `list_agents`, `get_agent`, and the `AgentRef` resolution the other tools share.

use fort_core::ids::AgentId;
use fort_proto::v1::{Agent, GetAgentRequest, ListAgentsRequest, Order, QueryLedgerRequest};
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::{Value, json};
use tonic::Code;

use super::{
    Cx, Page, Reply, fit_list, fit_page, not_found, page, project_or_default, schema, set, slug,
    token, views,
};
use crate::client::ClientError;
use crate::errors::ToolError;
use crate::limits::RECENT_DECISIONS_MAX;
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![
        route!(schema::list_agents(), list_agents),
        route!(schema::get_agent(), get_agent),
    ]
}

/// The kinds `get_agent` and `explain_denial` read decisions from.
pub(super) const DECISION_KINDS: [&str; 2] = ["tool_call_decided", "mcp_decided"];

/// Pages `resolve_agent` reads to find a name; it stops early once the list, ordered by name,
/// passes it.
const RESOLVE_PAGES: usize = 100;
const RESOLVE_PAGE_SIZE: i32 = 200;

/// Whether `r` is an agent id rather than a name.
pub(super) fn is_agent_id(r: &str) -> bool {
    AgentId::parse_upper(r).is_ok()
}

/// The id an `AgentRef` names. An id is passed on as it is, so the RPC it filters checks its
/// own permission; only a name is looked up, which needs `agents:read`.
pub(super) async fn agent_id_of(cx: &Cx<'_>, r: &str) -> Result<String, ToolError> {
    if is_agent_id(r) {
        return Ok(r.to_owned());
    }
    Ok(resolve_agent(cx, r).await?.id)
}

/// The agent an `AgentRef` names: an uppercase ULID, `<project>/<name>`, or `<name>` in the
/// default project. No match (or no project) is `not_found`.
pub(super) async fn resolve_agent(cx: &Cx<'_>, r: &str) -> Result<Agent, ToolError> {
    let daemon = &cx.mcp.daemon;
    if AgentId::parse_upper(r).is_ok() {
        let req = GetAgentRequest {
            agent_id: r.to_owned(),
        };
        return Ok(daemon.get_agent(req).await?);
    }
    let (project, name) = if let Some((p, n)) = r.split_once('/') {
        (p.to_owned(), n)
    } else {
        let p = cx.mcp.settings.default_project.as_ref();
        (p.ok_or_else(not_found)?.as_str().to_owned(), r)
    };
    if !slug(&project, 30) || !slug(name, 62) {
        return Err(ToolError::invalid_argument());
    }
    let mut page_token = String::new();
    for _ in 0..RESOLVE_PAGES {
        let req = ListAgentsRequest {
            project: project.clone(),
            page_size: RESOLVE_PAGE_SIZE,
            page_token,
            ..ListAgentsRequest::default()
        };
        let resp = daemon.list_agents(req).await?;
        let passed = resp.agents.last().is_some_and(|a| a.name.as_str() > name);
        let found = resp
            .agents
            .into_iter()
            .find(|a| a.project_name == project && a.name == name);
        if let Some(a) = found {
            return Ok(a);
        }
        if passed || resp.next_page_token.is_empty() {
            break;
        }
        page_token = resp.next_page_token;
    }
    Err(not_found())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListIn {
    project: Option<String>,
    status: Option<String>,
    page_size: Option<u32>,
    page_token: Option<String>,
}

async fn list_agents(cx: Cx<'_>, p: ListIn) -> Reply {
    let project = project_or_default(&cx, p.project);
    if !project.is_empty() && !slug(&project, 30) {
        return Err(ToolError::invalid_argument());
    }
    let states = match p.status.as_deref() {
        None => Vec::new(),
        Some(s) => vec![i32::from(
            views::agent_state_of(s).ok_or_else(ToolError::invalid_argument)?,
        )],
    };
    // The daemon leaves deleted agents out unless asked for them.
    let include_deleted = p.status.as_deref() == Some("deleted");
    let size = page(p.page_size, 50, 200)?;
    let daemon = cx.mcp.daemon.clone();
    let fetch = |page_token: String, n: u32| {
        let (daemon, project, states) = (daemon.clone(), project.clone(), states.clone());
        async move {
            let req = ListAgentsRequest {
                project,
                states,
                page_size: i32::try_from(n).map_err(|_| ToolError::invalid_argument())?,
                page_token,
                include_deleted,
            };
            let resp = daemon.list_agents(req).await?;
            let rows = resp
                .agents
                .iter()
                .map(|a| views::agent_summary(a).map(Value::Object))
                .collect::<Result<_, _>>()?;
            Ok(Page {
                rows,
                next: resp.next_page_token,
            })
        }
    };
    fit_page(&cx, "agents", token(p.page_token)?, size, fetch).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetIn {
    agent: String,
    recent_decisions: Option<u32>,
}

async fn get_agent(cx: Cx<'_>, p: GetIn) -> Reply {
    let n = p.recent_decisions.unwrap_or(10);
    if usize::try_from(n).map_or(true, |n| n > RECENT_DECISIONS_MAX) {
        return Err(ToolError::invalid_argument());
    }
    let agent = resolve_agent(&cx, &p.agent).await?;
    let mut out = json!({ "agent": views::agent_detail(&agent)? });
    if let Some(scope) = views::stop_scope(agent.stop_scope)? {
        set(&mut out, "stop", json!({ "scope": scope }));
    }
    if n > 0 {
        let req = QueryLedgerRequest {
            agent_id: agent.id.clone(),
            kinds: DECISION_KINDS.map(str::to_owned).to_vec(),
            order: Order::Desc.into(),
            page_size: n,
            ..QueryLedgerRequest::default()
        };
        match cx.mcp.daemon.query_ledger(req).await {
            Ok(r) => {
                let lim = &cx.mcp.settings.limits;
                let rows = r
                    .entries
                    .iter()
                    .map(|e| views::entry_summary(e, lim, false))
                    .collect::<Result<Vec<_>, _>>()?;
                set(&mut out, "recent_decisions", Value::Array(rows));
            }
            Err(ClientError::Rpc(f)) if f.code == Code::PermissionDenied => {
                set(&mut out, "omitted", json!(["recent_decisions"]));
            }
            Err(e) => return Err(e.into()),
        }
    }
    fit_list(&mut out, "recent_decisions", cx.mcp.settings.limits.result);
    Ok(out)
}
