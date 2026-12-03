//! `stats`: `SystemService.GetStats`, as the fields the API carries (plan decision 4).

use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::schema::{self, AGENT_STATES};
use super::{Cx, Reply, malformed, set, views};
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![route!(schema::stats(), stats)]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatsIn {}

async fn stats(cx: Cx<'_>, _p: StatsIn) -> Reply {
    let s = cx.mcp.daemon.stats().await?;
    let mut agents = Map::new();
    let mut total = 0u64;
    for name in AGENT_STATES {
        agents.insert(name.into(), 0.into());
    }
    for c in &s.agents_by_state {
        let slot = agents.get_mut(c.state.as_str()).ok_or_else(malformed)?;
        *slot = c.count.into();
        total = total.saturating_add(u64::from(c.count));
    }
    agents.insert("total".into(), total.into());
    let mut out = json!({
        "agents": Value::Object(agents),
        "approvals": {"pending": s.approvals_pending},
        "projects": s.projects,
        "tool_servers": s.tool_servers,
        "ledger": {"entries": s.ledger_entries, "streams": s.ledger_streams},
        "gate_decisions_since_boot": s.gate_decisions_since_boot,
    });
    if let Some(t) = views::time(s.boot_time.as_ref()) {
        set(&mut out, "boot_time", t.into());
    }
    Ok(out)
}
