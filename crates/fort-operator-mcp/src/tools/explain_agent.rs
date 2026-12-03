//! `explain_agent` (design/09 §2.5 tool 14): the agent card of `PolicyService.ExplainAgent`,
//! generated from the applied policy. The card holds only operator-authored policy text and IR
//! data, so it is returned as-is; `text` is capped at 64 KiB with `truncated` (OPM-009).

use fort_proto::v1::ExplainAgentRequest;
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::json;

use super::agents::agent_id_of;
use super::{Cx, Reply, malformed, schema, set, size, views};
use crate::json::to_json;
use crate::limits::EXPLAIN_TEXT_MAX;
use crate::server::OperatorMcp;

/// `AgentCard`'s full proto name, for its JSON mapping.
const AGENT_CARD: &str = "fort.v1.AgentCard";

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![route!(schema::explain_agent(), explain_agent)]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainIn {
    agent: String,
}

/// `text` cut on a character boundary to at most `max` bytes, and whether it was cut.
pub(super) fn capped(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let end = (0..=max)
        .rev()
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    (text.get(..end).unwrap_or_default(), true)
}

/// The text is cut to 64 KiB, and further until the whole result fits `[mcp.limits] result`;
/// a card too large even with no text is left to the server's size backstop (`internal`).
async fn explain_agent(cx: Cx<'_>, p: ExplainIn) -> Reply {
    let agent_id = agent_id_of(&cx, &p.agent).await?;
    let resp = cx
        .mcp
        .daemon
        .explain_agent(ExplainAgentRequest { agent_id })
        .await?;
    let card = resp.card.as_ref().ok_or_else(malformed)?;
    let mut out = json!({ "card": to_json(card, AGENT_CARD)? });
    if let Some(t) = views::time(resp.generated_time.as_ref()) {
        set(&mut out, "generated_at", t.into());
    }
    let (mut text, mut truncated) = capped(&resp.text, EXPLAIN_TEXT_MAX);
    loop {
        set(&mut out, "text", text.into());
        if truncated {
            set(&mut out, "truncated", true.into());
        }
        let over = size(&out).saturating_sub(cx.mcp.settings.limits.result);
        if over == 0 || text.is_empty() {
            return Ok(out);
        }
        // Each byte cut shortens the JSON by at least one byte.
        text = capped(text, text.len().saturating_sub(over)).0;
        truncated = true;
    }
}
