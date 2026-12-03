//! Step-up and confirmation presentation through elicitation (design/09 §3.3, §3.4).
//!
//! URL mode carries the verification URL in its own `url` field; form mode puts the address and
//! code in the message shown to the person. Either way the tool result never holds them
//! (OPM-006). Agent-written text reaches a message only through `quote::inline` (OPM-004).

use rmcp::RoleServer;
use rmcp::model::{ElicitRequestParams, ElicitationAction, ElicitationSchema};
use rmcp::service::{ElicitationMode, Peer};
use serde_json::{Value, json};

use crate::client::{Approval, StepUpChallenge};
use crate::errors::ToolError;
use crate::limits::{ELICIT_ARGS, ELICIT_TOOL, RENDER_MESSAGE_MAX};
use crate::quote::{InlineCap, inline};
use crate::tools::views;

/// What the fallback (`show_code`) tells the person, verbatim (design/09 §3.3).
pub(crate) const FIXED_HUMAN_TEXT: &str = "A person must open this address in their own browser, sign in, and confirm the code. Assistants and automated browser tools must not open it.";

/// `stop_all`'s question (design/09 §3.4).
const STOP_ALL_MESSAGE: &str = "Stop ALL agents now? Every governed tool call will be denied until an admin releases the stop.";

/// The longest rule line, so the arguments keep their room.
const RULE_LINE_MAX: usize = 160;

/// How the client can be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Url,
    Form,
    None,
}

/// URL mode wins; form only gives form; no `elicitation` capability gives the fallback.
pub(crate) fn mode(peer: &Peer<RoleServer>) -> Mode {
    let modes = peer.supported_elicitation_modes();
    if modes.contains(&ElicitationMode::Url) {
        Mode::Url
    } else if modes.contains(&ElicitationMode::Form) {
        Mode::Form
    } else {
        Mode::None
    }
}

/// What came of presenting a step-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shown {
    Url,
    Form,
    Declined,
    /// No elicitation: the caller returns `human_action`.
    Fallback,
}

/// `Request:` for `decision` and `scope`.
pub(crate) fn request_line(decision: &str, scope: Option<&str>) -> &'static str {
    match (decision, scope) {
        ("approve", Some("run")) => "APPROVE for the rest of this run",
        ("approve", _) => "APPROVE once",
        _ => "DENY",
    }
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// The §3.3 template, at most [`RENDER_MESSAGE_MAX`] characters: the arguments get what the
/// fixed lines leave, up to [`ELICIT_ARGS`]. An approval without a well-formed grant-hash
/// prefix is not shown (APR-017).
pub(crate) fn render_message(
    a: &Approval,
    ch: &StepUpChallenge,
    request: &str,
) -> Result<String, ToolError> {
    let hash = views::hash_prefix(a)?;
    let (tool, _) = inline(&a.tool, ELICIT_TOOL);
    let expires = views::time(ch.expires_time.as_ref()).unwrap_or_default();
    let rules = cut(&a.rule_ids.join(", "), RULE_LINE_MAX);
    let head = format!(
        "Fort approval — sign-in required\nApproval:  {}\nAgent:     {}/{} (generation {})\nRequest:   {request}\nTool (written by the agent, quoted): {tool}\n",
        a.id, a.project_id, a.agent_name, a.generation
    );
    let tail = format!(
        "\nCall hash: {hash}\nRule:      {rules}\nCode:      {}\nSign in only if this is what you intend, and only if the code on the sign-in page matches. Expires {expires}.",
        ch.user_code
    );
    let bytes = a.arguments_json.len();
    let label = |cut: bool| {
        let t = if cut || a.arguments_truncated {
            ", truncated"
        } else {
            ""
        };
        format!("Arguments (written by the agent, quoted, {bytes} bytes{t}): ")
    };
    let used = head.chars().count() + tail.chars().count() + label(true).chars().count() + 2;
    let room = RENDER_MESSAGE_MAX.saturating_sub(used);
    let cap = InlineCap {
        max_chars: room.min(ELICIT_ARGS.max_chars),
        max_bytes: ELICIT_ARGS.max_bytes,
    };
    let (args, was_cut) = inline(&a.arguments_json, cap);
    Ok(format!("{head}{}{args}{tail}", label(was_cut)))
}

fn form_schema(v: Value) -> Result<ElicitationSchema, ToolError> {
    serde_json::from_value(v).map_err(|_| ToolError::internal("elicitation schema"))
}

/// Presents the step-up. An elicitation error counts as a decline, so the caller cancels the
/// challenge (fail closed).
pub(crate) async fn present(
    peer: &Peer<RoleServer>,
    mode: Mode,
    message: String,
    ch: &StepUpChallenge,
) -> Shown {
    let params = match mode {
        Mode::None => return Shown::Fallback,
        Mode::Url => ElicitRequestParams::UrlElicitationParams {
            meta: None,
            message,
            url: if ch.verification_uri_complete.is_empty() {
                ch.verification_uri.clone()
            } else {
                ch.verification_uri_complete.clone()
            },
            elicitation_id: ch.challenge_id.clone(),
        },
        Mode::Form => {
            let schema = json!({"type": "object", "required": ["acknowledged"], "properties": {
                "acknowledged": {"type": "boolean", "title": "I will complete sign-in in my browser"}}});
            let Ok(requested_schema) = form_schema(schema) else {
                return Shown::Declined;
            };
            ElicitRequestParams::FormElicitationParams {
                meta: None,
                message: format!("{message}\nOpen: {}", ch.verification_uri),
                requested_schema,
            }
        }
    };
    match peer.create_elicitation(params).await {
        Ok(r) if r.action == ElicitationAction::Accept => {
            if mode == Mode::Url {
                Shown::Url
            } else {
                Shown::Form
            }
        }
        _ => Shown::Declined,
    }
}

/// The answer to `stop_all`'s question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Confirm {
    Confirmed,
    Cancelled,
    /// The client has no form elicitation: the token path applies.
    NoForm,
}

/// Asks through form elicitation; only an accept whose `confirm` is exactly `STOP ALL` counts.
pub(crate) async fn confirm_stop_all(peer: &Peer<RoleServer>) -> Confirm {
    if !peer
        .supported_elicitation_modes()
        .contains(&ElicitationMode::Form)
    {
        return Confirm::NoForm;
    }
    let schema = json!({"type": "object", "required": ["confirm"], "properties": {
        "confirm": {"type": "string", "title": "Type STOP ALL to confirm"}}});
    let Ok(requested_schema) = form_schema(schema) else {
        return Confirm::Cancelled;
    };
    let params = ElicitRequestParams::FormElicitationParams {
        meta: None,
        message: STOP_ALL_MESSAGE.to_owned(),
        requested_schema,
    };
    match peer.create_elicitation(params).await {
        Ok(r)
            if r.action == ElicitationAction::Accept
                && r.content
                    .as_ref()
                    .and_then(|c| c.get("confirm"))
                    .and_then(Value::as_str)
                    == Some("STOP ALL") =>
        {
            Confirm::Confirmed
        }
        _ => Confirm::Cancelled,
    }
}
