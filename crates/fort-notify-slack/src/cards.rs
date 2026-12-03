//! Approval cards (design/03 §3.7, §3.12; APR-008, APR-017): the Block Kit JSON Fort posts
//! and updates, built from the approval's stored canonical call. Agent-derived text reaches a
//! card only inside one `rich_text_preformatted` element, which Slack shows literally; every
//! other text is fixed wording or operator data, in `plain_text` without emoji parsing, and no
//! `mrkdwn` object is ever built. The notifier and its worker (`cards/`) post and update them.

use std::fmt::Write as _;

use fort_core::approval::{Approval, GrantScope, RefusalReason};
use fort_core::ids::AgentRef;
use fort_core::policy_ir::{RuleId, StepUpRequirement};
use fort_core::time::TimestampMs;
use fort_warden_approvals::render::{self, RenderLimit};
use serde_json::{Value, json};

use crate::mac::{self, ActionKey, MacError, SlackAction, SlackActionClaims};

pub(crate) use progress::{Progress, names_text};

mod jobs;
mod notifier;
mod progress;
mod worker;

pub use notifier::{CardDeps, SlackNotifier, SlackUsers};
pub use worker::{CardStore, StoreCards};
pub(crate) use worker::{Ctx, KeySource, run};

/// The card's header and its fallback text.
pub(crate) const HEADER: &str = "Warden: approval needed";
/// The echo DM's fallback text.
pub(crate) const ECHO_FALLBACK: &str = "Warden: you started a step-up";
/// The longest rule list a card shows.
const RULES_MAX: usize = 500;
/// Shown when the agent's tool name is not a plain name.
pub(crate) const ODD_TOOL: &str = "a tool (its name is in the arguments below)";

/// What a card shows besides the approval itself.
pub(crate) struct CardFacts<'a> {
    pub(crate) approval: &'a Approval,
    pub(crate) agent: &'a AgentRef,
    pub(crate) render_max_chars: usize,
    pub(crate) confirm_dialog: bool,
    /// The approvals recorded so far on a pending approval needing more than one.
    pub(crate) progress: Option<&'a Progress>,
}

/// The four button values of one card; never logged.
pub(crate) struct ButtonValues {
    once: String,
    run: String,
    deny: String,
    stop: String,
}

/// What a decided, expired or refused card says instead of its buttons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    /// Approved by `by` at `at`.
    Approved {
        scope: GrantScope,
        by: String,
        at: TimestampMs,
    },
    /// Denied by `by` at `at`.
    Denied { by: String, at: TimestampMs },
    /// Nobody decided in time.
    Expired { at: TimestampMs },
    /// Warden refused it.
    Refused(RefusalReason),
    /// The card could not be tied to its approval (plan decision 4).
    Unusable,
}

/// A card's last block.
pub(crate) enum Buttons<'a> {
    Live(&'a ButtonValues),
    Final(&'a Status),
}

fn plain(text: &str) -> Value {
    json!({"type": "plain_text", "text": text, "emoji": false})
}

fn context(text: &str) -> Value {
    json!({"type": "context", "elements": [plain(text)]})
}

/// `HH:MM` UTC of `t`.
pub(crate) fn hhmm_utc(t: TimestampMs) -> String {
    let minutes = t.as_millis().rem_euclid(86_400_000) / 60_000;
    format!("{:02}:{:02} UTC", minutes / 60, minutes % 60)
}

/// The first 16 hex of the approval's grant hash (APR-017).
pub(crate) fn hash_prefix(a: &Approval) -> String {
    a.grant_hash.to_string().chars().take(16).collect()
}

/// `name` when it is a plain tool name: 1–128 bytes of `[A-Za-z0-9_.\-/]`.
pub(crate) fn plain_tool_name(name: &str) -> Option<&str> {
    let plain = (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/'));
    plain.then_some(name)
}

/// The tool server's name: `<server>` of `/tools/<server>/mcp`, else the escaped path; at most
/// 128 characters.
fn server_name(a: &Approval) -> String {
    let path = a.server.path.as_str();
    path.strip_prefix("/tools/")
        .and_then(|p| p.strip_suffix("/mcp"))
        .filter(|s| !s.is_empty() && !s.contains('/'))
        .map_or_else(|| render::escape_text(path), render::escape_text)
        .chars()
        .take(128)
        .collect()
}

/// The summary line, e.g. `sre (project ops) wants to call restart_deployment on ops`.
pub(crate) fn summary(a: &Approval, agent: &AgentRef) -> String {
    let tool = plain_tool_name(&a.tool).unwrap_or(ODD_TOOL);
    format!(
        "{} (project {}) wants to call {tool} on {}",
        agent.name,
        agent.project_name,
        server_name(a)
    )
}

/// The status line of a final card.
pub(crate) fn status_line(s: &Status, a: Option<&Approval>) -> String {
    match s {
        Status::Approved {
            scope: GrantScope::Run,
            by,
            at,
        } => format!("Approved for this run by {by} at {}", hhmm_utc(*at)),
        Status::Approved { by, at, .. } => format!("Approved once by {by} at {}", hhmm_utc(*at)),
        Status::Denied { by, at } => format!("Denied by {by} at {}", hhmm_utc(*at)),
        Status::Expired { at } => format!("Expired at {}", hhmm_utc(*at)),
        Status::Refused(r) => format!("Refused: {}", refusal(*r)),
        Status::Unusable => match a {
            Some(a) => format!("Decide this with `fort approval approve {}`", a.id),
            None => "Decide this with `fort approval approve`".to_owned(),
        },
    }
}

fn refusal(r: RefusalReason) -> &'static str {
    match r {
        RefusalReason::AgentStopped => "the agent was stopped",
        RefusalReason::GlobalStop => "every agent was stopped",
        RefusalReason::Superseded => "the agent moved to a newer generation",
        RefusalReason::AgentRemoved => "the agent was removed from the policy",
        RefusalReason::ClockRegression => "the clock went backwards",
        RefusalReason::PolicyChanged => "the policy changed",
    }
}

/// A decider's name as shown: hidden characters escaped, at most 128 characters.
pub(crate) fn shown_name(raw: &str) -> String {
    render::escape_text(raw).chars().take(128).collect()
}

/// Mints the four button values for `a` with card nonce `nonce` (APR-013).
pub(crate) fn mint_values(
    key: &ActionKey,
    a: &Approval,
    nonce: &str,
) -> Result<ButtonValues, MacError> {
    let claims = |action, scope| SlackActionClaims {
        version: 1,
        approval_id: a.id,
        action,
        scope,
        grant_hash_prefix: hash_prefix(a),
        expires_at_ms: a.expires_at.as_millis(),
        nonce: nonce.to_owned(),
    };
    Ok(ButtonValues {
        once: mac::mint(key, &claims(SlackAction::Approve, GrantScope::Once))?,
        run: mac::mint(key, &claims(SlackAction::Approve, GrantScope::Run))?,
        deny: mac::mint(key, &claims(SlackAction::Deny, GrantScope::Once))?,
        stop: mac::mint(key, &claims(SlackAction::Stop, GrantScope::Once))?,
    })
}

fn confirm(title: &str, text: &str, yes: &str) -> Value {
    json!({"title": plain(title), "text": plain(text), "confirm": plain(yes), "deny": plain("Cancel")})
}

fn button(
    id: &str,
    label: &str,
    value: &str,
    style: Option<&str>,
    confirm: Option<Value>,
) -> Value {
    let mut b = json!({"type": "button", "action_id": id, "text": plain(label), "value": value});
    if let Some(m) = b.as_object_mut() {
        if let Some(s) = style {
            m.insert("style".to_owned(), json!(s));
        }
        if let Some(c) = confirm {
            m.insert("confirm".to_owned(), c);
        }
    }
    b
}

fn actions(f: &CardFacts<'_>, v: &ButtonValues) -> Vec<Value> {
    let a = f.approval;
    let approve_confirm = || {
        f.confirm_dialog
            .then(|| confirm("Approve?", "Approve this tool call?", "Approve"))
    };
    let stop = button(
        "arc_stop_agent",
        "Stop agent",
        &v.stop,
        Some("danger"),
        Some(confirm(
            "Stop the agent?",
            "The agent stops and its pending approvals are refused.",
            "Stop agent",
        )),
    );
    if a.step_up == StepUpRequirement::Oidc {
        return vec![
            context(&format!("Approve with `fort approval approve {}`", a.id)),
            json!({"type": "actions", "elements": [stop]}),
        ];
    }
    // The first approve fixed the scope (check 11): only that approve button is left.
    let fixed = f.progress.and_then(|p| p.scope);
    let mut elements = vec![];
    if fixed != Some(GrantScope::Run) {
        elements.push(button(
            "arc_approve_once",
            "Approve once",
            &v.once,
            Some("primary"),
            approve_confirm(),
        ));
    }
    if a.widen_allowed && fixed != Some(GrantScope::Once) {
        elements.push(button(
            "arc_approve_run",
            "Approve for this run",
            &v.run,
            None,
            approve_confirm(),
        ));
    }
    elements.push(button("arc_deny", "Deny", &v.deny, Some("danger"), None));
    elements.push(stop);
    vec![json!({"type": "actions", "elements": elements})]
}

/// The matching rules, at most [`RULES_MAX`] characters, then "(+N more)", so the context
/// line stays far below Slack's 3,000-character text limit.
pub(crate) fn rules_text(ids: &[RuleId]) -> String {
    let mut out = String::new();
    for (i, id) in ids.iter().enumerate() {
        let id = id.to_string();
        let sep = if out.is_empty() { "" } else { ", " };
        if out.len() + sep.len() + id.len() > RULES_MAX {
            let _ = write!(out, " (+{} more)", ids.len() - i);
            break;
        }
        out.push_str(sep);
        out.push_str(&id);
    }
    out
}

/// The card's `blocks` (design/03 §3.7's order).
pub(crate) fn card(f: &CardFacts<'_>, buttons: &Buttons<'_>) -> Value {
    let a = f.approval;
    let view = render::approval_view(a, RenderLimit::Chars(f.render_max_chars));
    let people = if a.required_approvals > 1 {
        format!(" · needs {} approvers", a.required_approvals)
    } else {
        String::new()
    };
    let mut blocks = vec![
        json!({"type": "header", "text": plain(HEADER)}),
        json!({"type": "section", "text": plain(&summary(a, f.agent))}),
        context(&format!(
            "Rule {} · expires {} · hash {}{people}",
            rules_text(&a.rule_ids),
            hhmm_utc(a.expires_at),
            view.grant_hash_prefix
        )),
    ];
    if let Some(p) = f.progress {
        // A card that ended says who recorded what; an approved one names its approvers in its
        // status line already, so only the approvers that no longer count are added.
        let line = match buttons {
            Buttons::Live(_) => p.line(),
            Buttons::Final(Status::Approved { .. }) => None,
            Buttons::Final(_) => p.recorded_line(),
        };
        blocks.extend(line.iter().chain(&p.voided_lines()).map(|l| context(l)));
    }
    blocks.push(json!({"type": "rich_text", "elements": [
        {"type": "rich_text_section", "elements": [{"type": "text", "text": view.notice}]},
        {"type": "rich_text_preformatted", "elements": [{"type": "text", "text": view.arguments}]},
    ]}));
    match buttons {
        Buttons::Live(v) => blocks.extend(actions(f, v)),
        Buttons::Final(s) => blocks.push(context(&status_line(s, Some(a)))),
    }
    Value::Array(blocks)
}

/// A final card when the approval itself could not be read: header and status line only.
pub(crate) fn minimal(s: &Status) -> Value {
    json!([
        {"type": "header", "text": plain(HEADER)},
        context(&status_line(s, None)),
    ])
}

/// The echo DM's blocks (design/03 §3.7, plan decision 5).
pub(crate) fn echo(a: &Approval, agent: &AgentRef, decision: &str) -> Value {
    let tool = plain_tool_name(&a.tool).unwrap_or(ODD_TOOL);
    let text = format!(
        "You started a step-up to {decision}: {} → {tool}, hash {}. If you did not, ignore it — it expires at {}.",
        agent.name,
        hash_prefix(a),
        hhmm_utc(a.expires_at)
    );
    json!([{"type": "section", "text": plain(&text)}])
}

/// Adds `blocks` and the flags every message carries, so its fixed fallback `text` is not
/// parsed either.
fn flags(body: &mut Value, blocks: Value) {
    if let Some(m) = body.as_object_mut() {
        m.insert("blocks".to_owned(), blocks);
        for (k, v) in [
            ("mrkdwn", json!(false)),
            ("parse", json!("none")),
            ("link_names", json!(false)),
            ("unfurl_links", json!(false)),
            ("unfurl_media", json!(false)),
        ] {
            m.insert(k.to_owned(), v);
        }
    }
}

/// A `chat.postMessage` body.
pub(crate) fn post_body(channel: &str, fallback: &str, blocks: Value) -> Value {
    let mut b = json!({"channel": channel, "text": fallback});
    flags(&mut b, blocks);
    b
}

/// A `chat.update` body.
pub(crate) fn update_body(channel: &str, ts: &str, blocks: Value) -> Value {
    let mut b = json!({"channel": channel, "ts": ts, "text": HEADER});
    flags(&mut b, blocks);
    b
}

#[cfg(test)]
#[path = "cards_tests.rs"]
mod tests;
