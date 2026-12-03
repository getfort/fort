//! `list_approvals`, `get_approval`, `approve` and `deny` (design/09 §2.5, §3.3). `approve` and
//! `deny` only begin a human step-up: `GetApproval`, then `BeginDecision`, and `CancelChallenge`
//! when the person declines. Nothing here can complete a decision (OPM-001, APR-001).

use std::sync::{Arc, PoisonError};

use fort_config::cli::StepUpFallback;
use fort_core::ids::ApprovalId;
use fort_proto::v1::{
    ApprovalState, BeginDecisionRequest, CancelChallengeRequest, Decision, GetApprovalRequest,
    GetChallengeRequest, GrantScope, ListApprovalsRequest,
};
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tonic::Code;

use super::agents::{agent_id_of, is_agent_id};
use super::{
    Cx, Page, Reply, error, fit_page, page, project_or_default, schema, set, token, views,
};
use crate::client::{ClientError, DaemonClient, StepUpChallenge};
use crate::elicit::{self, FIXED_HUMAN_TEXT, Mode, Shown};
use crate::errors::{ErrorCode, ToolError};
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![
        route!(schema::list_approvals(), list_approvals),
        route!(schema::get_approval(), get_approval),
        route!(schema::approve(), approve),
        route!(schema::deny(), deny),
    ]
}

/// The challenges `get_approval` lists per approval, newest first kept.
const CHALLENGES_SHOWN: usize = 20;

/// The fixed `next` of every started step-up (design/09 §3.3 step 5).
const NEXT: &str = "The person completes sign-in; fortd records the decision. Call get_approval to see the result.";

/// `next` after the person declined: the challenge is cancelled, nothing is pending.
const DECLINED_NEXT: &str = "The person declined and the sign-in was cancelled; nothing was decided. Call approve or deny again to start over.";

/// An `ApprovalId` input (either case), as the daemon's uppercase text.
pub(super) fn approval_id(s: &str) -> Result<String, ToolError> {
    s.parse::<ApprovalId>()
        .map(|id| id.to_string())
        .map_err(|_| ToolError::invalid_argument())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListIn {
    state: Option<String>,
    agent: Option<String>,
    project: Option<String>,
    page_size: Option<u32>,
    page_token: Option<String>,
}

const STATES: [(&str, ApprovalState); 5] = [
    ("pending", ApprovalState::Pending),
    ("approved", ApprovalState::Approved),
    ("denied", ApprovalState::Denied),
    ("expired", ApprovalState::Expired),
    ("refused", ApprovalState::Refused),
];

async fn list_approvals(cx: Cx<'_>, p: ListIn) -> Reply {
    let states: Vec<i32> = match p.state.as_deref().unwrap_or("pending") {
        "all" => STATES.iter().map(|(_, s)| i32::from(*s)).collect(),
        name => STATES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, s)| vec![i32::from(*s)])
            .ok_or_else(ToolError::invalid_argument)?,
    };
    // The default project fills in only when neither a project nor an agent is named (§2.1);
    // a bare agent name is looked up in the project named here.
    let (project, agent_id) = match (p.project, p.agent) {
        (project, None) => (project_or_default(&cx, project), String::new()),
        (Some(project), Some(r)) if !r.contains('/') && !is_agent_id(&r) => {
            let id = agent_id_of(&cx, &format!("{project}/{r}")).await?;
            (project, id)
        }
        (project, Some(r)) => (project.unwrap_or_default(), agent_id_of(&cx, &r).await?),
    };
    if project.len() > 64 {
        return Err(ToolError::invalid_argument());
    }
    let size = page(p.page_size, 50, 200)?;
    let (daemon, lim) = (cx.mcp.daemon.clone(), cx.mcp.settings.limits);
    let fetch = |page_token: String, n: u32| {
        let req = ListApprovalsRequest {
            project: project.clone(),
            states: states.clone(),
            agent_id: agent_id.clone(),
            page_size: i32::try_from(n).unwrap_or(i32::MAX),
            page_token,
        };
        let daemon = daemon.clone();
        async move {
            let resp = daemon.list_approvals(req).await?;
            let rows = resp
                .approvals
                .iter()
                .map(|a| views::approval_summary(a, &lim).map(Value::Object))
                .collect::<Result<_, _>>()?;
            Ok(Page {
                rows,
                next: resp.next_page_token,
            })
        }
    };
    fit_page(&cx, "approvals", token(p.page_token)?, size, fetch).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetIn {
    approval_id: String,
}

async fn get_approval(cx: Cx<'_>, p: GetIn) -> Reply {
    let id = approval_id(&p.approval_id)?;
    let daemon = &cx.mcp.daemon;
    let req = GetApprovalRequest {
        approval_id: id.clone(),
        raw: false,
    };
    let a = daemon.get_approval(req).await?;
    let ids = cx
        .mcp
        .challenges
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&id)
        .cloned()
        .unwrap_or_default();
    // The newest ones; the map keeps one more, so a cut is known.
    let cut = ids.len() > CHALLENGES_SHOWN;
    let newest = ids.into_iter().rev().take(CHALLENGES_SHOWN).rev();
    let mut started = Vec::with_capacity(CHALLENGES_SHOWN);
    for challenge_id in newest {
        let req = GetChallengeRequest {
            challenge_id,
            wait: None,
        };
        // Challenges are challenger-only: after a credential change, the earlier caller's
        // are left out rather than hiding an approval this caller may read.
        match daemon.get_challenge(req).await {
            Ok(c) => started.push(views::challenge(&c)?),
            Err(ClientError::Rpc(f))
                if matches!(f.code, Code::PermissionDenied | Code::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut approval = views::approval_detail(&a, &cx.mcp.settings.limits, started)?;
    if cut {
        set(&mut approval, "challenges_truncated", true.into());
    }
    Ok(json!({ "approval": approval }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveIn {
    approval_id: String,
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyIn {
    approval_id: String,
}

async fn approve(cx: Cx<'_>, p: ApproveIn) -> Reply {
    let scope = match p.scope.as_deref() {
        None | Some("once") => "once",
        Some("run") => "run",
        Some(_) => return Err(ToolError::invalid_argument()),
    };
    step_up(&cx, &p.approval_id, Decision::Approve, Some(scope)).await
}

async fn deny(cx: Cx<'_>, p: DenyIn) -> Reply {
    step_up(&cx, &p.approval_id, Decision::Deny, None).await
}

/// Cancels the challenge if the tool call is dropped (client cancellation) between
/// `BeginDecision` returning and the result (design/09 §3.5). Best effort: the challenge
/// otherwise expires (APR-019).
struct CancelGuard {
    daemon: Arc<dyn DaemonClient>,
    challenge_id: Option<String>,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let (Some(challenge_id), Ok(rt)) = (
            self.challenge_id.take(),
            tokio::runtime::Handle::try_current(),
        ) else {
            return;
        };
        let daemon = self.daemon.clone();
        rt.spawn(async move {
            let _ = daemon
                .cancel_challenge(CancelChallengeRequest { challenge_id })
                .await;
        });
    }
}

fn outcome(id: &str, decision: &str, scope: Option<&str>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("approval_id".into(), id.into());
    m.insert("decision".into(), decision.into());
    if let Some(s) = scope {
        m.insert("scope".into(), s.into());
    }
    m
}

/// design/09 §3.3 steps 1–5.
async fn step_up(cx: &Cx<'_>, id: &str, decision: Decision, scope: Option<&str>) -> Reply {
    let id = approval_id(id)?;
    let name = views::decision_name(decision.into())?;
    let daemon = &cx.mcp.daemon;
    let req = GetApprovalRequest {
        approval_id: id.clone(),
        raw: false,
    };
    let a = daemon.get_approval(req).await?;
    if a.state != i32::from(ApprovalState::Pending) {
        let not_pending = "the approval is no longer pending";
        return Err(error(ErrorCode::ApprovalNotPending, not_pending));
    }
    // An approval that cannot show its grant-hash prefix gets no challenge (APR-017).
    views::hash_prefix(&a)?;
    let mut out = outcome(&id, name, scope);
    let mode = elicit::mode(&cx.peer);
    if mode == Mode::None && cx.mcp.settings.step_up_fallback == StepUpFallback::CliOnly {
        let next = format!("Run `fort approval {name} {id}` in a terminal, or use the Slack card.");
        out.insert("status".into(), "use_cli_or_slack".into());
        out.insert("presented_via".into(), "none".into());
        out.insert("next".into(), next.into());
        return Ok(Value::Object(out));
    }
    let grant_scope = match scope {
        Some("run") => GrantScope::Run,
        Some(_) => GrantScope::Once,
        None => GrantScope::Unspecified,
    };
    let req = BeginDecisionRequest {
        approval_id: id.clone(),
        decision: decision.into(),
        grant_scope: grant_scope.into(),
        comment: String::new(),
    };
    let ch = daemon.begin_decision(req).await?;
    let guard = CancelGuard {
        daemon: daemon.clone(),
        challenge_id: Some(ch.challenge_id.clone()),
    };
    cx.mcp
        .challenges
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(id)
        .and_modify(|ids| {
            let over = (ids.len() + 1).saturating_sub(CHALLENGES_SHOWN + 1);
            ids.drain(..over);
        })
        .or_default()
        .push(ch.challenge_id.clone());
    let shown_a = ch.approval.as_ref().unwrap_or(&a);
    let message = elicit::render_message(shown_a, &ch, elicit::request_line(name, scope))?;
    let shown = elicit::present(&cx.peer, mode, message, &ch).await;
    present(cx, guard, shown, &ch, out).await
}

/// Step 4's outcome and step 5's fields. A decline cancels the challenge.
async fn present(
    cx: &Cx<'_>,
    mut guard: CancelGuard,
    shown: Shown,
    ch: &StepUpChallenge,
    mut out: Map<String, Value>,
) -> Reply {
    guard.challenge_id = None;
    let (status, via) = match shown {
        Shown::Url => ("step_up_presented", "elicitation_url"),
        Shown::Form => ("step_up_presented", "elicitation_form"),
        Shown::Declined => {
            let req = CancelChallengeRequest {
                challenge_id: ch.challenge_id.clone(),
            };
            cx.mcp.daemon.cancel_challenge(req).await?;
            ("step_up_declined", "none")
        }
        Shown::Fallback => {
            let human = json!({
                "verification_uri": ch.verification_uri,
                "user_code": ch.user_code,
                "instructions": FIXED_HUMAN_TEXT,
            });
            out.insert("human_action".into(), human);
            ("human_action_required", "tool_result")
        }
    };
    out.insert("status".into(), status.into());
    out.insert("presented_via".into(), via.into());
    out.insert("challenge_id".into(), ch.challenge_id.as_str().into());
    if let Some(t) = views::time(ch.expires_time.as_ref()) {
        out.insert("expires_at".into(), t.into());
    }
    let next = if shown == Shown::Declined {
        DECLINED_NEXT
    } else {
        NEXT
    };
    out.insert("next".into(), next.into());
    Ok(Value::Object(out))
}
