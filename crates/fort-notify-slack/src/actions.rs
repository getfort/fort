//! Button presses (design/03 §3.7). A press decides only after every check passed: dedupe, MAC
//! and expiry, the button fits its claims, the card is this approval's, and the person is a
//! linked, active human of our workspace. Approve and deny then go through
//! `SlackVerifier::verify_slack` and the approvals decide path (O3, O4); stop goes to a hook
//! fortd fills (owner decision 4a). Every refusal is an ephemeral reply and decides nothing.

mod checks;

use std::sync::Arc;

use async_trait::async_trait;
use fort_authn::{SlackInteraction, SlackLinker, SlackVerifier};
use fort_core::approval::{ApprovalId, Decision, GrantScope, SlackRef};
use fort_core::clock::Clock;
use fort_core::identity::{SlackTeamId, SlackUserId};
use fort_core::ids::{AgentId, ProjectId};
use fort_core::mcp::GrantHash;
use fort_core::stepup::{StepUpBinding, StepUpError};
use fort_store::repos::{ApprovalRepo, IdentityRepo};
use fort_store::types::Principal;
use fort_warden_approvals::book::{ApprovalBook, BookError, DecideOutcome, DecisionInput};
use slack_morphism::prelude::SlackClientHttpConnector;
use tokio_util::sync::CancellationToken;

use crate::mac::{self, ActionKey, MacError, SlackAction};
use crate::socket::Press;
use crate::web::Web;

pub(crate) use checks::Dedupe;

/// The reply when the press queue is full.
pub(crate) const BUSY: &str = "Fort is busy; press the button again in a moment.";
/// The reply to a Stop press when fortd has no stop hook (owner decision 4a).
pub(crate) const NO_STOP: &str = "Stopping from Slack isn't available yet; use `fort agent stop`.";

/// What a press needs of its approval.
#[derive(Clone, Debug)]
pub struct Card {
    /// The approval's exact call.
    pub grant_hash: GrantHash,
    /// The card it was posted on.
    pub slack: Option<SlackRef>,
    /// The agent (for stop).
    pub agent_id: AgentId,
    /// The agent's project (for stop's permission).
    pub project_id: ProjectId,
}

/// Approvals, as a press reads them.
#[async_trait]
pub trait Cards: Send + Sync {
    /// The approval's card facts; `Err` when the store failed.
    async fn card(&self, id: ApprovalId) -> Result<Option<Card>, ()>;
}

#[async_trait]
impl Cards for Arc<dyn ApprovalRepo> {
    async fn card(&self, id: ApprovalId) -> Result<Option<Card>, ()> {
        let got = self.get(id).await.map_err(|_| ())?;
        Ok(got.map(|(a, _)| Card {
            grant_hash: a.grant_hash,
            slack: a.slack,
            agent_id: a.agent_id,
            project_id: a.project_id,
        }))
    }
}

/// The decide path (design/03 §2.4, R86).
#[async_trait]
pub trait Decide: Send + Sync {
    /// Applies one decision.
    async fn decide(&self, input: DecisionInput) -> Result<DecideOutcome, BookError>;
}

#[async_trait]
impl Decide for ApprovalBook {
    async fn decide(&self, input: DecisionInput) -> Result<DecideOutcome, BookError> {
        ApprovalBook::decide(self, input).await
    }
}

/// Why a Slack stop was refused by the hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopRefused {
    /// The person lacks `agents:stop` on the agent's project.
    Denied,
    /// The stop could not be applied.
    Failed,
}

/// Stops an agent for a checked Slack press; fortd's implementation enforces `agents:stop`.
#[async_trait]
pub trait SlackStop: Send + Sync {
    /// Stops `card`'s agent as `principal`.
    async fn stop(&self, principal: &Principal, card: &Card) -> Result<(), StopRefused>;
}

/// Everything a press handler uses.
pub struct PressDeps {
    /// `slack-action.key`.
    pub key: ActionKey,
    /// Approvals.
    pub cards: Arc<dyn Cards>,
    /// The decide path.
    pub decide: Arc<dyn Decide>,
    /// The Slack step-up.
    pub verifier: Arc<SlackVerifier>,
    /// Slack links.
    pub linker: Arc<dyn SlackLinker>,
    /// Principals (the link commands).
    pub identities: Arc<dyn IdentityRepo>,
    /// The stop hook, when wired.
    pub stop: Option<Arc<dyn SlackStop>>,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// `slack.team_id`.
    pub team_id: String,
    /// `slack.allow_guests`.
    pub allow_guests: bool,
}

/// A press that passed every check, ready to act on.
enum Ready {
    /// Approve or deny through the decide path.
    Decide {
        input: Box<DecisionInput>,
        run: bool,
    },
    /// Stop through the hook.
    Stop {
        principal: Box<Principal>,
        card: Card,
        hook: Arc<dyn SlackStop>,
    },
}

/// The reply to a press; `None` for a repeat (dropped silently) or once `shutdown` began.
/// Shutdown is watched through every check, and checked again just before acting, so no
/// decision or stop starts after it.
pub(crate) async fn handle<SCHC: SlackClientHttpConnector + Send + Sync>(
    d: &PressDeps,
    web: &Web<SCHC>,
    (dedupe, shutdown): (&mut Dedupe, &CancellationToken),
    p: &Press,
) -> Option<String> {
    if !dedupe.first(p) {
        return None;
    }
    let prepared = tokio::select! {
        biased;
        () = shutdown.cancelled() => return None,
        r = prepare(d, web, p) => r,
    };
    let ready = match prepared {
        Ok(ready) => ready,
        Err(refused) => return Some(refused),
    };
    if shutdown.is_cancelled() {
        return None;
    }
    Some(match act(d, ready).await {
        Ok(done) | Err(done) => done,
    })
}

/// The reply to a button value that did not verify. A forged or tampered one is also logged,
/// by its reason only (design/03 §3.7; never the value, SEC-002); an expired one is normal.
fn refused_value(e: &MacError) -> String {
    if *e == MacError::Expired {
        return "This approval has expired.".to_owned();
    }
    tracing::warn!(
        reason = "button value did not verify",
        "Slack press refused"
    );
    "This button is not valid (it may be from an older card).".to_owned()
}

/// Every check; `Err` is the refusal, and nothing was decided.
async fn prepare<SCHC: SlackClientHttpConnector + Send + Sync>(
    d: &PressDeps,
    web: &Web<SCHC>,
    p: &Press,
) -> Result<Ready, String> {
    let now = d.clock.now();
    let claims =
        mac::verify_value(&p.value, &d.key, now.as_millis()).map_err(|e| refused_value(&e))?;
    if !checks::fits_button(&p.action_id, &claims) {
        return Err("This button is not valid (it may be from an older card).".to_owned());
    }
    let card = d
        .cards
        .card(claims.approval_id)
        .await
        .map_err(|()| "Fort could not check this press; try again.".to_owned())?
        .ok_or_else(|| "This approval no longer exists.".to_owned())?;
    if !checks::on_its_card(p, &claims, card.slack.as_ref(), &card.grant_hash) {
        return Err("This button does not belong to this card.".to_owned());
    }
    let user = web
        .user(&p.user)
        .await
        .map_err(|_| "Slack didn't answer; try again.".to_owned())?;
    if !checks::person_may_press(&user, &d.team_id, d.allow_guests) {
        return Err("Only members of this workspace can decide approvals.".to_owned());
    }
    let (team, slack_user) = ids(p)?;
    let decision = match claims.action {
        SlackAction::Approve => Decision::Approve,
        SlackAction::Deny => Decision::Deny,
        SlackAction::Stop => return stop(d, &team, &slack_user, card).await,
    };
    decide_ready(d, p, &claims, &card, (team, slack_user, decision)).await
}

/// The decision input of a checked approve or deny press, through the Slack step-up.
async fn decide_ready(
    d: &PressDeps,
    p: &Press,
    claims: &mac::SlackActionClaims,
    card: &Card,
    (team, slack_user, decision): (SlackTeamId, SlackUserId, Decision),
) -> Result<Ready, String> {
    let now = d.clock.now();
    let interaction = SlackInteraction {
        team,
        user: slack_user,
        action_ts: p.action_ts.clone(),
        message_ts: p.message_ts.clone(),
        approval_id: claims.approval_id,
        grant_hash: card.grant_hash,
        decision,
        grant_scope: claims.scope,
    };
    let proof = d
        .verifier
        .verify_slack(&interaction)
        .await
        .map_err(|e| refusal(&e))?;
    let expected = StepUpBinding {
        approval_id: claims.approval_id,
        grant_hash: card.grant_hash,
        decision,
        grant_scope: claims.scope,
        principal: proof.principal,
    }
    .digest();
    let input = DecisionInput {
        approval_id: claims.approval_id,
        decision,
        scope: claims.scope,
        comment: None,
        proof,
        expected,
        now,
    };
    Ok(Ready::Decide {
        input: Box::new(input),
        run: claims.scope == GrantScope::Run,
    })
}

/// Acts on a checked press; both arms carry the reply.
async fn act(d: &PressDeps, ready: Ready) -> Result<String, String> {
    match ready {
        Ready::Decide { input, run } => match d.decide.decide(*input).await {
            Ok(DecideOutcome::Approved { .. }) if run => {
                Ok("Approved for the rest of this run.".to_owned())
            }
            Ok(DecideOutcome::Approved { .. }) => Ok("Approved once.".to_owned()),
            Ok(DecideOutcome::Denied) => Ok("Denied.".to_owned()),
            Ok(DecideOutcome::Recorded { have, need }) => {
                let more = need.saturating_sub(have);
                let people = if more == 1 { "approver" } else { "approvers" };
                Ok(format!(
                    "Your approval is recorded ({have} of {need}). It needs {more} more {people}."
                ))
            }
            Err(e) => Err(book_refusal(&e)),
        },
        Ready::Stop {
            principal,
            card,
            hook,
        } => match hook.stop(&principal, &card).await {
            Ok(()) => Ok("The agent is stopping.".to_owned()),
            Err(StopRefused::Denied) => Err("You are not allowed to stop this agent.".to_owned()),
            Err(StopRefused::Failed) => Err("Fort could not stop the agent; try again.".to_owned()),
        },
    }
}

fn ids(p: &Press) -> Result<(SlackTeamId, SlackUserId), String> {
    let bad = |_| "This press could not be read.".to_owned();
    Ok((
        SlackTeamId::new(&p.team).map_err(bad)?,
        SlackUserId::new(&p.user).map_err(bad)?,
    ))
}

fn refusal(e: &StepUpError) -> String {
    match e {
        StepUpError::SlackUserNotLinked => {
            "Your Slack account is not linked to Fort; link it with `fort identity slack link`."
        }
        StepUpError::PrincipalDisabled => "Your Fort account is disabled.",
        StepUpError::SlackGroupsStale => "Sign in to Fort again (`fort login`), then press again.",
        _ => "Fort could not check this press; try again.",
    }
    .to_owned()
}

fn book_refusal(e: &BookError) -> String {
    match e {
        BookError::NotPending(_) => "This approval was already decided.",
        BookError::Expired => "This approval has expired.",
        BookError::Stopped => "The agent is stopped; nothing was decided.",
        BookError::Ineligible(_) => "You may not decide this approval.",
        BookError::BindingMismatch => "This press did not match the approval.",
        _ => "Fort could not record the decision; try again.",
    }
    .to_owned()
}

/// Stop (owner decision 4a): the same person checks as `verify_slack`, from the one shared
/// check; the hook acts later, with the groups that check left (none unless fresh).
async fn stop(
    d: &PressDeps,
    team: &SlackTeamId,
    user: &SlackUserId,
    card: Card,
) -> Result<Ready, String> {
    let principal = d
        .verifier
        .linked_user(team, user)
        .await
        .map_err(|e| refusal(&e))?;
    let Some(hook) = d.stop.clone() else {
        return Err(NO_STOP.to_owned());
    };
    Ok(Ready::Stop {
        principal: Box::new(principal),
        card,
        hook,
    })
}
