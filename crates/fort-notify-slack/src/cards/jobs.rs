//! The three card jobs (design/03 §3.7): post a new approval's card, replace its buttons once
//! it ended, and DM a challenger what their step-up confirms. Every store call and send
//! retries inside the job's own task; a job that gives up logs only the approval id, the job
//! kind and a reason code.

use std::collections::HashMap;
use std::time::Duration;

use fort_core::ActorRef;
use fort_core::approval::{Approval, ApprovalId, ApprovalState, Decision, SlackRef};
use fort_core::identity::PrincipalId;
use fort_core::ids::AgentRef;
use fort_core::time::TimestampMs;
use serde_json::Value;
use tokio::time::Instant;

use super::notifier::{Job, Outcome};
use super::worker::Ctx;
use crate::cards::{
    self, Buttons, CardFacts, ECHO_FALLBACK, HEADER, Status, mint_values, post_body, update_body,
};
use crate::mac;
use crate::rate::{self, Fail, deliver, retry};

/// An update is useful for an hour after its event.
const UPDATE_WINDOW: Duration = Duration::from_hours(1);

/// Logs a job that gave up: the approval id, the job kind and a reason code, nothing else.
fn dropped(id: ApprovalId, kind: &'static str, why: &str) {
    tracing::warn!(approval = %id, job = kind, code = %rate::code(why), "Slack message dropped");
}

/// Runs one job.
pub(crate) async fn run(ctx: &Ctx, job: Job) {
    match job {
        Job::Post(a) => post(ctx, &a).await,
        Job::Final {
            id,
            approval,
            outcome,
            at,
        } => {
            finish(
                ctx,
                id,
                approval.map(|a| (*a).clone()),
                &outcome,
                at + UPDATE_WINDOW,
            )
            .await;
        }
        Job::Progress { id } => progress(ctx, id).await,
        Job::Echo {
            approval,
            principal,
            decision,
        } => echo(ctx, approval, &principal, decision).await,
    }
}

/// The tokio instant at which wall time `t` is reached (now if it already passed).
fn until(ctx: &Ctx, t: TimestampMs) -> Instant {
    Instant::now() + t.duration_since(ctx.clock.now()).unwrap_or_default()
}

async fn agent(ctx: &Ctx, a: &Approval) -> Result<AgentRef, &'static str> {
    let id = a.agent_id;
    match retry(&ctx.shutdown, || ctx.store.agent(id)).await {
        Some(Some(r)) => Ok(r),
        Some(None) => Err("unknown_agent"),
        None => Err("store_unavailable"),
    }
}

async fn stored(ctx: &Ctx, id: ApprovalId) -> Result<Option<Approval>, ()> {
    retry(&ctx.shutdown, || ctx.store.approval(id))
        .await
        .ok_or(())
}

fn facts<'a>(ctx: &Ctx, a: &'a Approval, r: &'a AgentRef) -> CardFacts<'a> {
    CardFacts {
        approval: a,
        agent: r,
        render_max_chars: ctx.settings.render_max_chars,
        confirm_dialog: ctx.settings.confirm_dialog,
        progress: None,
    }
}

async fn send_update(ctx: &Ctx, id: ApprovalId, r: &SlackRef, blocks: Value, deadline: Instant) {
    let body = update_body(&r.channel_id, &r.message_ts, blocks);
    let sent = deliver(
        &ctx.channels,
        &r.channel_id,
        deadline,
        &ctx.shutdown,
        || ctx.send.update(&body),
    )
    .await;
    if let Err(Fail::Dropped(why)) = sent {
        dropped(id, "update", &why);
    }
}

/// A live card for `current` with a fresh nonce: its blocks and the nonce's bytes.
fn live_card(
    ctx: &Ctx,
    current: &Approval,
    record: &AgentRef,
    shown: Option<&cards::Progress>,
) -> Result<(Value, [u8; 16]), &'static str> {
    let nonce = mac::new_nonce().map_err(|_| "no_randomness")?;
    let mut card_nonce = [0u8; 16];
    if nonce.len() != card_nonce.len() {
        return Err("no_randomness");
    }
    card_nonce.copy_from_slice(nonce.as_bytes());
    let values = mint_values(ctx.key.action_key(), current, &nonce).map_err(|_| "mint_failed")?;
    let mut f = facts(ctx, current, record);
    f.progress = shown;
    let blocks = cards::card(&f, &Buttons::Live(&values));
    Ok((blocks, card_nonce))
}

async fn post(ctx: &Ctx, a: &Approval) {
    let id = a.id;
    if a.expires_at <= ctx.clock.now() || ctx.memo().ended(id) {
        return;
    }
    let record = match agent(ctx, a).await {
        Ok(r) => r,
        Err(why) => return dropped(id, "post", why),
    };
    let channel = ctx
        .settings
        .channels
        .get(record.project_name.as_str())
        .unwrap_or(&ctx.settings.default_channel)
        .clone();
    // The book may publish a decision or a stop before `Opened`: post only a pending card.
    let current = match stored(ctx, id).await {
        Ok(Some(cur)) if cur.state == ApprovalState::Pending => cur,
        Ok(_) => return,
        Err(()) => return dropped(id, "post", "store_unavailable"),
    };
    // One card per approval: a start-up post and a live `Opened` post may both be queued
    // (SPA-415). The memo catches it even when the reference could not be stored.
    if ctx.memo().ended(id) || current.slack.is_some() || ctx.memo().has_posted(id) {
        return;
    }
    // Approves recorded before the card was posted show on it from the start.
    let shown = progress_of(ctx, &current).await;
    let (blocks, card_nonce) = match live_card(ctx, &current, &record, shown.as_ref()) {
        Ok(c) => c,
        Err(why) => return dropped(id, "post", why),
    };
    let body = post_body(&channel, HEADER, blocks);
    let deadline = until(ctx, current.expires_at);
    let sent = deliver(&ctx.channels, &channel, deadline, &ctx.shutdown, || {
        ctx.send.post(&body)
    })
    .await;
    let posted = match sent {
        Ok(p) => p,
        Err(Fail::Dropped(why)) => return dropped(id, "post", &why),
        Err(Fail::Shutdown) => return,
    };
    let r = SlackRef {
        channel_id: posted.channel,
        message_ts: posted.ts,
        card_nonce,
    };
    ctx.memo()
        .insert_posted(id, r.clone(), current.expires_at, ctx.clock.now(), ctx.cap);
    keep_ref(ctx, &current, &record, &r).await;
}

/// Stores the posted card's reference; if that keeps failing, the press check would refuse
/// every button (plan decision 4), so the card says to use the CLI instead.
async fn keep_ref(ctx: &Ctx, current: &Approval, record: &AgentRef, r: &SlackRef) {
    let id = current.id;
    let stored_ref = retry(&ctx.shutdown, || ctx.store.set_slack_ref(id, r)).await;
    if stored_ref.is_some() || ctx.shutdown.is_cancelled() {
        return;
    }
    dropped(id, "post", "store_unavailable");
    let blocks = cards::card(
        &facts(ctx, current, record),
        &Buttons::Final(&Status::Unusable),
    );
    send_update(ctx, id, r, blocks, Instant::now() + UPDATE_WINDOW).await;
}

/// The decider as shown on the card.
async fn shown_by(ctx: &Ctx, by: &ActorRef) -> String {
    if by.is_system() {
        return "Fort".to_owned();
    }
    let Some(p) = by.principal_id() else {
        return if by.as_str().starts_with("break-glass:") {
            "break-glass".to_owned()
        } else {
            "a plugin".to_owned()
        };
    };
    match ctx.store.display(&p).await {
        Ok(Some(name)) if !name.trim().is_empty() => cards::shown_name(&name),
        _ => p.to_string(),
    }
}

/// Who approved: the decider of a one-person approval, every approver that counts of a
/// two-person one (an approve voided at the quorum is not named, APR-025).
async fn approvers(ctx: &Ctx, last: &ActorRef, a: Option<&Approval>) -> String {
    let Some(a) = a.filter(|a| a.required_approvals > 1) else {
        return shown_by(ctx, last).await;
    };
    let Some(decisions) = retry(&ctx.shutdown, || ctx.store.decisions(a.id)).await else {
        return shown_by(ctx, last).await;
    };
    let mut names = vec![];
    for d in decisions
        .iter()
        .filter(|d| d.decision == Decision::Approve && d.voided.is_none())
    {
        names.push(shown_by(ctx, &d.decided_by).await);
    }
    if names.is_empty() {
        return shown_by(ctx, last).await;
    }
    cards::names_text(&names)
}

async fn status(ctx: &Ctx, outcome: &Outcome, a: Option<&Approval>) -> Status {
    let at = a
        .and_then(|a| a.decided_at)
        .unwrap_or_else(|| ctx.clock.now());
    match outcome {
        Outcome::Decided {
            by,
            decision: Decision::Approve,
            scope,
        } => Status::Approved {
            scope: *scope,
            by: approvers(ctx, by, a).await,
            at,
        },
        Outcome::Decided { by, .. } => Status::Denied {
            by: shown_by(ctx, by).await,
            at,
        },
        Outcome::Expired => Status::Expired {
            at: a.map_or_else(|| ctx.clock.now(), |a| a.expires_at),
        },
        Outcome::Refused(r) => Status::Refused(*r),
    }
}

async fn finish(
    ctx: &Ctx,
    id: ApprovalId,
    approval: Option<Approval>,
    outcome: &Outcome,
    deadline: Instant,
) {
    let cached = ctx.memo().take_posted(id);
    let read = match (&cached, &approval) {
        (Some(_), Some(_)) => None,
        _ => Some(stored(ctx, id).await),
    };
    let from_store = match &read {
        Some(Ok(a)) => a.clone(),
        Some(Err(())) => {
            dropped(id, "update", "store_unavailable");
            None
        }
        None => None,
    };
    let Some(r) = cached.or_else(|| from_store.as_ref().and_then(|a| a.slack.clone())) else {
        // No card yet: a later `Opened` must not post live buttons.
        ctx.memo().mark_terminal(id, ctx.cap);
        return;
    };
    let approval = approval.or(from_store);
    let s = status(ctx, outcome, approval.as_ref()).await;
    let blocks = match &approval {
        Some(a) => match agent(ctx, a).await {
            Ok(rec) => {
                // What was recorded stays on the final card, voided approvers included.
                let shown = progress_of(ctx, a).await;
                let mut f = facts(ctx, a, &rec);
                f.progress = shown.as_ref();
                cards::card(&f, &Buttons::Final(&s))
            }
            Err(_) => cards::minimal(&s),
        },
        None => cards::minimal(&s),
    };
    send_update(ctx, id, &r, blocks, deadline).await;
}

/// Replaces a pending card with one that shows the approvals recorded so far: the buttons stay,
/// except that only the approve button of the scope the first approve fixed is left (APR-025).
/// The press check binds a button to the card's stored nonce, so the buttons are minted again
/// with it; the card is neither taken from the cache nor marked ended.
async fn progress(ctx: &Ctx, id: ApprovalId) {
    let current = match stored(ctx, id).await {
        Ok(Some(cur)) if cur.state == ApprovalState::Pending => cur,
        // Ended meanwhile: its own final job replaces the card.
        Ok(_) => return,
        Err(()) => return dropped(id, "progress", "store_unavailable"),
    };
    let Some(r) = current.slack.clone() else {
        return;
    };
    let Ok(nonce) = std::str::from_utf8(&r.card_nonce).map(str::to_owned) else {
        return dropped(id, "progress", "bad_nonce");
    };
    let record = match agent(ctx, &current).await {
        Ok(r) => r,
        Err(why) => return dropped(id, "progress", why),
    };
    let Ok(values) = mint_values(ctx.key.action_key(), &current, &nonce) else {
        return dropped(id, "progress", "mint_failed");
    };
    let Some(shown) = progress_of(ctx, &current).await else {
        // The decisions could not be read, or none counts or is void: leave the card as it is.
        return dropped(id, "progress", "no_progress");
    };
    let mut f = facts(ctx, &current, &record);
    f.progress = Some(&shown);
    let blocks = cards::card(&f, &Buttons::Live(&values));
    send_update(ctx, id, &r, blocks, until(ctx, current.expires_at)).await;
}

/// The approvals recorded on a two-person approval, as its card shows them; none for a
/// one-person approval, when nothing was recorded, or when the decisions cannot be read.
async fn progress_of(ctx: &Ctx, a: &Approval) -> Option<cards::Progress> {
    if a.required_approvals < 2 {
        return None;
    }
    let id = a.id;
    let decisions = retry(&ctx.shutdown, || ctx.store.decisions(id)).await?;
    let mut names = HashMap::new();
    for d in &decisions {
        names.insert(d.step_up_ref.clone(), shown_by(ctx, &d.decided_by).await);
    }
    let shown = cards::Progress::of(a.required_approvals, &decisions, |d| {
        names.get(&d.step_up_ref).cloned().unwrap_or_default()
    });
    (shown.have > 0 || !shown.voided.is_empty()).then_some(shown)
}

async fn echo(ctx: &Ctx, id: ApprovalId, principal: &PrincipalId, decision: Decision) {
    let Some(users) = &ctx.slack_users else {
        return;
    };
    let Ok(Some(user)) = users.slack_user_of(principal).await else {
        return;
    };
    let Ok(Some(a)) = stored(ctx, id).await else {
        return;
    };
    if a.expires_at <= ctx.clock.now() {
        return;
    }
    let record = match agent(ctx, &a).await {
        Ok(r) => r,
        Err(why) => return dropped(id, "echo", why),
    };
    let word = match decision {
        Decision::Approve => "APPROVE",
        Decision::Deny => "DENY",
    };
    let body = post_body(user.as_str(), ECHO_FALLBACK, cards::echo(&a, &record, word));
    let sent = deliver(
        &ctx.channels,
        user.as_str(),
        until(ctx, a.expires_at),
        &ctx.shutdown,
        || ctx.send.post(&body),
    )
    .await;
    if let Err(Fail::Dropped(why)) = sent {
        dropped(id, "echo", &why);
    }
}
