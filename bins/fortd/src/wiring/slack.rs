//! Wires Slack (design/03 §3.7, M14a, M14b). Daemon composition (M08i) builds `SlackWiring` from
//! the approval book, the stores, the Slack verifier and linker, the card notifier it also hands
//! to the book and the approval service and, once the stop switch exists, a stop hook (owner
//! decision 5a); until then an enabled Slack starts nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use fort_authn::{SlackLinker, SlackVerifier};
use fort_config::DaemonConfig;
use fort_config::keys::KeyPurpose;
use fort_core::Clock;
use fort_core::identity::{PrincipalId, SlackUserId};
use fort_notify_slack::{
    ActionKey, CardDeps, PressDeps, RuntimeDeps, SlackNotifier, SlackStop, SlackUsers, StoreCards,
};
use fort_store::repos::{AgentRepo, ApprovalRepo, IdentityRepo};
use fort_warden_approvals::book::ApprovalBook;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use super::{Deps, WiringError};

/// What Slack needs from the rest of fortd.
#[derive(Clone)]
pub(crate) struct SlackWiring {
    pub(crate) book: Arc<ApprovalBook>,
    pub(crate) approvals: Arc<dyn ApprovalRepo>,
    pub(crate) identities: Arc<dyn IdentityRepo>,
    pub(crate) verifier: Arc<SlackVerifier>,
    pub(crate) linker: Arc<dyn SlackLinker>,
    /// `None` until the stop switch is wired: a Stop press then answers "use `fort agent stop`".
    pub(crate) stop: Option<Arc<dyn SlackStop>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) shutdown: CancellationToken,
    /// The card notifier: the same `Arc` the book and the approval service notify (M14b).
    pub(crate) notifier: Arc<SlackNotifier>,
    pub(crate) agents: Arc<dyn AgentRepo>,
}

/// Principal → Slack user for the step-up echo DM: the principal's link in this workspace only
/// (SPA-389). A link in another workspace, or none, is no user; a store error is `Err`, and the
/// notifier then sends no DM.
struct LinkedSlackUsers {
    identities: Arc<dyn IdentityRepo>,
    /// `slack.team_id`.
    team: String,
}

#[async_trait::async_trait]
impl SlackUsers for LinkedSlackUsers {
    async fn slack_user_of(&self, principal: &PrincipalId) -> Result<Option<SlackUserId>, ()> {
        match self.identities.slack_link_of(principal).await {
            Ok(Some((team, user))) if team.as_str() == self.team => Ok(Some(user)),
            Ok(_) => Ok(None),
            Err(_) => Err(()),
        }
    }
}

fn failed(reason: impl Into<String>) -> WiringError {
    WiringError::Failed {
        component: "slack",
        reason: reason.into(),
    }
}

/// A token file, checked (regular, the daemon's, 0600) and read into a wiped buffer.
fn token(path: &Path, what: &str) -> Result<Zeroizing<String>, WiringError> {
    // Unusable key material exits 78 (OPS-018; coordinator decision `M08i2-r6 1a`).
    fort_notify_slack::read_token(path).map_err(|_| WiringError::Key {
        component: "slack",
        reason: format!("{what}: not a usable token file"),
    })
}

/// Every other key file fortd uses: the registry's defaults and the configured paths (SEC-010:
/// the Slack action key may be none of them).
fn other_keys(c: &DaemonConfig) -> Vec<PathBuf> {
    let mut keys: Vec<PathBuf> = KeyPurpose::ALL
        .iter()
        .filter(|p| **p != KeyPurpose::SlackActionMac)
        .map(|p| PathBuf::from(p.path()))
        .collect();
    keys.extend([
        c.attest.key_path.clone(),
        c.ledger.key_path.clone(),
        c.ledger.otlp.token_path.clone(),
        c.a2a.key_path.clone(),
        c.secrets.kek_path.clone(),
        c.api.tls_key.clone(),
        c.gate.tls_key_path.clone(),
        c.openshell.client_key.clone(),
        c.slack.app_token_path.clone(),
        c.slack.bot_token_path.clone(),
    ]);
    keys
}

/// Whether Slack starts: enabled, and wired (owner decision 5a: before M08i hands the approval
/// services over, an enabled Slack starts nothing and says so once).
fn starts(c: &DaemonConfig, wired: bool) -> bool {
    if c.slack.enabled && !wired {
        tracing::warn!("Slack is enabled but approvals are not wired yet; Slack is not started");
    }
    c.slack.enabled && wired
}

/// The card notifier's dependencies (M14b). Its step-up echo finds a principal's Slack user
/// through their link in `team_id` (SPA-389).
fn card_deps(c: &DaemonConfig, w: &SlackWiring, team_id: &str) -> Result<CardDeps, WiringError> {
    let Some(default_channel) = c.slack.default_channel.clone() else {
        return Err(failed("slack.default_channel is required"));
    };
    Ok(CardDeps {
        notifier: w.notifier.clone(),
        store: Arc::new(StoreCards {
            approvals: w.approvals.clone(),
            agents: w.agents.clone(),
            identities: w.identities.clone(),
        }),
        slack_users: Some(Arc::new(LinkedSlackUsers {
            identities: w.identities.clone(),
            team: team_id.to_owned(),
        })),
        channels: c.slack.channels.clone(),
        default_channel,
        render_max_chars: usize::try_from(c.slack.render_max_chars).unwrap_or(2_500),
        confirm_dialog: c.slack.confirm_dialog,
        rate_per_channel_per_sec: c.slack.rate_per_channel_per_sec,
    })
}

/// Builds Slack from `deps` and spawns its tasks on `tasks`.
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError> {
    let c = &deps.config;
    // `starts` runs first, so an enabled but unwired Slack says why it did not start.
    if !starts(c, deps.slack.is_some()) {
        return Ok(());
    }
    let Some(w) = &deps.slack else {
        return Ok(());
    };
    fort_notify_slack::start(runtime(c, w)?, tasks).map_err(|e| failed(e.to_string()))?;
    Ok(())
}

/// The runtime's dependencies from `[slack]` and `w`: the action key and both token files read
/// through their checks, the press and card dependencies.
fn runtime(c: &DaemonConfig, w: &SlackWiring) -> Result<RuntimeDeps, WiringError> {
    let (Some(app_id), Some(team_id)) = (c.slack.app_id.clone(), c.slack.team_id.clone()) else {
        return Err(failed("slack.app_id and slack.team_id are required"));
    };
    let key = ActionKey::load(&c.slack.action_key_path, &other_keys(c)).map_err(|e| {
        WiringError::Key {
            component: "slack",
            reason: e.to_string(),
        }
    })?;
    let team = team_id.clone();
    let press = PressDeps {
        key,
        cards: Arc::new(w.approvals.clone()),
        decide: w.book.clone(),
        verifier: w.verifier.clone(),
        linker: w.linker.clone(),
        identities: w.identities.clone(),
        stop: w.stop.clone(),
        clock: w.clock.clone(),
        team_id,
        allow_guests: c.slack.allow_guests,
    };
    let cards = card_deps(c, w, &team)?;
    Ok(RuntimeDeps {
        press,
        cards: Some(cards),
        app_id,
        app_token: token(&c.slack.app_token_path, "slack.app_token_path")?,
        bot_token: token(&c.slack.bot_token_path, "slack.bot_token_path")?,
        queue_capacity: usize::try_from(c.slack.queue_capacity).unwrap_or(1000),
        api_timeout: c.slack.api_timeout.get(),
        shutdown: w.shutdown.clone(),
        response_prefix: "https://hooks.slack.com/".to_owned(),
    })
}

#[cfg(test)]
#[path = "slack_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "slack_scrub_tests.rs"]
mod scrub_tests;

#[cfg(test)]
#[path = "slack_by_name_seed.rs"]
mod by_name_seed;

#[cfg(test)]
#[path = "slack_by_name_tests.rs"]
mod by_name_tests;
