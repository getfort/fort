//! The gateway's lint of the served catalogue (M10c E6, C5). The gateway starts only after
//! fortd's READY=1, so this runs then: it asks the gateway with a 1 s → 60 s backoff until the
//! first answer, then again on every catalogue revision, and publishes [`LintState`]. Until the
//! first answer provider writes answer `UNAVAILABLE`; a rejected profile keeps them refused.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::provider::{ProfileCatalogSource, RenderedProfile};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::provider::LintState;
use super::provider_catalog::Catalog;

/// What the gateway said about the served profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileVerdict {
    /// `supports_stable_placeholder`.
    pub stable_placeholder: bool,
    /// The profile ids with an error diagnostic (ids only, never the gateway's text).
    pub rejected: Vec<String>,
}

/// The gateway's `LintProviderProfiles`; fortd implements it over the runtime adapter, so
/// `fort-api` never names the adapter's types (ARC-001).
#[async_trait]
pub trait ProfileLinter: Send + Sync {
    /// The verdict on `profiles`, or `None` when the gateway cannot answer now.
    async fn lint(&self, profiles: &[RenderedProfile]) -> Option<ProfileVerdict>;
}

/// The first wait between unanswered lints, and the longest.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_mins(1);
/// How often a linted catalogue is checked for a new revision.
const REVISION_POLL: Duration = Duration::from_secs(5);

/// The state a verdict gives; a refusal is logged (fortd's health shows it, E6).
fn state_of(verdict: ProfileVerdict) -> LintState {
    if !verdict.rejected.is_empty() {
        rejected(verdict.rejected.len());
        return LintState::Rejected {
            ids: verdict.rejected,
        };
    }
    if !verdict.stable_placeholder {
        no_stable_placeholder();
    }
    LintState::Ready {
        stable_placeholder: verdict.stable_placeholder,
    }
}

fn rejected(n: usize) {
    tracing::error!(
        rejected = n,
        "the gateway rejected served provider profiles; provider writes are refused"
    );
}

fn no_stable_placeholder() {
    tracing::error!("the gateway lacks stable placeholders; API-key providers are refused");
}

/// The lint task: the catalogue it lints, the gateway and the published verdict.
pub struct LintLoop {
    catalog: Arc<Catalog>,
    linter: Arc<dyn ProfileLinter>,
    state: Arc<watch::Sender<LintState>>,
}

impl LintLoop {
    /// The task over `catalog`, asking `linter`, publishing to `state` (the receiver goes to
    /// `ProviderApi::new`).
    pub fn new(
        catalog: Arc<Catalog>,
        linter: Arc<dyn ProfileLinter>,
        state: Arc<watch::Sender<LintState>>,
    ) -> Self {
        Self {
            catalog,
            linter,
            state,
        }
    }

    /// Lints the current catalogue once; returns the revision it answered for, `None` when the
    /// gateway did not answer (the state is left as it was).
    pub async fn once(&self) -> Option<String> {
        let snap = self.catalog.snapshot();
        let verdict = self.linter.lint(&snap.profiles).await?;
        self.state.send_replace(state_of(verdict));
        Some(snap.revision)
    }

    /// Runs until `cancel`: backoff until the first answer, then a lint per new revision.
    pub async fn run(self, cancel: CancellationToken) {
        let mut wait = FIRST_BACKOFF;
        let mut linted: Option<String> = None;
        loop {
            let current = self.catalog.snapshot().revision;
            let delay = if linted.as_deref() == Some(current.as_str()) {
                REVISION_POLL
            } else if let Some(rev) = self.once().await {
                linted = Some(rev);
                wait = FIRST_BACKOFF;
                REVISION_POLL
            } else {
                let now = wait;
                wait = (wait * 2).min(MAX_BACKOFF);
                now
            };
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}
