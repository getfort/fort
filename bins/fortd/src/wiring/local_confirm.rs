//! The local confirmation backends (design/18 §4, M25c and M08h5): built only when local accounts
//! exist, so with `auth.local` off nothing here is built and the console serves no confirmation
//! route. Each backend has its own [`LocalChallengeProvider`] (its own attempt table): a backend
//! frees the slots of finished challenges by asking its own challenge store, so one that shared
//! a table with the other would free the other's still-waiting challenges.

use std::sync::Arc;

use fort_api::{ApiDeps, LocalConfirmService};
use fort_authn::local::{
    LocalApplyConfirmation, LocalAuth, LocalChallengeProvider, LocalConfirmation,
    LocalSessionVerifier,
};
use fort_core::clock::Clock;

/// The two backends; each is `None` when its service is absent.
pub(crate) struct Backends {
    /// An approval's confirmation.
    pub(crate) confirm: Option<Arc<dyn LocalConfirmation>>,
    /// An apply pre-approval's confirmation.
    pub(crate) apply: Option<Arc<dyn LocalApplyConfirmation>>,
}

/// The backends over `api`'s services and the local sessions of `local`; both `None` without
/// `local`.
pub(crate) fn build(
    api: &ApiDeps,
    local: Option<&Arc<LocalAuth>>,
    clock: Arc<dyn Clock>,
) -> Backends {
    let Some(local) = local else {
        return Backends {
            confirm: None,
            apply: None,
        };
    };
    let sessions: Arc<dyn LocalSessionVerifier> = local.clone();
    let confirm = api.approvals.as_ref().map(|approvals| {
        let provider = Arc::new(LocalChallengeProvider::new(
            Arc::clone(local),
            clock.clone(),
        ));
        Arc::new(LocalConfirmService::new(
            approvals,
            provider,
            sessions.clone(),
        )) as Arc<dyn LocalConfirmation>
    });
    let provider = Arc::new(LocalChallengeProvider::new(Arc::clone(local), clock));
    let apply = api.local_apply_confirmation(provider, sessions);
    Backends { confirm, apply }
}
