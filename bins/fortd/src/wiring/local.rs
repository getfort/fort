//! Local human accounts (design/18, AUTH-014…018): `LocalAuth` when `auth.local.enabled`, and
//! nothing at all otherwise (the pepper file is not even opened). With local on, an unusable
//! `keys/local-password.pepper` stops fortd with exit 78; fortd never creates it (`fort up`
//! does), so existing verifiers can never be silently orphaned.

use std::sync::Arc;

use fort_authn::HashWorkers;
use fort_authn::local::{LocalAuth, LocalLimits, load_local_pepper};
use fort_config::DaemonConfig;
use fort_core::clock::Clock;
use fort_store::repos::{IdentityRepo, LocalAccountRepo};
use fort_store::types::OrgId;

use crate::startup::{EX_CONFIG, StartFailure};

/// The local-password pepper's file name under `daemon.keys_dir` (`LOCAL_PASSWORD_PEPPER`'s in
/// production).
pub(crate) const PEPPER_FILE: &str = "local-password.pepper";

/// `LocalAuth` for `cfg`, or `None` with local off.
pub(crate) fn build(
    cfg: &DaemonConfig,
    accounts: Arc<dyn LocalAccountRepo>,
    identity: Arc<dyn IdentityRepo>,
    clock: Arc<dyn Clock>,
    workers: HashWorkers,
) -> Result<Option<Arc<LocalAuth>>, StartFailure> {
    let local = &cfg.auth.local;
    if !local.enabled {
        return Ok(None);
    }
    let path = cfg.daemon.keys_dir.join(PEPPER_FILE);
    let pepper = load_local_pepper(&path).map_err(|e| {
        tracing::error!(error = %e, "local-password pepper unusable; auth.local needs it");
        StartFailure {
            step: "identity",
            exit: EX_CONFIG,
        }
    })?;
    // The console's session store chooses every eviction; fort-authn's registry never evicts,
    // and at its caps refuses a new sign-in as busy. Twice the console's caps leave room for
    // sign-ins in flight (allocated before the console stores them) and stay a memory bound.
    let console = &cfg.console;
    let limits = LocalLimits {
        account_per_minute: local.account_attempts_per_minute,
        source_per_minute: local.source_attempts_per_minute,
        cooldown: local.cooldown.get(),
        max_sessions: usize::try_from(console.max_sessions)
            .unwrap_or(usize::MAX)
            .saturating_mul(2),
        max_sessions_per_principal: usize::try_from(console.max_sessions_per_principal)
            .unwrap_or(usize::MAX)
            .saturating_mul(2),
        session_max: console.session_max.get(),
    };
    Ok(Some(Arc::new(LocalAuth::new(
        OrgId::default(),
        accounts,
        identity,
        clock,
        pepper,
        workers,
        limits,
    ))))
}

/// The one hashing pool local tokens and local passwords share (design/18 §2).
pub(crate) fn workers(cfg: &DaemonConfig) -> HashWorkers {
    let local = &cfg.auth.local;
    HashWorkers::new(
        usize::try_from(local.max_concurrent_hashes).unwrap_or(1),
        local.hash_queue_timeout.get(),
    )
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
