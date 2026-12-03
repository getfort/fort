//! `fort admin local finalize <principal-id> --epoch <n>` (M25e, design/18 §2): activates a
//! delivery that `fort up --local-delivery handoff` staged, once the temporary password has been
//! handed over. Root only, under the lifecycle lock like the other local-account commands.
//!
//! It prints `activated` or `already active` (both exit 0). When fortd answers that the delivery
//! is not pending at that epoch ([`FinalizeError::stale_epoch`]), it asks the read-only
//! `GetLocalDeliveryState` for that one account: only `SETUP_REQUIRED` or `ACTIVE` at a **newer**
//! epoch is `superseded` (the person already moved past this credential, which is dead; exit 0,
//! nothing is activated). Every other answer, an error included, exits 1 naming
//! `fort admin local reset`: another administrator's existence never decides it, and nothing the
//! client cannot classify counts as done.

use std::io::Write;

use fort_core::PrincipalId;

use super::local_cmd::setup;
use super::local_rpc::{Delivery, DeliveryState, FinalizeError, Finalized, LocalRpc};
use super::{UpCtx, UpError};

/// What a finished finalize prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// Activated now.
    Activated,
    /// Already active at this epoch.
    AlreadyActive,
    /// The account moved past this epoch; nothing was activated.
    Superseded,
}

impl Done {
    /// The line printed.
    pub fn text(self) -> &'static str {
        match self {
            Self::Activated => "activated",
            Self::AlreadyActive => "already active",
            Self::Superseded => "superseded: the account is already past delivery",
        }
    }
}

fn reset(id: &PrincipalId, why: &str) -> UpError {
    UpError::Failed(format!(
        "local account {id}: {why}; run `sudo fort admin local reset {id}` to issue a new temporary password"
    ))
}

/// What a stale-epoch answer means, from the account's own state.
fn after_stale(
    id: &PrincipalId,
    epoch: i64,
    state: Result<Delivery, String>,
) -> Result<Done, UpError> {
    match state {
        Ok(Delivery {
            state: DeliveryState::SetupRequired | DeliveryState::Active,
            epoch: now,
        }) if now > epoch => Ok(Done::Superseded),
        Ok(Delivery {
            state: DeliveryState::ResetRequired,
            ..
        }) => Err(reset(
            id,
            "its credentials were revoked, so nothing is active and nothing can be activated",
        )),
        Ok(Delivery {
            state: DeliveryState::DeliveryPending,
            ..
        }) => Err(reset(id, "its delivery is pending at another epoch")),
        Ok(Delivery {
            state: DeliveryState::Disabled,
            ..
        }) => Err(reset(id, "the account is disabled")),
        Ok(Delivery {
            state: DeliveryState::NotFound,
            ..
        }) => Err(reset(id, "no such local account")),
        Ok(_) => Err(reset(id, "the account is not past this epoch")),
        Err(e) => Err(reset(id, &format!("its state could not be read ({e})"))),
    }
}

/// Finalize `id` at `epoch` through `rpc`.
pub(crate) fn run(
    rt: &tokio::runtime::Handle,
    rpc: &dyn LocalRpc,
    id: &PrincipalId,
    epoch: i64,
) -> Result<Done, UpError> {
    match rt.block_on(rpc.finalize(id, epoch)) {
        Ok(Finalized::Activated) => Ok(Done::Activated),
        Ok(Finalized::AlreadyActive) => Ok(Done::AlreadyActive),
        Err(e) if e.stale_epoch() => {
            let state = rt.block_on(rpc.delivery_state(id)).map_err(|e| e.0);
            after_stale(id, epoch, state)
        }
        Err(FinalizeError { text, .. }) => Err(reset(id, &format!("not activated ({})", text.0))),
    }
}

/// `fort admin local finalize <principal-id> --epoch <n>`.
pub fn finalize(
    ctx: &UpCtx<'_>,
    principal: &str,
    epoch: i64,
    out: &mut dyn Write,
) -> Result<(), UpError> {
    let id: PrincipalId = principal
        .parse()
        .map_err(|_| UpError::Usage(format!("`{principal}` is not a principal id")))?;
    if epoch < 1 {
        return Err(UpError::Usage("--epoch must be a positive number".into()));
    }
    let s = setup(ctx, "admin local finalize")?;
    let done = run(&ctx.rt, s.rpc, &id, epoch)?;
    let _ = writeln!(out, "{}", done.text());
    Ok(())
}

#[cfg(test)]
#[path = "local_finalize_tests.rs"]
mod tests;
