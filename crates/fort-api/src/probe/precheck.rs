//! Step 0 of a run (design/16 §3.2): the preconditions, in the order a person would fix them.

use fort_core::approval::StopScope;
use fort_core::policy_ir::ImageRef;
use fort_core::runtime::Runtime;
use fort_store::repos::{ProbeRepo, StopRepo};

use crate::error::ApiError;
use crate::services::state::RuntimeStatusSource;

fn refused(reason: &'static str, message: &'static str) -> ApiError {
    ApiError::Precondition { reason, message }
}

/// Checks that a run may start and returns the pinned probe image. Nothing is created.
pub(crate) async fn preconditions(
    stops: &dyn StopRepo,
    status: &dyn RuntimeStatusSource,
    runtime: &dyn Runtime,
    probes: &dyn ProbeRepo,
    image: Option<&ImageRef>,
) -> Result<ImageRef, ApiError> {
    let global = stops
        .load_active()
        .await?
        .iter()
        .any(|r| r.scope == StopScope::All);
    if global || status.status().global_policy_active {
        return Err(refused(
            "stop_all_active",
            "a global stop is active: it would block every attempt and prove nothing",
        ));
    }
    if !status.status().connected {
        return Err(ApiError::RuntimeUnavailable);
    }
    // Reachable is not governed: an ungoverned runtime enforces nothing, so a probe run against
    // it proves nothing (RTM-007). Read it before anything is created.
    match runtime.info().await {
        Ok(info) if info.governed => {}
        Ok(_) => return Err(ApiError::RuntimeNotGoverned),
        Err(_) => return Err(ApiError::RuntimeUnavailable),
    }
    let Some(image) = image else {
        return Err(ApiError::Unavailable {
            reason: "probe_image_unavailable",
            message: "this install pins no probe image",
        });
    };
    if !probes.leftovers().await?.is_empty() {
        return Err(refused(
            "probe_cleanup_pending",
            "rows of an earlier probe run still await cleanup; restart fortd or wait for the retry",
        ));
    }
    Ok(image.clone())
}

#[cfg(test)]
#[path = "precheck_tests.rs"]
mod tests;
