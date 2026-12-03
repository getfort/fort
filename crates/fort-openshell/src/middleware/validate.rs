//! `ValidateConfig` (design/02 §2.1, ENF-019): the gateway asks whether a policy entry's config
//! is one Fort will serve. Steps 2–6 here (step 1, a gateway token, is the service's); the first
//! failing step answers `valid = false` with its reason. It never changes state.

use fort_config::gate::GateConfig;
use fort_core::gate::{DeploymentState, GateRegistry};

use super::entry_config;
use crate::pb::openshell::middleware::v1::{ValidateConfigRequest, ValidateConfigResponse};

/// The registration of the reserved model gate (design/02 §11).
const MODEL_REGISTRATION: &str = "fort-model";

/// Steps 2–6.
pub(crate) fn validate(
    cfg: &GateConfig,
    registry: &dyn GateRegistry,
    req: &ValidateConfigRequest,
) -> ValidateConfigResponse {
    match check(cfg, registry, req) {
        Ok(()) => ValidateConfigResponse {
            valid: true,
            reason: String::new(),
        },
        Err(reason) => ValidateConfigResponse {
            valid: false,
            reason,
        },
    }
}

fn check(
    cfg: &GateConfig,
    registry: &dyn GateRegistry,
    req: &ValidateConfigRequest,
) -> Result<(), String> {
    if req.middleware_name != cfg.registration_name {
        return Err(if req.middleware_name == MODEL_REGISTRATION {
            "model gate is not enabled".into()
        } else {
            "unknown middleware registration".into()
        });
    }
    let entry = entry_config::parse(req.config.as_ref()).map_err(|e| e.to_string())?;
    let state = registry.deployment(entry.agent_id, entry.generation, entry.bundle_hash);
    match state {
        DeploymentState::Staged | DeploymentState::Live => Ok(()),
        DeploymentState::NotStaged => Err("deployment not staged".into()),
        DeploymentState::AgentNotInBundle => Err("agent not in bundle".into()),
        DeploymentState::BundleUnknown => {
            let hash = entry.bundle_hash.to_string();
            Err(format!(
                "bundle {} unknown",
                hash.get(..12).unwrap_or(&hash)
            ))
        }
    }
}
