//! The fake gateway's gateway-global policy: what a global `UpdateConfig` does to the revision
//! that `GetSandboxPolicyStatus{global}` answers (kept apart from `state.rs`, ARC-008).

use tonic::Status;

use super::state::{World, policy_hash};
use crate::pb::openshell::v1;

impl World {
    /// Clears the answers a test may have scripted for the global status: the OK answer with no
    /// revision and the `active_version` it carries. Whenever the revision is replaced or
    /// cleared, so a leftover cannot make the fake answer what the real gateway never does.
    pub(crate) fn forget_global_answers(&mut self) {
        self.global_policy_headless = false;
        self.global_active_version = 0;
    }

    /// A gateway-global `UpdateConfig`, as OpenShell v0.1.5 answers it (M18c runs 22 and 25,
    /// SPA-647): a policy is a new revision, `LOADED` at once; deleting the `policy` setting keeps
    /// the revision as history and marks it `SUPERSEDED` (`deleted: true` only if one was in
    /// force); annotations are refused.
    pub(super) fn update_global_config(
        &mut self,
        req: &v1::UpdateConfigRequest,
    ) -> Result<v1::UpdateConfigResponse, Status> {
        if !req.annotations.is_empty() {
            return Err(Status::invalid_argument(
                "global policy updates do not accept annotations",
            ));
        }
        if req.delete_setting {
            if req.setting_key != "policy" {
                return Err(Status::invalid_argument(
                    "the fake deletes only the global policy setting",
                ));
            }
            self.forget_global_answers();
            let deleted = match self.global_policy.as_mut() {
                Some(r) if r.status != i32::from(v1::PolicyStatus::Superseded) => {
                    r.status = v1::PolicyStatus::Superseded.into();
                    true
                }
                _ => false,
            };
            return Ok(v1::UpdateConfigResponse {
                settings_revision: 2,
                deleted,
                ..Default::default()
            });
        }
        let policy = req
            .policy
            .clone()
            .ok_or_else(|| Status::invalid_argument("policy is required"))?;
        let version = self
            .global_policy
            .as_ref()
            .map_or(1, |r| r.version.saturating_add(1));
        let hash = policy_hash(Some(&policy));
        self.forget_global_answers();
        self.global_policy = Some(v1::SandboxPolicyRevision {
            version,
            policy_hash: hash.clone(),
            status: v1::PolicyStatus::Loaded.into(),
            policy: Some(policy),
            ..Default::default()
        });
        Ok(v1::UpdateConfigResponse {
            version,
            policy_hash: hash,
            settings_revision: 1,
            ..Default::default()
        })
    }
}
