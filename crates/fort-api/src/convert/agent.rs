//! A stored agent, its live sandbox and its stop as `fort.v1.Agent` (design/06 §2.3). The
//! providers, tool servers and binaries come from the record's `spec_json`, which is the agent's
//! `AgentIr` (owner decision 3 on #106); nothing else of the spec (env, argv) is returned.

use fort_core::approval::StopScope;
use fort_core::policy_ir::AgentIr;
use fort_proto::v1 as pb;
use fort_store::types::{AgentRecord, AgentStatus as S, SandboxRecord};

use super::common::ts;
use crate::error::ApiError;

/// The proto state of a stored status.
pub const fn state(s: S) -> pb::AgentState {
    use pb::AgentState as P;
    match s {
        S::Pending => P::Pending,
        S::Creating => P::Creating,
        S::Running => P::Running,
        S::Updating => P::Updating,
        S::Restarting => P::Restarting,
        S::Crashed => P::Crashed,
        S::Stopping => P::Stopping,
        S::Stopped => P::Stopped,
        S::Deleting => P::Deleting,
        S::Deleted => P::Deleted,
        S::Failed => P::Failed,
        S::Completed => P::Completed,
    }
}

/// A requested `states` entry as a stored status; `UNSPECIFIED` and unknown values are `None`.
pub fn status(raw: i32) -> Option<S> {
    use pb::AgentState as P;
    Some(match P::try_from(raw).ok()? {
        P::Unspecified => return None,
        P::Pending => S::Pending,
        P::Creating => S::Creating,
        P::Running => S::Running,
        P::Updating => S::Updating,
        P::Restarting => S::Restarting,
        P::Crashed => S::Crashed,
        P::Stopping => S::Stopping,
        P::Stopped => S::Stopped,
        P::Deleting => S::Deleting,
        P::Deleted => S::Deleted,
        P::Failed => S::Failed,
        P::Completed => S::Completed,
    })
}

pub(crate) fn stop_scope(s: Option<StopScope>) -> pb::StopScope {
    match s {
        None => pb::StopScope::Unspecified,
        Some(StopScope::Agent(_)) => pb::StopScope::Agent,
        Some(StopScope::All) => pb::StopScope::All,
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `r` as the API shows it, with its live sandbox (if any) and the stop covering it. A
/// `spec_json` that does not decode is `INTERNAL` (fail closed): the row is never shown half.
pub fn agent(
    r: &AgentRecord,
    live: Option<&SandboxRecord>,
    stop: Option<StopScope>,
) -> Result<pb::Agent, ApiError> {
    let spec: AgentIr = serde_json::from_str(&r.spec_json).map_err(|_| ApiError::Internal)?;
    let runtime = &spec.runtime;
    Ok(pb::Agent {
        id: r.agent.id.to_string(),
        project_id: r.agent.project_id.to_string(),
        project_name: r.agent.project_name.as_str().to_owned(),
        name: r.agent.name.as_str().to_owned(),
        image_digest: r.image.to_string(),
        generation: r.generation.map_or(0, fort_core::Generation::get),
        state: state(r.status).into(),
        state_reason: r.status_reason.clone(),
        stop_scope: stop_scope(stop).into(),
        sandbox_id: live.map_or_else(String::new, |s| s.sandbox_id.as_str().to_owned()),
        sandbox_name: live.map_or_else(String::new, |s| s.name.as_str().to_owned()),
        policy_version: live.map_or(0, |s| u32::try_from(s.policy_version).unwrap_or(u32::MAX)),
        policy_hash: live.map_or_else(String::new, |s| s.policy_hash.clone()),
        // `sha256:<hex>`, as every API hash (design/06 §2.1) and as `ApplyBundleResponse`, so a
        // client can compare them as strings (`fort apply --wait`).
        bundle_hash: r.bundle_hash.prefixed(),
        intent_hash: format!("sha256:{}", hex(&r.hashes.intent_hash)),
        restart_count: r.last_restart_count,
        last_exit_code: None,
        providers: runtime
            .providers
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        tool_servers: spec
            .tool_access
            .keys()
            .map(|s| s.as_str().to_owned())
            .collect(),
        binaries: runtime
            .binaries
            .iter()
            .map(|b| b.as_str().to_owned())
            .collect(),
        created_time: Some(ts(r.created_at)),
        state_time: Some(ts(r.updated_at)),
        next_attempt_time: r.next_attempt_at.map(ts),
        // The live sandbox row's intent hash (set at creation and by every loaded revision), in
        // the same form as `intent_hash`, which is the desired one; `""` without a live sandbox.
        deployed_intent_hash: live.map_or_else(String::new, |s| {
            format!("sha256:{}", hex(&s.hashes.intent_hash))
        }),
    })
}
