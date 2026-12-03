//! One handler type per `fort.v1` service. Skeleton (M01l): every handler returns
//! [`ApiError::NotImplemented`], which reaches the client as `UNIMPLEMENTED` with an
//! `ErrorDetail`; the cards named in each module fill them in.

use tonic::Status;

use crate::error::ApiError;

pub(crate) mod agent;
pub(crate) mod agent_control;
#[cfg(test)]
mod agent_control_tests;
#[cfg(test)]
mod agent_deployed_tests;
pub(crate) mod agent_feed;
pub(crate) mod agent_keyed;
#[cfg(test)]
mod agent_keyed_tests;
#[cfg(test)]
mod agent_outage_tests;
pub(crate) mod agent_replay;
#[cfg(test)]
mod agent_replay_tests;
pub(crate) mod agent_restart;
#[cfg(test)]
mod agent_tests;
pub mod apply;
pub(crate) mod apply_changes;
#[cfg(test)]
mod apply_changes_tests;
pub mod apply_confirm;
pub(crate) mod apply_desired;
pub(crate) mod apply_dns;
pub(crate) mod apply_env;
#[cfg(test)]
mod apply_env_tests;
#[cfg(test)]
mod apply_gate_tests;
#[cfg(test)]
mod apply_local_tests;
pub(crate) mod apply_proof;
#[cfg(test)]
mod apply_proof_tests;
pub(crate) mod apply_rbac;
#[cfg(test)]
mod apply_rbac_tests;
#[cfg(test)]
mod apply_recovery_tests;
pub(crate) mod apply_removal;
#[cfg(test)]
mod apply_removal_tests;
pub(crate) mod apply_replay;
pub(crate) mod apply_stepup;
mod apply_stepup_checks;
pub(crate) mod apply_stepup_local;
mod apply_stepup_poller;
pub(crate) mod apply_stepup_snapshot;
#[cfg(test)]
mod apply_stepup_snapshot_tests;
#[cfg(test)]
mod apply_stepup_tests;
#[cfg(test)]
mod apply_tests;
pub(crate) mod apply_tools;
pub(crate) mod approval;
mod approval_list;
mod approval_local;
mod approval_poller;
mod approval_stepup;
#[cfg(test)]
mod approval_tests;
mod approval_watch;
#[cfg(test)]
mod drain_stream_tests;
pub(crate) mod http;
pub(crate) mod identity;
pub(crate) mod identity_roles;
#[cfg(test)]
mod identity_tests;
pub(crate) mod ledger;
mod ledger_accept;
#[cfg(test)]
mod ledger_accept_tests;
mod ledger_export;
#[cfg(test)]
mod ledger_fixture_tests;
pub(crate) mod local_admin;
mod local_admin_attest;
mod local_admin_stage;
pub mod local_confirm;
pub(crate) mod policy;
mod policy_explain;
mod policy_scope;
#[cfg(test)]
mod policy_tests;
pub(crate) mod project;
mod project_create;
#[cfg(test)]
mod project_create_tests;
#[cfg(test)]
mod project_tests;
pub(crate) mod provider;
pub(crate) mod provider_catalog;
mod provider_checks;
mod provider_collect;
mod provider_delete;
pub(crate) mod provider_hosts;
mod provider_job;
pub(crate) mod provider_lint;
mod provider_ops;
mod provider_register;
mod provider_rotate;
mod provider_rotate_job;
#[cfg(test)]
mod provider_sre_example_tests;
pub(crate) mod provider_upkeep;
pub mod request_backlog;
#[cfg(test)]
mod request_backlog_tests;
pub(crate) mod state;
pub(crate) mod system;
mod system_health;
#[cfg(test)]
mod system_health_tests;
mod system_probe;
pub(crate) mod system_stats;
#[cfg(test)]
mod system_tests;
pub(crate) mod system_window;
#[cfg(test)]
mod system_window_fixture_tests;
#[cfg(test)]
mod system_window_tests;
#[cfg(test)]
mod system_window_unit_tests;
#[cfg(test)]
pub(crate) mod test_control;
#[cfg(test)]
pub(crate) mod test_faults;
#[cfg(test)]
pub(crate) mod test_world;
pub(crate) mod tool;
mod tool_logs;
mod tool_requests;
mod tool_secret_put;
pub(crate) mod tool_secrets;
mod tool_startup;
#[cfg(test)]
mod tool_tests;

/// The skeleton answer of every handler.
fn not_implemented<T>(rpc: &'static str) -> Result<T, Status> {
    Err(ApiError::NotImplemented { rpc }.into())
}
