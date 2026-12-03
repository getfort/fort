//! Warden's `ToolCallGate` (stop, parse, signals, limiter, policy, grants and approvals) and the interceptor's `ControlPlaneGuard`.
//!
//! Architecture §B; module layout design/02 §14 and design/07 §2.2.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod attest;
mod codes;
pub mod control_plane;
mod methods;
mod pipeline;
mod record;
mod registry;
mod route;
pub mod state;

pub use control_plane::{ControlPlaneGuardImpl, GuardBuildError, GuardDeps, GuardLimits};
pub use state::{
    AgentView, Gate, GateConfig, GateDeps, LoadedBundle, McpTransportRules, PROBE_PROJECT,
    ProbeSlot, SandboxBinding, ServerBinding,
};

#[cfg(test)]
mod test_faults;
#[cfg(test)]
mod test_support;
