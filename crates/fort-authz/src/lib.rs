//! Authorisation for humans and service accounts: the permission catalogue, built-in and custom
//! roles, bindings and the escalation guards, evaluated through `PolicyEngine::authorize`
//! (design/05 §2.11–§2.13, §3.7–§3.9; module layout design/05 §6).
//!
//! [`Authorizer`] denies by default, fails closed on every engine error, and allows break-glass
//! by a hard-coded rule only while no set has ever loaded. The `IdentityService` logic and its
//! ledger records are in [`service`] and [`records`] (M07e2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod apply_diff;
pub mod authorizer;
pub mod catalogue;
pub mod guards;
pub mod records;
pub mod service;
pub mod targets;

pub use apply_diff::{Required, missing, required};
pub use authorizer::{Authorizer, AuthzError, AuthzOutcome, DenyCause};
pub use catalogue::{BUILTIN_ROLES, builtin_role, granted_at, is_builtin};
pub use guards::{AdminChange, TargetGrants, TargetPrincipal};
pub use service::{AuthnCaches, EnabledOnly, IdentityDeps, IdentityService, ServiceError};
pub use targets::GLOBAL_PROBE;

#[cfg(test)]
mod tests {
    pub(crate) mod engine;
    pub(crate) mod fixture;
}
