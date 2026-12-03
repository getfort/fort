//! Typed ids, time, actors, domain types, policy IR data and the neutral traits every other crate shares. Depends on no workspace crate (R69).
//!
//! Architecture §B. The most used types are re-exported at the crate root.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod actor;
pub mod approval;
pub mod attest;
pub mod clock;
pub mod control_plane;
pub mod error;
pub mod gate;
pub mod heartbeat;
pub mod identity;
pub mod ids;
pub mod ledger;
pub mod ledger_payload;
pub mod limiter;
pub mod local_auth;
pub mod mcp;
pub mod notify;
pub mod policy_ir;
pub mod provider;
pub mod reason;
pub mod runtime;
pub mod signal;
pub mod stepup;
pub mod time;
pub mod toolhost;
pub mod write_intent;

pub use actor::ActorRef;
pub use clock::{Clock, SystemClock};
pub use error::InvalidValue;
pub use heartbeat::Heartbeat;
pub use ids::{
    AgentId, AgentRef, ApprovalId, BundleHash, ChallengeId, DecisionId, EngineId, Generation,
    GrantId, OrgId, PrincipalId, ProjectId, SandboxId, StopId,
};
pub use reason::ReasonCode;
pub use time::{MonotonicInstant, TimestampMs};
