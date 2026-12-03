//! Repository traits (design/15 §2.5.3 is the only definition; component docs add read helpers).
//!
//! Every method is one transaction; callers never hold one (engineering-standards §2). Methods
//! marked ✉ also insert their `ledger_outbox` rows in that transaction (LED-017); the
//! unit-of-work list is design/15 §2.5.4. No driver type or backend concept appears in any
//! signature (ARC-009). `settings`, `plugins` and `integration_outbox` have no repository in v0
//! (R66).

mod agent;
mod apply_step_up;
mod approval;
mod bundle;
mod heads;
mod identity;
mod ledger;
mod local_accounts;
mod meta;
mod requests;
mod tools;

pub use agent::{AgentRepo, RuntimeOpRepo, SandboxMapRepo};
pub use apply_step_up::ApplyStepUpRepo;
pub use approval::{ApprovalRepo, GrantRepo, StepUpRepo, StopRepo};
pub use bundle::{BundleRepo, ProbeRepo, ProjectRepo};
pub use heads::CheckpointHeadRepo;
pub use identity::IdentityRepo;
pub use ledger::LedgerRepo;
pub use local_accounts::LocalAccountRepo;
pub use meta::{LabelRepo, LedgerOutboxRepo, MetaRepo};
pub use requests::ApiRequestRepo;
pub use tools::{ProviderRepo, ToolSecretRepo, ToolServerRepo};
