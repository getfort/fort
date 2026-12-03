//! The `control` suite's steps, one function per card test, each tagged with its contract.

pub mod adopt;
pub mod apply;
pub mod baseline;
pub mod evidence;
pub mod global;
pub mod reconcile;
#[allow(
    dead_code,
    reason = "shared with the ops suite, which uses its ingest probe"
)]
pub mod replay;
pub mod stop;
pub mod telemetry;
