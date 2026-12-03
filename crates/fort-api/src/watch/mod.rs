//! The watch hub (design/06 §3.15, API-008): per resource kind, a snapshot, `snapshot_end`,
//! then deltas and a heartbeat at least every 15 s; a subscriber that falls behind the buffer
//! is closed with `RESOURCE_EXHAUSTED` and never blocks producers.

mod hub;
mod resume;

pub use hub::{MAX_HEARTBEAT, Subscription, WatchHub, WatchItem};
pub use resume::{parse as parse_resume, token as resume_token};
