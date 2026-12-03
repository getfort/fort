//! The control-plane guard over fakes (M09a; design/07 §3.4–§3.6, §7.2).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod commit;
mod denials;
mod lifecycle;
mod orphan_delete;
mod rules;
mod support;
