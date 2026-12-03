//! Pipeline tests (design/02 §4.2): admission, a request's flow, signals, faults and deadlines;
//! grants, approvals, batches, attestation, handshake denials and records (M04c).
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cognitive_complexity,
    reason = "scenario tests read top to bottom, one step after another"
)]

mod admit;
mod apply_author;
mod ask_lifetime;
mod attest;
mod batch_prop;
mod book;
mod durable;
mod faults;
mod flow;
mod grants;
mod handshake;
mod heartbeat;
mod load_failures;
mod record;
mod repos;
mod run_grant_race;
mod scripted;
mod signals;
mod slim;
mod spies;
mod stop_record;
mod store_budget;
mod support;
