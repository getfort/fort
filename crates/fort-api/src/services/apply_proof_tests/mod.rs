//! Step 6b of `ApplyBundle` (O1, API-013): the proof of a widening apply, its single use, its
//! pre-approver and its recovery. `support` also gives every other fort-api test that applies a
//! bundle a real proof, so they keep their scenarios.

mod bypass;
pub(super) mod support;
mod world;

pub(super) use support::{binding, complete_for, with_proof};
