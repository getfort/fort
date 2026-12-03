//! The OTLP receiver end to end (M06d): the real receiver, ingest and writer over a pausable
//! store, through `fort-testkit`'s `OtlpHarness`. One test target; `contracts` holds the card's
//! contract tests, `limits` the gzip, size, slot and log tests.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod contracts;
mod limits;
mod support;
