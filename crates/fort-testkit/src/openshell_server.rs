//! `FakeOpenShellServer`: the subset of `openshell.v1.OpenShell` the adapter calls (design/06 §7.1).
//!
//! Added by M08a (build-plan §2.3). The server is built in `fort-openshell` behind its
//! `fake-server` feature, because only that crate may hold OpenShell types (ARC-001; owner
//! decision A on PR #103); this module re-exports it.

pub use fort_openshell::fake_server::*;
