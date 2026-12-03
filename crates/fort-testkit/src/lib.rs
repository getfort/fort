//! Test support: fake runtime, mock supervisor and gateway, fake IdP, MCP and model servers, and
//! repository fakes. Only ever a dev-dependency (ARC-017).
//!
//! Architecture §B; build-plan §2.3 gives each module its owning task. M01g fills [`clock`],
//! [`repos`], [`runtime`], [`ledger`] and [`fixtures`]; the other modules are reserved for the
//! feature tasks named in their docs, so `lib.rs` need not change when they land.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod clock;
pub mod fixtures;
pub mod ledger;
pub mod ledger_reader;
pub mod repos;
pub mod runtime;

pub mod api;
pub mod docker;
pub mod docker_hold;
pub mod fake_jwks;
pub mod fake_sts;
pub mod gateway;
pub mod idp;
pub mod mcp_client;
pub mod model_server;
mod model_tls;
pub mod openshell_server;
pub mod otlp;
pub mod slack;
pub mod supervisor;

pub use clock::TestClock;
pub use fixtures::{PrincipalFixture, RbacFixture, rbac_matrix};
pub use ledger::FakeLedger;
pub use ledger_reader::LedgerReader;
pub use repos::FakeStore;
pub use runtime::{Call, CallLog, FakeRuntime, RuntimeMethod};
