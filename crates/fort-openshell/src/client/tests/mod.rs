//! Behaviour tests of the gateway client against `FakeOpenShellServer` over real operator mTLS.
//! Unit tests (not integration tests), so they can reach the generated client and build what
//! the adapter never would, such as an unlabelled sandbox.

mod contracts;
mod extension_outage;
mod global;
mod info;
mod page_progress;
mod profile_lint;
mod providers;
mod refresh_wait;
mod sandbox;
pub(crate) mod support;
mod uncertain;
mod watch;
