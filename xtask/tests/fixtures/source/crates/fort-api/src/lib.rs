//! A crate that breaks several source rules; comments never count: SELECT id FROM agents,
//! `#[allow(clippy::disallowed_methods)]`, `secrets.reveal(…)`, third_party/openshell.

/// SQL outside fort-store: ARC-009.
pub const QUERY: &str = "SELECT id FROM agents WHERE org_id = ?1";

/// Outside the store, prose that reads like SQL in any case counts too (build-plan M01o).
pub const HINT: &str = "select a project from the list, then update the set of agents; delete from the list";

/// Allowing the disallowed lint outside fort-store::plugin: ARC-010.
#[allow(clippy::disallowed_methods)]
pub fn allowed() {}

/// Revealing a tool secret outside the container builder: TLH-014.
pub async fn leak(secrets: &dyn Secrets) {
    let _ = secrets.reveal().await;
}

/// The trait itself may declare `reveal`.
pub trait Secrets {
    /// Declaration, not a call.
    fn reveal(&self) -> impl std::future::Future<Output = ()>;
}
