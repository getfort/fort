//! The identity service's health on `/metrics` (SPA-492, design/05 §3.10, design/06 §3.16).

use std::sync::Arc;

use fort_authz::IdentityService;

/// `fort_degraded{reason="authz_rebuild"}`: 1 while the identity service's last authorisation
/// rebuild failed, so the active set may differ from the stored one and handouts are refused
/// (RBAC-012, design/05 §3.10); 0 after the next good rebuild. Read on every scrape. It changes
/// no decision and never changes `/readyz` (design/06 §3.16).
pub(crate) struct AuthzMetric(pub(crate) Arc<IdentityService>);

impl fort_api::MetricsSource for AuthzMetric {
    fn render(&self) -> String {
        let v = u8::from(self.0.degraded());
        format!("fort_degraded{{reason=\"authz_rebuild\"}} {v}\n")
    }
}
