//! A failed authorisation rebuild shows on `/metrics` and leaves fortd ready (SPA-492,
//! RBAC-012's R-09, design/05 §3.10, design/06 §3.16).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fort_core::EngineId;
use fort_core::policy_ir::PolicyIr;
use fort_warden_policy::{
    AuthzIr, AuthzRequest, AuthzVerdict, EngineArtifacts, LoadedAuthz, LoadedPolicy,
    ModelCallContext, PolicyEngine, PolicyError, ToolCallContext, Verdict,
};
use tonic::transport::Channel;

use super::api;
use super::disk_metric::scrape;
use super::support::{Install, readiness_within, stop};
use crate::startup::EngineWrap;

/// The test's switch: while set, every authorisation load fails.
#[derive(Clone, Default)]
struct FailAuthz(Arc<AtomicBool>);

impl FailAuthz {
    fn set(&self, on: bool) {
        self.0.store(on, Ordering::SeqCst);
    }

    /// The `StartOptions.engine_wrap` that puts this switch in front of the engine.
    fn wrap(&self) -> EngineWrap {
        let fail = self.clone();
        Arc::new(move |inner| {
            Arc::new(Failing {
                inner,
                fail: fail.clone(),
            })
        })
    }
}

/// Delegates every method to the real engine, except `load_authz` while the switch is set.
struct Failing {
    inner: Arc<dyn PolicyEngine>,
    fail: FailAuthz,
}

impl PolicyEngine for Failing {
    fn id(&self) -> EngineId {
        self.inner.id()
    }
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        self.inner.load(ir)
    }
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        self.inner.decide_tool_call(p, c)
    }
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict {
        self.inner.decide_model_call(p, c)
    }
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        if self.fail.0.load(Ordering::SeqCst) {
            return Err(PolicyError::Internal(
                "injected authz load failure".to_owned(),
            ));
        }
        self.inner.load_authz(ir)
    }
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        self.inner.authorize(p, r)
    }
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        self.inner.export(p)
    }
}

/// `PutRole` of the custom role `name` with `perms`, over `ch`.
async fn put_role(ch: &Channel, name: &str, perms: &[&str]) -> Result<(), tonic::Status> {
    use fort_proto::v1::identity_service_client::IdentityServiceClient;
    use fort_proto::v1::{PutRoleRequest, Role};
    let role = Role {
        name: name.to_owned(),
        permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
        ..Role::default()
    };
    IdentityServiceClient::new(ch.clone())
        .put_role(PutRoleRequest {
            role: Some(role),
            ..Default::default()
        })
        .await
        .map(|_| ())
}

const AUTHZ: &str = "fort_degraded{reason=\"authz_rebuild\"}";

/// Whether a scrape of `addr` shows `AUTHZ` at `value` within 5 s.
async fn shows(addr: std::net::SocketAddr, value: &str) -> bool {
    let want = format!("{AUTHZ} {value}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Some(text) = scrape(addr).await
            && text.lines().any(|l| l.trim_end() == want)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

// contract: RBAC-012
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_authz_rebuild_shows_on_metrics_and_keeps_fortd_ready() {
    // contract: RBAC-012 (R-09: an authz rebuild failure keeps the previous set and `Health`
    // reports degraded, as `fort_degraded{reason="authz_rebuild"}`; `/readyz` is unchanged)
    let install = Install::new().await;
    let fail = FailAuthz::default();
    fail.set(true);
    let mut opts = install.options();
    opts.engine_wrap = Some(fail.wrap());
    let running = install.start_with(opts).await.unwrap();
    let metrics = running.cfg.metrics.listen;
    assert!(
        shows(metrics, "1").await,
        "a failed start-up rebuild shows as {AUTHZ} 1"
    );
    assert!(
        readiness_within(&running, fort_api::Readiness::Ready, Duration::from_secs(5)).await,
        "a degraded authoriser leaves fortd ready (design/06 §3.16)"
    );
    // The engine recovers; a role change over the admin socket (break-glass) rebuilds.
    fail.set(false);
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    put_role(&ch, "spa492-reader", &["agents:read"])
        .await
        .unwrap();
    assert!(
        shows(metrics, "0").await,
        "the next good rebuild clears {AUTHZ}"
    );
    stop(running).await;
}
