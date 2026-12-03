//! The `GatewayInterceptor` service on one socket (design/07 §3.1, §3.11). Every RPC checks the
//! token first. On the validate socket every error, timeout, panic or unexpected input denies
//! (ICP-006); on the audit socket every call answers `allowed: true`. Logs name the RPC, the
//! role, the caller's kind and a reason code only (SEC-002).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::Clock;
use fort_core::control_plane::{ControlPlaneGuard, ControlPlaneOp, GuardDecision, GuardReason};
use fort_core::runtime::OpId;
use tonic::{Request, Response, Status};

use super::audit::{Event, Queue};
use super::auth::Verifier;
use super::profiles::ProfileCache;
use super::routes::{binding_id, methods, route, service_of};
use super::{InstanceRole, InterceptorConfig, Stats, manifest, translate};
use crate::beats::ServerBeats;
use crate::pb::openshell::gateway_interceptor::v1::gateway_interceptor_server::GatewayInterceptor;
use crate::pb::openshell::gateway_interceptor::v1::interceptor_evaluation::Phase;
use crate::pb::openshell::gateway_interceptor::v1::{
    DescribeRequest, InterceptorEvaluation, InterceptorManifest, InterceptorResult,
    ProviderProfileSnapshot, ProviderProfileSnapshotRequest,
};

/// What both sockets share.
pub(crate) struct Shared {
    pub(crate) cfg: InterceptorConfig,
    pub(crate) guard: Arc<dyn ControlPlaneGuard>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) profiles: ProfileCache,
    pub(crate) validate: Verifier,
    pub(crate) audit: Verifier,
    pub(crate) queue: Queue,
    pub(crate) stats: Arc<Stats>,
}

/// One socket's service.
pub(crate) struct Service {
    pub(crate) role: InstanceRole,
    pub(crate) shared: Arc<Shared>,
    /// This socket's beats (OPS-012): `requests` is held while an evaluation runs.
    pub(crate) beats: ServerBeats,
}

impl Service {
    fn authenticate<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let s = &self.shared;
        let verifier = match self.role {
            InstanceRole::Validate => &s.validate,
            InstanceRole::Audit => &s.audit,
        };
        verifier.verify(req.metadata(), s.clock.now()).map_err(|f| {
            s.stats.auth_refused.fetch_add(1, Ordering::Relaxed);
            f.status(self.role.as_str())
        })
    }

    /// The envelope checks of §3.1: this socket's registration, the service, a bound method,
    /// its binding id and this role's phase.
    fn envelope(&self, e: &InterceptorEvaluation) -> Result<(), &'static str> {
        let role = self.role;
        if e.interceptor_name != role.instance_name(&self.shared.cfg) {
            return Err("interceptor_name");
        }
        if e.service != service_of(&e.method) {
            return Err("service");
        }
        if !methods(role).contains(&e.method.as_str()) {
            return Err("method");
        }
        if e.binding_id != binding_id(role, &e.method) {
            return Err("binding_id");
        }
        match (role, &e.phase) {
            (InstanceRole::Validate, Some(Phase::Validate(_)))
            | (InstanceRole::Audit, Some(Phase::PostCommit(_))) => Ok(()),
            _ => Err("phase"),
        }
    }

    /// The validate role: the guard's decision within the budget, from receipt (§3.11).
    async fn validate(
        &self,
        e: InterceptorEvaluation,
        deadline: tokio::time::Instant,
    ) -> InterceptorResult {
        let s = &self.shared;
        let envelope = self.envelope(&e);
        let proposed = match &e.phase {
            Some(Phase::Validate(v)) => v.proposed_operation.as_ref(),
            _ => None,
        };
        let op = match (envelope, route(&e.service, &e.method)) {
            (Ok(()), Some(r)) => {
                translate::op(r, &e.method, proposed, &s.cfg.interceptor.middleware_name)
            }
            (Err(detail), _) => malformed(&e.method, detail),
            (Ok(()), None) => malformed(&e.method, "method"),
        };
        // Neither may ever be allowed, whatever the guard answers.
        let refuse = match &op {
            ControlPlaneOp::Malformed { .. } => {
                s.stats.validate_errors.fetch_add(1, Ordering::Relaxed);
                Some(GuardReason::MalformedOperation)
            }
            ControlPlaneOp::Forbidden { method } => Some(GuardReason::Forbidden(*method)),
            _ => None,
        };
        let op_id = translate::op_id(&op);
        let caller = translate::principal(&e.principal);
        let caller_kind = translate::principal_kind(&caller);
        let guard = Arc::clone(&s.guard);
        // The guard task holds its own work guard (OPS-012): the handler's ends with the answer,
        // but a guard that blocks its thread outlives the timeout, and the abort cannot stop it
        // until it yields, so the beat must keep reading "work in flight, none finishing".
        let in_flight = self.beats.requests.work();
        // Aborted when this handler ends early: the gateway cancelling the call drops it, and
        // the guard task must not run on detached.
        let mut task = AbortOnDrop(tokio::spawn(async move {
            let _in_flight = in_flight;
            guard.check(op, caller).await
        }));
        let decision = match tokio::time::timeout_at(deadline, &mut task.0).await {
            Ok(Ok(d)) => d,
            Ok(Err(_)) => {
                s.stats.guard_panics.fetch_add(1, Ordering::Relaxed);
                deny(GuardReason::Internal)
            }
            Err(_) => {
                // Not awaited: the answer is not delayed by the abort (`task` aborts on drop).
                s.stats.guard_timeouts.fetch_add(1, Ordering::Relaxed);
                deny(GuardReason::GuardTimeout)
            }
        };
        let decision = settle(decision, refuse, deadline, &s.stats);
        if let GuardDecision::Deny { reason } = decision {
            tracing::debug!(rpc = %e.method, role = "validate", caller = caller_kind, reason = %reason, "interceptor denied");
        }
        result(decision, op_id)
    }

    /// The audit role: queue the event before any `.await` and answer `allowed: true`.
    fn audit(&self, e: InterceptorEvaluation) -> InterceptorResult {
        let s = &self.shared;
        if let Err(check) = self.envelope(&e) {
            s.stats.audit_malformed.fetch_add(1, Ordering::Relaxed);
            tracing::error!(rpc = %e.method, role = "audit", check, "post-commit envelope refused");
            return allowed(HashMap::new());
        }
        let committed = match e.phase {
            Some(Phase::PostCommit(p)) => p.committed_response,
            _ => None,
        };
        s.queue.offer(Event {
            method: e.method,
            principal: e.principal,
            committed,
        });
        allowed(HashMap::new())
    }
}

/// The guard's answer, made safe: an allow that is ready only after the deadline is denied
/// `guard_timeout` (`timeout_at` polls the guard before the clock, so a handler that resumes
/// late finds the answer there; ICP-006, as the middleware does), and an op that may never be
/// allowed is denied whatever the guard said.
fn settle(
    decision: GuardDecision,
    refuse: Option<GuardReason>,
    deadline: tokio::time::Instant,
    stats: &Stats,
) -> GuardDecision {
    match (decision, refuse) {
        (GuardDecision::Allow, _) if tokio::time::Instant::now() >= deadline => {
            stats.guard_timeouts.fetch_add(1, Ordering::Relaxed);
            deny(GuardReason::GuardTimeout)
        }
        (GuardDecision::Allow, Some(reason)) => deny(reason),
        (d, _) => d,
    }
}

/// A spawned task that is aborted when its owner is dropped.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn malformed(method: &str, detail: &'static str) -> ControlPlaneOp {
    ControlPlaneOp::Malformed {
        method: method.to_owned(),
        detail,
    }
}

const fn deny(reason: GuardReason) -> GuardDecision {
    GuardDecision::Deny { reason }
}

fn allowed(log_annotations: HashMap<String, String>) -> InterceptorResult {
    InterceptorResult {
        allowed: true,
        reason: String::new(),
        status_code: String::new(),
        patches: Vec::new(),
        log_annotations,
    }
}

/// The reply: an allow carries `fort.decision` and `fort.op_id`; a deny `PERMISSION_DENIED`
/// with `fort: <code>`. Never a patch.
fn result(decision: GuardDecision, op_id: Option<OpId>) -> InterceptorResult {
    match decision {
        GuardDecision::Allow => {
            let mut a = HashMap::from([("fort.decision".to_owned(), "allow".to_owned())]);
            if let Some(id) = op_id {
                a.insert("fort.op_id".to_owned(), id.to_string());
            }
            allowed(a)
        }
        GuardDecision::Deny { reason } => InterceptorResult {
            allowed: false,
            reason: format!("fort: {reason}"),
            status_code: "PERMISSION_DENIED".to_owned(),
            patches: Vec::new(),
            log_annotations: HashMap::from([
                ("fort.decision".to_owned(), "deny".to_owned()),
                ("fort.reason".to_owned(), reason.code()),
            ]),
        },
    }
}

#[tonic::async_trait]
impl GatewayInterceptor for Service {
    async fn describe(
        &self,
        request: Request<DescribeRequest>,
    ) -> Result<Response<InterceptorManifest>, Status> {
        self.authenticate(&request)?;
        manifest::check_gateway(request.get_ref().gateway.as_ref())?;
        Ok(Response::new(manifest::manifest(
            self.role,
            &self.shared.cfg,
        )))
    }

    /// The catalogue (design/08 §2.5, M10c): only `fort` advertises `provider_profiles`, so the
    /// audit socket serves none. A catalogue that does not convert serves nothing.
    async fn snapshot_provider_profiles(
        &self,
        request: Request<ProviderProfileSnapshotRequest>,
    ) -> Result<Response<ProviderProfileSnapshot>, Status> {
        self.authenticate(&request)?;
        if self.role == InstanceRole::Audit {
            return Err(Status::unimplemented(
                "fort: the audit registration serves no provider profiles",
            ));
        }
        match self.shared.profiles.snapshot() {
            Ok(s) => Ok(Response::new(s)),
            Err(_) => Err(Status::internal(
                "fort: provider profile catalogue does not convert",
            )),
        }
    }

    async fn evaluate(
        &self,
        request: Request<InterceptorEvaluation>,
    ) -> Result<Response<InterceptorResult>, Status> {
        let _work = self.beats.requests.work();
        // The budget runs from receipt, the token check included (design/07 §3.11).
        let budget = self.shared.cfg.interceptor.handler_budget.get();
        let deadline = tokio::time::Instant::now() + budget;
        self.authenticate(&request)?;
        let e = request.into_inner();
        let r = match self.role {
            InstanceRole::Validate => self.validate(e, deadline).await,
            InstanceRole::Audit => self.audit(e),
        };
        Ok(Response::new(r))
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
