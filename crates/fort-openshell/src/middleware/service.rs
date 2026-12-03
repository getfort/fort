//! The `SupervisorMiddleware` gRPC service: each RPC verifies its caller (design/02 §2.4) and
//! hands over to its module.

use std::pin::Pin;
use std::sync::Arc;

use fort_core::gate::GateDecision;
use fort_core::reason::codes;
use tonic::codegen::tokio_stream::Stream;
use tonic::{Request, Response, Status, Streaming};

use super::evaluate::{self, Refusal};
use super::jwt::{self, AuthFailure, CallerKind};
use super::server::Shared;
use super::{describe, validate};
use crate::pb::openshell::middleware::v1::supervisor_middleware_server::SupervisorMiddleware;
use crate::pb::openshell::middleware::v1::{
    HttpRequestEvaluation, HttpRequestResult, MiddlewareDescribeRequest, MiddlewareManifest,
    ValidateConfigRequest, ValidateConfigResponse, WebSocketSessionEvent,
    WebSocketSessionEventResult,
};

/// The service, sharing the shell's state.
pub(crate) struct Service(pub(crate) Arc<Shared>);

impl Service {
    fn caller<T>(
        &self,
        req: &Request<T>,
        allowed: &[CallerKind],
    ) -> Result<jwt::VerifiedCaller, Status> {
        let s = &self.0;
        jwt::verify(
            req.metadata(),
            &s.keys.get(),
            &s.cfg.jwt,
            s.deps.clock.now(),
            allowed,
        )
        .map_err(AuthFailure::status)
    }
}

type WebSocketResults =
    Pin<Box<dyn Stream<Item = Result<WebSocketSessionEventResult, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl SupervisorMiddleware for Service {
    async fn describe(
        &self,
        request: Request<MiddlewareDescribeRequest>,
    ) -> Result<Response<MiddlewareManifest>, Status> {
        describe::check_gateway(request.get_ref().gateway.as_ref())?;
        self.caller(&request, &[CallerKind::Gateway, CallerKind::Supervisor])?;
        Ok(Response::new(describe::manifest(&self.0.cfg)))
    }

    async fn validate_config(
        &self,
        request: Request<ValidateConfigRequest>,
    ) -> Result<Response<ValidateConfigResponse>, Status> {
        self.caller(&request, &[CallerKind::Gateway])?;
        let s = &self.0;
        Ok(Response::new(validate::validate(
            &s.cfg,
            s.deps.registry.as_ref(),
            request.get_ref(),
        )))
    }

    async fn evaluate_http_request(
        &self,
        request: Request<HttpRequestEvaluation>,
    ) -> Result<Response<HttpRequestResult>, Status> {
        let s = &self.0;
        // The whole evaluation, from receipt, gets `gate.deadline` (design/02 §6.3).
        let deadline = tokio::time::Instant::now() + s.cfg.deadline.get();
        let received_at = s.deps.clock.monotonic();
        let caller = self.caller(&request, &[CallerKind::Supervisor])?;
        let Some(_inflight) = s.drain.enter() else {
            return Ok(Response::new(evaluate::deny(&codes::FAIL_DRAINING)));
        };
        let egress = match evaluate::to_request(&s.cfg, request.into_inner(), &caller, received_at)
        {
            Ok(egress) => egress,
            Err(Refusal::Status(status)) => return Err(status),
            Err(Refusal::Deny(code)) => return Ok(Response::new(evaluate::deny(&code))),
        };
        let headers = egress.headers.clone();
        let decision = tokio::time::timeout_at(deadline, s.deps.gate.evaluate(egress))
            .await
            .unwrap_or_else(|_| GateDecision::deny(codes::FAIL_TIMEOUT));
        if s.drain.is_closed() {
            return Ok(Response::new(evaluate::deny(&codes::FAIL_DRAINING)));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(Response::new(evaluate::deny(&codes::FAIL_TIMEOUT)));
        }
        Ok(Response::new(evaluate::to_result(decision, &headers)))
    }

    // The stubs are generated with defaults (M08a's fake gateway), so a streaming RPC returns
    // its boxed stream directly instead of naming an associated type.
    async fn evaluate_web_socket_session(
        &self,
        _request: Request<Streaming<WebSocketSessionEvent>>,
    ) -> Result<Response<WebSocketResults>, Status> {
        Err(Status::unimplemented("Fort registers no WebSocket binding"))
    }
}
