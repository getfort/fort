// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::pin::Pin;

use fort_core::identity::{Permission, Scope};
use fort_proto::v1::policy_service_server::PolicyService;
use fort_proto::v1::{
    ApplyBundleRequest, ApplyBundleResponse, BeginApplyStepUpRequest, BeginApplyStepUpResponse,
    BundleSource, CancelApplyStepUpRequest, CancelApplyStepUpResponse, DiffBundleRequest,
    DiffBundleResponse, ErrorCode, ExplainAgentRequest, ExplainAgentResponse,
    GetActiveBundleRequest, GetActiveBundleResponse, GetAgentRequest, GetApplyStepUpRequest,
    GetApplyStepUpResponse, GetRuleRequest, GetRuleResponse, ValidateBundleRequest,
    ValidateBundleResponse,
};
use hyper::body::Body as HttpBody;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::{Code, Request, Response, Status};
use tower::ServiceExt;

use crate::authz::layer_tests::{grpc, status_of};
use crate::authz::test_support::fixture;
use crate::authz::{AuthzLayer, METHOD_RULES, check_routes, rpc_name};
use crate::error::tests::detail_of;
use crate::services::identity::IdentityServiceApi;
use crate::services::ledger::LedgerServiceApi;
use crate::services::tool::ToolServiceApi;
use crate::{SERVICES, limited, policy_server, router, routes, shared};

#[tokio::test]
async fn rbac_003_runtime_rule_lookup() {
    // contract: RBAC-003 (every served route has a rule; an RPC missing from the table is refused)
    assert_eq!(check_routes(&SERVICES), Ok(()));
    assert_eq!(
        check_routes(&["fort.v1.NoSuchService"]),
        Err("fort.v1.NoSuchService".to_owned())
    );
    let f = fixture();
    let st = status_of(
        router(&f.deps)
            .oneshot(grpc(
                "/fort.v1.AgentService/NotInTheTable",
                &GetAgentRequest::default(),
                Some("Bearer 1"),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st.code(), Code::Unimplemented);
    assert_eq!(detail_of(&st).reason, "unknown_method");
    assert!(
        f.authn.seen.lock().unwrap().is_empty(),
        "refused before authentication"
    );
}

/// A framed empty message (a valid encoding of every request type) to the routes alone.
fn empty(path: &str) -> http::Request<Body> {
    http::Request::post(path)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Body::new(String::from("\0\0\0\0\0")))
        .unwrap()
}

#[tokio::test]
async fn api_router_covers_every_rpc() {
    // contract: RBAC-003
    // Every RPC of the generated permission table reaches its own handler.
    let api = fort_config::DaemonConfig::default().api;
    // M12d's, M12a2's, M05e's, M06g's and M07e3's RPCs are implemented: unwired (no
    // `ApiDeps::tools`, `tool_secrets`, `approvals`, `ledger` or `identity`), each answers
    // UNAVAILABLE.
    let tool_servers = [
        "/fort.v1.ToolService/ListToolServers",
        "/fort.v1.ToolService/GetToolServer",
        "/fort.v1.ToolService/GetToolLogs",
        "/fort.v1.ToolService/RestartTool",
        "/fort.v1.ToolService/ListToolSecrets",
        "/fort.v1.ToolService/PutToolSecret",
        "/fort.v1.ToolService/DeleteToolSecret",
    ];
    for rule in METHOD_RULES {
        let approvals = crate::services::approval::ApprovalServiceApi::default();
        let ledger = LedgerServiceApi::default();
        let identity = IdentityServiceApi::default();
        let provider = crate::services::provider::ProviderServiceApi::default();
        let routes = routes(
            &api,
            ToolServiceApi::default(),
            approvals,
            ledger,
            identity,
            provider,
            crate::services::local_admin::LocalAdminServiceApi::new(
                None,
                crate::authz::test_support::fixture().deps.denials.clone(),
            ),
            None,
            None,
        );
        let status = status_of(routes.oneshot(empty(rule.path)).await.unwrap()).await;
        if rule.path.starts_with("/fort.v1.LocalAdminService/") {
            // Root-only: a request that bypassed the authz layer has no caller, and the first
            // statement of the handler refuses it before anything else.
            assert_eq!(status.code(), Code::Internal, "{}", rule.path);
            continue;
        }
        let unwired = rule.path.starts_with("/fort.v1.ApprovalService/")
            || rule.path.starts_with("/fort.v1.LedgerService/")
            || rule.path.starts_with("/fort.v1.IdentityService/")
            || rule.path.starts_with("/fort.v1.ProviderService/")
            || rule.path.ends_with("ApplyStepUp");
        if unwired || tool_servers.contains(&rule.path) {
            assert_eq!(status.code(), Code::Unavailable, "{}", rule.path);
            continue;
        }
        assert_eq!(status.code(), Code::Unimplemented, "{}", rule.path);
        let detail = detail_of(&status);
        assert_eq!(detail.reason, "not_implemented");
        assert_eq!(
            detail.message,
            format!("{} is not implemented", rpc_name(rule.path))
        );
    }
    let in_table: BTreeSet<&str> = METHOD_RULES
        .iter()
        .filter_map(|r| r.path.trim_start_matches('/').split('/').next())
        .collect();
    assert_eq!(in_table, SERVICES.into_iter().collect());
}

/// A `PolicyService` whose `GetActiveBundle` returns a 5 MiB source.
struct Big;

const SOURCE: usize = 5 * 1024 * 1024;

#[tonic::async_trait]
impl PolicyService for Big {
    async fn get_active_bundle(
        &self,
        _: Request<GetActiveBundleRequest>,
    ) -> Result<Response<GetActiveBundleResponse>, Status> {
        Ok(Response::new(GetActiveBundleResponse {
            source: Some(BundleSource {
                archive: vec![1; SOURCE],
                ..BundleSource::default()
            }),
            ..GetActiveBundleResponse::default()
        }))
    }
    async fn validate_bundle(
        &self,
        _: Request<ValidateBundleRequest>,
    ) -> Result<Response<ValidateBundleResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn diff_bundle(
        &self,
        _: Request<DiffBundleRequest>,
    ) -> Result<Response<DiffBundleResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn get_rule(
        &self,
        _: Request<GetRuleRequest>,
    ) -> Result<Response<GetRuleResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn explain_agent(
        &self,
        _: Request<ExplainAgentRequest>,
    ) -> Result<Response<ExplainAgentResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn begin_apply_step_up(
        &self,
        _: Request<BeginApplyStepUpRequest>,
    ) -> Result<Response<BeginApplyStepUpResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn get_apply_step_up(
        &self,
        _: Request<GetApplyStepUpRequest>,
    ) -> Result<Response<GetApplyStepUpResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn cancel_apply_step_up(
        &self,
        _: Request<CancelApplyStepUpRequest>,
    ) -> Result<Response<CancelApplyStepUpResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn apply_bundle(
        &self,
        _: Request<ApplyBundleRequest>,
    ) -> Result<Response<ApplyBundleResponse>, Status> {
        Err(Status::unimplemented(""))
    }
}

/// The body's data length and its final status.
async fn drain(resp: http::Response<Body>) -> (usize, Status) {
    if let Some(st) = Status::from_header_map(resp.headers()) {
        return (0, st);
    }
    let mut body = resp.into_body();
    let mut len = 0;
    loop {
        match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(f)) => match f.into_trailers() {
                Ok(t) => return (len, Status::from_header_map(&t).unwrap()),
                Err(f) => len += f.into_data().map_or(0, |d| d.len()),
            },
            other => panic!("body ended without trailers: {}", other.is_some()),
        }
    }
}

#[tokio::test]
async fn api_009_large_bundle_source_response() {
    // contract: API-009 (PolicyService may return a full bundle source; other services keep the
    // 4 MiB response limit, refused with an ErrorDetail)
    let f = fixture();
    f.authz.grant(1, Permission::PolicyRead, Scope::Global);
    let api = &f.deps.config.api;
    let path = "/fort.v1.PolicyService/GetActiveBundle";
    let req = || {
        grpc(
            path,
            &GetActiveBundleRequest {
                project: String::new(),
                include_source: true,
            },
            Some("Bearer 1"),
        )
    };
    let layer = AuthzLayer::new(std::sync::Arc::new(shared(
        &f.deps,
        crate::authz::Entry::Network,
    )));
    let wide = tower::Layer::layer(&layer, tonic::service::Routes::new(policy_server(Big, api)));
    let (len, st) = drain(wide.oneshot(req()).await.unwrap()).await;
    assert_eq!(st.code(), Code::Ok);
    assert!(len > SOURCE, "the whole source arrived");
    let narrow = tower::Layer::layer(
        &layer,
        tonic::service::Routes::new(limited(
            fort_proto::v1::policy_service_server::PolicyServiceServer::new(Big),
            api,
        )),
    );
    let (_, st) = drain(narrow.oneshot(req()).await.unwrap()).await;
    assert_eq!(st.code(), Code::ResourceExhausted);
    assert_eq!(detail_of(&st).code, ErrorCode::PayloadTooLarge as i32);
}

/// `RunProbe`'s server deadline is `probe.run_timeout_secs`, so the RPC and the runner share one
/// budget (design/16 §5; M16b).
// contract: TRU-003
#[tokio::test]
async fn the_probe_run_deadline_follows_the_config() {
    use std::sync::Arc;
    use std::time::Duration;

    use fort_config::DaemonConfig;
    use fort_core::SystemClock;

    use crate::ApiDeps;
    use crate::authz::test_support::FakeScopes;

    let build = |cfg: DaemonConfig| {
        let f = fixture();
        ApiDeps::new(
            Arc::new(cfg),
            f.authn.clone(),
            f.authz.clone(),
            Arc::new(FakeScopes::default()),
            f.sink.clone(),
            Arc::new(SystemClock),
        )
    };
    let mut cfg = DaemonConfig::default();
    assert_eq!(build(cfg.clone()).probe_run_timeout, Duration::from_mins(4));
    cfg.probe.run_timeout_secs = 600;
    assert_eq!(build(cfg).probe_run_timeout, Duration::from_mins(10));
}
