#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use fort_core::identity::{Permission, Scope};
use fort_proto::v1::tool_service_server::{ToolService, ToolServiceServer};
use fort_proto::v1::{
    DeleteToolSecretRequest, DeleteToolSecretResponse, ErrorCode, GetToolLogsRequest,
    GetToolLogsResponse, GetToolServerRequest, GetToolServerResponse, ListToolSecretsRequest,
    ListToolSecretsResponse, ListToolServersRequest, ListToolServersResponse, PutToolSecretRequest,
    PutToolSecretResponse, RestartToolRequest, RestartToolResponse, ToolSecretHeader,
    put_tool_secret_request,
};
use hyper::body::{Body as HttpBody, Bytes, Frame};
use tonic::service::Routes;
use tonic::{Code, Request, Response, Status, Streaming};
use tower::{Layer as _, ServiceExt as _};

use super::super::layer_tests::{frame, raw, status_of};
use super::super::test_support::{SRE, fixture, project};
use super::*;
use crate::error::tests::detail_of;

/// A body of some data frames, then these trailers.
struct WithTrailers(Vec<Bytes>, Option<HeaderMap>);

impl HttpBody for WithTrailers {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if !self.0.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(self.0.remove(0)))));
        }
        Poll::Ready(self.1.take().map(|t| Ok(Frame::trailers(t))))
    }
}

async fn trailers_of(resp: http::Response<Body>) -> HeaderMap {
    let mut body = resp.into_body();
    loop {
        match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(f)) => {
                if let Ok(t) = f.into_trailers() {
                    return t;
                }
            }
            _ => panic!("no trailers"),
        }
    }
}

#[tokio::test]
async fn api_005_framework_statuses_normalised() {
    // contract: API-005 (framework statuses get an ErrorDetail; their raw text is dropped)
    // A malformed Health request is refused by the layer with a detail.
    let f = fixture();
    let router = crate::router(&f.deps);
    let st = status_of(
        router
            .oneshot(raw(
                "/fort.v1.SystemService/Health",
                vec![0, 0, 0, 0, 2, 0xff, 0xff],
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st.code(), Code::InvalidArgument);
    assert_eq!(detail_of(&st).code, ErrorCode::InvalidRequest as i32);

    // Bare statuses in the headers (trailers-only) are rewritten.
    for (bare, code) in [
        (
            Status::out_of_range("raw text: decoded message length too large"),
            Code::ResourceExhausted,
        ),
        (
            Status::internal("raw text from the runtime"),
            Code::Internal,
        ),
        (Status::invalid_argument("raw text"), Code::InvalidArgument),
    ] {
        let st = status_of(normalize(bare.into_http::<Body>(), |_| {})).await;
        assert_eq!(st.code(), code);
        assert!(!st.message().contains("raw text"));
        assert!(detail_of(&st).code != 0);
    }
    // …and in the trailers, reporting the final code.
    let mut t = HeaderMap::new();
    t.insert(
        "grpc-status",
        http::HeaderValue::from(Code::OutOfRange as i32),
    );
    t.insert("grpc-message", http::HeaderValue::from_static("raw text"));
    let resp = http::Response::new(WithTrailers(
        vec![Bytes::from_static(b"\0\0\0\0\0")],
        Some(t),
    ));
    let seen = Arc::new(std::sync::Mutex::new(None));
    let s = seen.clone();
    let trailers = trailers_of(normalize(resp, move |c| *s.lock().unwrap() = Some(c))).await;
    let st = Status::from_header_map(&trailers).unwrap();
    assert_eq!(st.code(), Code::ResourceExhausted);
    assert!(!st.message().contains("raw text"));
    assert_eq!(detail_of(&st).code, ErrorCode::PayloadTooLarge as i32);
    assert_eq!(*seen.lock().unwrap(), Some(Code::ResourceExhausted));
    // A status that already carries details passes unchanged.
    let ours = Status::from(ApiError::NotFound);
    let st = status_of(normalize(ours.clone().into_http::<Body>(), |_| {})).await;
    assert_eq!((st.code(), st.message()), (ours.code(), ours.message()));
}

/// A `ToolService` whose `PutToolSecret` drains its stream.
struct Drain;

#[tonic::async_trait]
impl ToolService for Drain {
    type GetToolLogsStream = tonic::codegen::BoxStream<GetToolLogsResponse>;

    async fn put_tool_secret(
        &self,
        r: Request<Streaming<PutToolSecretRequest>>,
    ) -> Result<Response<PutToolSecretResponse>, Status> {
        let mut s = r.into_inner();
        while s.message().await?.is_some() {}
        Ok(Response::new(PutToolSecretResponse::default()))
    }
    async fn list_tool_servers(
        &self,
        _: Request<ListToolServersRequest>,
    ) -> Result<Response<ListToolServersResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn get_tool_server(
        &self,
        _: Request<GetToolServerRequest>,
    ) -> Result<Response<GetToolServerResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn list_tool_secrets(
        &self,
        _: Request<ListToolSecretsRequest>,
    ) -> Result<Response<ListToolSecretsResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn delete_tool_secret(
        &self,
        _: Request<DeleteToolSecretRequest>,
    ) -> Result<Response<DeleteToolSecretResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn get_tool_logs(
        &self,
        _: Request<GetToolLogsRequest>,
    ) -> Result<Response<Self::GetToolLogsStream>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn restart_tool(
        &self,
        _: Request<RestartToolRequest>,
    ) -> Result<Response<RestartToolResponse>, Status> {
        Err(Status::unimplemented(""))
    }
}

#[tokio::test]
async fn api_009_later_stream_frame_too_large() {
    // contract: API-009 (a later client-stream message over 4 MiB is RESOURCE_EXHAUSTED, with
    // an ErrorDetail)
    let f = fixture();
    f.authz
        .grant(1, Permission::ToolsManage, Scope::Project(project(SRE)));
    let routes = Routes::new(crate::limited(
        ToolServiceServer::new(Drain),
        &f.deps.config.api,
    ));
    let svc = super::super::AuthzLayer::new(Arc::new(crate::shared(
        &f.deps,
        crate::authz::Entry::Network,
    )))
    .layer(routes);
    let header = PutToolSecretRequest {
        part: Some(put_tool_secret_request::Part::Header(ToolSecretHeader {
            project: "sre".into(),
            name: "token".into(),
            ..ToolSecretHeader::default()
        })),
    };
    let path = "/fort.v1.ToolService/PutToolSecret";
    // A small second frame is fine…
    let mut ok = frame(&header);
    ok.extend(frame(&PutToolSecretRequest {
        part: Some(put_tool_secret_request::Part::Chunk(vec![1; 10].into())),
    }));
    let resp = svc
        .clone()
        .oneshot(raw(path, ok, Some("Bearer 1")))
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let trailers = trailers_of(resp).await;
    assert_eq!(Status::from_header_map(&trailers).unwrap().code(), Code::Ok);
    // …one announcing more than 4 MiB is refused before it is read.
    let mut big = frame(&header);
    big.extend([0]);
    big.extend((4 * 1024 * 1024 + 1u32).to_be_bytes());
    let resp = svc.oneshot(raw(path, big, Some("Bearer 1"))).await.unwrap();
    let st = match Status::from_header_map(resp.headers()) {
        Some(st) => st,
        None => Status::from_header_map(&trailers_of(resp).await).unwrap(),
    };
    assert_eq!(st.code(), Code::ResourceExhausted);
    assert_eq!(detail_of(&st).code, ErrorCode::PayloadTooLarge as i32);
}
