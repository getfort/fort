//! Admin-socket calls the lifecycle tests make (SPA-464), beside `api.rs`.

use fort_core::runtime::OpId;
use fort_proto::v1::agent_service_client::AgentServiceClient;
use fort_proto::v1::project_service_client::ProjectServiceClient;
use fort_proto::v1::provider_service_client::ProviderServiceClient;
use fort_proto::v1::tool_service_client::ToolServiceClient;
use fort_proto::v1::{
    CreateProjectRequest, CredentialMode, GetToolLogsRequest, GetToolLogsResponse,
    ListToolServersRequest, ProviderKind, PutToolSecretRequest, RegisterHeader,
    RegisterProviderRequest, SecretField, SecretPart, ToolSecretHeader, ToolSecretKind, ToolServer,
    WatchAgentsRequest, WatchAgentsResponse, put_tool_secret_request, register_provider_request,
};
use tonic::transport::Channel;
use tonic::{Status, Streaming};

/// Awaits `fut` for up to 30 s: a call that never answers fails the test, with `what` named,
/// instead of hanging it.
pub(crate) async fn within<T>(what: &str, fut: impl std::future::Future<Output = T>) -> T {
    let answer = tokio::time::timeout(std::time::Duration::from_secs(30), fut).await;
    answer.unwrap_or_else(|_| panic!("{what} did not answer within 30 s"))
}

/// A fresh `UUIDv4` request id.
pub(crate) fn rid() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).unwrap();
    OpId::from_random(b).to_string()
}

pub(crate) async fn create_project(ch: &Channel, name: &str) -> Result<(), Status> {
    let req = CreateProjectRequest {
        name: name.to_owned(),
        request_id: rid(),
    };
    ProjectServiceClient::new(ch.clone())
        .create_project(req)
        .await
        .map(drop)
}

/// `PutToolSecret` of `value` as secret `name` of `project` (one header, one chunk).
pub(crate) async fn put_secret(
    ch: &Channel,
    project: &str,
    name: &str,
    value: &[u8],
) -> Result<u32, Status> {
    let header = ToolSecretHeader {
        project: project.to_owned(),
        name: name.to_owned(),
        kind: ToolSecretKind::Opaque.into(),
        request_id: rid(),
    };
    let parts = vec![
        PutToolSecretRequest {
            part: Some(put_tool_secret_request::Part::Header(header)),
        },
        PutToolSecretRequest {
            part: Some(put_tool_secret_request::Part::Chunk(value.to_vec().into())),
        },
    ];
    let got = ToolServiceClient::new(ch.clone())
        .put_tool_secret(futures_util::stream::iter(parts))
        .await?;
    Ok(got.into_inner().secret.map_or(0, |s| s.version))
}

/// `RegisterProvider` of an Anthropic provider `name` with an API key.
pub(crate) async fn register_provider(
    ch: &Channel,
    project: &str,
    name: &str,
) -> Result<(), Status> {
    let kind = prost_types::Value {
        kind: Some(prost_types::value::Kind::StringValue(
            "anthropic".to_owned(),
        )),
    };
    let header = RegisterHeader {
        project: project.to_owned(),
        name: name.to_owned(),
        kind: ProviderKind::Anthropic.into(),
        mode: CredentialMode::ApiKey.into(),
        params: Some(prost_types::Struct {
            fields: [("kind".to_owned(), kind)].into(),
        }),
        request_id: rid(),
    };
    let secret = SecretPart {
        field: SecretField::ApiKey.into(),
        chunk: b"test-api-key-0123456789".to_vec().into(),
    };
    let parts = vec![
        RegisterProviderRequest {
            msg: Some(register_provider_request::Msg::Header(header)),
        },
        RegisterProviderRequest {
            msg: Some(register_provider_request::Msg::Secret(secret)),
        },
    ];
    ProviderServiceClient::new(ch.clone())
        .register_provider(futures_util::stream::iter(parts))
        .await
        .map(drop)
}

pub(crate) async fn tool_servers(ch: &Channel, project: &str) -> Result<Vec<ToolServer>, Status> {
    let req = ListToolServersRequest {
        project: project.to_owned(),
        ..ListToolServersRequest::default()
    };
    let got = ToolServiceClient::new(ch.clone())
        .list_tool_servers(req)
        .await?;
    Ok(got.into_inner().tool_servers)
}

pub(crate) async fn watch_agents(ch: &Channel) -> Result<Streaming<WatchAgentsResponse>, Status> {
    let got = AgentServiceClient::new(ch.clone())
        .watch_agents(WatchAgentsRequest::default())
        .await?;
    Ok(got.into_inner())
}

pub(crate) async fn tool_logs(
    ch: &Channel,
    id: &str,
    follow: bool,
) -> Result<Streaming<GetToolLogsResponse>, Status> {
    let req = GetToolLogsRequest {
        tool_server_id: id.to_owned(),
        follow,
        ..GetToolLogsRequest::default()
    };
    let got = ToolServiceClient::new(ch.clone())
        .get_tool_logs(req)
        .await?;
    Ok(got.into_inner())
}

pub(crate) async fn agents(ch: &Channel) -> Result<Vec<fort_proto::v1::Agent>, Status> {
    let got = AgentServiceClient::new(ch.clone())
        .list_agents(fort_proto::v1::ListAgentsRequest::default())
        .await?;
    Ok(got.into_inner().agents)
}
