//! A gRPC client of fortd's API over the admin socket, where fortd's own group is the
//! break-glass admin (design/11 §2.2), as `fort` on the host uses it.

use std::path::Path;

use fort_proto::v1::policy_service_client::PolicyServiceClient;
use fort_proto::v1::{ApplyBundleRequest, ApplyBundleResponse, BundleFormat, BundleSource};
use hyper_util::rt::TokioIo;
use tonic::transport::{Channel, Endpoint, Uri};

/// A channel to the admin socket at `path`.
pub(crate) async fn admin(path: &Path) -> Channel {
    let path = path.to_owned();
    let connector = tower::service_fn(move |_: Uri| {
        let path = path.clone();
        async move {
            tokio::net::UnixStream::connect(path)
                .await
                .map(TokioIo::new)
        }
    });
    Endpoint::from_static("http://admin.sock")
        .connect_with_connector(connector)
        .await
        .unwrap()
}

/// `ApplyBundle` of `tar` over `expected` (the active bundle's hash, "" for none).
pub(crate) async fn apply(
    ch: &Channel,
    tar: Vec<u8>,
    expected: &str,
) -> Result<ApplyBundleResponse, tonic::Status> {
    apply_with(ch, tar, expected, false).await
}

/// [`apply`], with the removal of projects confirmed when `allow_removals` (API-012).
pub(crate) async fn apply_with(
    ch: &Channel,
    tar: Vec<u8>,
    expected: &str,
    allow_removals: bool,
) -> Result<ApplyBundleResponse, tonic::Status> {
    let req = ApplyBundleRequest {
        bundle: Some(BundleSource {
            format: BundleFormat::Tar.into(),
            archive: tar,
        }),
        expected_active_bundle_hash: expected.to_owned(),
        dry_run: false,
        request_id: String::new(),
        allow_removals,
        step_up_challenge_id: String::new(),
    };
    PolicyServiceClient::new(ch.clone())
        .apply_bundle(req)
        .await
        .map(tonic::Response::into_inner)
}

/// A TLS channel to `api.listen`, trusting the install's CA.
pub(crate) async fn tls(addr: std::net::SocketAddr, ca_pem: &str) -> Channel {
    use tonic::transport::{Certificate, ClientTlsConfig};
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_pem))
        .domain_name("127.0.0.1");
    Endpoint::from_shared(format!("https://{addr}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

/// `WhoAmI` with `token` as the bearer; the principal id on success.
pub(crate) async fn whoami(ch: &Channel, token: &str) -> Result<String, tonic::Status> {
    use fort_proto::v1::WhoAmIRequest;
    use fort_proto::v1::identity_service_client::IdentityServiceClient;
    let mut req = tonic::Request::new(WhoAmIRequest::default());
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let out = IdentityServiceClient::new(ch.clone())
        .who_am_i(req)
        .await?
        .into_inner();
    Ok(out.principal.map(|p| p.id).unwrap_or_default())
}

/// `DisablePrincipal` over `ch`.
pub(crate) async fn disable(ch: &Channel, principal_id: &str) -> Result<(), tonic::Status> {
    use fort_proto::v1::DisablePrincipalRequest;
    use fort_proto::v1::identity_service_client::IdentityServiceClient;
    let req = DisablePrincipalRequest {
        principal_id: principal_id.to_owned(),
    };
    IdentityServiceClient::new(ch.clone())
        .disable_principal(req)
        .await
        .map(|_| ())
}

/// `BindRole` of `role` at global scope to user `user_id`, over `ch`.
pub(crate) async fn bind_global(
    ch: &Channel,
    role: &str,
    user_id: &str,
) -> Result<(), tonic::Status> {
    bind(ch, role, "global", user_id).await
}

/// `BindRole` of `role` at `scope` (`global` or `project:<ULID>`, as written) to user
/// `user_id`, over `ch`.
pub(crate) async fn bind(
    ch: &Channel,
    role: &str,
    scope: &str,
    user_id: &str,
) -> Result<(), tonic::Status> {
    use fort_proto::v1::identity_service_client::IdentityServiceClient;
    use fort_proto::v1::subject::Kind;
    use fort_proto::v1::{BindRoleRequest, RoleBinding, Subject};
    let binding = RoleBinding {
        role: role.to_owned(),
        scope: scope.to_owned(),
        subject: Some(Subject {
            kind: Some(Kind::UserId(user_id.to_owned())),
        }),
        ..RoleBinding::default()
    };
    let req = BindRoleRequest {
        binding: Some(binding),
    };
    IdentityServiceClient::new(ch.clone())
        .bind_role(req)
        .await
        .map(|_| ())
}

/// `QueryLedger` of agent `agent_id`'s stream with `token` as the bearer, as `whoami` sends it.
pub(crate) async fn query_agent_ledger(
    ch: &Channel,
    token: &str,
    agent_id: &str,
) -> Result<(), tonic::Status> {
    use fort_proto::v1::QueryLedgerRequest;
    use fort_proto::v1::ledger_service_client::LedgerServiceClient;
    let mut req = tonic::Request::new(QueryLedgerRequest {
        agent_id: agent_id.to_owned(),
        ..QueryLedgerRequest::default()
    });
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    LedgerServiceClient::new(ch.clone())
        .query_ledger(req)
        .await
        .map(drop)
}

/// `request` with `token` as the bearer.
fn bearer<T>(msg: T, token: &str) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

/// `GetCheckpoint` (the latest) of agent `agent_id`'s stream; the signed checkpoint on success.
pub(crate) async fn get_checkpoint(
    ch: &Channel,
    token: &str,
    agent_id: &str,
) -> Result<fort_proto::v1::SignedCheckpoint, tonic::Status> {
    use fort_proto::v1::GetCheckpointRequest;
    use fort_proto::v1::ledger_service_client::LedgerServiceClient;
    let req = bearer(
        GetCheckpointRequest {
            stream_id: format!("agent:{agent_id}"),
            seq: 0,
        },
        token,
    );
    let got = LedgerServiceClient::new(ch.clone())
        .get_checkpoint(req)
        .await?;
    got.into_inner()
        .checkpoint
        .ok_or_else(|| tonic::Status::internal("no checkpoint in the answer"))
}

/// `VerifyRange` over the whole of agent `agent_id`'s stream; the report on success.
pub(crate) async fn verify_range(
    ch: &Channel,
    token: &str,
    agent_id: &str,
) -> Result<fort_proto::v1::VerifyReport, tonic::Status> {
    use fort_proto::v1::VerifyRangeRequest;
    use fort_proto::v1::ledger_service_client::LedgerServiceClient;
    let req = bearer(
        VerifyRangeRequest {
            stream_id: format!("agent:{agent_id}"),
            from_seq: 0,
            to_seq: 0,
        },
        token,
    );
    let got = LedgerServiceClient::new(ch.clone())
        .verify_range(req)
        .await?;
    got.into_inner()
        .report
        .ok_or_else(|| tonic::Status::internal("no report in the answer"))
}

/// `QueryLedger` restricted to project `project`'s streams.
pub(crate) async fn query_project_ledger(
    ch: &Channel,
    token: &str,
    project: &str,
) -> Result<(), tonic::Status> {
    use fort_proto::v1::QueryLedgerRequest;
    use fort_proto::v1::ledger_service_client::LedgerServiceClient;
    let req = bearer(
        QueryLedgerRequest {
            project_id: project.to_owned(),
            ..QueryLedgerRequest::default()
        },
        token,
    );
    LedgerServiceClient::new(ch.clone())
        .query_ledger(req)
        .await
        .map(drop)
}

/// `ExportLedger` of agent `agent_id`'s stream: Ok once the first chunk arrives.
pub(crate) async fn export_agent_ledger(
    ch: &Channel,
    token: &str,
    agent_id: &str,
) -> Result<(), tonic::Status> {
    use fort_proto::v1::ExportLedgerRequest;
    use fort_proto::v1::ledger_service_client::LedgerServiceClient;
    let req = bearer(
        ExportLedgerRequest {
            stream_ids: vec![format!("agent:{agent_id}")],
            ..ExportLedgerRequest::default()
        },
        token,
    );
    let mut stream = LedgerServiceClient::new(ch.clone())
        .export_ledger(req)
        .await?
        .into_inner();
    stream.message().await.map(drop)
}

/// `GetAgent` of agent `agent_id`.
pub(crate) async fn get_agent(
    ch: &Channel,
    token: &str,
    agent_id: &str,
) -> Result<(), tonic::Status> {
    use fort_proto::v1::GetAgentRequest;
    use fort_proto::v1::agent_service_client::AgentServiceClient;
    let req = bearer(
        GetAgentRequest {
            agent_id: agent_id.to_owned(),
        },
        token,
    );
    AgentServiceClient::new(ch.clone())
        .get_agent(req)
        .await
        .map(drop)
}
