//! Shared helpers for the fake server's tests: an mTLS client, request builders and a
//! recording test interceptor served over TCP or a Unix socket.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Server};
use tonic::{Request, Response, Status};

use super::{FakeOpenShellServer, FakeServerOptions};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::gateway_interceptor::v1 as gi;
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;
pub(super) use v1::open_shell_client::OpenShellClient;

pub(super) const WS: &str = "billing";

pub(super) async fn server() -> FakeOpenShellServer {
    FakeOpenShellServer::start(FakeServerOptions::default())
        .await
        .unwrap()
}

/// Which client certificate to present.
#[derive(Clone, Copy)]
pub(super) enum Who {
    Operator,
    User,
    Nobody,
}

pub(super) async fn client_as(s: &FakeOpenShellServer, who: Who) -> OpenShellClient<Channel> {
    let c = s.certs();
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&c.ca_pem))
        .domain_name(c.server_name.clone());
    tls = match who {
        Who::Operator => tls.identity(Identity::from_pem(
            &c.operator_cert_pem,
            &c.operator_key_pem,
        )),
        Who::User => tls.identity(Identity::from_pem(&c.user_cert_pem, &c.user_key_pem)),
        Who::Nobody => tls,
    };
    let channel = Endpoint::from_shared(s.endpoint())
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    OpenShellClient::new(channel)
}

pub(super) async fn client(s: &FakeOpenShellServer) -> OpenShellClient<Channel> {
    client_as(s, Who::Operator).await
}

#[allow(clippy::unnecessary_wraps, reason = "fills an `Option` field")]
pub(super) fn ws(name: &str) -> Option<dm::WorkspaceSelector> {
    Some(dm::WorkspaceSelector {
        selection: Some(dm::workspace_selector::Selection::Workspace(
            name.to_owned(),
        )),
    })
}

#[allow(clippy::unnecessary_wraps, reason = "fills an `Option` field")]
pub(super) fn all_ws() -> Option<dm::WorkspaceSelector> {
    Some(dm::WorkspaceSelector {
        selection: Some(dm::workspace_selector::Selection::AllWorkspaces(
            dm::AllWorkspaces {},
        )),
    })
}

pub(super) async fn workspace(c: &mut OpenShellClient<Channel>, name: &str) {
    let req = v1::CreateWorkspaceRequest {
        name: name.to_owned(),
        ..Default::default()
    };
    c.create_workspace(req).await.unwrap();
}

pub(super) fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

pub(super) fn policy(read_write: &[&str], egress: &str) -> sb::SandboxPolicy {
    sb::SandboxPolicy {
        version: 1,
        filesystem: Some(sb::FilesystemPolicy {
            read_write: read_write.iter().map(|p| (*p).to_owned()).collect(),
            ..Default::default()
        }),
        process: Some(sb::ProcessPolicy {
            run_as_user: "sandbox".to_owned(),
            ..Default::default()
        }),
        network_policies: HashMap::from([(egress.to_owned(), sb::NetworkPolicyRule::default())]),
        ..Default::default()
    }
}

pub(super) fn create(
    name: &str,
    request_id: &str,
    labels: &[(&str, &str)],
) -> v1::CreateSandboxRequest {
    v1::CreateSandboxRequest {
        workspace_scope: ws(WS),
        name: name.to_owned(),
        labels: map(labels),
        annotations: map(&[("fort.io/op-id", request_id)]),
        request_id: request_id.to_owned(),
        spec: Some(v1::SandboxSpec {
            policy: Some(policy(&["/tmp"], "arc_egress_a")),
            providers: vec!["github".to_owned()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A server with workspace [`WS`] and one sandbox `name`.
pub(super) async fn with_sandbox(name: &str) -> (FakeOpenShellServer, OpenShellClient<Channel>) {
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create(name, "11111111-0000-4000-8000-000000000001", &[]))
        .await
        .unwrap();
    (s, c)
}

/// What the test interceptor received.
#[derive(Clone, Debug)]
pub(super) struct Seen {
    pub method: String,
    pub binding_id: String,
    pub validate: bool,
    pub principal: HashMap<String, String>,
    pub json: prost_types::Struct,
    pub bearer: Option<String>,
}

/// A recording `GatewayInterceptor`: allows unless `deny`, waits `delay` on post-commit.
#[derive(Clone, Default)]
pub(super) struct TestInterceptor {
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub deny: bool,
    /// Validations still to deny before allowing (on top of `deny`).
    pub deny_next: Arc<std::sync::atomic::AtomicU32>,
    /// Post-commit answers after this long.
    pub delay: Duration,
    /// Validate answers after this long.
    pub validate_delay: Duration,
    /// Notified when a post-commit evaluation arrives.
    pub post_commit_entered: Arc<tokio::sync::Notify>,
}

#[tonic::async_trait]
impl gi::gateway_interceptor_server::GatewayInterceptor for TestInterceptor {
    async fn evaluate(
        &self,
        req: Request<gi::InterceptorEvaluation>,
    ) -> Result<Response<gi::InterceptorResult>, Status> {
        let bearer = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let e = req.into_inner();
        let (validate, json) = match e.phase {
            Some(gi::interceptor_evaluation::Phase::Validate(v)) => {
                (true, v.proposed_operation.unwrap_or_default())
            }
            Some(gi::interceptor_evaluation::Phase::PostCommit(p)) => {
                (false, p.committed_response.unwrap_or_default())
            }
            _ => (false, prost_types::Struct::default()),
        };
        self.seen.lock().unwrap().push(Seen {
            method: e.method,
            binding_id: e.binding_id,
            validate,
            principal: e.principal,
            json,
            bearer,
        });
        if !validate {
            self.post_commit_entered.notify_one();
        }
        let wait = if validate {
            self.validate_delay
        } else {
            self.delay
        };
        tokio::time::sleep(wait).await;
        let counted = validate
            && self
                .deny_next
                .fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| n.checked_sub(1),
                )
                .is_ok();
        let deny = (self.deny && validate) || counted;
        Ok(Response::new(gi::InterceptorResult {
            allowed: !deny,
            reason: if deny {
                "denied by test".to_owned()
            } else {
                String::new()
            },
            ..Default::default()
        }))
    }
}

/// Serves `i` on `127.0.0.1:0`; returns its `http://` endpoint.
pub(super) async fn serve_tcp(i: TestInterceptor) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let svc = gi::gateway_interceptor_server::GatewayInterceptorServer::new(i);
    tokio::spawn(
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
    );
    format!("http://{addr}")
}

struct UnixIncoming(tokio::net::UnixListener);

impl futures_core::Stream for UnixIncoming {
    type Item = std::io::Result<tokio::net::UnixStream>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_accept(cx).map(|r| Some(r.map(|(s, _)| s)))
    }
}

/// Serves `i` on a Unix socket at `path`.
pub(super) fn serve_unix(i: TestInterceptor, path: &Path) {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let svc = gi::gateway_interceptor_server::GatewayInterceptorServer::new(i);
    tokio::spawn(
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(UnixIncoming(listener)),
    );
}

pub(super) fn provider(name: &str, secret: &str) -> dm::Provider {
    dm::Provider {
        metadata: Some(dm::ObjectMeta {
            name: name.to_owned(),
            ..Default::default()
        }),
        r#type: "github".to_owned(),
        credentials: map(&[("token", secret)]),
        ..Default::default()
    }
}
