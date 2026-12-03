//! The neutral client `fort-testkit`'s `MockSupervisor` drives the shell with: OpenShell's three
//! calls over TLS, in plain Rust types, so no OpenShell type leaves this crate (ARC-001). Only the
//! `testing` feature compiles it.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use prost_types::value::Kind;
use prost_types::{Struct, Value};
use tonic::transport::{Certificate, Channel, ClientTlsConfig};
use tonic::{Request, Status};

use crate::pb::openshell::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::pb::openshell::middleware::v1::header_mutation::Operation;
use crate::pb::openshell::middleware::v1::supervisor_middleware_client::SupervisorMiddlewareClient;
use crate::pb::openshell::middleware::v1::{
    Decision, ExistingHeaderAction, HttpHeader, HttpRequestEvaluation, HttpRequestTarget,
    MiddlewareDescribeRequest, RequestContext, SupervisorMiddlewarePhase, ValidateConfigRequest,
};

/// A gRPC failure: the status code's name (`Unauthenticated`, …) and its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    /// `format!("{:?}", tonic::Code)`.
    pub code: String,
    /// The status message.
    pub message: String,
}

impl From<Status> for RpcError {
    fn from(s: Status) -> Self {
        Self {
            code: format!("{:?}", s.code()),
            message: s.message().to_owned(),
        }
    }
}

/// The gateway's metadata on `Describe`.
#[derive(Clone, Debug)]
pub struct Gateway {
    /// Protocol `(major, minor)`.
    pub protocol: (u32, u32),
    /// Capabilities it supports.
    pub supported: Vec<String>,
    /// Capabilities it requires.
    pub required: Vec<String>,
}

/// The manifest, flattened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Registration name.
    pub name: String,
    /// Each binding as `(operation, phase, max_payload_bytes)`, enum names as OpenShell spells them.
    pub bindings: Vec<(String, String, u64)>,
    /// The audience tokens must carry.
    pub expected_audience: String,
    /// Protocol `(major, minor)`.
    pub protocol: (u32, u32),
    /// Implementation name.
    pub implementation_name: String,
    /// Supported capabilities.
    pub supported: Vec<String>,
    /// Required capabilities.
    pub required: Vec<String>,
}

/// One entry-config value (a protobuf `Struct` value).
#[derive(Clone, Debug)]
pub enum Field {
    /// A string.
    Str(String),
    /// A number (Struct numbers are doubles).
    Num(f64),
    /// A boolean.
    Bool(bool),
}

/// One `EvaluateHttpRequest`.
#[derive(Clone, Debug)]
pub struct Evaluation {
    /// `false` sends the response-phase value instead of `PRE_CREDENTIALS`.
    pub pre_credentials: bool,
    /// `context.request_id`.
    pub request_id: String,
    /// `context.sandbox_id`.
    pub sandbox_id: String,
    /// `context.sandbox`.
    pub sandbox: String,
    /// `context.workspace`.
    pub workspace: String,
    /// The policy entry's config.
    pub config: BTreeMap<String, Field>,
    /// Target scheme.
    pub scheme: String,
    /// Target host.
    pub host: String,
    /// Target port.
    pub port: u32,
    /// HTTP method.
    pub method: String,
    /// Path.
    pub path: String,
    /// Query.
    pub query: String,
    /// Headers in order.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
    /// The registration name OpenShell passes.
    pub middleware_name: String,
}

/// A header mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mutation {
    /// Remove a header.
    Remove(String),
    /// Write a header; `overwrite` is `on_existing = OVERWRITE`.
    Write {
        /// Name.
        name: String,
        /// Value.
        value: String,
        /// Whether an existing value is overwritten.
        overwrite: bool,
    },
}

/// The shell's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `DECISION_ALLOW`.
    pub allow: bool,
    /// `reason_code`.
    pub reason_code: String,
    /// `reason` (always empty from Fort).
    pub reason: String,
    /// Header mutations in order.
    pub mutations: Vec<Mutation>,
}

/// A `ValidateConfig` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validation {
    /// `valid`.
    pub valid: bool,
    /// `reason`.
    pub reason: String,
}

/// A TLS gRPC client to the shell.
pub struct MiddlewareClient(SupervisorMiddlewareClient<Channel>);

impl MiddlewareClient {
    /// Connects to `addr` (served as `127.0.0.1`), trusting `ca_pem`.
    pub async fn connect(addr: SocketAddr, ca_pem: &str) -> Result<Self, RpcError> {
        super::server::crypto_provider();
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca_pem))
            .domain_name(addr.ip().to_string());
        let unavailable = |e: tonic::transport::Error| RpcError {
            code: "Unavailable".into(),
            message: e.to_string(),
        };
        let channel = Channel::from_shared(format!("https://{addr}"))
            .map_err(|e| RpcError {
                code: "InvalidArgument".into(),
                message: e.to_string(),
            })?
            .tls_config(tls)
            .map_err(unavailable)?
            .connect()
            .await
            .map_err(unavailable)?;
        Ok(Self(SupervisorMiddlewareClient::new(channel)))
    }

    /// `Describe`, with `gateway` metadata or none.
    pub async fn describe(
        &mut self,
        token: Option<&str>,
        gateway: Option<&Gateway>,
    ) -> Result<Manifest, RpcError> {
        let gateway = gateway.map(|g| PeerMetadata {
            protocol_version: Some(ProtocolVersion {
                major: g.protocol.0,
                minor: g.protocol.1,
            }),
            implementation_name: "openshell-gateway".into(),
            implementation_version: "0.1.9".into(),
            supported_capabilities: g.supported.clone(),
            required_capabilities: g.required.clone(),
        });
        let m = self
            .0
            .describe(authorized(MiddlewareDescribeRequest { gateway }, token))
            .await?
            .into_inner();
        let ext = m.extension.unwrap_or_default();
        let version = ext.protocol_version.unwrap_or_default();
        Ok(Manifest {
            name: m.name,
            bindings: m
                .bindings
                .iter()
                .map(|b| {
                    (
                        b.operation().as_str_name().into(),
                        b.phase().as_str_name().into(),
                        b.max_payload_bytes,
                    )
                })
                .collect(),
            expected_audience: m.expected_audience,
            protocol: (version.major, version.minor),
            implementation_name: ext.implementation_name,
            supported: ext.supported_capabilities,
            required: ext.required_capabilities,
        })
    }

    /// `ValidateConfig`.
    pub async fn validate(
        &mut self,
        token: Option<&str>,
        middleware_name: &str,
        config: &BTreeMap<String, Field>,
    ) -> Result<Validation, RpcError> {
        let req = ValidateConfigRequest {
            config: Some(to_struct(config)),
            middleware_name: middleware_name.into(),
        };
        let r = self
            .0
            .validate_config(authorized(req, token))
            .await?
            .into_inner();
        Ok(Validation {
            valid: r.valid,
            reason: r.reason,
        })
    }

    /// `EvaluateHttpRequest`.
    pub async fn evaluate(
        &mut self,
        token: Option<&str>,
        e: &Evaluation,
    ) -> Result<Outcome, RpcError> {
        let phase = if e.pre_credentials {
            SupervisorMiddlewarePhase::PreCredentials
        } else {
            SupervisorMiddlewarePhase::PreReturn
        };
        let req = HttpRequestEvaluation {
            phase: phase.into(),
            context: Some(RequestContext {
                request_id: e.request_id.clone(),
                sandbox_id: e.sandbox_id.clone(),
                originating_process: None,
                sandbox: e.sandbox.clone(),
                workspace: e.workspace.clone(),
            }),
            config: Some(to_struct(&e.config)),
            target: Some(HttpRequestTarget {
                scheme: e.scheme.clone(),
                host: e.host.clone(),
                port: e.port,
                method: e.method.clone(),
                path: e.path.clone(),
                query: e.query.clone(),
            }),
            headers: e
                .headers
                .iter()
                .map(|(name, value)| HttpHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect(),
            body: e.body.clone(),
            middleware_name: e.middleware_name.clone(),
        };
        // The legacy hook Fort's middleware serves, deprecated at v0.1.9 and removed in 0.2.0
        // (moving to `HttpHooks` is a follow-up card); the mock supervisor calls it as v0.1.9 does.
        #[expect(deprecated, reason = "OpenShell v0.1.9 still calls the legacy hook")]
        let r = self
            .0
            .evaluate_http_request(authorized(req, token))
            .await?
            .into_inner();
        Ok(Outcome {
            allow: r.decision() == Decision::Allow,
            reason_code: r.reason_code,
            reason: r.reason,
            mutations: r
                .header_mutations
                .into_iter()
                .filter_map(|m| match m.operation? {
                    Operation::Remove(h) => Some(Mutation::Remove(h.name)),
                    Operation::Write(w) => Some(Mutation::Write {
                        overwrite: w.on_existing() == ExistingHeaderAction::Overwrite,
                        name: w.name,
                        value: w.value,
                    }),
                })
                .collect(),
        })
    }
}

/// `msg` with `authorization: Bearer <token>`, or no header.
fn authorized<T>(msg: T, token: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(t) = token
        && let Ok(v) = format!("Bearer {t}").parse()
    {
        req.metadata_mut().insert("authorization", v);
    }
    req
}

fn to_struct(fields: &BTreeMap<String, Field>) -> Struct {
    Struct {
        fields: fields
            .iter()
            .map(|(k, f)| {
                let kind = match f {
                    Field::Str(s) => Kind::StringValue(s.clone()),
                    Field::Num(n) => Kind::NumberValue(*n),
                    Field::Bool(b) => Kind::BoolValue(*b),
                };
                (k.clone(), Value { kind: Some(kind) })
            })
            .collect(),
    }
}
