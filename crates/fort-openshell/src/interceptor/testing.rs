//! The neutral client `fort-testkit`'s `MockGateway` drives the interceptor shell with: the
//! gateway's three calls over a Unix socket, in plain Rust and JSON types, so no OpenShell type
//! leaves this crate (ARC-001). Only the `testing` feature compiles it.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage};
use prost_types::value::Kind;
use serde_json::Value;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tonic::Request;
use tonic::transport::{Channel, Endpoint};

pub use crate::middleware::testing::{Gateway, RpcError};

use fort_core::provider::{CatalogSnapshot, ProfileCatalogSource};

use super::routes::SERVICE;
use super::{InterceptorConfig, InterceptorDeps, InterceptorHandles, InterceptorStartError};
use crate::fake_server::{interceptor::forward, json};
use crate::pb::openshell::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::pb::openshell::gateway_interceptor::v1 as gi;
use crate::profiles::sentinel::sentinel;
use gi::gateway_interceptor_client::GatewayInterceptorClient;

/// One binding of a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Its id.
    pub id: String,
    /// The selector's `rpc`.
    pub rpc: String,
    /// Phases, as OpenShell spells them.
    pub phases: Vec<String>,
    /// Its failure policy.
    pub failure_policy: String,
}

/// A manifest, flattened (the implementation version is left out, so snapshots stay stable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Registration name.
    pub name: String,
    /// The default failure policy.
    pub failure_policy: String,
    /// Whether it serves `SnapshotProviderProfiles`.
    pub provider_profiles: bool,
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
    /// The bindings in order.
    pub bindings: Vec<Binding>,
}

/// The phase payload of an evaluation: a JSON object; `null` sends no body, and anything
/// else an empty `Struct`.
#[derive(Clone, Debug)]
pub enum Phase {
    /// `validate.proposed_operation`.
    Validate(Value),
    /// `post_commit.committed_response`.
    PostCommit(Value),
    /// `modify_operation.proposed_operation`.
    Modify(Value),
    /// No phase.
    None,
}

/// One `Evaluate`.
#[derive(Clone, Debug)]
pub struct Evaluation {
    /// The registration name.
    pub interceptor_name: String,
    /// The binding id.
    pub binding_id: String,
    /// The service.
    pub service: String,
    /// The method.
    pub method: String,
    /// The principal map.
    pub principal: BTreeMap<String, String>,
    /// The phase.
    pub phase: Phase,
}

/// The shell's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// `allowed`.
    pub allowed: bool,
    /// `reason`.
    pub reason: String,
    /// `status_code`.
    pub status_code: String,
    /// `log_annotations`.
    pub log_annotations: BTreeMap<String, String>,
    /// How many patches (always 0 from Fort).
    pub patches: usize,
}

/// A gRPC client to one interceptor socket, through a loopback pipe (tonic's transport does
/// not dial Unix sockets); the pipe ends when the last clone is dropped.
#[derive(Clone)]
pub struct InterceptorClient {
    client: GatewayInterceptorClient<Channel>,
    _pipe: std::sync::Arc<PipeGuard>,
}

struct PipeGuard(CancellationToken);

impl Drop for PipeGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl InterceptorClient {
    /// A client for `socket`; it connects on the first call.
    pub async fn connect(socket: &Path) -> Result<Self, RpcError> {
        let cancel = CancellationToken::new();
        let addr = forward(socket.to_owned(), cancel.clone())
            .await
            .map_err(|e| rpc("Unavailable", e))?;
        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .map_err(|e| rpc("InvalidArgument", e))?
            .connect_lazy();
        Ok(Self {
            client: GatewayInterceptorClient::new(channel),
            _pipe: std::sync::Arc::new(PipeGuard(cancel)),
        })
    }

    /// `Describe`, with `gateway` metadata or none.
    pub async fn describe(
        &self,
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
        let req = authorized(gi::DescribeRequest { gateway }, token);
        let m = self.client.clone().describe(req).await?.into_inner();
        let ext = m.extension.unwrap_or_default();
        let version = ext.protocol_version.unwrap_or_default();
        Ok(Manifest {
            name: m.name,
            failure_policy: m.failure_policy,
            provider_profiles: m.provider_profiles,
            expected_audience: m.expected_audience,
            protocol: (version.major, version.minor),
            implementation_name: ext.implementation_name,
            supported: ext.supported_capabilities,
            required: ext.required_capabilities,
            bindings: m.bindings.into_iter().map(binding).collect(),
        })
    }

    /// `SnapshotProviderProfiles`: the revision and the profile ids, in order.
    pub async fn snapshot(&self, token: Option<&str>) -> Result<(String, Vec<String>), RpcError> {
        let req = authorized(gi::ProviderProfileSnapshotRequest {}, token);
        let s = self.client.clone().snapshot_provider_profiles(req).await?;
        let s = s.into_inner();
        Ok((s.revision, s.profiles.into_iter().map(|p| p.id).collect()))
    }

    /// `Evaluate`.
    pub async fn evaluate(&self, token: Option<&str>, e: &Evaluation) -> Result<Verdict, RpcError> {
        use gi::interceptor_evaluation::Phase as P;
        let phase = match &e.phase {
            Phase::Validate(v) => Some(P::Validate(gi::ValidateEvaluation {
                proposed_operation: body(v),
                current_state: None,
            })),
            Phase::PostCommit(v) => Some(P::PostCommit(gi::PostCommitEvaluation {
                committed_response: body(v),
            })),
            Phase::Modify(v) => Some(P::ModifyOperation(gi::ModifyOperationEvaluation {
                proposed_operation: body(v),
            })),
            Phase::None => None,
        };
        let eval = gi::InterceptorEvaluation {
            interceptor_name: e.interceptor_name.clone(),
            binding_id: e.binding_id.clone(),
            service: e.service.clone(),
            method: e.method.clone(),
            principal: e.principal.clone().into_iter().collect::<HashMap<_, _>>(),
            phase,
        };
        let r = self
            .client
            .clone()
            .evaluate(authorized(eval, token))
            .await?
            .into_inner();
        Ok(Verdict {
            allowed: r.allowed,
            reason: r.reason,
            status_code: r.status_code,
            log_annotations: r.log_annotations.into_iter().collect(),
            patches: r.patches.len(),
        })
    }
}

/// A catalogue of the sentinel alone, as fortd serves before any provider is registered.
pub struct SentinelOnly;

impl ProfileCatalogSource for SentinelOnly {
    fn snapshot(&self) -> CatalogSnapshot {
        CatalogSnapshot {
            revision: "sentinel-only".to_owned(),
            profiles: vec![sentinel()],
        }
    }
}

/// A shell started for tests: its shutdown and tasks.
pub struct TestShell {
    shutdown: CancellationToken,
    tracker: TaskTracker,
    /// The shell's counters.
    pub handles: InterceptorHandles,
}

impl TestShell {
    /// Starts the shell with `cfg` and `deps` (see [`super::spawn`]), serving at once.
    pub fn start(
        cfg: InterceptorConfig,
        deps: InterceptorDeps,
    ) -> Result<Self, InterceptorStartError> {
        let (_open, serve) = watch::channel(true);
        Self::spawn(cfg, deps, serve)
    }

    /// Starts the shell bound but not serving: it serves once the returned sender sends
    /// `true`, and never if the sender is dropped first.
    pub fn start_held(
        cfg: InterceptorConfig,
        deps: InterceptorDeps,
    ) -> Result<(Self, watch::Sender<bool>), InterceptorStartError> {
        let (release, serve) = watch::channel(false);
        Ok((Self::spawn(cfg, deps, serve)?, release))
    }

    fn spawn(
        cfg: InterceptorConfig,
        deps: InterceptorDeps,
        serve: watch::Receiver<bool>,
    ) -> Result<Self, InterceptorStartError> {
        let (shutdown, tracker) = (CancellationToken::new(), TaskTracker::new());
        let handles = super::spawn(cfg, deps, shutdown.clone(), serve, &tracker)?;
        tracker.close();
        Ok(Self {
            shutdown,
            tracker,
            handles,
        })
    }

    /// Signals shutdown and waits for every task the shell spawned.
    pub async fn stop(&self) {
        self.shutdown.cancel();
        self.tracker.wait().await;
    }
}

impl Drop for TestShell {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// What the gateway sends for `method`'s request (`request = true`) or response body: the
/// message read from `body` (unknown fields refused), re-encoded, then written as `ProtoJSON`
/// with defaults omitted and `(openshell.options.v1.secret)` fields removed (design/07 §7.1).
pub fn proto_json(method: &str, request: bool, body: Value) -> Result<Value, String> {
    let pool = DescriptorPool::decode(crate::pb::DESCRIPTOR).map_err(|e| e.to_string())?;
    let service = pool
        .get_service_by_name(SERVICE)
        .ok_or("no OpenShell service")?;
    let m = service
        .methods()
        .find(|m| m.name() == method)
        .ok_or_else(|| format!("no method {method}"))?;
    let desc = if request { m.input() } else { m.output() };
    let msg = DynamicMessage::deserialize(desc.clone(), body).map_err(|e| e.to_string())?;
    json::to_json(desc.full_name(), &msg.encode_to_vec(), true)
        .ok_or_else(|| "not encodable".to_owned())
}

fn binding(b: gi::InterceptorBinding) -> Binding {
    let phases = b.phases().map(|p| p.as_str_name().to_owned()).collect();
    Binding {
        id: b.id,
        rpc: b.selector.map(|s| s.rpc).unwrap_or_default(),
        phases,
        failure_policy: b.failure_policy,
    }
}

fn rpc(code: &str, e: impl std::fmt::Display) -> RpcError {
    RpcError {
        code: code.into(),
        message: e.to_string(),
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

/// `null` sends no body at all.
fn body(v: &Value) -> Option<prost_types::Struct> {
    (!v.is_null()).then(|| to_struct(v))
}

fn to_struct(v: &Value) -> prost_types::Struct {
    match v {
        Value::Object(map) => prost_types::Struct {
            fields: map.iter().map(|(k, v)| (k.clone(), to_value(v))).collect(),
        },
        _ => prost_types::Struct::default(),
    }
}

fn to_value(v: &Value) -> prost_types::Value {
    let kind = match v {
        Value::Null => Kind::NullValue(0),
        Value::Bool(b) => Kind::BoolValue(*b),
        Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or_default()),
        Value::String(s) => Kind::StringValue(s.clone()),
        Value::Array(a) => Kind::ListValue(prost_types::ListValue {
            values: a.iter().map(to_value).collect(),
        }),
        Value::Object(_) => Kind::StructValue(to_struct(v)),
    };
    prost_types::Value { kind: Some(kind) }
}
