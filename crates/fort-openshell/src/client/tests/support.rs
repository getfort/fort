//! The harness over `FakeOpenShellServer`: the fake's PEMs on disk, a counting clock, a
//! `DeployInputs` stub, a test interceptor that admits a write only by consuming its intent
//! (design/07 §3.4), log capture and a raw operator client.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::policy_ir::{AgentKey, AgentResources, RestartPolicy, RuntimeIntent};
use fort_core::provider::{ProviderName, ProviderRecord};
use fort_core::runtime::{
    AgentDeployment, AgentRef, DeployInputs, IntentHashes, OpId, ProjectRuntimeSpec, RuntimeError,
    WorkspaceRef,
};
use fort_core::toolhost::ForbiddenDestinations;
use fort_core::write_intent::{WriteIntents, WriteKind};
use fort_core::{ActorRef, BundleHash, Clock, Generation, MonotonicInstant, SystemClock};
use prost_types::value::Kind;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Server};
use tonic::{Request, Response, Status};

use crate::client::{ClientConfig, OpenShellRuntime};
use crate::fake_server::{
    FakeOpenShellServer, FakeServerOptions, InterceptorEndpoint, InterceptorTarget,
};
use crate::pb::openshell::gateway_interceptor::v1 as gi;
use crate::pb::openshell::v1::open_shell_client::OpenShellClient;

/// The workspace most tests use.
pub(crate) const WS: &str = "sre";

pub(crate) fn n<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

/// The `i`-th op id.
pub(crate) fn op(i: u32) -> OpId {
    n(&format!("0f8fad5b-d9cb-469f-a165-{i:012x}"))
}

/// A directory removed on drop (no `tempfile` dependency here).
pub(crate) struct TempDir(pub PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let i = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fort-client-{}-{i}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A `Clock` that counts `monotonic()` calls (one per `WriteIntents::register` or `consume`).
#[derive(Default)]
pub(crate) struct CountingClock(pub AtomicU64);

impl Clock for CountingClock {
    fn now(&self) -> fort_core::TimestampMs {
        SystemClock.now()
    }
    fn monotonic(&self) -> MonotonicInstant {
        self.0.fetch_add(1, Ordering::Relaxed);
        SystemClock.monotonic()
    }
}

/// No providers, nothing forbidden.
pub(crate) struct Inputs;

#[async_trait::async_trait]
impl DeployInputs for Inputs {
    async fn providers(
        &self,
        _: &fort_core::ProjectId,
    ) -> Result<BTreeMap<ProviderName, ProviderRecord>, RuntimeError> {
        Ok(BTreeMap::new())
    }
    fn forbidden(&self) -> Arc<ForbiddenDestinations> {
        Arc::new(ForbiddenDestinations {
            tool_backends: Vec::new(),
            implicit: Vec::new(),
        })
    }
}

/// Allows a `VALIDATE` only when `consume(kind, requestId, workspace, target, fingerprint)`
/// succeeds; records `(method, allowed)`.
#[derive(Clone)]
pub(crate) struct TestInterceptor {
    pub intents: Arc<WriteIntents>,
    pub seen: Arc<Mutex<Vec<(String, bool)>>>,
}

fn field<'a>(s: &'a prost_types::Struct, path: &[&str]) -> &'a str {
    let mut cur = s;
    for (i, key) in path.iter().enumerate() {
        match cur.fields.get(*key).and_then(|v| v.kind.as_ref()) {
            Some(Kind::StructValue(inner)) if i + 1 < path.len() => cur = inner,
            Some(Kind::StringValue(v)) if i + 1 == path.len() => return v,
            _ => return "",
        }
    }
    ""
}

/// The intent fields of design/07 §3.4 rows 1, 4, 9, 12, 13, 14, 16 and 18.
fn admits(intents: &WriteIntents, method: &str, op: &prost_types::Struct) -> bool {
    use WriteKind as K;
    let (kind, target, fingerprinted): (K, &[&str], bool) = match method {
        "CreateSandbox" => (K::CreateSandbox, &["name"], true),
        "DeleteSandbox" => (K::DeleteSandbox, &["name"], false),
        "StartSandbox" => (K::StartSandbox, &["name"], false),
        "UpdateConfig" => (K::UpdatePolicy, &["sandbox"], true),
        "CreateProvider" => (K::CreateProvider, &["provider", "metadata", "name"], false),
        "UpdateProvider" => (K::UpdateProvider, &["provider", "metadata", "name"], false),
        "DeleteProvider" => (K::DeleteProvider, &["name"], false),
        "ConfigureProviderRefresh" => (K::ConfigureProviderRefresh, &["provider"], false),
        "RotateProviderCredential" => (K::RotateProviderCredential, &["provider"], false),
        _ => return false,
    };
    let fingerprint = if fingerprinted {
        field(op, &["annotations", "fort.io/intent-hash"])
    } else {
        ""
    };
    let Ok(id) = field(op, &["requestId"]).parse::<OpId>() else {
        return false;
    };
    let ws = field(op, &["workspaceScope", "workspace"]);
    intents.consume(kind, id, ws, field(op, target), fingerprint)
}

#[tonic::async_trait]
impl gi::gateway_interceptor_server::GatewayInterceptor for TestInterceptor {
    async fn evaluate(
        &self,
        req: Request<gi::InterceptorEvaluation>,
    ) -> Result<Response<gi::InterceptorResult>, Status> {
        let e = req.into_inner();
        let allowed = match e.phase {
            Some(gi::interceptor_evaluation::Phase::Validate(v)) => {
                let op = v.proposed_operation.unwrap_or_default();
                admits(&self.intents, &e.method, &op)
            }
            _ => true,
        };
        self.seen.lock().unwrap().push((e.method, allowed));
        Ok(Response::new(gi::InterceptorResult {
            allowed,
            reason: if allowed {
                String::new()
            } else {
                "fort: no_write_intent".to_owned()
            },
            ..Default::default()
        }))
    }
}

async fn serve(i: TestInterceptor) -> String {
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

/// How a harness starts.
pub(crate) struct Opts {
    /// Put `TestInterceptor` in front of the fake.
    pub interceptor: bool,
    /// The write-intent registry's capacity.
    pub capacity: usize,
    /// `retry_max_attempts`.
    pub attempts: u32,
    /// Present the plain user certificate instead of the operator's.
    pub user_cert: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            interceptor: false,
            capacity: WriteIntents::DEFAULT_CAPACITY,
            attempts: 5,
            user_cert: false,
        }
    }
}

/// One fake, one runtime over it.
pub(crate) struct T {
    pub fake: FakeOpenShellServer,
    pub rt: OpenShellRuntime,
    pub cfg: ClientConfig,
    pub intents: Arc<WriteIntents>,
    pub clock: Arc<CountingClock>,
    pub seen: Arc<Mutex<Vec<(String, bool)>>>,
    pub dir: TempDir,
}

pub(crate) async fn harness(opts: Opts) -> T {
    let clock = Arc::new(CountingClock::default());
    let intents = Arc::new(WriteIntents::new(
        WriteIntents::DEFAULT_TTL,
        opts.capacity,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut options = FakeServerOptions::default();
    if opts.interceptor {
        let i = TestInterceptor {
            intents: Arc::clone(&intents),
            seen: Arc::clone(&seen),
        };
        let url = serve(i).await;
        options.interceptor = Some(InterceptorTarget {
            validate: Some(("fort".to_owned(), InterceptorEndpoint::Http(url))),
            post_commit: None,
            jwt: None,
        });
    }
    let fake = FakeOpenShellServer::start(options).await.unwrap();
    let dir = TempDir::new();
    let cfg = config(&fake, &dir, opts.attempts, opts.user_cert);
    let inputs: Arc<dyn DeployInputs> = Arc::new(Inputs);
    let rt = OpenShellRuntime::new(cfg.clone(), inputs, Arc::clone(&intents)).unwrap();
    T {
        fake,
        rt,
        cfg,
        intents,
        clock,
        seen,
        dir,
    }
}

/// A config over `fake` with its PEMs written into `dir`, and short waits.
pub(crate) fn config(
    fake: &FakeOpenShellServer,
    dir: &TempDir,
    attempts: u32,
    user: bool,
) -> ClientConfig {
    let c = fake.certs();
    let (cert, key) = if user {
        (&c.user_cert_pem, &c.user_key_pem)
    } else {
        (&c.operator_cert_pem, &c.operator_key_pem)
    };
    let write = |name: &str, pem: &str| {
        let path = dir.0.join(name);
        std::fs::write(&path, pem).unwrap();
        path
    };
    let mut daemon = fort_config::DaemonConfig::default();
    "172.17.0.1".clone_into(&mut daemon.openshell.docker0_ip);
    let ms = Duration::from_millis;
    ClientConfig {
        endpoint: fake.endpoint(),
        tls_server_name: c.server_name.clone(),
        ca_cert: write("ca.pem", &c.ca_pem),
        client_cert: write("client.pem", cert),
        client_key: write("client.key", key),
        retry_max_attempts: attempts,
        retry_initial_backoff: ms(1),
        retry_max_backoff: ms(5),
        watch_reconnect_initial_backoff: ms(10),
        watch_reconnect_max_backoff: ms(50),
        refresh_ready_timeout: ms(2000),
        rotation_wait: ms(1000),
        refresh_poll_interval: ms(10),
        receipt_poll_interval: ms(10),
        ..ClientConfig::from_config(&daemon).unwrap()
    }
}

/// The generated client with the operator certificate (to act outside the adapter).
pub(crate) async fn raw(fake: &FakeOpenShellServer) -> OpenShellClient<Channel> {
    let c = fake.certs();
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&c.ca_pem))
        .identity(Identity::from_pem(
            &c.operator_cert_pem,
            &c.operator_key_pem,
        ))
        .domain_name(c.server_name.clone());
    let channel = Endpoint::from_shared(fake.endpoint())
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    OpenShellClient::new(channel)
}

/// Project `sre`.
pub(crate) fn project() -> ProjectRuntimeSpec {
    ProjectRuntimeSpec {
        id: n("01JB2K6Y8Q9V3W4X5Y6Z7A8B9D"),
        name: n(WS),
    }
}

pub(crate) fn ws() -> WorkspaceRef {
    WorkspaceRef::new(WS).unwrap()
}

/// Agent `agent` (a ULID) of project `sre` at generation `g`.
pub(crate) fn deployment(agent: &str, g: u64) -> AgentDeployment {
    let intent = RuntimeIntent {
        agent: AgentKey {
            project: n(WS),
            agent: n("sre-agent"),
        },
        image: n(&format!(
            "ghcr.io/acme/sre-agent:1@sha256:{}",
            "b".repeat(64)
        )),
        argv: vec!["/usr/local/bin/sre-agent".into()],
        env: BTreeMap::new(),
        resources: AgentResources {
            cpus_milli: 1000,
            memory_mb: 1024,
        },
        restart: RestartPolicy::OnFailure,
        binaries: vec![n("/usr/local/bin/sre-agent")],
        providers: BTreeSet::new(),
        egress: Vec::new(),
        tool_endpoints: Vec::new(),
    };
    AgentDeployment {
        agent: AgentRef {
            id: n(agent),
            project_id: project().id,
            project_name: n(WS),
            name: n("sre-agent"),
        },
        generation: Generation::new(g).unwrap(),
        bundle_hash: BundleHash::NONE,
        intent,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [2; 32],
            intent_hash: [0xab; 32],
        },
        applied_by: ActorRef::system(),
        apply_id: n("01JB2K6Y8Q9V3W4X5Y6Z7A8B9E"),
    }
}

/// The agent most tests deploy.
pub(crate) const AGENT: &str = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";

/// Captured log text (TRACE, target `fort_openshell::client`).
#[derive(Clone, Default)]
pub(crate) struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Captures this thread's adapter logs until the guard drops (use a current-thread runtime).
pub(crate) fn capture_logs() -> (Logs, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::{Layer as _, filter, fmt};
    let logs = Logs::default();
    let buf = Arc::clone(&logs.0);
    let layer = fmt::layer()
        .with_ansi(false)
        .with_writer(move || LogWriter(Arc::clone(&buf)))
        .with_filter(
            filter::Targets::new().with_target("fort_openshell::client", tracing::Level::TRACE),
        );
    let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
    (logs, guard)
}
