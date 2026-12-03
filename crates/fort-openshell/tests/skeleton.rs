//! The M01i entry points fail closed: none reports success it was not given (build-plan §1.3
//! rule 4, ENF-011). The runtime against an unreachable gateway errs on every call (M08b).
#![cfg(feature = "runtime")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use fort_core::control_plane::{
    CommittedOp, ControlPlaneGuard, ControlPlaneOp, GuardDecision, RuntimePrincipal,
};
use fort_core::gate::{EgressRequest, GateDecision, ToolCallGate};
use fort_core::policy_ir::{
    AgentKey, AgentResources, EnvName, ProjectName, ProviderName, RestartPolicy, RuntimeIntent,
};
use fort_core::provider::{ProviderRecord, ProviderRegistration, ProviderRotation};
use fort_core::runtime::{
    AgentDeployment, AgentRef, DeployInputs, IntentHashes, LandlockCompatibility, OpId,
    ProjectRuntimeSpec, Runtime, RuntimeError, RuntimeEvent, SandboxName, SandboxRef, WorkspaceRef,
};
use fort_core::toolhost::ForbiddenDestinations;
use fort_core::write_intent::WriteIntents;
use fort_core::{ActorRef, BundleHash, Generation, SystemClock};
use fort_openshell::client::{ClientConfig, OpenShellRuntime};
use fort_openshell::compile::{self, CompileError, DeployContext, HostEnv};
use fort_openshell::interceptor::{
    self, InterceptorConfig, InterceptorDeps, InterceptorStartError,
};
use fort_testkit::openshell_server::{FakeOpenShellServer, FakeServerOptions};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// The injected traits: no providers and nothing forbidden for `compile`; the gate and the
/// guard are never called.
struct NeverCalled;

#[async_trait::async_trait]
impl DeployInputs for NeverCalled {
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

#[async_trait::async_trait]
impl ToolCallGate for NeverCalled {
    async fn evaluate(&self, _: EgressRequest) -> GateDecision {
        panic!("the skeleton evaluates nothing")
    }
}

#[async_trait::async_trait]
impl ControlPlaneGuard for NeverCalled {
    async fn check(&self, _: ControlPlaneOp, _: RuntimePrincipal) -> GuardDecision {
        panic!("the skeleton checks nothing")
    }
    async fn committed(&self, _: CommittedOp, _: RuntimePrincipal) {
        panic!("the skeleton records nothing")
    }
}

fn n<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

fn deployment() -> AgentDeployment {
    let intent = RuntimeIntent {
        agent: AgentKey {
            project: n("sre"),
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
            id: n("01JB2K6Y8Q9V3W4X5Y6Z7A8B9C"),
            project_id: n("01JB2K6Y8Q9V3W4X5Y6Z7A8B9D"),
            project_name: n("sre"),
            name: n("sre-agent"),
        },
        generation: Generation::FIRST,
        bundle_hash: BundleHash::NONE,
        intent,
        hashes: IntentHashes {
            static_hash: [0; 32],
            network_hash: [0; 32],
            intent_hash: [0; 32],
        },
        applied_by: ActorRef::system(),
        apply_id: n("01JB2K6Y8Q9V3W4X5Y6Z7A8B9E"),
    }
}

fn op() -> OpId {
    n("0f8fad5b-d9cb-469f-a165-70867728950e")
}

/// A runtime against a closed port, with the fake's certificates on disk and one attempt.
async fn unreachable(dir: &std::path::Path) -> OpenShellRuntime {
    let fake = FakeOpenShellServer::start(FakeServerOptions::default())
        .await
        .unwrap();
    let c = fake.certs().clone();
    let write = |name: &str, pem: &str| {
        let path = dir.join(name);
        std::fs::write(&path, pem).unwrap();
        path
    };
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut daemon = fort_config::DaemonConfig::default();
    "172.17.0.1".clone_into(&mut daemon.openshell.docker0_ip);
    let mut cfg = ClientConfig::from_config(&daemon).unwrap();
    cfg.endpoint = format!("https://127.0.0.1:{port}");
    cfg.ca_cert = write("ca.pem", &c.ca_pem);
    cfg.client_cert = write("client.pem", &c.operator_cert_pem);
    cfg.client_key = write("client.key", &c.operator_key_pem);
    cfg.retry_max_attempts = 1;
    cfg.connect_timeout = Duration::from_millis(500);
    cfg.watch_reconnect_initial_backoff = Duration::from_millis(10);
    let intents = WriteIntents::new(
        Duration::from_secs(30),
        WriteIntents::DEFAULT_CAPACITY,
        Arc::new(SystemClock),
    );
    OpenShellRuntime::new(cfg, Arc::new(NeverCalled), Arc::new(intents)).unwrap()
}

fn failed<T: std::fmt::Debug>(r: &Result<T, RuntimeError>, call: &str) {
    assert!(
        r.is_err(),
        "{call}: reported success without a gateway: {r:?}"
    );
}

fn sandbox() -> SandboxRef {
    SandboxRef {
        workspace: WorkspaceRef::new("sre").unwrap(),
        name: SandboxName::new("a0123456789abcdefgh").unwrap(),
        id: None,
    }
}

#[tokio::test]
async fn runtime_fails_closed_when_unreachable() {
    let dir = std::env::temp_dir().join(format!("fort-skeleton-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rt = unreachable(&dir).await;
    let sbx = sandbox();
    let ws = sbx.workspace.clone();
    let spec = ProjectRuntimeSpec {
        id: n("01JB2K6Y8Q9V3W4X5Y6Z7A8B9D"),
        name: ProjectName::new("sre").unwrap(),
    };
    let provider: ProviderName = n("anthropic");
    let registration = ProviderRegistration {
        name: provider.clone(),
        profile_id: "arc-sre-anthropic".to_owned(),
        labels: BTreeMap::new(),
        credentials: BTreeMap::new(),
        refresh: None,
        request_id: op(),
    };
    let rotation = ProviderRotation::RefreshRotate {
        name: provider.clone(),
        credential_key: n::<EnvName>("ANTHROPIC_API_KEY"),
        request_id: op(),
    };
    let d = deployment();
    failed(&rt.info().await, "info");
    failed(&rt.ensure_project(&spec, op()).await, "ensure_project");
    failed(&rt.delete_project(&ws, op()).await, "delete_project");
    failed(&rt.create_agent(&d, &ws, op()).await, "create_agent");
    failed(&rt.get_agent(&sbx).await, "get_agent");
    failed(&rt.update_policy(&sbx, &d, 1, op()).await, "update_policy");
    failed(&rt.policy_status(&sbx).await, "policy_status");
    failed(&rt.stop(&sbx, op()).await, "stop");
    failed(&rt.start(&sbx, op()).await, "start");
    failed(&rt.delete(&sbx, op()).await, "delete");
    failed(
        &rt.register_provider(&ws, registration, op()).await,
        "register_provider",
    );
    failed(
        &rt.rotate_provider(&ws, rotation, op()).await,
        "rotate_provider",
    );
    failed(
        &rt.delete_provider(&ws, &provider, op()).await,
        "delete_provider",
    );
    failed(&rt.provider_status(&ws, &provider).await, "provider_status");
    failed(&rt.adopt().await, "adopt");
    watch_observes_nothing(&rt, &sbx).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The watch yields no snapshot within 200 ms.
async fn watch_observes_nothing(rt: &OpenShellRuntime, sbx: &SandboxRef) {
    let mut events = pin!(rt.watch(sbx));
    let watched = tokio::time::timeout(Duration::from_millis(200), async {
        while let Some(e) = poll_fn(|cx| futures_core::Stream::poll_next(events.as_mut(), cx)).await
        {
            assert!(
                !matches!(e, RuntimeEvent::Snapshot(_)),
                "nothing observed: {e:?}"
            );
        }
    })
    .await;
    drop(watched);
}

#[tokio::test]
async fn listeners_refuse_to_start() {
    let tracker = TaskTracker::new();
    // M09b: the listeners are built; the v1 seam still refuses to start (ICP-010).
    let interceptor = fort_config::interceptor::InterceptorConfig {
        require_bundle_signature: true,
        ..Default::default()
    };
    let deps = InterceptorDeps {
        guard: Arc::new(NeverCalled),
        clock: Arc::new(SystemClock),
        profiles: Arc::new(fort_openshell::interceptor::testing::SentinelOnly),
    };
    let r = interceptor::spawn(
        InterceptorConfig { interceptor },
        deps,
        CancellationToken::new(),
        tokio::sync::watch::channel(true).1,
        &tracker,
    );
    assert!(matches!(
        r,
        Err(InterceptorStartError::SignatureNotSupported)
    ));
}

#[test]
fn compile_is_implemented() {
    // M08c: the public entry compiles (or refuses with a limit); it is no longer a placeholder.
    let d = deployment();
    let ctx = DeployContext {
        agent_id: d.agent.id,
        generation: d.generation,
        bundle_hash: d.bundle_hash,
        host: HostEnv {
            relay_host: "host.openshell.internal".to_owned(),
            relay_port: 7450,
            docker0_ip: std::net::Ipv4Addr::new(172, 17, 0, 1),
            tools_subnet: n("172.30.0.0/24"),
            middleware_name: "fort-mcp".to_owned(),
            landlock_compatibility: LandlockCompatibility::HardRequirement,
            allow_insecure_http: false,
        },
        providers: BTreeMap::new(),
        forbidden: Arc::new(ForbiddenDestinations {
            tool_backends: Vec::new(),
            implicit: Vec::new(),
        }),
    };
    let r = compile::compile_runtime_policy(&d.intent, &ctx);
    assert!(!matches!(r, Err(CompileError::NotImplemented { .. })));
}
