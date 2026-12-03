//! The M08h test world: `ApiDeps` with the services over `FakeStore` (behind [`Faults`]), the
//! reference engine, `FakeRuntime`, and local fakes for the gate, the stop switch, the
//! reconciler trigger, the runtime status, DNS and the provider templates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_core::approval::{
    StopChange, StopError, StopOutcome, StopReason, StopScope, StopSwitch, StopTarget, StopVia,
};
use fort_core::gate::{AgentIds, GateError, GateRegistry, ProbeTap};
use fort_core::identity::PermissionCheck;
use fort_core::policy_ir::{EnvName, HostPattern, PolicyIr};
use fort_core::provider::{
    ProfileError, ProviderKind, ProviderProfiles, ProviderRecord, RenderedProfile,
};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::HostOrNet;
use fort_core::{
    ActorRef, AgentId, AgentRef, BundleHash, Generation, OrgId, ProjectId, SandboxId, StopId,
    SystemClock, TimestampMs,
};
use fort_proto::v1::{BundleFormat, BundleSource as ProtoBundleSource};
use fort_testkit::repos::FakeStore;
use fort_testkit::runtime::FakeRuntime;
use fort_toolhost::forbidden::{ForbiddenCache, HostInterfaces};
use fort_warden_policy::source::layout::BundleSource;
use fort_warden_policy::{DnsCheck, DnsError, ReferenceEngine, canonical_bundle};
use hyper::body::Body as _;
use prost::Message;
use tokio::sync::{Notify, broadcast};
use tonic::body::Body;
use tonic::codegen::http;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::state::{ApplyTrigger, RuntimeStatus, RuntimeStatusSource, ServiceDeps};
pub use super::test_faults::{Faults, Method};
use crate::authz::layer_tests::grpc;
use crate::authz::test_support::{FakeAuthn, FakeAuthz, RecordingSink};
use crate::authz::{RepoScopeLookup, ScopeRepos};
use crate::{ApiDeps, router};

/// One bundle's files, by repo path.
pub type Files = BTreeMap<&'static str, String>;

/// `fort.yaml` plus one project per name, each with no agents.
pub fn projects(names: &[&str]) -> Files {
    let mut f = Files::new();
    f.insert("fort.yaml", "kind: Bundle\nschema_version: 1\n".to_owned());
    for n in names {
        let path: &'static str = Box::leak(format!("projects/{n}/project.yaml").into_boxed_str());
        f.insert(path, format!("kind: Project\nname: {n}\n"));
    }
    f
}

/// Adds an agent `name` to project `p`, with `extra` YAML lines appended.
pub fn with_agent(mut f: Files, p: &str, name: &str, extra: &str) -> Files {
    let path: &'static str = Box::leak(format!("projects/{p}/agents/{name}.yaml").into_boxed_str());
    let image = format!("ghcr.io/acme/{name}@sha256:{}", "2".repeat(64));
    f.insert(
        path,
        format!(
            "kind: Agent\nname: {name}\nimage: {image}\ncommand: [\"/bin/{name}\"]\nbinaries: [\"/bin/{name}\"]\n{extra}"
        ),
    );
    f
}

static TARS: AtomicU32 = AtomicU32::new(0);

/// The canonical tar of `files`, as a client sends it.
pub fn tar(files: &Files) -> Vec<u8> {
    let n = TARS.fetch_add(1, Ordering::SeqCst);
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "fort-api-m08h-{}-{n}-{}",
        std::process::id(),
        ulid::Ulid::generate()
    ));
    for (path, body) in files {
        let p = dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
    }
    let canonical = canonical_bundle(&BundleSource::Dir(dir.clone())).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    canonical.tar
}

/// `files` as an `ApplyBundleRequest`/`ValidateBundleRequest` source.
#[allow(clippy::unnecessary_wraps, reason = "the requests' field is optional")]
pub fn source(files: &Files) -> Option<ProtoBundleSource> {
    Some(ProtoBundleSource {
        format: BundleFormat::Tar.into(),
        archive: tar(files),
    })
}

/// A `system` ledger draft at `now`, for store writes that need one.
pub fn system_draft(now: TimestampMs) -> fort_core::ledger::LedgerDraft {
    use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
    use fort_core::ledger::{Actor, LedgerDraft, StreamId};
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let system = StreamId::new("system").unwrap();
    LedgerDraft::new(system, now, Actor::System {}, None, body).unwrap()
}

/// A probe bundle load: the project, the bundle and the tap the gate would hand `report` calls to.
pub type ProbeLoad = (ProjectId, BundleHash, Arc<dyn ProbeTap>);

/// A gate that records every load; a load can be held until released, or failed.
#[derive(Default)]
pub struct FakeGate {
    pub loads: Mutex<Vec<(BundleHash, ApplyId, usize)>>,
    pub active: Mutex<Option<(BundleHash, Arc<PolicyIr>)>>,
    pub fail: Mutex<bool>,
    /// When set, a load waits for it (after recording that it started).
    pub hold: Mutex<Option<Arc<Notify>>>,
    pub started: Notify,
    /// Every probe bundle loaded, with the tap the gate would hand `report` calls to.
    pub probe_loads: Mutex<Vec<ProbeLoad>>,
    /// How many times the probe slot was emptied.
    pub probe_unloads: Mutex<u32>,
}

#[async_trait]
impl GateRegistry for FakeGate {
    async fn load_bundle(
        &self,
        hash: BundleHash,
        apply_id: ApplyId,
        ir: Arc<PolicyIr>,
        ids: Arc<AgentIds>,
    ) -> Result<(), GateError> {
        self.started.notify_waiters();
        let hold = self.hold.lock().unwrap().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        self.loads.lock().unwrap().push((hash, apply_id, ids.len()));
        if *self.fail.lock().unwrap() {
            return Err(GateError::Load {
                detail: "test".to_owned(),
            });
        }
        *self.active.lock().unwrap() = Some((hash, ir));
        Ok(())
    }

    async fn load_probe_bundle(
        &self,
        project: ProjectId,
        hash: BundleHash,
        _: Arc<PolicyIr>,
        _: Arc<AgentIds>,
        tap: Arc<dyn ProbeTap>,
    ) -> Result<(), GateError> {
        self.probe_loads.lock().unwrap().push((project, hash, tap));
        Ok(())
    }

    async fn unload_probe_bundle(&self) {
        *self.probe_unloads.lock().unwrap() += 1;
    }

    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)> {
        self.active.lock().unwrap().clone()
    }

    async fn stage_deployment(
        &self,
        _: &AgentRef,
        _: Generation,
        _: BundleHash,
        _: Option<SandboxId>,
    ) -> Result<(), GateError> {
        Ok(())
    }

    async fn bind_sandbox(
        &self,
        _: SandboxId,
        _: AgentId,
        _: Generation,
        _: BundleHash,
    ) -> Result<(), GateError> {
        Ok(())
    }

    async fn commit_deployment(&self, _: AgentId, _: Generation, _: BundleHash) {}

    async fn end_sandbox(&self, _: SandboxId) {}

    async fn remove_agent(&self, _: AgentId) {}
}

/// An in-memory stop switch; `fail_next` makes the next stop answer that error (the stop is
/// still in effect in memory, as `NotPersisted` means).
pub struct FakeStops {
    pub all: Mutex<bool>,
    pub agents: Mutex<HashSet<AgentId>>,
    pub calls: Mutex<Vec<StopTarget>>,
    pub fail_next: Mutex<Option<StopError>>,
    tx: broadcast::Sender<StopChange>,
}

impl Default for FakeStops {
    fn default() -> Self {
        Self {
            all: Mutex::default(),
            agents: Mutex::default(),
            calls: Mutex::default(),
            fail_next: Mutex::default(),
            tx: broadcast::channel(64).0,
        }
    }
}

#[async_trait]
impl StopSwitch for FakeStops {
    async fn stop(
        &self,
        t: StopTarget,
        _: &ActorRef,
        _: StopVia,
        _: Option<&StopReason>,
    ) -> Result<StopOutcome, StopError> {
        self.calls.lock().unwrap().push(t);
        match t {
            StopTarget::All => *self.all.lock().unwrap() = true,
            StopTarget::Agent(a) => {
                self.agents.lock().unwrap().insert(a);
            }
        }
        let stop_id = StopId::from_ulid(ulid::Ulid::generate());
        let _ = self.tx.send(StopChange::Stopped { target: t, stop_id });
        if let Some(e) = self.fail_next.lock().unwrap().take() {
            return Err(e);
        }
        Ok(StopOutcome {
            stop_id,
            effective_at: TimestampMs::from_millis(1),
            persisted: true,
            approvals_refused: 0,
            grants_revoked: 0,
        })
    }

    async fn release(
        &self,
        _: StopTarget,
        _: &ActorRef,
        _: Option<&StopReason>,
    ) -> Result<u32, StopError> {
        Err(StopError::Internal)
    }

    fn is_stopped(&self, a: AgentId) -> Option<StopScope> {
        if *self.all.lock().unwrap() {
            return Some(StopScope::All);
        }
        self.agents
            .lock()
            .unwrap()
            .contains(&a)
            .then_some(StopScope::Agent(a))
    }

    fn subscribe(&self) -> broadcast::Receiver<StopChange> {
        self.tx.subscribe()
    }
}

/// Counts `enqueue_all` calls, with the gate loads seen at each.
#[derive(Default)]
pub struct RecordingTrigger {
    pub calls: AtomicUsize,
    pub gate: Mutex<Option<Arc<FakeGate>>>,
    /// How many loads had completed at each call.
    pub loads_at_call: Mutex<Vec<usize>>,
}

impl ApplyTrigger for RecordingTrigger {
    fn enqueue_all(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let loads = self
            .gate
            .lock()
            .unwrap()
            .as_ref()
            .map_or(0, |g| g.loads.lock().unwrap().len());
        self.loads_at_call.lock().unwrap().push(loads);
    }
}

/// A fixed runtime status.
#[derive(Default)]
pub struct FakeStatus(pub Mutex<RuntimeStatus>);

impl RuntimeStatusSource for FakeStatus {
    fn status(&self) -> RuntimeStatus {
        self.0.lock().unwrap().clone()
    }
}

/// Hostnames to addresses; an unknown host is a lookup failure.
#[derive(Default)]
pub struct FakeDns(pub Mutex<HashMap<String, Vec<IpAddr>>>);

impl DnsCheck for FakeDns {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.0
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .ok_or(DnsError::Failed)
    }
}

/// Fixed shipped hosts and env names; no registered provider renders.
#[derive(Default)]
pub struct FakeProfiles;

impl ProviderProfiles for FakeProfiles {
    fn render(&self, _: &ProviderRecord) -> Result<RenderedProfile, ProfileError> {
        Err(ProfileError::TemplateMissing)
    }

    fn endpoints(&self, _: &ProviderRecord) -> Vec<HostOrNet> {
        Vec::new()
    }

    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)> {
        vec![(
            ProviderKind::Anthropic,
            "api.anthropic.com".parse().unwrap(),
        )]
    }

    fn shipped_env_names(&self) -> BTreeSet<EnvName> {
        BTreeSet::from(["ANTHROPIC_API_KEY".parse().unwrap()])
    }
}

/// No host interfaces.
pub struct NoIfaces;

impl HostInterfaces for NoIfaces {
    fn non_loopback_addrs(&self) -> Vec<IpAddr> {
        Vec::new()
    }
}

/// The world: deps with services, and every fake to steer or inspect.
pub struct World {
    pub deps: ApiDeps,
    pub authz: Arc<FakeAuthz>,
    pub store: Arc<FakeStore>,
    pub faults: Arc<Faults>,
    pub gate: Arc<FakeGate>,
    pub stops: Arc<FakeStops>,
    pub trigger: Arc<RecordingTrigger>,
    pub status: Arc<FakeStatus>,
    pub dns: Arc<FakeDns>,
    pub runtime: Arc<FakeRuntime>,
    /// Whether `call_as` gives every widening `ApplyBundle` a real proof first (the apply
    /// step-up tests that assert refusals switch it off).
    pub auto_proof: AtomicBool,
}

/// A world with no bundle applied.
pub fn world() -> World {
    world_with(Arc::new(FakeStore::new()))
}

/// A world over an existing store (as after a restart).
pub fn world_with(store: Arc<FakeStore>) -> World {
    world_build(store, DaemonConfig::default(), None, |_| {})
}

/// A world over `store` with this `fortd.toml`.
pub fn world_config(store: Arc<FakeStore>, config: DaemonConfig) -> World {
    world_build(store, config, None, |_| {})
}

/// [`world_with`], with `tweak` applied to the service deps before they are installed (e.g. a
/// different provider repo).
pub fn world_tweaked(store: Arc<FakeStore>, tweak: impl FnOnce(&mut ServiceDeps)) -> World {
    world_build(store, DaemonConfig::default(), None, tweak)
}

/// A world over `store` with this config; `check`, if given, decides for the layer and the
/// services (M07e3's identity tests pass `IdentityService::permission_check()`).
#[allow(clippy::too_many_lines, reason = "one deps struct, every field listed")]
pub fn world_build(
    store: Arc<FakeStore>,
    config: DaemonConfig,
    check: Option<Arc<dyn PermissionCheck>>,
    tweak: impl FnOnce(&mut ServiceDeps),
) -> World {
    world_build_with(store, config, check, tweak, |_| {})
}

/// [`world_build`], with `pre` applied to the deps before the services are installed (M08h3's
/// apply step-up needs `approvals` and `apply_step_ups` set first).
#[allow(clippy::too_many_lines, reason = "one deps struct, every field listed")]
pub fn world_build_with(
    store: Arc<FakeStore>,
    config: DaemonConfig,
    check: Option<Arc<dyn PermissionCheck>>,
    tweak: impl FnOnce(&mut ServiceDeps),
    pre: impl FnOnce(&mut ApiDeps),
) -> World {
    let faults = Arc::new(Faults::new(store.clone()));
    let scopes = RepoScopeLookup::new(
        OrgId::default(),
        ScopeRepos {
            projects: store.clone(),
            agents: store.clone(),
            tool_servers: store.clone(),
            approvals: store.clone(),
            step_ups: store.clone(),
            identity: store.clone(),
        },
    );
    let config = Arc::new(config);
    let authz = Arc::new(FakeAuthz::default());
    let mut deps = ApiDeps::new(
        config.clone(),
        Arc::new(FakeAuthn::default()),
        check.unwrap_or_else(|| authz.clone()),
        Arc::new(scopes),
        Arc::new(RecordingSink::default()),
        Arc::new(SystemClock),
    );
    let gate = Arc::new(FakeGate::default());
    let trigger = Arc::new(RecordingTrigger::default());
    *trigger.gate.lock().unwrap() = Some(gate.clone());
    let stops = Arc::new(FakeStops::default());
    let status = Arc::new(FakeStatus::default());
    let dns = Arc::new(FakeDns::default());
    let runtime = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
    let mut services = ServiceDeps {
        org: OrgId::default(),
        bundles: faults.clone(),
        tool_servers: faults.clone(),
        projects: store.clone(),
        agents: faults.clone(),
        sandboxes: store.clone(),
        tool_secrets: store.clone(),
        providers: store.clone(),
        profiles: Arc::new(FakeProfiles),
        approvals: store.clone(),
        ledger: store.clone(),
        ledger_health: Arc::new(super::test_faults::FakeWriterHealth::default()),
        stops: stops.clone(),
        gate: gate.clone(),
        reconcile: trigger.clone(),
        project_set: Arc::new(super::test_faults::CountingProjectSet::default()),
        forbidden: Arc::new(ForbiddenCache::new(config, Arc::new(NoIfaces))),
        engine: Arc::new(ReferenceEngine),
        runtime: runtime.clone(),
        runtime_status: status.clone(),
        dns: dns.clone(),
        boot_time: TimestampMs::from_millis(1_700_000_000_000),
        api_requests: Arc::new(super::request_backlog::RequestBacklog::new(
            store.clone(),
            Arc::new(SystemClock),
        )),
        stop_records: store.clone(),
        identity: store.clone(),
    };
    tweak(&mut services);
    // Every world can hold apply step-up proofs (O1); `pre` may replace the repo.
    deps.apply_step_ups = Some(store.clone());
    pre(&mut deps);
    World {
        deps: deps.with_services(services),
        authz,
        store,
        faults,
        gate,
        stops,
        trigger,
        status,
        dns,
        runtime,
        auto_proof: AtomicBool::new(true),
    }
}

impl World {
    /// Every message of the response to caller `n`'s call, or its status.
    pub async fn call_as<M: Message + Default>(
        &self,
        n: u8,
        path: &str,
        req: &impl Message,
    ) -> Result<Vec<M>, Status> {
        let bearer = format!("Bearer {n}");
        let apply =
            path.ends_with("PolicyService/ApplyBundle") && self.auto_proof.load(Ordering::SeqCst);
        let resp = match apply
            .then(|| fort_proto::v1::ApplyBundleRequest::decode(req.encode_to_vec().as_slice()))
            .and_then(Result::ok)
        {
            // A widening apply gets a real proof first, so the tests of commits, recovery and
            // races keep their scenarios (API-013; `apply_proof_tests::support`).
            Some(r) => {
                let services = self.deps.services_handle().unwrap().0;
                let r = super::apply_proof_tests::with_proof(&services, n, r).await;
                router(&self.deps)
                    .oneshot(grpc(path, &r, Some(&bearer)))
                    .await
                    .unwrap()
            }
            None => router(&self.deps)
                .oneshot(grpc(path, req, Some(&bearer)))
                .await
                .unwrap(),
        };
        messages(resp).await
    }

    /// One unary call as caller 1.
    pub async fn unary<M: Message + Default>(
        &self,
        path: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        let mut got = self.call_as(1, path, req).await?;
        Ok(got.remove(0))
    }
}

/// Every message of a gRPC response body, or its non-OK status.
pub async fn messages<M: Message + Default>(resp: http::Response<Body>) -> Result<Vec<M>, Status> {
    if let Some(st) = Status::from_header_map(resp.headers()).filter(|s| s.code() != Code::Ok) {
        return Err(st);
    }
    let mut body = resp.into_body();
    let mut bytes = Vec::new();
    let status = loop {
        match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(f)) => match f.into_trailers() {
                Ok(t) => break Status::from_header_map(&t).unwrap(),
                Err(f) => bytes.extend_from_slice(&f.into_data().unwrap()),
            },
            other => panic!("body ended without trailers: {}", other.is_some()),
        }
    };
    if status.code() != Code::Ok {
        return Err(status);
    }
    let mut out = Vec::new();
    let mut unread = bytes.as_slice();
    while let Some((head, tail)) = unread.split_at_checked(5) {
        let len = u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize;
        let (msg, tail) = tail.split_at(len);
        out.push(M::decode(msg).unwrap());
        unread = tail;
    }
    Ok(out)
}
