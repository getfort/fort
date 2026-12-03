//! The gate (Cedar, the real approval book and stop switch) behind the real middleware shell on
//! `127.0.0.1:0`, its `FakeStore` seeded through the `fort_store` repo traits with `n` agents,
//! one live sandbox each, and a `run` grant for each agent's restart call.

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use fort_core::approval::StopSwitch;
use fort_core::attest::{AttestKey, AttestKeys};
use fort_core::gate::{AgentIds, GateRegistry};
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, ProjectSet};
use fort_core::limiter::NoopLimiter;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::runtime::ReconcileTrigger;
use fort_core::{AgentId, ApprovalId, Clock, Generation, SandboxId, SystemClock, TimestampMs};
use fort_openshell::middleware::{MiddlewareConfig, MiddlewareDeps, MiddlewareShell};
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use fort_testkit::supervisor::{
    Claims, Evaluation, MiddlewareClient, TempDir, TestPki, TokenMinter, entry, tool_call,
};
use fort_warden_approvals::stop::RepoAgents;
use fort_warden_approvals::{ApprovalBook, BookDeps, Stops, StopsDeps};
use fort_warden_cedar::CedarEngine;
use fort_warden_gate::{Gate, GateConfig, GateDeps};
use fort_warden_inspect::ParseLimits;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::Ctx;
use super::ir::bench_ir;
use super::seed::{approve, seed};

/// The read call, allowed by `#allow-reads`.
pub const READ: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_metrics","arguments":{}}}"#;
/// The restart call, an ask allowed by its `run` grant.
pub const RESTART: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"name":"api","namespace":"checkout"}}}"#;

/// One sandbox's supervisor token (minted once) and its two calls.
pub struct Sandbox {
    /// The extension JWT for this sandbox.
    pub token: String,
    /// The read.
    pub read: Evaluation,
    /// The restart.
    pub restart: Evaluation,
}

/// The running shell and what the load needs to reach it.
pub struct World {
    /// The shell's address.
    pub addr: SocketAddr,
    /// The CA the shell's leaf chains to.
    pub ca_pem: String,
    /// One per agent.
    pub sandboxes: Vec<Arc<Sandbox>>,
    /// Stops the shell.
    pub shutdown: CancellationToken,
    _dir: TempDir,
}

/// Permission, notifier and reconcile stubs: nobody may act, nothing is sent.
struct Stubs;
impl PermissionCheck for Stubs {
    fn check(&self, _: &Caller, _: Permission, _: AuthzTarget) -> bool {
        false
    }
    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::Some(std::collections::BTreeSet::new())
    }
}
impl ApprovalNotifier for Stubs {
    fn notify(&self, _: ApprovalEvent) {}
}
impl ReconcileTrigger for Stubs {
    fn enqueue(&self, _: AgentId) {}
}

/// Sandbox `i` (1-based).
fn sandbox(i: usize) -> Result<SandboxId, String> {
    SandboxId::new(format!("5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a{i:02}")).ctx("sandbox id")
}

/// The gate over `store`, started in fortd's order: stops loaded, bound, book rebuilt.
async fn gate(
    store: &Arc<FakeStore>,
    now: TimestampMs,
) -> Result<(Arc<Gate>, Arc<ApprovalBook>), String> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let ledger = Arc::new(FakeLedger::new());
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions: Arc::new(Stubs),
        notifier: Arc::new(Stubs),
        clock: Arc::clone(&clock),
        approval_repo: store.clone(),
        grant_repo: store.clone(),
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        local_accounts: Some(store.clone() as _),
        ledger: ledger.clone(),
        config: fort_config::approvals::ApprovalsConfig::default(),
        group_max_age: Duration::from_hours(168),
    }));
    let stops = Arc::new(Stops::new(StopsDeps {
        book: Arc::clone(&book),
        stop_repo: store.clone(),
        agents: Arc::new(RepoAgents(store.clone())),
        reconcile: Arc::new(Stubs),
        clock: Arc::clone(&clock),
    }));
    stops.load().await.ctx("stops.load")?;
    let weak: Weak<dyn StopSwitch> = Arc::downgrade(&stops) as _;
    if !book.bind_stops(weak) {
        return Err("book.bind_stops: already bound".into());
    }
    book.rebuild(now).await.ctx("book.rebuild")?;
    let deps = GateDeps {
        config: GateConfig {
            deadline: Duration::from_millis(400),
            store_timeout: Duration::from_millis(250),
            signal_budget: Duration::from_millis(50),
            max_inflight_per_sandbox: 32,
            max_inflight_total: 1024,
            limits: ParseLimits::default(),
            relay_host: "host.openshell.internal".into(),
            relay_port: 7450,
            store_tool_arguments: true,
            max_call_bytes: 16_384,
            durable_wait: None,
        },
        engine: Arc::new(CedarEngine),
        book: Arc::clone(&book),
        stops,
        ledger,
        signals: Vec::new(),
        limiter: Arc::new(NoopLimiter),
        attest: Arc::new(AttestKeys {
            current: AttestKey::new([7; 32].into()),
            previous: None,
        }),
        clock,
    };
    Ok((Arc::new(Gate::new(deps)), book))
}

/// The shell over `gate` on `127.0.0.1:0`, with a fresh PKI and JWT key in a temp dir.
async fn serve(
    gate: Arc<Gate>,
) -> Result<(TempDir, TestPki, TokenMinter, SocketAddr, CancellationToken), String> {
    let dir = TempDir::new().ctx("temp dir")?;
    let pki = TestPki::new(dir.path()).ctx("pki")?;
    let minter = TokenMinter::new("bench").ctx("minter")?;
    let (pem, kid) = minter.write_files(dir.path()).ctx("jwt files")?;
    let mut cfg = fort_config::gate::GateConfig::default();
    cfg.tls_cert_path.clone_from(&pki.cert_path);
    cfg.tls_key_path.clone_from(&pki.key_path);
    cfg.jwt.public_key_path = pem;
    cfg.jwt.kid_path = kid;
    let deps = MiddlewareDeps {
        gate: gate.clone(),
        registry: gate,
        clock: Arc::new(SystemClock),
    };
    let shell = MiddlewareShell::new(MiddlewareConfig { gate: cfg }, deps).ctx("shell")?;
    let listener = TcpListener::bind("127.0.0.1:0").await.ctx("listen")?;
    let addr = listener.local_addr().ctx("listen")?;
    let shutdown = CancellationToken::new();
    tokio::spawn(shell.start(listener, shutdown.clone()).ctx("shell start")?);
    Ok((dir, pki, minter, addr, shutdown))
}

impl World {
    /// `n` agents with one live, bound sandbox each, their run grants made, the shell serving.
    pub async fn build(n: usize) -> Result<Self, String> {
        let now = SystemClock.now();
        let ir = Arc::new(bench_ir(n)?);
        let hash = ir.bundle_hash;
        let store = Arc::new(FakeStore::new());
        let ids = (1..=n).map(sandbox).collect::<Result<Vec<_>, _>>()?;
        let (apply, agents) = seed(&store, hash, &ids, now).await?;
        let (gate, book) = gate(&store, now).await?;
        let refs: AgentIds = agents.iter().map(|a| (a.key(), a.clone())).collect();
        // `{e:?}`: `GateError::Load`'s message alone drops the engine's detail (SPA-671).
        gate.load_bundle(hash, apply, ir, Arc::new(refs))
            .await
            .map_err(|e| format!("load_bundle: {e:?}"))?;
        let g1 = Generation::new(1).ctx("generation")?;
        for (agent, id) in agents.iter().zip(&ids) {
            gate.stage_deployment(agent, g1, hash, None)
                .await
                .ctx("stage")?;
            gate.bind_sandbox(id.clone(), agent.id, g1, hash)
                .await
                .ctx("bind")?;
            gate.commit_deployment(agent.id, g1, hash).await;
        }
        let (dir, pki, minter, addr, shutdown) = serve(gate).await?;
        let mut sandboxes = Vec::with_capacity(n);
        for (agent, id) in agents.iter().zip(&ids) {
            let id = id.to_string();
            let claims = Claims::supervisor(&id, now);
            let token = minter
                .sign(&claims.header(&minter), &claims.body)
                .ctx("token")?;
            let call = |body: &str| {
                let mut e = tool_call(&id, entry(&agent.id.to_string(), 1, &hash.to_string()));
                e.body = body.as_bytes().to_vec();
                e
            };
            let (read, restart) = (call(READ), call(RESTART));
            sandboxes.push(Arc::new(Sandbox {
                token,
                read,
                restart,
            }));
        }
        let world = Self {
            addr,
            ca_pem: pki.ca_pem,
            sandboxes,
            shutdown,
            _dir: dir,
        };
        world.grant_all(&store, &book).await?;
        Ok(world)
    }

    /// Asks each sandbox's restart once over the shell and approves it as a `run` grant.
    async fn grant_all(&self, store: &FakeStore, book: &ApprovalBook) -> Result<(), String> {
        let mut client = MiddlewareClient::connect(self.addr, &self.ca_pem)
            .await
            .map_err(|e| format!("connect: {}", e.code))?;
        for s in &self.sandboxes {
            let out = client
                .evaluate(Some(&s.token), &s.restart)
                .await
                .map_err(|e| format!("first restart: {}", e.code))?;
            let id = out
                .reason_code
                .strip_prefix("arc_ask_")
                .and_then(|id| id.parse::<ApprovalId>().ok())
                .ok_or_else(|| format!("first restart: {} is not an ask", out.reason_code))?;
            approve(store, id).await?;
        }
        book.rebuild(SystemClock.now()).await.ctx("book.rebuild")?;
        Ok(())
    }
}
