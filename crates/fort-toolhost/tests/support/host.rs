//! A `DockerToolHost` over fakes; the `FakeStore` holds project `acme` and tool server `ops`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ledger::payload::{EntryBody, EntryKind, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{CompilerVersion, HealthCheck, IrHash, ProjectName, ServerName};
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, BundleHash, EngineId, OrgId, TimestampMs};
use fort_store::repos::{BundleRepo, ToolServerRepo};
use fort_store::types::{
    CommitApply, Desired, DesiredProject, DesiredToolServer, SpecRefresh, StageApply, StoredBundle,
    ToolServerRecord,
};
use fort_testkit::docker::FakeDocker;
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use fort_toolhost::secrets::{Kek, KekId, RevealKey, Sealed, SecretError};
use fort_toolhost::{
    DockerToolHost, EndpointLookup, HealthProbe, SpecHash, ToolHost, ToolHostDeps, ToolServerSpec,
    ToolServerState, ToolServerStatus, ToolhostConfig,
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use super::twin::TwinRepo;
use super::{MapSecrets, spec};

pub const T0: i64 = 1_700_000_000_000;
pub const BUNDLE: BundleHash = BundleHash::from_bytes([9; 32]);

/// XOR "sealing" with the AAD appended, so a test can read both back.
pub struct XorKek;

impl Kek for XorKek {
    fn id(&self) -> KekId {
        KekId("test".into())
    }
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, SecretError> {
        let mut ciphertext: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5a).collect();
        ciphertext.extend_from_slice(aad);
        Ok(Sealed {
            nonce: [1; 12],
            ciphertext,
            kek_id: self.id(),
        })
    }
    fn open(
        &self,
        _: &RevealKey,
        aad: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let body = sealed
            .ciphertext
            .strip_suffix(aad)
            .ok_or(SecretError::Decrypt)?;
        Ok(Zeroizing::new(body.iter().map(|b| b ^ 0x5a).collect()))
    }
}

/// Answers every check with `healthy` (or `by_ip`'s answer for that address), after
/// `delay_secs` (ignoring the timeout); `seen` lists the addresses checked.
#[derive(Default)]
pub struct ScriptedProbe {
    pub healthy: AtomicBool,
    pub delay_secs: AtomicU64,
    pub by_ip: Mutex<HashMap<IpAddr, bool>>,
    pub seen: Mutex<Vec<SocketAddr>>,
}

impl ScriptedProbe {
    pub fn set(&self, ip: IpAddr, ok: bool) {
        self.by_ip.lock().unwrap().insert(ip, ok);
    }
}

#[async_trait]
impl HealthProbe for ScriptedProbe {
    async fn check(&self, addr: SocketAddr, _: &HealthCheck, token: &str, _: Duration) -> bool {
        assert_eq!(token.len(), 43, "base64url of 32 bytes");
        self.seen.lock().unwrap().push(addr);
        let delay = self.delay_secs.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let by_ip = self.by_ip.lock().unwrap().get(&addr.ip()).copied();
        by_ip.unwrap_or_else(|| self.healthy.load(Ordering::SeqCst))
    }
}

pub struct Harness {
    pub docker: FakeDocker,
    pub store: Arc<FakeStore>,
    pub ledger: Arc<FakeLedger>,
    pub probe: Arc<ScriptedProbe>,
    /// The tool-server rows the host reads (the store's, plus an optional twin).
    pub rows: Arc<TwinRepo>,
    pub host: DockerToolHost,
    pub spec: ToolServerSpec,
    pub secrets: Arc<MapSecrets>,
    pub config: ToolhostConfig,
}

/// Tool server `ops` of `project`, as a bundle declares it.
pub fn desired(project: &str, s: &ToolServerSpec) -> DesiredToolServer {
    DesiredToolServer {
        project: ProjectName::new(project).unwrap(),
        name: ServerName::new("ops").unwrap(),
        image: s.image.clone(),
        spec_json: serde_json::to_string(s).unwrap(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([7; 32]),
        desired: Desired::Present,
    }
}

/// Applies a bundle declaring `acme/ops`; returns the row and the bundle's hash.
pub async fn seed(store: &FakeStore, s: &ToolServerSpec) -> ToolServerRecord {
    let now = TimestampMs::from_millis(T0);
    let bundle = StoredBundle {
        hash: BUNDLE,
        ir_hash: IrHash::from_bytes([9; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![9],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: now,
        created_by: ActorRef::system(),
    };
    let apply_id = ApplyId::from_ulid(ulid::Ulid::from_parts(1, 1));
    let (org_id, applied_by, diff_json) = (OrgId::default(), ActorRef::system(), "{}".to_owned());
    let (request_id, expected_active) = (None, None);
    let stage = StageApply {
        apply_id,
        org_id,
        bundle,
        expected_active,
        applied_by,
        request_id,
        diff_json,
        diff_version: 1,
        now,
        step_up_use: None,
    };
    store.stage_apply(stage).await.unwrap();
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let system = StreamId::new("system").unwrap();
    let record = LedgerDraft::new(system, now, Actor::System {}, None, body).unwrap();
    let name = ProjectName::new("acme").unwrap();
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: vec![DesiredProject {
            name,
            desired: Desired::Present,
        }],
        agents: Vec::new(),
        tool_servers: vec![desired("acme", s)],
        labels: Vec::new(),
        record,
        now,
    };
    store.commit_apply(commit).await.unwrap();
    let rows = store.desired_all().await.unwrap();
    let row = rows.into_iter().next().unwrap();
    let mut full = s.clone();
    (full.id, full.project) = (row.id, row.project_id);
    set_spec(store, &row, &full).await;
    let rows = store.desired_all().await.unwrap();
    rows.into_iter().next().unwrap()
}

/// Rewrites `row`'s stored spec as `s` (its JSON, as fort-api stores it), keeping its hash: the
/// row a later apply leaves, so the host's re-checks (design/10 §3) find `s` wanted.
pub async fn set_spec(repo: &dyn ToolServerRepo, row: &ToolServerRecord, s: &ToolServerSpec) {
    let refresh = SpecRefresh {
        id: row.id,
        spec_json: serde_json::to_string(s).unwrap(),
        spec_version: row.spec_version,
        spec_hash: row.spec_hash,
    };
    repo.refresh_spec_hashes(&[refresh]).await.unwrap();
}

#[allow(
    clippy::too_many_arguments,
    reason = "every part a restarted host shares"
)]
fn host(
    docker: &FakeDocker,
    store: &Arc<FakeStore>,
    ledger: &Arc<FakeLedger>,
    probe: &Arc<ScriptedProbe>,
    rows: &Arc<TwinRepo>,
    secrets: &Arc<MapSecrets>,
    config: &ToolhostConfig,
) -> DockerToolHost {
    DockerToolHost::new(ToolHostDeps {
        docker: Arc::new(docker.clone()),
        secrets: secrets.clone(),
        kek: Arc::new(XorKek),
        tool_servers: rows.clone(),
        projects: store.clone(),
        bundles: store.clone(),
        ledger: ledger.clone(),
        clock: Arc::new(TestClock::new(TimestampMs::from_millis(T0))),
        health: probe.clone(),
        config: config.clone(),
    })
}

impl Harness {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    /// `new()` with an edited `[toolhost]`.
    pub async fn with_config(f: impl FnOnce(&mut ToolhostConfig)) -> Self {
        let mut config = ToolhostConfig::default();
        f(&mut config);
        let docker = FakeDocker::new();
        let store = Arc::new(FakeStore::new());
        let ledger = Arc::new(FakeLedger::new());
        let probe = Arc::new(ScriptedProbe::default());
        let mut s = spec();
        let row = seed(&store, &s).await;
        s.id = row.id;
        s.project = row.project_id;
        let (twin, fail_token) = (Mutex::new(None), AtomicBool::new(false));
        let rows = Arc::new(TwinRepo {
            inner: store.clone(),
            twin,
            fail_token,
            rows_broken: AtomicBool::new(false),
            removed: Mutex::new(Vec::new()),
        });
        let secrets = Arc::new(MapSecrets::sample());
        let host = host(&docker, &store, &ledger, &probe, &rows, &secrets, &config);
        Self {
            docker,
            store,
            ledger,
            probe,
            rows,
            host,
            spec: s,
            secrets,
            config,
        }
    }

    /// fortd restarted: a new host over the same Docker, store, ledger, probe and secrets. The
    /// old host is dropped, its actors end; its containers keep running.
    pub fn restart(&mut self) {
        self.host = host(
            &self.docker,
            &self.store,
            &self.ledger,
            &self.probe,
            &self.rows,
            &self.secrets,
            &self.config,
        );
    }

    /// The sample spec with `env["V"] = i`: the same (cached) image, so no pull.
    pub fn spec_v(&self, i: u8) -> ToolServerSpec {
        let mut s = self.spec.clone();
        s.env.insert("V".to_owned(), i.to_string());
        s
    }

    /// Applies a bundle whose row for `s.id` (the store's or the twin's) holds `s`, as a
    /// legitimate change does before its ensure; returns `s`.
    pub async fn want(&self, s: ToolServerSpec) -> ToolServerSpec {
        let rows = self.rows.desired_all().await.unwrap();
        let row = rows.iter().find(|r| r.id == s.id).unwrap();
        set_spec(&*self.rows, row, &s).await;
        s
    }

    /// `spec_v(i)` with an image never pulled, so `ensure_image` must call `pull_image`.
    pub fn spec_img(&self, i: u8) -> ToolServerSpec {
        let mut s = self.spec_v(i);
        let digit = char::from_digit(u32::from(12 + i % 4), 16).unwrap();
        let image = format!(
            "ghcr.io/acme/ops:1.2@sha256:{}",
            digit.to_string().repeat(64)
        );
        s.image = image.parse().unwrap();
        s
    }

    /// The pinned reference `ensure_image` pulls for `s`.
    pub fn pinned(s: &ToolServerSpec) -> String {
        fort_toolhost::container::image::pinned_reference(&s.image)
    }

    /// Lets the actors run (virtual time).
    pub async fn settle() {
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    pub async fn status(&self) -> ToolServerStatus {
        self.host.status(&self.spec.id).await.unwrap()
    }

    /// This server's containers: (id, rev, running, ip).
    pub fn containers(&self) -> Vec<(String, u32, bool, Option<IpAddr>)> {
        let rev = |c: &fort_toolhost::container::ContainerInfo| {
            c.labels
                .get("fort.io/rev")
                .and_then(|r| r.parse().ok())
                .unwrap_or(0)
        };
        let mine = |c: &fort_toolhost::container::ContainerInfo| {
            c.labels.get("fort.io/tool-server") == Some(&self.spec.id.to_string())
        };
        let all = self.docker.containers().into_iter().filter(mine);
        all.map(|c| (c.id.clone(), rev(&c), c.running, c.ip))
            .collect()
    }

    pub async fn row(&self) -> ToolServerRecord {
        let rows = self.store.desired_all().await.unwrap();
        rows.into_iter().find(|r| r.id == self.spec.id).unwrap()
    }

    pub fn ep(&self) -> EndpointLookup {
        self.host.endpoint(&self.spec.project, &self.spec.name)
    }

    pub fn kinds(&self) -> Vec<EntryKind> {
        let recs = self.ledger.records();
        recs.iter().map(|r| r.body().kind()).collect()
    }
}

/// The next status in `state` (virtual time; fails after an hour).
pub async fn wait_for(
    rx: &mut broadcast::Receiver<ToolServerStatus>,
    state: ToolServerState,
) -> ToolServerStatus {
    let wait = async {
        loop {
            let s = rx.recv().await.unwrap();
            if s.state == state {
                return s;
            }
        }
    };
    tokio::time::timeout(Duration::from_hours(1), wait)
        .await
        .expect("no such status within an hour")
}

/// The next status that satisfies `f` (virtual time; fails after an hour).
pub async fn wait_until(
    rx: &mut broadcast::Receiver<ToolServerStatus>,
    f: impl Fn(&ToolServerStatus) -> bool,
) -> ToolServerStatus {
    let wait = async {
        loop {
            let s = rx.recv().await.unwrap();
            if f(&s) {
                return s;
            }
        }
    };
    tokio::time::timeout(Duration::from_hours(1), wait)
        .await
        .expect("no such status within an hour")
}

/// Deploys the sample spec and waits for Healthy (probe healthy everywhere).
pub async fn healthy(h: &Harness) -> ToolServerStatus {
    let mut rx = h.host.subscribe();
    h.probe.healthy.store(true, Ordering::SeqCst);
    h.host.ensure(&h.spec).await.unwrap();
    wait_for(&mut rx, ToolServerState::Healthy).await
}

impl Harness {
    /// The rev in the stored relay token's plaintext (`XorKek`: `(rev ‖ token) ^ 0x5a ‖ aad`).
    pub async fn token_rev(&self) -> u32 {
        let ct = self.row().await.relay_token.unwrap().ciphertext;
        u32::from_be_bytes([ct[0] ^ 0x5a, ct[1] ^ 0x5a, ct[2] ^ 0x5a, ct[3] ^ 0x5a])
    }

    /// Every ledger body so far.
    pub fn bodies(&self) -> Vec<EntryBody> {
        let recs = self.ledger.records();
        recs.iter().map(|r| r.body().clone()).collect()
    }

    pub fn count(&self, op: fort_testkit::docker::DockerOp) -> usize {
        self.docker.calls_of(op).len()
    }
}
