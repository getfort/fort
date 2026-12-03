//! A real tool host creates every opaque lease used by the API regressions.
use super::*;
use fort_core::policy_ir::{CredentialRef, EnvName, HealthCheck, McpOptions};
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName};
use fort_store::types::SpecRefresh;
use fort_testkit::docker::{FakeDocker, OpHold};
use fort_testkit::{FakeLedger, TestClock};
use fort_toolhost::container::ImageInfo;
use fort_toolhost::logs::{FailedStartupLogs, ToolView};
use fort_toolhost::{
    DockerToolHost, FileKek, HealthProbe, Resources, RevealKey, SecretError, SecretValue, ToolHost,
    ToolHostDeps, ToolSecrets, ToolServerSpec, ToolhostConfig,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

struct Secrets;
#[async_trait]
impl ToolSecrets for Secrets {
    async fn put(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: SecretKind,
        _: SecretValue,
        _: &ActorRef,
    ) -> Result<SecretMeta, SecretError> {
        Err(SecretError::NotImplemented {
            what: "fixture put",
        })
    }
    async fn delete(&self, _: &ProjectId, _: &SecretName, _: &ActorRef) -> Result<(), SecretError> {
        Err(SecretError::NotImplemented {
            what: "fixture delete",
        })
    }
    async fn list(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, SecretError> {
        Ok(vec![SecretMeta {
            project: *p,
            name: SecretName::new("fixture").unwrap(),
            kind: SecretKind::Opaque,
            version: 1,
            created_by: ActorRef::system(),
            updated_by: ActorRef::system(),
            created_at: TimestampMs::from_millis(0),
            updated_at: TimestampMs::from_millis(0),
        }])
    }
    async fn reveal(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: &RevealKey,
    ) -> Result<(SecretValue, u32), SecretError> {
        Ok((SecretValue::new(b"fixture-credential".to_vec()), 1))
    }
}
struct Probe(AtomicBool);
#[async_trait]
impl HealthProbe for Probe {
    async fn check(&self, _: std::net::SocketAddr, _: &HealthCheck, _: &str, _: Duration) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}
struct VerifiedOps {
    host: Arc<DockerToolHost>,
    hold: Mutex<Option<Arc<OpHold>>>,
}
#[async_trait]
impl ToolOps for VerifiedOps {
    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus> {
        ToolHost::status(&*self.host, id).await
    }
    async fn view(&self, id: &ToolServerId) -> Option<ToolView> {
        self.host.view(id).await
    }
    async fn logs(&self, id: &ToolServerId, q: LogsQuery) -> Result<ToolLogs, ToolHostError> {
        <DockerToolHost as ToolOps>::logs(&self.host, id, q).await
    }
    async fn failed_startup_logs(
        &self,
        id: &ToolServerId,
        q: LogsQuery,
    ) -> Result<FailedStartupLogs, ToolHostError> {
        let result = self.host.failed_startup_logs(id, q).await;
        let hold = self.hold.lock().unwrap().take();
        if matches!(&result, Ok(FailedStartupLogs::Snapshot(_)))
            && let Some(h) = hold
        {
            h.wait().await;
        }
        result
    }
    async fn restart(&self, id: &ToolServerId) -> Result<Option<ToolServerStatus>, ToolHostError> {
        self.host.restart(id).await
    }
}
pub(super) struct StartupWorld {
    pub world: World,
    pub host: Arc<DockerToolHost>,
    pub docker: FakeDocker,
    pub spec: ToolServerSpec,
    ops: Arc<VerifiedOps>,
    pub ledger: Arc<FakeLedger>,
}
fn fixture_spec(id: ToolServerId, project: ProjectId) -> ToolServerSpec {
    let name = SecretName::new("fixture").unwrap();
    ToolServerSpec {
        id,
        project,
        name: ServerName::new("a-pager").unwrap(),
        image: format!("ghcr.io/acme/ops@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: None,
        port: 8080,
        path: "/mcp".into(),
        command: vec![],
        args: vec![],
        run_as: None,
        allow_root: false,
        env: BTreeMap::new(),
        credentials: vec![CredentialRef {
            secret: name.clone(),
            env: EnvName::new("FIXTURE_CREDENTIAL").unwrap(),
        }],
        backends: vec![],
        resources: Resources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 128,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: BTreeSet::new(),
            max_body_bytes: 1 << 20,
        },
        response_headers_timeout: Duration::from_secs(30),
        probe: None,
    }
}
async fn fixture_world() -> (World, ToolServerSpec) {
    let world = world().await;
    let id = world.id("a-pager").await;
    let project = world.project("alpha").await;
    let name = SecretName::new("fixture").unwrap();
    let spec = fixture_spec(id, project);
    world
        .store
        .refresh_spec_hashes(&[SpecRefresh {
            id,
            spec_json: serde_json::to_string(&spec).unwrap(),
            spec_version: 1,
            spec_hash: spec.spec_hash(&[(name, 1)]),
        }])
        .await
        .unwrap();
    (world, spec)
}
impl StartupWorld {
    pub async fn new() -> Self {
        let (mut world, spec) = fixture_world().await;
        let docker = FakeDocker::new();
        docker.with_image(
            &spec.image.to_string(),
            ImageInfo {
                id: format!("sha256:{}", "b".repeat(64)),
                repo_digests: vec![spec.image.to_string()],
                user: "10001".into(),
            },
        );
        let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_700_000_000_000)));
        let ledger = Arc::new(FakeLedger::new());
        let host = Arc::new(DockerToolHost::new(ToolHostDeps {
            docker: Arc::new(docker.clone()),
            secrets: Arc::new(Secrets),
            kek: Arc::new(FileKek::from_test_bytes(&[7; 32])),
            tool_servers: world.store.clone(),
            projects: world.store.clone(),
            bundles: world.store.clone(),
            ledger: ledger.clone(),
            clock: clock.clone(),
            health: Arc::new(Probe(AtomicBool::new(false))),
            config: ToolhostConfig::default(),
        }));
        let ops = Arc::new(VerifiedOps {
            host: host.clone(),
            hold: Mutex::new(None),
        });
        world.deps.tools = Some(ToolApi::new(
            OrgId::default(),
            world.store.clone(),
            world.store.clone(),
            Arc::new(NoIr),
            ops.clone(),
            clock,
        ));
        world.grant(Permission::ToolsManage, &["alpha"]).await;
        world.grant(Permission::ToolsRead, &["alpha"]).await;
        Self {
            world,
            host,
            docker,
            spec,
            ops,
            ledger,
        }
    }
    pub async fn fail(&self, output: &str) {
        let mut rx = self.host.subscribe();
        self.host.ensure(&self.spec).await.unwrap();
        let cid = self.docker.containers()[0].id.clone();
        self.docker.push_log(
            &cid,
            0,
            LogLine {
                stderr: true,
                line: output.into(),
            },
        );
        self.docker.kill(&cid, 2);
        while rx.recv().await.unwrap().state != ToolServerState::Failed {}
    }
    pub fn hold_snapshot(&self) -> Arc<OpHold> {
        let h = Arc::new(OpHold::default());
        *self.ops.hold.lock().unwrap() = Some(h.clone());
        h
    }
    pub fn request(&self) -> GetToolLogsRequest {
        GetToolLogsRequest {
            tool_server_id: self.spec.id.to_string(),
            failed_startup: true,
            ..Default::default()
        }
    }
}
