//! `fort doctor` against a host `fort up` installed on the scripted fake (M15d): the real
//! install record, rendered files, keys and certificates, plus answers for the commands
//! only doctor runs. `euid` is settable, so the same install is checked as root or not.
//! A test crate declares `mod fake_sys;` (`common/fake_sys.rs`) at its root.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_cli::CliError;
use fort_cli::ops::doctor::fortd::METRICS_ARGS;
use fort_cli::ops::doctor::{Ctx, DoctorApi, DoctorStore, Report, Versions, run};
use fort_cli::ops::sys::{Cmd, CmdOutput, Sys, SysError, bin};
use fort_cli::ops::up::UpOptions;
use fort_core::time::TimestampMs;
use fort_proto::v1::{
    GetAuthConfigResponse, GetRuntimeInfoResponse, HealthResponse, QueryLedgerRequest,
    QueryLedgerResponse, RuntimeExtension, ServingStatus, StreamSummary, TokenInfo, ToolServer,
    VerifyReport,
};
use tonic::async_trait;

use crate::fake_sys::{FakeSys, Root, run as run_up};

/// A scripted command: program, exact arguments and its answer.
type Scripted = (&'static str, Vec<String>, Result<CmdOutput, SysError>);

/// A host with Fort installed by `fort up`.
pub struct Installed {
    pub fake: FakeSys,
    pub root: Root,
    euid: AtomicU32,
    /// Scripted answers, matched on program and exact arguments before the fake's own.
    extra: Mutex<Vec<Scripted>>,
    /// Host files (`/proc`, `/sys`, `/etc`) answered before the fake's own.
    files: Mutex<Vec<(String, Option<String>)>>,
    /// The commands run since the install.
    ran: Mutex<Vec<Cmd>>,
}

impl Installed {
    /// Runs `fort up` with default options on a fresh Ubuntu fake; panics if it fails.
    pub fn new() -> Self {
        Self::with(&super::fake_sys::bootstrap_options())
    }

    /// Runs `fort up` with `opts`.
    pub fn with(opts: &UpOptions) -> Self {
        let (fake, root) = (FakeSys::fresh_ubuntu(), Root::new());
        let (r, out) = run_up(&fake, &root, opts);
        r.unwrap_or_else(|e| panic!("fort up failed: {e:?}\n{out}"));
        fake.tick();
        let host = Self {
            fake,
            root,
            euid: AtomicU32::new(0),
            extra: Mutex::new(vec![]),
            files: Mutex::new(vec![]),
            ran: Mutex::new(vec![]),
        };
        // Doctor-only commands with a healthy default; tests script others over them.
        host.answer(bin::APT_GET, &["-s", "--ignore-hold", "upgrade"], ok(""));
        host.answer(
            bin::CURL,
            &METRICS_ARGS,
            ok(&render_metrics(&healthy_metrics(host.now()))),
        );
        host
    }

    /// Runs doctor as `uid` from now on.
    pub fn as_uid(&self, uid: u32) {
        self.euid.store(uid, Ordering::Relaxed);
    }

    /// Answers `program args…` with `out` (the latest answer for the same command wins).
    pub fn answer(&self, program: &'static str, args: &[&str], out: CmdOutput) {
        self.script(program, args, Ok(out));
    }

    /// Fails `program args…` with `err`.
    pub fn fail(&self, program: &'static str, args: &[&str], err: SysError) {
        self.script(program, args, Err(err));
    }

    fn script(&self, program: &'static str, args: &[&str], r: Result<CmdOutput, SysError>) {
        let args = args.iter().map(|a| (*a).to_owned()).collect();
        self.extra.lock().unwrap().insert(0, (program, args, r));
    }

    /// `read_host(abs)` returns `text` (`None`: unreadable).
    pub fn host_file(&self, abs: &str, text: Option<&str>) {
        let entry = (abs.to_owned(), text.map(str::to_owned));
        self.files.lock().unwrap().insert(0, entry);
    }

    /// Every command run since the install (doctor's).
    pub fn cmds(&self) -> Vec<Cmd> {
        self.ran.lock().unwrap().clone()
    }

    /// Runs doctor with `api` and `store`.
    pub fn doctor(
        &self,
        api: Result<&dyn DoctorApi, String>,
        store: Result<&DoctorStore, String>,
        deep: bool,
    ) -> Report {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let versions = rt.block_on(Versions::of(store.clone()));
        self.doctor_with(api, store, &versions, deep, &rt)
    }

    /// [`Self::doctor`] with each database's version given (one readable, one not).
    pub fn doctor_with(
        &self,
        api: Result<&dyn DoctorApi, String>,
        store: Result<&DoctorStore, String>,
        versions: &Versions,
        deep: bool,
        rt: &tokio::runtime::Runtime,
    ) -> Report {
        run(&Ctx {
            sys: self,
            layout: &self.root.0,
            rt: rt.handle().clone(),
            api,
            store,
            versions,
            deep,
        })
    }
}

/// The metric names D20 reads (design/06 §3.16, SPA-467).
pub const EXT_AUTH: &str = "fort_degraded{reason=\"gateway_extension_auth\"}";
pub const MISMATCH: &str = "fort_degraded{reason=\"gate_jwks_mismatch\"}";
pub const LAST: &str = "fort_gate_jwks_last_compared_timestamp_seconds";
pub const FAILED: &str = "fort_gate_jwks_check_failed_total";
pub const STARTED: &str = "fort_start_time_seconds";
/// The gauge D17 reads (SPA-492).
pub const AUTHZ: &str = "fort_degraded{reason=\"authz_rebuild\"}";

/// A metrics page as (name with labels, value) pairs, in order.
pub type Metrics = Vec<(String, String)>;

/// A healthy fortd at `now`: nothing degraded, the JWKS compared a minute ago with no failed
/// check, started an hour ago.
pub fn healthy_metrics(now: TimestampMs) -> Metrics {
    let secs = now.as_millis() / 1000;
    [
        (EXT_AUTH, "0".to_owned()),
        ("fort_degraded{reason=\"config_drift\"}", "0".to_owned()),
        (MISMATCH, "0".to_owned()),
        (AUTHZ, "0".to_owned()),
        (LAST, (secs - 60).to_string()),
        (FAILED, "0".to_owned()),
        (STARTED, (secs - 3600).to_string()),
    ]
    .into_iter()
    .map(|(n, v)| (n.to_owned(), v))
    .collect()
}

/// `m` as Prometheus text.
pub fn render_metrics(m: &Metrics) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (n, v) in m {
        writeln!(out, "{n} {v}").unwrap();
    }
    out
}

/// `m` with `name` set to `value`.
pub fn with(m: &Metrics, name: &str, value: &str) -> Metrics {
    m.iter()
        .map(|(n, v)| {
            (
                n.clone(),
                if n == name {
                    value.to_owned()
                } else {
                    v.clone()
                },
            )
        })
        .collect()
}

/// `m` without the line `name`.
pub fn without(m: &Metrics, name: &str) -> Metrics {
    m.iter().filter(|(n, _)| n != name).cloned().collect()
}

/// A command's successful output.
pub fn ok(stdout: &str) -> CmdOutput {
    CmdOutput {
        status: 0,
        stdout: stdout.to_owned(),
        stderr: String::new(),
    }
}

/// `journalctl --grep`'s answer when nothing matched: status 1, nothing on stdout or stderr.
pub fn no_match() -> CmdOutput {
    CmdOutput {
        status: 1,
        stdout: String::new(),
        stderr: String::new(),
    }
}

/// A command's failing output.
pub fn exit(status: i32, stdout: &str) -> CmdOutput {
    CmdOutput {
        status,
        stdout: stdout.to_owned(),
        stderr: "failed".to_owned(),
    }
}

impl Sys for Installed {
    fn euid(&self) -> u32 {
        self.euid.load(Ordering::Relaxed)
    }
    fn now(&self) -> TimestampMs {
        self.fake.now()
    }
    fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
        self.ran.lock().unwrap().push(cmd.clone());
        let scripted = self
            .extra
            .lock()
            .unwrap()
            .iter()
            .find(|(p, a, _)| *p == cmd.program && *a == cmd.args)
            .map(|(_, _, r)| r.clone());
        scripted.unwrap_or_else(|| self.fake.run(cmd))
    }
    fn read_host(&self, abs: &str) -> Result<Option<String>, SysError> {
        let scripted = self
            .files
            .lock()
            .unwrap()
            .iter()
            .find(|(p, _)| p == abs)
            .map(|(_, t)| t.clone());
        match scripted {
            Some(Some(t)) => Ok(Some(t)),
            Some(None) => Err(SysError::Io {
                path: abs.into(),
                kind: std::io::ErrorKind::PermissionDenied,
            }),
            None => self.fake.read_host(abs),
        }
    }
    fn host_exists(&self, abs: &str) -> bool {
        self.fake.host_exists(abs)
    }
}

/// fortd as doctor sees it: every answer settable, healthy by default.
pub struct FakeDoctorApi {
    pub health: Mutex<Result<HealthResponse, CliError>>,
    pub runtime_info: Mutex<Result<GetRuntimeInfoResponse, CliError>>,
    pub auth_config: Mutex<Result<GetAuthConfigResponse, CliError>>,
    pub tool_servers: Mutex<Result<Vec<ToolServer>, CliError>>,
    pub tokens: Mutex<Result<Vec<TokenInfo>, CliError>>,
    pub streams: Mutex<Result<Vec<StreamSummary>, CliError>>,
    pub verify: Mutex<Result<VerifyReport, CliError>>,
    pub query: Mutex<Result<QueryLedgerResponse, CliError>>,
    /// Every call, by method name.
    pub calls: Mutex<Vec<&'static str>>,
    /// Every `verify_range` request: stream, from and to.
    pub verified: Mutex<Vec<(String, u64, u64)>>,
}

/// The manifest's Fort and OpenShell versions, which a healthy fortd and gateway report.
pub fn pinned_versions() -> (String, String) {
    let m = fort_config::manifest::Manifest::embedded().unwrap();
    (m.fort_version.clone(), m.openshell.version.clone())
}

impl Default for FakeDoctorApi {
    fn default() -> Self {
        let (fort, openshell) = pinned_versions();
        let extensions = ["fort-mcp", "fort", "fort-audit"]
            .iter()
            .map(|n| RuntimeExtension {
                configured_name: (*n).to_owned(),
                ..RuntimeExtension::default()
            })
            .collect();
        Self {
            health: Mutex::new(Ok(HealthResponse {
                status: ServingStatus::Serving as i32,
                version: fort,
                ..HealthResponse::default()
            })),
            runtime_info: Mutex::new(Ok(GetRuntimeInfoResponse {
                connected: true,
                governed: true,
                runtime: "openshell".to_owned(),
                gateway_version: openshell,
                extensions,
                ..GetRuntimeInfoResponse::default()
            })),
            auth_config: Mutex::new(Ok(GetAuthConfigResponse::default())),
            tool_servers: Mutex::new(Ok(vec![])),
            tokens: Mutex::new(Ok(vec![])),
            streams: Mutex::new(Ok(vec![])),
            verify: Mutex::new(Ok(VerifyReport {
                valid: true,
                ..VerifyReport::default()
            })),
            query: Mutex::new(Ok(QueryLedgerResponse::default())),
            calls: Mutex::new(vec![]),
            verified: Mutex::new(vec![]),
        }
    }
}

impl FakeDoctorApi {
    fn answer<T: Clone>(
        &self,
        call: &'static str,
        v: &Mutex<Result<T, CliError>>,
    ) -> Result<T, CliError> {
        self.calls.lock().unwrap().push(call);
        v.lock().unwrap().clone()
    }
}

#[async_trait]
impl DoctorApi for FakeDoctorApi {
    async fn health(&self) -> Result<HealthResponse, CliError> {
        self.answer("health", &self.health)
    }
    async fn runtime_info(&self) -> Result<GetRuntimeInfoResponse, CliError> {
        self.answer("runtime_info", &self.runtime_info)
    }
    async fn auth_config(&self) -> Result<GetAuthConfigResponse, CliError> {
        self.answer("auth_config", &self.auth_config)
    }
    async fn tool_servers(&self) -> Result<Vec<ToolServer>, CliError> {
        self.answer("tool_servers", &self.tool_servers)
    }
    async fn tokens(&self) -> Result<Vec<TokenInfo>, CliError> {
        self.answer("tokens", &self.tokens)
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, CliError> {
        self.answer("streams", &self.streams)
    }
    async fn verify_range(
        &self,
        stream: &str,
        from: u64,
        to: u64,
    ) -> Result<VerifyReport, CliError> {
        self.verified
            .lock()
            .unwrap()
            .push((stream.to_owned(), from, to));
        self.answer("verify_range", &self.verify)
    }
    async fn query_ledger(&self, _: QueryLedgerRequest) -> Result<QueryLedgerResponse, CliError> {
        self.answer("query_ledger", &self.query)
    }
}

/// A store over fort-testkit's `FakeStore`, migrated to the shipped versions.
pub fn fake_store() -> (std::sync::Arc<fort_testkit::FakeStore>, DoctorStore) {
    let fake = std::sync::Arc::new(fort_testkit::FakeStore::new());
    let store = DoctorStore {
        meta: fake.clone(),
        stops: fake.clone(),
        tool_servers: fake.clone(),
        identity: Some(fake.clone()),
        heads: fake.clone(),
        state_path: "/var/lib/fort/state.db".into(),
        ledger_path: "/var/lib/fort/ledger.db".into(),
    };
    (fake, store)
}

/// Schema versions as given; nothing else is read.
pub struct Meta(pub fort_store::types::SchemaVersions);

#[async_trait]
impl fort_store::repos::MetaRepo for Meta {
    async fn get(&self, _: fort_store::types::MetaKey) -> StoreResult<Option<String>> {
        Err(fort_store::StoreError::NotImplemented)
    }
    async fn init(
        &self,
        _: fort_store::types::InstallId,
        _: &str,
        _: TimestampMs,
    ) -> StoreResult<()> {
        Err(fort_store::StoreError::NotImplemented)
    }
    async fn schema_versions(&self) -> StoreResult<fort_store::types::SchemaVersions> {
        Ok(self.0.clone())
    }
    async fn record_opened(&self, _: &str) -> StoreResult<()> {
        Err(fort_store::StoreError::NotImplemented)
    }
    async fn bind_ledger(&self, _: fort_core::ledger::LedgerId) -> StoreResult<()> {
        Err(fort_store::StoreError::NotImplemented)
    }
}

type StoreResult<T> = Result<T, fort_store::StoreError>;

/// A [`Meta`] at `state` and `ledger`.
pub fn versions(state: i64, ledger: i64) -> std::sync::Arc<Meta> {
    std::sync::Arc::new(Meta(fort_store::types::SchemaVersions {
        state,
        ledger,
        plugins: vec![],
    }))
}

/// The row for `id`; panics when the report has none.
pub fn check(report: &Report, id: &str) -> fort_cli::ops::doctor::Check {
    report
        .checks
        .iter()
        .find(|c| c.id == id)
        .cloned()
        .unwrap_or_else(|| panic!("no {id} in {report:?}"))
}
