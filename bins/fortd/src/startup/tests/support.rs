//! The in-process start-up harness (M08i2 §4): a temp install with every key at its registry
//! mode, a `fortd.toml` loaded through `fort_config::load` as the binary loads it, a fake
//! OpenShell gateway, a fake Docker and a notify socket. Owners are the test user's own.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::clock::SystemClock;
use fort_testkit::docker::FakeDocker;
use fort_testkit::fake_jwks::{FakeJwksServer, Mode, jwks_body, x_of};
use fort_testkit::openshell_server::{FakeOpenShellServer, FakeServerOptions};
use fort_testkit::supervisor::{TestPki, TokenMinter};
use toml::{Table, Value};

use crate::keys::Owners;
use crate::notify::Notifier;
use crate::startup::{Running, StartFailure, StartOptions};
use crate::test_ports::{PortLease, lease};

/// A short root, since a Unix socket path is at most 104 bytes on macOS.
fn root() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    PathBuf::from(format!("/tmp/fd-{}-{n}", std::process::id()))
}

fn write(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Every log line of this test process (nextest runs one test per process).
static LOGS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(buf);
        eprint!("{line}");
        LOGS.lock().unwrap().push_str(&line);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log so far.
pub(crate) fn logs() -> String {
    LOGS.lock().unwrap().clone()
}

/// Waits up to 5 s for a log line containing `needle` after byte `from` of the log.
pub(crate) async fn logged(from: usize, needle: &str) -> bool {
    for _ in 0..100 {
        if logs().get(from..).is_some_and(|l| l.contains(needle)) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The wall clock now, for a supervisor's token.
pub(crate) fn now() -> fort_core::TimestampMs {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    fort_core::TimestampMs::from_millis(i64::try_from(ms.as_millis()).unwrap())
}

fn id(flag: &str) -> String {
    let out = std::process::Command::new("id").arg(flag).output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// The test user's own uid, for both owners.
pub(crate) fn euid() -> u32 {
    crate::wiring::toolhost::effective_uid().unwrap()
}

/// A health probe that answers healthy for every container: `FakeDocker`'s addresses go nowhere,
/// so the real network probe could never pass in-process (SPA-464, Q4).
pub(crate) struct Healthy;

#[async_trait::async_trait]
impl fort_toolhost::HealthProbe for Healthy {
    async fn check(
        &self,
        _: std::net::SocketAddr,
        _: &fort_core::policy_ir::HealthCheck,
        _: &str,
        _: Duration,
    ) -> bool {
        true
    }
}

/// One install: its files, its config table and the fakes it talks to.
pub(crate) struct Install {
    pub(crate) root: PathBuf,
    pub(crate) table: Table,
    pub(crate) gateway: FakeOpenShellServer,
    pub(crate) docker: Arc<FakeDocker>,
    pub(crate) notify: UnixDatagram,
    /// The gate's TLS, for a supervisor to trust.
    pub(crate) gate_pki: TestPki,
    /// The gateway's JWT signing key, handed to one supervisor.
    minter: std::sync::Mutex<Option<TokenMinter>>,
    notify_path: PathBuf,
    /// The loopback ports in `table`, kept from other tests while this install lives.
    _ports: [PortLease; 5],
}

impl Drop for Install {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Install {
    /// A complete install on loopback ports.
    #[allow(
        clippy::too_many_lines,
        reason = "the whole fixture install in one place"
    )]
    pub(crate) async fn new() -> Self {
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(|| Capture)
            .try_init();
        let root = root();
        let _ = std::fs::remove_dir_all(&root);
        let [data, run, keys, tls] = ["data", "run", "keys", "tls"].map(|d| root.join(d));
        for d in [&data, &run, &keys, &tls] {
            std::fs::create_dir_all(d).unwrap();
        }
        mode(&keys, 0o700);
        let gateway = FakeOpenShellServer::start(FakeServerOptions::default())
            .await
            .unwrap();
        let certs = gateway.certs();
        write(&keys.join("attest.key"), random::<32>(), 0o600);
        write(&keys.join("ledger.ed25519"), random::<32>(), 0o600);
        write(&keys.join("toolsecrets.kek"), random::<32>(), 0o600);
        write(
            &keys.join("otlp.token"),
            "otlp-test-token-0123456789",
            0o600,
        );
        write(
            &keys.join("openshell-operator.pem"),
            &certs.operator_cert_pem,
            0o644,
        );
        write(
            &keys.join("openshell-operator.key"),
            &certs.operator_key_pem,
            0o600,
        );
        write(&tls.join("openshell-ca.pem"), &certs.ca_pem, 0o644);
        let (api, gate) = (tls.join("api"), tls.join("gate"));
        for d in [&api, &gate] {
            std::fs::create_dir_all(d).unwrap();
        }
        let api_pki = TestPki::new(&api).unwrap();
        let gate_pki = TestPki::new(&gate).unwrap();
        write(&tls.join("ca.pem"), &api_pki.ca_pem, 0o644);
        for p in [&api_pki, &gate_pki] {
            mode(&p.key_path, 0o600);
            mode(&p.cert_path, 0o644);
        }
        let jwt = tls.join("jwt");
        std::fs::create_dir_all(&jwt).unwrap();
        let minter = TokenMinter::new("kid-1").unwrap();
        let (jwt_pub, jwt_kid) = minter.write_files(&jwt).unwrap();
        mode(&jwt_pub, 0o644);
        mode(&jwt_kid, 0o644);
        let s = |p: &Path| Value::String(p.display().to_string());
        let ports = [lease(), lease(), lease(), lease(), lease()];
        let [api, metrics, relay, gate, otlp_port] = ports.each_ref().map(PortLease::port);
        let addr = |port: u16| Value::String(format!("127.0.0.1:{port}"));
        let mut t = Table::new();
        let mut section = |name: &str, kv: Vec<(&str, Value)>| {
            let tbl = kv.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
            t.insert(name.to_owned(), Value::Table(tbl));
        };
        section(
            "daemon",
            vec![
                ("data_dir", s(&data)),
                ("run_dir", s(&run)),
                ("keys_dir", s(&keys)),
                ("tls_dir", s(&tls)),
            ],
        );
        section(
            "api",
            vec![
                ("listen", addr(api)),
                ("tls_cert", s(&api_pki.cert_path)),
                ("tls_key", s(&api_pki.key_path)),
                ("ca_cert", s(&tls.join("ca.pem"))),
            ],
        );
        section("metrics", vec![("listen", addr(metrics))]);
        // Most startup tests deliberately exercise a bootstrap-only, no-OIDC installation.
        section("console", vec![("enabled", Value::Boolean(false))]);
        section("attest", vec![("key_path", s(&keys.join("attest.key")))]);
        let relay_port = relay;
        section(
            "openshell",
            vec![
                ("endpoint", Value::String(gateway.endpoint())),
                ("docker0_ip", Value::String("172.17.0.1".into())),
                ("relay_port", Value::Integer(i64::from(relay_port))),
                ("client_cert", s(&keys.join("openshell-operator.pem"))),
                ("client_key", s(&keys.join("openshell-operator.key"))),
                ("ca_cert", s(&tls.join("openshell-ca.pem"))),
                ("tls_server_name", Value::String(certs.server_name.clone())),
            ],
        );
        section(
            "interceptor",
            vec![
                ("gateway_jwt_public_key", s(&jwt_pub)),
                ("gateway_jwt_kid_path", s(&jwt_kid)),
                ("gateway_user", Value::String(id("-un"))),
                ("socket_group", Value::String(id("-gn"))),
            ],
        );
        section(
            "relay",
            vec![("bind", Value::String(format!("docker0:{relay_port}")))],
        );
        let mut gate_t = Table::new();
        gate_t.insert("listen".into(), addr(gate));
        gate_t.insert("tls_cert_path".into(), s(&gate_pki.cert_path));
        gate_t.insert("tls_key_path".into(), s(&gate_pki.key_path));
        let mut jwt_t = Table::new();
        jwt_t.insert("public_key_path".into(), s(&jwt_pub));
        jwt_t.insert("kid_path".into(), s(&jwt_kid));
        gate_t.insert("jwt".into(), Value::Table(jwt_t));
        t.insert("gate".into(), Value::Table(gate_t));
        let mut otlp = Table::new();
        otlp.insert("listen".into(), addr(otlp_port));
        otlp.insert("token_path".into(), s(&keys.join("otlp.token")));
        let mut ledger = Table::new();
        ledger.insert("key_path".into(), s(&keys.join("ledger.ed25519")));
        ledger.insert("otlp".into(), Value::Table(otlp));
        t.insert("ledger".into(), Value::Table(ledger));
        let notify_path = run.join("notify.sock");
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        notify
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        Self {
            root,
            table: t,
            gateway,
            docker: Arc::new(FakeDocker::new()),
            notify,
            gate_pki,
            minter: std::sync::Mutex::new(Some(minter)),
            notify_path,
            _ports: ports,
        }
    }

    /// A start that must fail before READY; its failure.
    pub(crate) async fn refused(&self, opts: StartOptions) -> StartFailure {
        let r = crate::startup::start(self.config(), opts).await;
        assert_eq!(
            self.notified(Duration::from_millis(100)),
            None,
            "READY after a refusal"
        );
        match r {
            Ok(_) => panic!("start-up succeeded"),
            Err(f) => f,
        }
    }

    /// The `system` stream's entries after a stop, oldest first.
    pub(crate) async fn system(&self) -> Vec<fort_core::ledger::payload::EntryBody> {
        use fort_store::sqlite::{Db, SqliteDb, SqliteLedger, SqliteOptions};
        let path = self.root.join("data/ledger.db");
        let db = SqliteDb::open_read_only(Db::Ledger, &path, &SqliteOptions::default()).await;
        let db = Arc::new(db.unwrap());
        let repo = SqliteLedger::new(db.clone()).unwrap();
        let out = crate::wiring::ledger::system_entries(&repo, Vec::new(), false, 1000).await;
        db.close().await;
        out.unwrap()
    }

    /// The gateway's JWT signing key (once).
    pub(crate) fn minter(&self) -> TokenMinter {
        self.minter.lock().unwrap().take().unwrap()
    }

    /// The directory a key or certificate lives in.
    pub(crate) fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// The config as the binary loads it.
    pub(crate) fn config(&self) -> Arc<DaemonConfig> {
        let path = self.root.join("fortd.toml");
        let text = toml::to_string(&self.table).unwrap();
        std::fs::write(&path, &text).unwrap();
        // The temp layout needs FORT_DEV's development key directory; the binary reads the
        // process environment, and nothing here changes the owner rule (`M08i2-dev no`).
        let env = [("FORT_DEV".to_owned(), "1".to_owned())].into();
        Arc::new(fort_config::load_str(&text, "fortd.toml", &env).unwrap())
    }

    /// The test's own options: its uid for both owners, its notify socket, its fake Docker.
    pub(crate) fn options(&self) -> StartOptions {
        let me = euid();
        StartOptions {
            owners: Owners { root: me, fort: me },
            notify: Notifier::at(self.notify_path.clone()),
            docker: Some(self.docker.clone()),
            clock: Arc::new(SystemClock),
            watchdog: None,
            settle: Duration::from_secs(20),
            health: Some(Arc::new(Healthy)),
            engine_wrap: None,
            writer_tuning: None,
            seams: crate::wiring::heads::Seams::default(),
            jwks_dial: None,
        }
    }

    /// [`options`](Self::options), with the gate's JWKS check dialling `fake` in memory.
    pub(crate) fn jwks_options(&self, fake: &FakeJwksServer) -> StartOptions {
        StartOptions {
            jwks_dial: Some(Arc::new(fake.clone())),
            ..self.options()
        }
    }

    /// A fake JWKS gateway that serves the fake OpenShell gateway's own certificate: one CA and one
    /// name for the check and the runtime.
    pub(crate) fn jwks_fake(&self, mode: Mode) -> FakeJwksServer {
        FakeJwksServer::with_identity(mode, self.gateway.certs()).unwrap()
    }

    /// The JWKS the gateway would publish for the gate's own key files.
    pub(crate) fn jwks_current(&self) -> String {
        jwks_body(&[("kid-1", x_of(&self.path("tls/jwt/public.pem")).unwrap())])
    }

    pub(crate) async fn start(&self) -> Result<Running, StartFailure> {
        crate::startup::start(self.config(), self.options()).await
    }

    /// A start with `opts`.
    pub(crate) async fn start_with(&self, opts: StartOptions) -> Result<Running, StartFailure> {
        crate::startup::start(self.config(), opts).await
    }

    /// The next notify datagram within `within`, if any.
    pub(crate) fn notified(&self, within: Duration) -> Option<String> {
        let deadline = std::time::Instant::now() + within;
        let mut buf = [0u8; 64];
        while std::time::Instant::now() < deadline {
            if let Ok(n) = self.notify.recv(&mut buf) {
                return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        }
        None
    }
}

impl Install {
    /// A full start and stop, its notifications read.
    pub(crate) async fn cycle(&self) {
        stop(self.start().await.unwrap()).await;
        while self.notified(Duration::from_millis(50)).is_some() {}
    }
}

/// Waits up to `within` for `r`'s readiness to be `want`.
pub(crate) async fn readiness_within(
    r: &Running,
    want: fort_api::Readiness,
    within: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if *r.readiness.borrow() == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Stops `r` as SIGTERM does.
pub(crate) async fn stop(r: Running) {
    crate::shutdown::run(r, fort_core::ledger::payload::StopCause::Sigterm).await;
}
