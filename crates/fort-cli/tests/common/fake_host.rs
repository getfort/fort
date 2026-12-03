//! The install half of the scripted host (M15b2): systemd units, downloads, `tar`, `nft`,
//! `dpkg-query`/`apt-mark`, `journalctl`; a fake admin socket (health, runtime info and the
//! bootstrap RPCs, counting tokens) and a fake poll clock.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(
    clippy::too_many_lines,
    clippy::match_same_arms,
    clippy::indexing_slicing,
    reason = "one scripted answer per command, as the host prints it"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// What `systemctl show -p <prop> --value <unit>` prints for the shipped units: their one
/// command line each, and nothing for the settings the shipped units leave unset.
fn shipped_property(unit: &str, prop: &str) -> String {
    let exec = |bin: &str, args: &str| {
        format!(
            "{{ path={bin} ; argv[]={bin}{args} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}"
        )
    };
    match (prop, unit) {
        ("ExecStart", "fortd.service") => exec(
            "/opt/fort/current/bin/fortd",
            " --config /etc/fort/fortd.toml",
        ),
        ("ExecStart", "openshell-gateway.service") => {
            exec("/opt/openshell/current/bin/openshell-gateway", "")
        }
        _ => String::new(),
    }
}

/// The environment `openshell-gateway.service` renders, as `systemctl show` prints it.
const GATEWAY_ENV: &str = "OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml XDG_STATE_HOME=/var/lib XDG_CONFIG_HOME=/var/lib/openshell/.config";

use fort_authn::bootstrap::{AdminBinding, BootstrapApi, BootstrapError, Created};
use fort_cli::ops::sys::{Cmd, CmdOutput, bin};
use fort_cli::ops::up::Wait;
use fort_cli::ops::up::admin::{AdminApi, AdminError, RuntimeInfo};
use fort_core::identity::ServiceAccountName;
use fort_core::ids::PrincipalId;
use fort_core::time::TimestampMs;
use tonic::async_trait;

#[path = "fake_local.rs"]
mod fake_local;
pub use fake_local::*;
use zeroize::Zeroizing;

#[path = "fake_tar.rs"]
pub mod fake_tar;

/// The token the fake issues; it must appear in no output (AUTH-009).
pub const TOKEN: &str = "fort_tok_SECRET_should_never_print_0123456789";

/// One unit's state.
#[derive(Clone, Debug, Default)]
pub struct Unit {
    pub active: bool,
    pub enabled: bool,
}

/// The emulated install state.
#[derive(Clone, Debug)]
pub struct Host {
    /// The layout root, so a unit is startable only once its file is written.
    pub root: Option<PathBuf>,
    pub units: BTreeMap<String, Unit>,
    pub unit_files: Vec<String>,
    pub downloads: BTreeMap<String, Vec<u8>>,
    pub packages: Vec<String>,
    pub held: BTreeSet<String>,
    /// When set, the selection state `dpkg-query` prints for every package (a malformed one).
    pub dpkg_want: Option<String>,
    pub readyz: bool,
    /// Polls for which `fortd` stays `activating` (a long migration).
    pub activating: u32,
    /// `fortd` never becomes ready: it sits in `Restart=` back-off.
    pub dead: bool,
    /// `fortd` is dead as with `dead` while the file at this path contains these bytes: it
    /// refuses that config and starts again once the file no longer holds them (SPA-488).
    pub dead_on: Option<(PathBuf, Vec<u8>)>,
    /// The first `journalctl` call replaces the file at this path with a directory, so a later
    /// read of it fails (SPA-488: a backup copy that cannot be read back).
    pub break_on_journal: Option<PathBuf>,
    /// The first `journalctl` call writes these bytes over the file at this path (SPA-525: a
    /// file another process changed during the run).
    pub swap_on_journal: Option<(PathBuf, Vec<u8>)>,
    /// When set, starting a time-sync wait unit fails and `show -p Result` prints this.
    pub wait_result: Option<&'static str>,
    /// `(program, first arg)` pairs that exit 1.
    pub failing: Vec<(&'static str, String)>,
    /// What each fake `tar --zstd -cf` found at its output when it ran (M15e).
    pub tar_writes: Vec<fake_tar::TarWrite>,
    /// Written over a file just before the next `tar --zstd` call runs (M15e).
    pub swap_before_tar: Option<(PathBuf, Vec<u8>)>,
    /// `systemctl show -p <property> --value <unit>` answers (M15e), keyed `"<unit> <property>"`,
    /// or `"<property>"` for fortd.service.
    pub unit_env: BTreeMap<String, String>,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            root: None,
            units: BTreeMap::new(),
            unit_files: vec!["systemd-time-wait-sync.service".into()],
            downloads: BTreeMap::new(),
            packages: vec!["docker-ce".into(), "containerd.io".into()],
            held: BTreeSet::new(),
            dpkg_want: None,
            readyz: true,
            wait_result: None,
            activating: 0,
            dead: false,
            dead_on: None,
            break_on_journal: None,
            swap_on_journal: None,
            failing: vec![],
            tar_writes: vec![],
            swap_before_tar: None,
            unit_env: BTreeMap::new(),
        }
    }
}

fn ok(stdout: impl Into<String>) -> CmdOutput {
    CmdOutput {
        status: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

fn exit(status: i32, stdout: &str) -> CmdOutput {
    CmdOutput {
        status,
        stdout: stdout.into(),
        stderr: "failed".into(),
    }
}

/// The units `fort up` writes; the rest (time-sync wait units) start without a file.
const OWN: [&str; 3] = [
    "fortd.service",
    "openshell-gateway.service",
    "fort-firewall.service",
];

impl Host {
    pub fn unit(&mut self, u: &str) -> &mut Unit {
        self.units.entry(u.to_owned()).or_default()
    }

    /// Whether `fortd` refuses to start: `dead`, or its file holds the `dead_on` bytes.
    fn fortd_dead(&self) -> bool {
        self.dead
            || self.dead_on.as_ref().is_some_and(|(path, bad)| {
                fs::read(path).is_ok_and(|b| b.windows(bad.len()).any(|w| w == bad.as_slice()))
            })
    }

    fn startable(&self, u: &str) -> bool {
        let Some(root) = &self.root else { return true };
        !OWN.contains(&u) || root.join("etc/systemd/system").join(u).is_file()
    }

    /// Answers an install command, or `None` for one this module does not script.
    pub fn answer(&mut self, c: &Cmd) -> Option<CmdOutput> {
        let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
        if self
            .failing
            .iter()
            .any(|(p, f)| *p == c.program && f == c.first_arg())
        {
            return Some(exit(1, ""));
        }
        if c.program == bin::TAR && c.first_arg() == "--zstd" {
            if let Some((path, bytes)) = self.swap_before_tar.take() {
                fs::write(path, bytes).unwrap();
            }
            return Some(fake_tar::answer(c, &mut self.tar_writes));
        }
        Some(match (c.program, a.as_slice()) {
            (bin::SYSTEMCTL, ["is-active", u]) => {
                let starting = *u == "fortd.service" && (self.activating > 0 || self.fortd_dead());
                let on = !starting && self.units.get(*u).is_some_and(|x| x.active);
                if on {
                    ok("active\n")
                } else {
                    exit(3, "inactive\n")
                }
            }
            (bin::SYSTEMCTL, ["is-enabled", u]) => {
                let on = self.units.get(*u).is_some_and(|x| x.enabled);
                if on {
                    ok("enabled\n")
                } else {
                    exit(1, "disabled\n")
                }
            }
            (bin::SYSTEMCTL, ["show", "-p", "ActiveState", "-p", "SubState", u]) => {
                let fortd = *u == "fortd.service";
                let starting = fortd && self.activating > 0;
                self.activating = self.activating.saturating_sub(1);
                ok(match (fortd && self.fortd_dead(), starting) {
                    (true, _) => "ActiveState=activating\nSubState=auto-restart\n",
                    (false, true) => "ActiveState=activating\nSubState=start\n",
                    (false, false) => "ActiveState=active\nSubState=running\n",
                })
            }
            (bin::SYSTEMCTL, ["show", "-p", "Job", "--value", _]) => ok("\n"),
            (
                bin::SYSTEMCTL,
                [
                    "show",
                    "-p",
                    p @ ("Environment" | "EnvironmentFiles"),
                    "--value",
                    u,
                ],
            ) => {
                let own = self.unit_env.get(&format!("{u} {p}"));
                let fortd = self.unit_env.get(*p).filter(|_| *u == "fortd.service");
                let rendered = (*u, *p) == ("openshell-gateway.service", "Environment");
                ok(format!(
                    "{}\n",
                    own.or(fortd)
                        .map_or(if rendered { GATEWAY_ENV } else { "" }, String::as_str)
                ))
            }
            (
                bin::SYSTEMCTL,
                [
                    "show",
                    "-p",
                    p @ ("ExecStart"
                    | "BindPaths"
                    | "BindReadOnlyPaths"
                    | "TemporaryFileSystem"
                    | "RootDirectory"
                    | "RootImage"
                    | "MountImages"
                    | "WorkingDirectory"
                    | "PassEnvironment"
                    | "UnsetEnvironment"),
                    "--value",
                    u,
                ],
            ) => {
                let own = self.unit_env.get(&format!("{u} {p}")).cloned();
                ok(format!(
                    "{}\n",
                    own.unwrap_or_else(|| shipped_property(u, p))
                ))
            }
            (bin::SYSTEMCTL, ["show", "-p", "Result", "--value", _]) => {
                ok(format!("{}\n", self.wait_result.unwrap_or("success")))
            }
            (bin::SYSTEMCTL, ["start", u]) if u.contains("wait") && self.wait_result.is_some() => {
                exit(1, "")
            }
            (bin::SYSTEMCTL, ["list-unit-files", ..]) => ok(self
                .unit_files
                .iter()
                .map(|u| format!("{u} enabled enabled\n"))
                .collect::<String>()),
            (bin::SYSTEMCTL, ["daemon-reload"]) => ok(""),
            (bin::SYSTEMCTL, [verb @ ("start" | "restart"), .., u]) => {
                if !self.startable(u) {
                    return Some(exit(1, ""));
                }
                let _ = verb;
                // M15e: restore's guard drop-in fails the unit's start condition.
                let guard = format!("etc/systemd/system/{u}.d/fort-restore.conf");
                if self.root.as_ref().is_some_and(|r| r.join(guard).exists()) {
                    return Some(ok(""));
                }
                self.unit(u).active = true;
                ok("")
            }
            (bin::SYSTEMCTL, ["stop", u]) => {
                self.unit(u).active = false;
                ok("")
            }
            (bin::SYSTEMCTL, ["enable", u]) => {
                self.unit(u).enabled = true;
                ok("")
            }
            (bin::SYSTEMCTL, ["disable", u]) => {
                self.unit(u).enabled = false;
                ok("")
            }
            (bin::NFT, _) => ok(""),
            (bin::CURL, args) if args.contains(&"/dev/null") => {
                ok(if self.readyz { "200" } else { "503" })
            }
            (bin::CURL, args) => {
                let url = args.last().copied().unwrap_or_default();
                let out = args
                    .iter()
                    .position(|x| *x == "--output")
                    .map(|i| args[i + 1]);
                match (self.downloads.get(url), out) {
                    (Some(bytes), Some(path)) => {
                        fs::write(path, bytes).unwrap();
                        ok("")
                    }
                    _ => exit(22, ""),
                }
            }
            (bin::TAR, ["-xzf", tarball, "-C", dir, ..]) => {
                let bytes = fs::read(tarball).unwrap();
                fs::write(
                    PathBuf::from(dir).join("openshell-gateway"),
                    [b"gw:".as_slice(), &bytes].concat(),
                )
                .unwrap();
                ok("")
            }
            (bin::DPKG_QUERY, _) => ok(self
                .packages
                .iter()
                .map(|p| {
                    let want = match &self.dpkg_want {
                        Some(w) => w.as_str(),
                        None if self.held.contains(p) => "hold",
                        None => "install",
                    };
                    format!("{p} {want} installed\n")
                })
                .collect::<String>()),
            (bin::APT_MARK, ["hold", pkgs @ ..]) => {
                self.held.extend(pkgs.iter().map(|p| (*p).to_owned()));
                ok("")
            }
            (bin::JOURNALCTL, ["-u", u, ..]) => {
                if let Some(path) = self.break_on_journal.take() {
                    fs::remove_file(&path).unwrap();
                    fs::create_dir(&path).unwrap();
                }
                if let Some((path, bytes)) = self.swap_on_journal.take() {
                    fs::write(&path, bytes).unwrap();
                }
                ok(format!("{u}: last lines\n"))
            }
            (bin::DOCKER, ["load", ..]) => ok(""),
            // The console files' readability probe passes unless a test makes it fail.
            (bin::SYSTEMD_RUN, ["--wait", ..]) => ok(""),
            _ => return None,
        })
    }
}

/// The admin socket: healthy, governed, and an in-memory identity store for the bootstrap.
#[derive(Default)]
pub struct FakeAdmin {
    pub state: Mutex<AdminState>,
}

#[derive(Debug, Default)]
pub struct AdminState {
    pub bindings: Vec<AdminBinding>,
    pub account: Option<PrincipalId>,
    pub issued: u32,
    pub revoked: u32,
    pub ungoverned: bool,
    pub fail_issue: bool,
    /// `revoke_tokens` fails (fortd went away).
    pub fail_revoke: bool,
    /// The life the last token was issued with.
    pub last_ttl: Option<Duration>,
    /// Created as a directory when a token is issued, so its delivery fails.
    pub break_after_issue: Option<PathBuf>,
    /// The local-account half (M25d).
    pub local: LocalState,
}

#[async_trait]
impl BootstrapApi for FakeAdmin {
    async fn global_admin_bindings(&self) -> Result<Vec<AdminBinding>, BootstrapError> {
        Ok(self.state.lock().unwrap().bindings.clone())
    }
    async fn find_service_account(
        &self,
        _: &ServiceAccountName,
    ) -> Result<Option<PrincipalId>, BootstrapError> {
        Ok(self.state.lock().unwrap().account)
    }
    async fn create_service_account(
        &self,
        _: &ServiceAccountName,
    ) -> Result<Created, BootstrapError> {
        let id = PrincipalId::parse_upper("01HZZZZZZZZZZZZZZZZZZZZZZZ").unwrap();
        self.state.lock().unwrap().account = Some(id);
        Ok(Created::New(id))
    }
    async fn bind_admin_global(&self, id: &PrincipalId) -> Result<(), BootstrapError> {
        let b = AdminBinding::Principal {
            id: *id,
            enabled: true,
        };
        let mut s = self.state.lock().unwrap();
        if !s.bindings.contains(&b) {
            s.bindings.push(b);
        }
        Ok(())
    }
    async fn issue_token(
        &self,
        _: &PrincipalId,
        ttl: Duration,
        _: &str,
    ) -> Result<(Zeroizing<String>, TimestampMs), BootstrapError> {
        let mut s = self.state.lock().unwrap();
        s.last_ttl = Some(ttl);
        if let Some(p) = &s.break_after_issue {
            // A directory where the credential file belongs: the delivery refuses it.
            fs::create_dir_all(p).unwrap();
        }
        if s.fail_issue {
            return Err(BootstrapError::Api("injected: connection lost".into()));
        }
        s.issued += 1;
        Ok((
            Zeroizing::new(TOKEN.to_owned()),
            TimestampMs::from_millis(1_792_746_005_250),
        ))
    }
    async fn revoke_tokens(&self, _: &PrincipalId) -> Result<u32, BootstrapError> {
        let mut s = self.state.lock().unwrap();
        if s.fail_revoke {
            return Err(BootstrapError::Api("injected: connection lost".into()));
        }
        s.revoked += 1;
        Ok(1)
    }
}

#[async_trait]
impl AdminApi for FakeAdmin {
    async fn health(&self) -> Result<(), AdminError> {
        Ok(())
    }
    async fn runtime_info(&self) -> Result<RuntimeInfo, AdminError> {
        let governed = !self.state.lock().unwrap().ungoverned;
        Ok(RuntimeInfo {
            connected: true,
            governed,
            missing_extensions: vec![],
        })
    }
    fn local_rpc(&self) -> Option<&dyn fort_cli::ops::up::local_rpc::LocalRpc> {
        Some(self)
    }
    fn ops_rpc(&self) -> Option<&dyn fort_cli::ops::up::ops_rpc::OpsAccountRpc> {
        Some(self)
    }
}

/// A poll clock that only moves when slept.
#[derive(Default)]
pub struct FakeWait(AtomicU64);

impl Wait for FakeWait {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
    fn sleep(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        self.0.fetch_add(ms, Ordering::Relaxed);
    }
}
