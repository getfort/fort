//! A scripted host for the `fort up` tests: commands answer from an emulated state (users,
//! groups, Docker, routes, listeners, and `fake_host`'s install state), every `Cmd` is
//! recorded, and files go to a temp root.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(
    clippy::format_collect,
    clippy::format_push_string,
    clippy::doc_markdown,
    reason = "scripted command output is clearest built with format!"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

#[path = "fake_host.rs"]
mod fake_host;
pub use fake_host::*;

#[path = "fake_doctor.rs"]
mod fake_doctor;
pub use fake_doctor::*;

#[path = "fake_root.rs"]
mod fake_root;
pub use fake_root::*;

use fort_cli::ops::prereq::Ipv4Net;
use fort_cli::ops::sys::{Cmd, CmdOutput, Sys, SysError, bin};
use fort_config::manifest::Manifest;
use fort_core::policy_ir::Sha256Digest;
use fort_core::time::TimestampMs;
use fort_testkit::docker::FakeDocker;

#[derive(Clone)]
struct State {
    me: (u32, u32),
    euid: u32,
    /// The `fort` account's uid, when it is not the test process's.
    fort_uid: Option<u32>,
    /// Unscripted commands exit 127 instead of panicking (the doctor hook's real D07 run).
    lenient: bool,
    files: BTreeMap<String, Option<String>>,
    exists: BTreeSet<String>,
    users: BTreeMap<String, Vec<String>>,
    groups: BTreeSet<String>,
    docker_version: String,
    networks: Vec<(String, String, bool)>,
    routes: Vec<(String, String, u32)>,
    addrs: Vec<(String, String)>,
    listeners: Vec<(String, u16, Option<u32>)>,
    unit_pids: BTreeMap<String, u32>,
    fails: Vec<(&'static str, String, SysError)>,
    cmds: Vec<Cmd>,
    host: Host,
    clock: i64,
    /// What `df` reports free on both filesystems; `None` is 50 GiB.
    df_avail: Option<u64>,
}

/// The gateway tarball the fake serves; the manifest pins its digest.
pub const TARBALL: &[u8] = b"fake openshell-gateway tarball";

/// What `up` runs against besides the commands: Docker, the admin socket, the clock, the
/// running binaries and the invoking user's home.
pub struct Extras {
    pub docker: FakeDocker,
    pub admin: FakeAdmin,
    pub wait: FakeWait,
    pub bins: std::path::PathBuf,
    pub home: std::path::PathBuf,
    pub manifest: Manifest,
    pub doctor: ScriptedDoctor,
}

pub struct FakeSys(Mutex<State>, pub Extras);

static FAKES: AtomicU32 = AtomicU32::new(0);

fn extras() -> Extras {
    let n = FAKES.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir();
    let (bins, home) = (
        tmp.join(format!("fup{}-bin{n}", std::process::id())),
        tmp.join(format!("fup{}-home{n}", std::process::id())),
    );
    fs::create_dir_all(&bins).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(bins.join("fort"), b"fort binary").unwrap();
    fs::write(bins.join("fortd"), b"fortd binary").unwrap();
    let mut manifest = Manifest::embedded().unwrap();
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(TARBALL).into();
    manifest.openshell.gateway_x86_64.sha256 = Sha256Digest::from_bytes(digest);
    Extras {
        docker: FakeDocker::new(),
        admin: FakeAdmin::default(),
        wait: FakeWait::default(),
        bins,
        home,
        manifest,
        doctor: ScriptedDoctor::default(),
    }
}

impl Drop for FakeSys {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.1.bins);
        let _ = fs::remove_dir_all(&self.1.home);
    }
}

fn ok(stdout: impl Into<String>) -> CmdOutput {
    CmdOutput {
        status: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

fn status(status: i32) -> CmdOutput {
    CmdOutput {
        status,
        stdout: String::new(),
        stderr: "not found".into(),
    }
}

fn le_hex(a: Ipv4Addr) -> String {
    format!("{:08X}", u32::from_le_bytes(a.octets()))
}

impl FakeSys {
    /// Ubuntu 24.04, x86_64, kernel 6.8, Docker 28.1, docker0 172.17.0.1, `eth0` 10.0.1.20 with
    /// the default route; no Fort users yet.
    #[allow(clippy::too_many_lines, reason = "the whole fixture host in one place")]
    pub fn fresh_ubuntu() -> Self {
        // The test process's ids, from a directory it creates (`/tmp` itself is root's).
        let mine = std::env::temp_dir().join(format!("fup{}-me", std::process::id()));
        fs::create_dir_all(&mine).unwrap();
        let me = fs::metadata(&mine).map(|m| (m.uid(), m.gid())).unwrap();
        let files = [
            (
                "/etc/os-release",
                "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
            ),
            ("/proc/sys/kernel/osrelease", "6.8.0-45-generic\n"),
            (
                "/sys/kernel/security/lsm",
                "lockdown,capability,landlock,yama,apparmor\n",
            ),
            ("/sys/class/net/docker0/flags", "0x1003\n"),
            ("/etc/hostname", "fort-vm\n"),
            (
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                "0\n",
            ),
        ];
        let s = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        Self(
            Mutex::new(State {
                me,
                euid: 0,
                fort_uid: None,
                lenient: false,
                files: files
                    .iter()
                    .map(|(p, t)| ((*p).to_owned(), Some((*t).to_owned())))
                    .collect(),
                exists: ["/run/systemd/system", "/sys/fs/cgroup/cgroup.controllers"]
                    .map(String::from)
                    .into(),
                users: [("root".to_owned(), vec!["root".to_owned()])].into(),
                groups: ["root", "docker"].map(String::from).into(),
                docker_version: "28.1.1".into(),
                networks: vec![
                    ("bridge".into(), "172.17.0.0/16".into(), false),
                    ("host".into(), String::new(), false),
                ],
                routes: vec![
                    ("0.0.0.0/0".into(), "eth0".into(), 100),
                    ("10.0.1.0/24".into(), "eth0".into(), 100),
                    ("172.17.0.0/16".into(), "docker0".into(), 0),
                    ("169.254.169.254/32".into(), "eth0".into(), 100),
                ],
                addrs: s(&[
                    ("lo", "127.0.0.1"),
                    ("eth0", "10.0.1.20"),
                    ("docker0", "172.17.0.1"),
                ]),
                listeners: vec![],
                unit_pids: BTreeMap::new(),
                fails: vec![],
                cmds: vec![],
                host: Host::default(),
                clock: 1_792_659_605_250,
                df_avail: None,
            }),
            extras(),
        )
    }

    fn with(self, f: impl FnOnce(&mut State)) -> Self {
        f(&mut self.0.lock().unwrap());
        self
    }

    /// The `fort` account has uid `uid`, not the test process's (a file the test writes is then
    /// not `fort`'s).
    pub fn fort_uid(self, uid: u32) -> Self {
        self.with(|s| s.fort_uid = Some(uid))
    }
    /// [`Self::fort_uid`] for a host already in use (after the install).
    pub fn set_fort_uid(&self, uid: u32) {
        self.0.lock().unwrap().fort_uid = Some(uid);
    }
    /// Forgets the commands recorded after the first `n` (the doctor hook's own reads).
    pub fn truncate_cmds(&self, n: usize) {
        self.0.lock().unwrap().cmds.truncate(n);
    }
    /// While `on`, a command the host does not script exits 127 instead of failing the test.
    pub fn lenient(&self, on: bool) {
        self.0.lock().unwrap().lenient = on;
    }
    /// The process is not root (`fort down` and `fort up` refuse).
    pub fn not_root(self) -> Self {
        self.with(|s| s.euid = 1000)
    }
    /// The Docker bridge (docker0) is `subnet`, with its gateway `addr`, instead of the default.
    pub fn docker0(self, subnet: &str, addr: &str) -> Self {
        self.with(|s| {
            for a in s.addrs.iter_mut().filter(|a| a.0 == "docker0") {
                a.1 = addr.into();
            }
            for n in s.networks.iter_mut().filter(|n| n.0 == "bridge") {
                n.1 = subnet.into();
            }
        })
    }
    pub fn without_landlock(self) -> Self {
        self.file(
            "/sys/kernel/security/lsm",
            "lockdown,capability,yama,apparmor\n",
        )
    }
    pub fn file(self, path: &str, text: &str) -> Self {
        self.with(|s| drop(s.files.insert(path.into(), Some(text.into()))))
    }
    /// `path` does not exist (a read answers `None`).
    pub fn without(self, path: &str) -> Self {
        self.with(|s| drop(s.files.remove(path)))
    }
    pub fn unreadable(self, path: &str) -> Self {
        self.with(|s| drop(s.files.insert(path.into(), None)))
    }
    pub fn docker_version(self, v: &str) -> Self {
        self.with(|s| s.docker_version = v.into())
    }
    pub fn no_default_route(self) -> Self {
        self.with(|s| s.routes.retain(|r| r.0 != "0.0.0.0/0"))
    }
    pub fn local_addr(self, iface: &str, addr: &str) -> Self {
        self.with(|s| s.addrs.push((iface.into(), addr.into())))
    }
    pub fn listener(self, addr: &str, port: u16, pid: Option<u32>) -> Self {
        self.with(|s| s.listeners.push((addr.into(), port, pid)))
    }
    pub fn unit_pid(self, unit: &str, pid: u32) -> Self {
        self.with(|s| {
            s.unit_pids.insert(unit.into(), pid);
        })
    }
    pub fn network(self, name: &str, subnet: &str, managed: bool) -> Self {
        self.with(|s| s.networks.push((name.into(), subnet.into(), managed)))
    }
    pub fn route(self, cidr: &str, iface: &str) -> Self {
        self.with(|s| s.routes.push((cidr.into(), iface.into(), 0)))
    }
    pub fn fail_cmd(self, program: &'static str, first_arg: &str, err: SysError) -> Self {
        self.with(|s| s.fails.push((program, first_arg.into(), err)))
    }
    /// `df` reports `bytes` free on both filesystems from now on (S01's `disk` check).
    pub fn df_avail(&self, bytes: u64) {
        self.0.lock().unwrap().df_avail = Some(bytes);
    }
    /// Moves the clock, so the next run backs up into its own directory.
    pub fn tick(&self) {
        self.advance(1000);
    }
    /// Moves the clock by `ms`.
    pub fn advance(&self, ms: i64) {
        self.0.lock().unwrap().clock += ms;
    }
    /// Changes the install state in place (between runs).
    pub fn host<T>(&self, f: impl FnOnce(&mut Host) -> T) -> T {
        f(&mut self.0.lock().unwrap().host)
    }

    pub fn cmds(&self) -> Vec<Cmd> {
        self.0.lock().unwrap().cmds.clone()
    }

    /// The commands that change the host.
    pub fn mutating(&self) -> Vec<Cmd> {
        let writes = [bin::GROUPADD, bin::USERADD, bin::USERMOD];
        self.cmds()
            .into_iter()
            .filter(|c| writes.contains(&c.program))
            .collect()
    }

    /// Every recorded command is a read on the allow-list.
    pub fn assert_read_only(&self) {
        let reads = [
            bin::GETENT,
            bin::ID,
            bin::UNAME,
            bin::SYSTEMCTL,
            bin::DOCKER,
            bin::GETCONF,
            bin::TIMEDATECTL,
            bin::DF,
            bin::IP,
            bin::SS,
            bin::DPKG_QUERY,
        ];
        for c in self.cmds() {
            assert!(reads.contains(&c.program), "{c:?}");
            if c.program == bin::SYSTEMCTL {
                let ok = [
                    "--version",
                    "show",
                    "is-active",
                    "is-enabled",
                    "list-unit-files",
                ];
                assert!(ok.contains(&c.first_arg()), "{c:?}");
            }
            if c.program == bin::DOCKER {
                assert!(["info", "network"].contains(&c.first_arg()), "{c:?}");
                assert!(
                    c.args
                        .get(1)
                        .is_none_or(|a| ["ls", "inspect", "--format"].contains(&a.as_str()))
                );
            }
        }
    }

    fn proc_route(s: &State) -> String {
        let mut out =
            String::from("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n");
        for (cidr, iface, metric) in &s.routes {
            let net = Ipv4Net::parse(cidr).unwrap();
            let mask = Ipv4Addr::from(
                u32::MAX
                    .checked_shl(32 - u32::from(net.prefix))
                    .unwrap_or(0),
            );
            out += &format!(
                "{iface}\t{}\t00000000\t0001\t0\t0\t{metric}\t{}\t0\t0\t0\n",
                le_hex(net.addr),
                le_hex(mask)
            );
        }
        out
    }

    fn answer(s: &mut State, c: &Cmd) -> CmdOutput {
        let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
        let (uid, gid) = s.me;
        let last = a.last().copied().unwrap_or_default().to_owned();
        match (c.program, a.as_slice()) {
            (bin::GETENT, ["passwd", n]) if s.users.contains_key(*n) => ok(format!("{n}:x:{}:{gid}::/:/bin/sh\n", if *n == "fort" { s.fort_uid.unwrap_or(uid) } else { uid })),
            (bin::GETENT, ["group", n]) if s.groups.contains(*n) => ok(format!("{n}:x:{gid}:\n")),
            (bin::GETENT, _) => status(2),
            (bin::ID, ["-nG", n]) => s.users.get(*n).map_or_else(|| status(1), |g| ok(g.join(" ") + "\n")),
            (bin::GROUPADD, _) => {
                s.groups.insert(last);
                ok("")
            }
            (bin::USERADD, _) => {
                s.groups.insert(last.clone());
                s.users.insert(last.clone(), vec![last]);
                ok("")
            }
            (bin::USERMOD, ["-aG", groups, n]) => {
                let add: Vec<String> = groups.split(',').map(String::from).collect();
                s.users.entry((*n).into()).or_default().extend(add);
                ok("")
            }
            (bin::SYSTEMCTL, ["--version"]) => ok("systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT\n"),
            (bin::SYSTEMCTL, ["show", "-p", "MainPID", "--value", unit]) => {
                ok(format!("{}\n", s.unit_pids.get(*unit).copied().unwrap_or(0)))
            }
            (bin::DOCKER, ["info", ..]) => ok(format!(
                "{{\"ServerVersion\":\"{}\",\"CgroupVersion\":\"2\",\"Driver\":\"overlay2\",\"DockerRootDir\":\"/var/lib/docker\"}}\n",
                s.docker_version
            )),
            (bin::DOCKER, ["network", "inspect", "bridge", ..]) => ok(bridge_json(s)),
            (bin::DOCKER, ["network", "ls", ..]) => ok(s.networks.iter().map(|n| n.0.clone() + "\n").collect::<String>()),
            (bin::DOCKER, ["network", "inspect", ..]) => ok(s.networks.iter().map(|(name, subnet, managed)| {
                let config = if subnet.is_empty() { String::new() } else { format!("{{\"Subnet\":\"{subnet}\"}}") };
                let labels = if *managed { "{\"fort.io/managed-by\":\"fortd\"}" } else { "{}" };
                format!("{{\"Name\":\"{name}\",\"IPAM\":{{\"Config\":[{config}]}},\"Labels\":{labels}}}\n")
            }).collect::<String>()),
            (bin::UNAME, ["-m"]) => ok("x86_64\n"),
            (bin::GETCONF, _) => ok("glibc 2.39\n"),
            (bin::TIMEDATECTL, _) => ok("yes\n"),
            (bin::DF, _) => {
                let free = s.df_avail.unwrap_or(53_687_091_200);
                ok(format!("    Avail\n{free}\n{free}\n"))
            }
            (bin::IP, _) => ok(s.addrs.iter().enumerate().map(|(i, (iface, addr))| {
                format!("{}: {iface}    inet {addr}/24 scope global {iface}\\       valid_lft forever\n", i + 1)
            }).collect::<String>()),
            (bin::SS, _) => ok(s.listeners.iter().filter(|(_, port, _)| ss_wants(&c.args, *port)).map(|(addr, port, pid)| {
                let users = pid.map(|p| format!(" users:((\"x\",pid={p},fd=3))")).unwrap_or_default();
                format!("LISTEN 0      4096    {addr}:{port}     0.0.0.0:*{users}\n")
            }).collect::<String>()),
            _ => s.host.answer(c).unwrap_or_else(|| {
                assert!(s.lenient, "unscripted command {c:?}");
                CmdOutput {
                    status: 127,
                    stdout: String::new(),
                    stderr: "not scripted".into(),
                }
            }),
        }
    }
}

/// Whether an `ss` filter such as `( sport = :7443 or sport = :7451 )` lets `port` through; no
/// `sport` term means every listener.
fn ss_wants(args: &[String], port: u16) -> bool {
    let ports: Vec<u16> = args
        .iter()
        .flat_map(|a| {
            a.split("sport = :")
                .skip(1)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter_map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .ok()
        })
        .collect();
    ports.is_empty() || ports.contains(&port)
}

/// `docker network inspect bridge`: docker0's subnet and gateway.
fn bridge_json(s: &State) -> String {
    let gateway = s
        .addrs
        .iter()
        .find(|a| a.0 == "docker0")
        .map_or("172.17.0.1", |a| a.1.as_str());
    let subnet = s
        .networks
        .iter()
        .find(|n| n.0 == "bridge")
        .map_or("172.17.0.0/16", |n| n.1.as_str());
    format!("[{{\"Subnet\":\"{subnet}\",\"Gateway\":\"{gateway}\"}}]\n")
}

impl Sys for FakeSys {
    fn euid(&self) -> u32 {
        self.0.lock().unwrap().euid
    }
    fn now(&self) -> TimestampMs {
        TimestampMs::from_millis(self.0.lock().unwrap().clock)
    }
    fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
        let mut s = self.0.lock().unwrap();
        s.cmds.push(cmd.clone());
        let fail = s
            .fails
            .iter()
            .find(|(p, a, _)| *p == cmd.program && a == cmd.first_arg());
        if let Some((_, _, e)) = fail {
            return Err(e.clone());
        }
        Ok(Self::answer(&mut s, cmd))
    }
    fn read_host(&self, abs: &str) -> Result<Option<String>, SysError> {
        let s = self.0.lock().unwrap();
        let io = || SysError::Io {
            path: abs.into(),
            kind: std::io::ErrorKind::PermissionDenied,
        };
        if abs == "/proc/net/route" {
            return match s.files.get(abs) {
                Some(None) => Err(io()),
                _ => Ok(Some(Self::proc_route(&s))),
            };
        }
        if let Some(pid) = abs
            .strip_prefix("/proc/")
            .and_then(|p| p.strip_suffix("/cgroup"))
        {
            let unit = s
                .unit_pids
                .iter()
                .find(|(_, p)| p.to_string() == pid)
                .map(|(u, _)| u.clone());
            return Ok(Some(
                unit.map_or("0::/user.slice/session-1.scope\n".into(), |u| {
                    format!("0::/system.slice/{u}\n")
                }),
            ));
        }
        match s.files.get(abs) {
            Some(Some(t)) => Ok(Some(t.clone())),
            Some(None) => Err(io()),
            None => Ok(None),
        }
    }
    fn host_exists(&self, abs: &str) -> bool {
        self.0.lock().unwrap().exists.contains(abs)
    }
}
