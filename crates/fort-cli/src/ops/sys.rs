//! The system layer behind `fort up` (design/11 §3.1–§3.3): every host effect that is not a file
//! under the layout root goes through [`Sys`], so tests run against a scripted fake.
//!
//! A command runs with an absolute program path, a cleared environment, no shell and a deadline
//! (engineering-standards §5). No wait is unbounded: `run` returns within the deadline plus
//! [`CLEANUP_BOUND`]. No output is silently cut: stdout over [`STDOUT_LIMIT`] is an error, never a
//! prefix. Errors name the program, never argument values or output (SEC-002).

use std::io::{ErrorKind, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use fort_config::toolhost::ToolhostConfig;
use fort_core::Clock as _;
use fort_core::clock::SystemClock;
use fort_core::time::TimestampMs;

use super::keys::Ids;
use super::prereq::{Listener, Route, parse_listeners, parse_routes};
use super::sys_keep::LineFilter;

/// Absolute paths of the programs `fort up` runs (Ubuntu 24.04).
pub mod bin {
    /// `getent` (NSS lookups).
    pub const GETENT: &str = "/usr/bin/getent";
    /// `id`.
    pub const ID: &str = "/usr/bin/id";
    /// `groupadd`.
    pub const GROUPADD: &str = "/usr/sbin/groupadd";
    /// `useradd`.
    pub const USERADD: &str = "/usr/sbin/useradd";
    /// `usermod`.
    pub const USERMOD: &str = "/usr/sbin/usermod";
    /// `systemctl`.
    pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
    /// The Docker CLI (D6).
    pub const DOCKER: &str = "/usr/bin/docker";
    /// `getconf`.
    pub const GETCONF: &str = "/usr/bin/getconf";
    /// `timedatectl`.
    pub const TIMEDATECTL: &str = "/usr/bin/timedatectl";
    /// `uname`.
    pub const UNAME: &str = "/usr/bin/uname";
    /// `df`.
    pub const DF: &str = "/usr/bin/df";
    /// `ip` (iproute2).
    pub const IP: &str = "/usr/bin/ip";
    /// `ss` (iproute2).
    pub const SS: &str = "/usr/bin/ss";
    /// `curl` (the gateway tarball and `/readyz`).
    pub const CURL: &str = "/usr/bin/curl";
    /// `tar`.
    pub const TAR: &str = "/usr/bin/tar";
    /// `systemd-run` (the console files' readability probe, run as `fort`).
    pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
    /// `test` (what the probe runs).
    pub const TEST: &str = "/usr/bin/test";
    /// `nft`.
    pub const NFT: &str = "/usr/sbin/nft";
    /// `apt-mark`.
    pub const APT_MARK: &str = "/usr/bin/apt-mark";
    /// `apt-get` (`fort doctor`'s simulated upgrade only).
    pub const APT_GET: &str = "/usr/bin/apt-get";
    /// `dpkg-query`.
    pub const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
    /// `journalctl`.
    pub const JOURNALCTL: &str = "/usr/bin/journalctl";
    /// `zstd` (`tar --zstd` runs it; checked present before an archive is made).
    pub const ZSTD: &str = "/usr/bin/zstd";
}

/// Deadline of a read-only command.
pub const READ_DEADLINE: Duration = Duration::from_secs(10);
/// Deadline of `groupadd`, `useradd` and `usermod` (NSS can be slow).
pub const ACCOUNT_DEADLINE: Duration = Duration::from_secs(30);
/// After a kill, the most `run` waits for the child and its readers before handing them off.
pub const CLEANUP_BOUND: Duration = Duration::from_secs(1);
/// The most stdout `run` accepts; more is [`SysError::OutputTooLarge`].
pub const STDOUT_LIMIT: usize = 1 << 20;
const STDERR_KEEP: usize = 64 << 10;
const POLL: Duration = Duration::from_millis(20);
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// One command: argv only, never a shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cmd {
    /// An absolute path from [`bin`].
    pub program: &'static str,
    /// The arguments; never a secret.
    pub args: Vec<String>,
    /// When the child is killed.
    pub deadline: Duration,
    /// When not empty, only the stdout lines holding one of these count toward
    /// [`STDOUT_LIMIT`] and are returned ([`Cmd::keeping`]).
    pub keep: Vec<String>,
}

impl Cmd {
    fn new(program: &'static str, args: &[&str], deadline: Duration) -> Self {
        Self {
            program,
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            deadline,
            keep: Vec::new(),
        }
    }

    /// Keeps only the stdout lines that hold one of `needles` (each with its newline), read as
    /// the command prints them, so a check that needs a few lines is not failed by a long
    /// output. The kept lines, and any one line, are still limited to [`STDOUT_LIMIT`]: over it
    /// is [`SysError::OutputTooLarge`], never a prefix. A real run only: a scripted [`Sys`]
    /// returns what it is given.
    #[must_use]
    pub fn keeping(mut self, needles: &[&str]) -> Self {
        self.keep = needles.iter().map(|n| (*n).to_owned()).collect();
        self
    }

    /// A read-only command ([`READ_DEADLINE`]).
    pub fn read(program: &'static str, args: &[&str]) -> Self {
        Self::new(program, args, READ_DEADLINE)
    }

    /// An account change ([`ACCOUNT_DEADLINE`]).
    pub fn account(program: &'static str, args: &[&str]) -> Self {
        Self::new(program, args, ACCOUNT_DEADLINE)
    }

    /// A command with its own deadline (downloads, service starts, `docker load`).
    pub fn with_deadline(program: &'static str, args: &[&str], deadline: Duration) -> Self {
        Self::new(program, args, deadline)
    }

    /// A Docker CLI call with the configured Docker timeout ([`docker_deadline`]).
    pub fn docker(args: &[&str]) -> Self {
        Self::new(bin::DOCKER, args, docker_deadline())
    }

    /// The first argument, or `""`.
    pub fn first_arg(&self) -> &str {
        self.args.first().map_or("", String::as_str)
    }
}

/// `[toolhost].docker_timeout_secs` from `fort-config`'s schema default.
pub fn docker_deadline() -> Duration {
    Duration::from_secs(u64::from(ToolhostConfig::default().docker_timeout_secs))
}

/// What a command printed. A non-zero status is not an error here; callers decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdOutput {
    /// The exit status (-1 when killed by a signal).
    pub status: i32,
    /// Standard output, complete and UTF-8.
    pub stdout: String,
    /// The tail of standard error (diagnostics only).
    pub stderr: String,
}

impl CmdOutput {
    /// Whether it exited 0.
    pub fn ok(&self) -> bool {
        self.status == 0
    }

    /// The last 20 lines of stderr.
    pub fn stderr_tail(&self) -> String {
        let lines: Vec<&str> = self.stderr.lines().collect();
        let start = lines.len().saturating_sub(20);
        lines.get(start..).unwrap_or_default().join("\n")
    }
}

/// A host operation failed. No variant carries argument values or output.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum SysError {
    /// The program could not be started or supervised.
    #[error("{program} could not be run")]
    Spawn {
        /// The program.
        program: &'static str,
    },
    /// The program exited non-zero.
    #[error("{program} exited with status {status}: {stderr_tail}")]
    Failed {
        /// The program.
        program: &'static str,
        /// Its exit status.
        status: i32,
        /// The end of its stderr.
        stderr_tail: String,
    },
    /// A host file could not be read.
    #[error("{path}: {kind}")]
    Io {
        /// The file.
        path: String,
        /// What failed.
        kind: ErrorKind,
    },
    /// The program passed its deadline and was killed.
    #[error("{program} timed out after {} s", after.as_secs())]
    Timeout {
        /// The program.
        program: &'static str,
        /// Its deadline.
        after: Duration,
    },
    /// The output passed the limit; nothing of it is used.
    #[error("{program} output larger than {} MiB", limit >> 20)]
    OutputTooLarge {
        /// The program (or `read_host`).
        program: &'static str,
        /// The limit in bytes.
        limit: usize,
    },
    /// The output is not UTF-8 or not in the expected form.
    #[error("{program} printed output that cannot be read")]
    BadOutput {
        /// The program (or `read_host`).
        program: &'static str,
    },
}

/// Every host effect of `fort up` except files under the layout root.
pub trait Sys: Send + Sync {
    /// The effective uid.
    fn euid(&self) -> u32;
    /// Wall-clock time.
    fn now(&self) -> TimestampMs;
    /// Runs `cmd` within its deadline.
    fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError>;
    /// A file under `/proc`, `/sys` or `/etc`; `None` if absent; more than 1 MiB is an error.
    fn read_host(&self, abs: &str) -> Result<Option<String>, SysError>;
    /// Whether a host path exists.
    fn host_exists(&self, abs: &str) -> bool;
}

/// Runs `cmd`; a non-zero status is [`SysError::Failed`].
pub fn must(sys: &dyn Sys, cmd: &Cmd) -> Result<CmdOutput, SysError> {
    let out = sys.run(cmd)?;
    if out.ok() {
        Ok(out)
    } else {
        Err(SysError::Failed {
            program: cmd.program,
            status: out.status,
            stderr_tail: out.stderr_tail(),
        })
    }
}

/// `getent <db> <name>`: the fields of the entry; `None` when absent (exit 2).
fn getent(sys: &dyn Sys, db: &str, name: &str) -> Result<Option<Vec<String>>, SysError> {
    let cmd = Cmd::read(bin::GETENT, &[db, name]);
    let out = sys.run(&cmd)?;
    match out.status {
        2 => Ok(None),
        0 => Ok(out
            .stdout
            .lines()
            .next()
            .map(|l| l.split(':').map(str::to_owned).collect())),
        _ => must(sys, &cmd).map(|_| None),
    }
}

fn field_u32(fields: &[String], i: usize, program: &'static str) -> Result<u32, SysError> {
    fields
        .get(i)
        .and_then(|f| f.parse().ok())
        .ok_or(SysError::BadOutput { program })
}

/// A user's uid and primary gid.
pub fn lookup_user(sys: &dyn Sys, name: &str) -> Result<Option<Ids>, SysError> {
    getent(sys, "passwd", name)?
        .map(|f| {
            Ok(Ids {
                uid: field_u32(&f, 2, bin::GETENT)?,
                gid: field_u32(&f, 3, bin::GETENT)?,
            })
        })
        .transpose()
}

/// A group's gid.
pub fn lookup_group(sys: &dyn Sys, name: &str) -> Result<Option<u32>, SysError> {
    getent(sys, "group", name)?
        .map(|f| field_u32(&f, 2, bin::GETENT))
        .transpose()
}

/// Fort's ports (design/11 §3.1), for the `ss` filter and the `ports` check.
pub const FORT_PORTS: [u16; 8] = [7443, 7444, 7417, 7449, 7450, 17670, 17671, 17672];

/// The listeners on Fort's ports, with their pids (`ss -Hltnp`, as root).
pub fn listeners(sys: &dyn Sys) -> Result<Vec<Listener>, SysError> {
    listeners_with(sys, &[])
}

/// [`listeners`] and those on `extra` ports too (the console's, which is not one of Fort's).
pub fn listeners_with(sys: &dyn Sys, extra: &[u16]) -> Result<Vec<Listener>, SysError> {
    let filter = FORT_PORTS
        .iter()
        .chain(extra)
        .map(|p| format!("sport = :{p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let out = must(
        sys,
        &Cmd::read(bin::SS, &["-Hltnp", &format!("( {filter} )")]),
    )?;
    parse_listeners(&out.stdout).ok_or(SysError::BadOutput { program: bin::SS })
}

/// The main routing table (`/proc/net/route`).
pub fn routes(sys: &dyn Sys) -> Result<Vec<Route>, SysError> {
    let text = sys.read_host("/proc/net/route")?.ok_or(SysError::Io {
        path: "/proc/net/route".into(),
        kind: ErrorKind::NotFound,
    })?;
    parse_routes(&text).ok_or(SysError::BadOutput {
        program: "read_host",
    })
}

/// Whether `unit`'s main process is `pid`, or `pid` is in its cgroup.
pub fn unit_owns_pid(sys: &dyn Sys, unit: &str, pid: u32) -> Result<bool, SysError> {
    let out = must(
        sys,
        &Cmd::read(bin::SYSTEMCTL, &["show", "-p", "MainPID", "--value", unit]),
    )?;
    let main: u32 = out.stdout.trim().parse().map_err(|_| SysError::BadOutput {
        program: bin::SYSTEMCTL,
    })?;
    if main != 0 && main == pid {
        return Ok(true);
    }
    let cgroup = sys.read_host(&format!("/proc/{pid}/cgroup"))?;
    let line = format!("0::/system.slice/{unit}");
    Ok(cgroup.is_some_and(|c| c.lines().any(|l| l == line)))
}

/// The real host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSys;

impl Sys for HostSys {
    fn euid(&self) -> u32 {
        // `Uid:` real, effective, saved, fs. Unreadable means "not root" (fail closed).
        self.read_host("/proc/self/status")
            .ok()
            .flatten()
            .and_then(|s| {
                let line = s.lines().find(|l| l.starts_with("Uid:"))?;
                line.split_whitespace().nth(2)?.parse().ok()
            })
            .unwrap_or(u32::MAX)
    }

    fn now(&self) -> TimestampMs {
        SystemClock.now()
    }

    fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
        run_bounded(cmd)
    }

    fn read_host(&self, abs: &str) -> Result<Option<String>, SysError> {
        let io = |e: std::io::Error| SysError::Io {
            path: abs.to_owned(),
            kind: e.kind(),
        };
        let file = match std::fs::File::open(abs) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other.map_err(io)?,
        };
        let mut bytes = Vec::new();
        let limit = u64::try_from(STDOUT_LIMIT).unwrap_or(u64::MAX);
        file.take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io)?;
        let program = "read_host";
        if bytes.len() > STDOUT_LIMIT {
            return Err(SysError::OutputTooLarge {
                program,
                limit: STDOUT_LIMIT,
            });
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| SysError::BadOutput { program })
    }

    fn host_exists(&self, abs: &str) -> bool {
        std::path::Path::new(abs).exists()
    }
}

/// What one reader thread kept.
#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    cut: bool,
    failed: bool,
}

/// Drains `pipe` to EOF on its own thread, keeping the first `head` bytes (stdout) or the last
/// `tail` bytes (stderr).
fn reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    head: bool,
    keep: usize,
    mut lines: Option<LineFilter>,
) -> Receiver<Captured> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut cap = Captured::default();
        let mut buf = [0u8; 8192];
        if let Some(mut p) = pipe {
            loop {
                match p.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf.get(..n).unwrap_or_default();
                        match lines.as_mut() {
                            Some(f) => f.feed(chunk, &mut cap.bytes),
                            None => cap.keep(chunk, head, keep),
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        cap.failed = true;
                        break;
                    }
                }
            }
        }
        if let Some(f) = lines.as_mut() {
            f.finish(&mut cap.bytes);
            cap.cut |= f.cut();
        }
        let _ = tx.send(cap);
    });
    rx
}

impl Captured {
    fn keep(&mut self, chunk: &[u8], head: bool, keep: usize) {
        if head {
            let room = keep.saturating_sub(self.bytes.len());
            self.bytes
                .extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
            self.cut |= chunk.len() > room;
        } else {
            self.bytes.extend_from_slice(chunk);
            if self.bytes.len() > keep {
                self.bytes.drain(..self.bytes.len() - keep);
                self.cut = true;
            }
        }
    }
}

fn remaining(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

/// Spawns `cmd` and enforces its deadline (impl-plan: "Every wait is bounded").
fn run_bounded(cmd: &Cmd) -> Result<CmdOutput, SysError> {
    let program = cmd.program;
    let mut child = Command::new(program)
        .args(&cmd.args)
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| SysError::Spawn { program })?;
    let filter = (!cmd.keep.is_empty()).then(|| LineFilter::new(&cmd.keep, STDOUT_LIMIT));
    let out_rx = reader(child.stdout.take(), true, STDOUT_LIMIT, filter);
    let err_rx = reader(child.stderr.take(), false, STDERR_KEEP, None);
    let deadline = Instant::now() + cmd.deadline;
    let timeout = SysError::Timeout {
        program,
        after: cmd.deadline,
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            Ok(None) => return Err(give_up(child, &out_rx, &err_rx, timeout)),
            Err(_) => {
                return Err(give_up(
                    child,
                    &out_rx,
                    &err_rx,
                    SysError::Spawn { program },
                ));
            }
        }
    };
    // A grandchild holding a pipe past the deadline: the output may be incomplete.
    let out = out_rx
        .recv_timeout(remaining(deadline))
        .map_err(|_| timeout.clone())?;
    let err = err_rx
        .recv_timeout(remaining(deadline))
        .map_err(|_| timeout)?;
    finish(program, status, out, &err)
}

/// Kills the child, waits at most [`CLEANUP_BOUND`] for it and the readers, then hands the child
/// to a reaper thread and abandons unfinished readers.
fn give_up(
    mut child: Child,
    out_rx: &Receiver<Captured>,
    err_rx: &Receiver<Captured>,
    error: SysError,
) -> SysError {
    let _ = child.kill();
    let until = Instant::now() + CLEANUP_BOUND;
    let mut reaped = false;
    while Instant::now() < until {
        if !matches!(child.try_wait(), Ok(None)) {
            reaped = true;
            break;
        }
        std::thread::sleep(POLL);
    }
    if !reaped {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    let _ = out_rx.recv_timeout(remaining(until));
    let _ = err_rx.recv_timeout(remaining(until));
    error
}

fn finish(
    program: &'static str,
    status: ExitStatus,
    out: Captured,
    err: &Captured,
) -> Result<CmdOutput, SysError> {
    if out.cut {
        return Err(SysError::OutputTooLarge {
            program,
            limit: STDOUT_LIMIT,
        });
    }
    if out.failed {
        return Err(SysError::BadOutput { program });
    }
    let stdout = String::from_utf8(out.bytes).map_err(|_| SysError::BadOutput { program })?;
    let tail = String::from_utf8_lossy(&err.bytes);
    let stderr = if err.cut {
        format!("[truncated]\n{tail}")
    } else {
        tail.into_owned()
    };
    Ok(CmdOutput {
        status: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

#[cfg(test)]
#[path = "sys_tests.rs"]
mod tests;
