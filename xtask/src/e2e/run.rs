//! The in-place run, on a machine `host::place` has found disposable. In order: preflight and
//! the guard's sets; the resolver's isolation; staging; the DNS stubs; the guard's rules and the
//! pre-install self-test; the suite; the network-driver audit, the artefacts and `fort down`;
//! the runner's own egress verdict; teardown. A failure at any step still runs the last three,
//! and every command in them has a time limit (SPA-548): one that stalls is stopped and named,
//! the rest still run, and the run fails.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use fort_e2e::bounded::Bound;
use fort_e2e::guardlog::Seen;
use fort_e2e::selftest;

use super::guard::{self, Allow};
use super::stage::{self, Staged};
use super::summary::{self, Facts};
use super::teardown::{self, Runner, Step};
use super::{Opts, artefacts, host, isolate, limit, netns};
use crate::cmd;
use crate::report::{Result, XtaskError};

const REGISTRIES: &[&str] = &["ghcr.io", "nvcr.io", "pkg-containers.githubusercontent.com"];
const HOST_STUB: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

fn e2e(message: impl Into<String>) -> XtaskError {
    XtaskError::E2e(message.into())
}

/// `<root>/target/e2e/<run>`: the run id is the UTC second the run began.
fn run_dir(root: &Path) -> Result<PathBuf> {
    let now = cmd::stdout(Command::new("date").args(["-u", "+%Y%m%dT%H%M%SZ"]))?;
    let dir = root.join("target/e2e").join(now.trim());
    for sub in ["", "dns"] {
        let path = dir.join(sub);
        std::fs::create_dir_all(&path).map_err(XtaskError::io(&path))?;
    }
    Ok(dir)
}

/// docker0's network (`172.17.0.0/16`) from `ip -4 -o addr show docker0`.
pub fn docker0_cidr(ip_output: &str) -> Option<String> {
    let cidr = ip_output
        .split_whitespace()
        .skip_while(|t| *t != "inet")
        .nth(1)?;
    let (addr, bits) = cidr.split_once('/')?;
    let ip: Ipv4Addr = addr.parse().ok()?;
    let bits: u32 = bits.parse().ok()?;
    let mask = u32::MAX.checked_shl(32 - bits.min(32)).unwrap_or(0);
    Some(format!("{}/{bits}", Ipv4Addr::from(u32::from(ip) & mask)))
}

/// The suite's declared fixed DNS answers (`tests/e2e/<suite>/fixed-answers.txt`), checked here
/// so a bad one fails the run with a clear message and copied into the run directory; `None`
/// when the suite declares none.
fn fixed_answers(
    root: &Path,
    suite: &str,
    (allow_text, own): (&str, &[String]),
    dir: &Path,
) -> Result<Option<PathBuf>> {
    let declared = root.join("tests/e2e").join(suite).join("fixed-answers.txt");
    let allow = fort_e2e::dns::Allow::parse(allow_text);
    let declared_text = std::fs::read_to_string(&declared).unwrap_or_default();
    // Checked on its own first, so an error in it names the file.
    fort_e2e::fixed::Fixed::parse(&declared_text, &allow)
        .map_err(|e| e2e(format!("{}: {e}", declared.display())))?;
    // The machine's own names (SPA-681, `ownname`), next to whatever the suite declares.
    let text = super::ownname::with_own_names(&declared_text, own, &allow);
    let parsed = fort_e2e::fixed::Fixed::parse(&text, &allow)
        .map_err(|e| e2e(format!("the machine's own names ({own:?}): {e}")))?;
    if parsed.is_empty() {
        return Ok(None);
    }
    let copy = dir.join("fixed.txt");
    std::fs::write(&copy, text).map_err(XtaskError::io(&copy))?;
    Ok(Some(copy))
}

/// How many fixed answers the stubs gave (`dns/fixed_answers.jsonl`), for the summary.
fn fixed_answer_count(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("dns/fixed_answers.jsonl")).map_or(0, |t| t.lines().count())
}

fn spawn_stub(
    binary: &Path,
    listen: &str,
    (allow, fixed): (&Path, Option<&Path>),
    log: &Path,
    in_ns: bool,
) -> Result<Child> {
    let mut command = if in_ns {
        let mut c = Command::new("ip");
        c.args(["netns", "exec", netns::NAMESPACE]).arg(binary);
        c
    } else {
        Command::new(binary)
    };
    command
        .args(["dns-stub", "--listen", listen, "--allow"])
        .arg(allow);
    if let Some(fixed) = fixed {
        command.arg("--fixed").arg(fixed);
    }
    command.arg("--log").arg(log).stdout(Stdio::null());
    command.spawn().map_err(|e| e2e(format!("dns-stub: {e}")))
}

fn probe_image(root: &Path) -> Result<String> {
    let source = std::fs::read_to_string(root.join("crates/fort-config/src/manifest.rs")).map_err(
        XtaskError::io(&root.join("crates/fort-config/src/manifest.rs")),
    )?;
    let manifest = stage::embedded_manifest(&source)?;
    stage::pinned_images(&manifest)
        .into_iter()
        .find(|i| i.starts_with("nvcr.io/"))
        .ok_or_else(|| e2e("no default image in the manifest for the self-test containers"))
}

struct Run<'a> {
    root: &'a Path,
    opts: &'a Opts,
    dir: PathBuf,
    stubs: Vec<Child>,
    /// Set as soon as staging is done, so a failure later still stops Fort and exports.
    staged: Option<Staged>,
    /// The steps finished so far, in order (see [`summary::PLANNED`]).
    done: Vec<&'static str>,
    /// Steps the verdict accepted although not passed ([`super::verdict`]).
    accepted: Vec<String>,
    /// The suite's one libtest failure is a blocked step ([`super::verdict::blocked_only`]).
    blocked_only: bool,
}

impl Run<'_> {
    /// Copies the allowlist and the suite's fixed answers, starts the two DNS stubs and waits
    /// until both answer.
    fn start_stubs(&mut self) -> Result<()> {
        let allow_file = self.dir.join("allow.txt");
        let list = self.root.join("tests/e2e/common/allow.txt");
        std::fs::copy(&list, &allow_file).map_err(XtaskError::io(&list))?;
        let allow_text = std::fs::read_to_string(&list).map_err(XtaskError::io(&list))?;
        let own = super::ownname::own_names()?;
        let fixed = fixed_answers(self.root, &self.opts.suite, (&allow_text, &own), &self.dir)?;
        let files = (allow_file.as_path(), fixed.as_deref());
        let stub = self.root.join("target/debug/fort-e2e");
        let log = self.dir.join("dns");
        self.stubs.push(spawn_stub(
            &stub,
            &format!("{HOST_STUB}:53"),
            files,
            &log,
            false,
        )?);
        self.stubs.push(spawn_stub(
            &stub,
            &format!("{}:53", netns::STUB_ADDR),
            files,
            &log,
            true,
        )?);
        // Each stub answers an allowed name, which also creates its query log, before the
        // guard's evidence is read (the self-test reads it first).
        for target in [HOST_STUB.to_string(), netns::STUB_ADDR.to_string()] {
            if !selftest::stub_ready(&target) {
                return Err(e2e(format!("the DNS stub at {target} does not answer")));
            }
        }
        Ok(())
    }

    fn steps(&mut self) -> Result<()> {
        host::preflight()?;
        self.done.push("preflight");
        guard::create_sets()?;
        isolate::isolate_resolver()?;
        isolate::verify_sets()?;
        self.done.push("isolation");
        // `fort doctor` asks `timedatectl` over the bus, which guarded calls cannot reach: they
        // get a stand-in that repeats the host's answer, measured now.
        fort_e2e::cli::write_timedatectl_shim()
            .map_err(|e| e2e(format!("timedatectl shim: {e}")))?;
        let staged = stage::stage(self.root, &self.dir, &self.opts.suite, REGISTRIES)?;
        self.staged = Some(staged.clone());
        self.done.push("stage");
        netns::prepare()?;
        self.start_stubs()?;
        self.done.push("stubs");
        let docker0 =
            cmd::stdout(Command::new("ip").args(["-4", "-o", "addr", "show", "docker0"]))?;
        let internal = docker0_cidr(&docker0)
            .into_iter()
            .chain([
                guard::TOOLS_SUBNET.to_owned(),
                format!("{}/32", fort_e2e::install::FAKE_MODEL_ADDR),
            ])
            .collect();
        let allow = Allow {
            registries: staged.registries.clone(),
            stub_host: HOST_STUB,
            stub_ns: netns::STUB_ADDR,
            internal,
        };
        guard::activate(&allow)?;
        isolate::verify_sets()?;
        self.done.push("guard");
        let image = probe_image(self.root)?;
        selftest::run(&selftest::pre_install(&image, 1000), &self.dir).map_err(e2e)?;
        self.done.push("self-test");
        let passed = self.suite(&staged, &image)?;
        // The suite's binary ran to its exit; a failing suite is a complete run that failed.
        self.done.push("suite");
        self.blocked_only = super::verdict::blocked_only(&self.dir, &self.opts.suite, passed);
        let verdict = super::verdict::judge(&self.dir, &self.opts.suite, passed);
        verdict
            .map(|accepted| self.accepted = accepted)
            .map_err(e2e)
    }

    /// Whether the suite's test binary passed; an error when it could not run at all.
    fn suite(&self, staged: &Staged, image: &str) -> Result<bool> {
        // Every test has a time limit (SPA-508): the names come from the program itself.
        let names = limit::test_names(&staged.test_binary)?;
        let mut command = Command::new(&staged.test_binary);
        // The `upgrade` suite's published starting release (M26a).
        if let Some(previous) = &staged.previous {
            command.env("FORT_E2E_PREVIOUS", previous);
        }
        let ran = limit::run_bounded(
            super::escape::suite_env(&mut command, staged)
                .args(["--ignored", "--test-threads", "1", "--nocapture"])
                .arg("--logfile")
                .arg(self.dir.join(super::verdict::LIBTEST_LOG))
                .env("FORT_E2E_RUN", &self.dir)
                .env("FORT_E2E_RELEASE_DIR", &staged.release_dir)
                .env("FORT_E2E_TARBALL", &staged.tarball)
                .env("FORT_E2E_IMAGES", &staged.images_dir)
                .env("FORT_E2E_IMAGE", image),
            &names,
            // ops has its own whole-suite limit (SPA-681, coordinator decision #9).
            super::slowest::bound_for(&self.opts.suite),
        );
        // A suite stopped on its limit says where its time went.
        if ran
            .as_ref()
            .is_err_and(|e| e.to_string().contains("ran past"))
        {
            super::slowest::print_for(&self.dir, &self.opts.suite);
        }
        ran
    }

    /// The Docker networks must all use a driver the forward hook covers.
    fn network_failure_with(run: &Runner<'_>) -> Option<XtaskError> {
        // `pipefail`: a failing `docker network ls` must not look like "no networks".
        let step = Step::new(
            &[
                "bash",
                "-o",
                "pipefail",
                "-c",
                "docker network ls -q | xargs -r docker network inspect",
            ],
            60,
        );
        let json = run(&step).map_err(|e| e.to_string()).and_then(|out| {
            if out.status.success() {
                String::from_utf8(out.stdout).map_err(|e| e.to_string())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
            }
        });
        // Docker always has `bridge`, `host` and `none`: no output is an error, not a clean audit.
        let bad = json.and_then(|j| {
            if j.trim().is_empty() {
                Err("docker network inspect listed no networks".to_owned())
            } else {
                artefacts::bad_networks(&j)
            }
        });
        match bad {
            Ok(bad) if bad.is_empty() => None,
            Ok(bad) => Some(e2e(format!(
                "networks that bypass the forward hook: {}",
                bad.join(", ")
            ))),
            Err(e) => Some(e2e(format!("the network audit could not run: {e}"))),
        }
    }

    /// Steps 6–8: always run.
    fn finish(&mut self, suite_passed: bool) -> Result<()> {
        // The suite is over: the model CA's private key does not go into the run's artefacts.
        super::modelca::cleanup(&self.dir);
        // So do the suite's secrets and the escape binary (M18d).
        super::escape::remove_private_inputs(&self.dir);
        let staged = self.staged.clone();
        let staged = staged.as_ref();
        let fort = staged.map_or_else(
            || "fort".to_owned(),
            |s| s.release_dir.join("fort").to_string_lossy().into_owned(),
        );
        let run = teardown::real();
        let mut failure = None;
        if let Some(e) = Self::network_failure_with(&run) {
            note(&mut failure, e);
        }
        // Before the daemon stops: the ledger export goes through the guarded CLI.
        let notes = artefacts::collect(&self.dir, &fort);
        if staged.is_some() {
            if let Some(e) = artefact_failure(&notes) {
                note(&mut failure, e);
            }
            if let Err(e) = stop_fort(&fort) {
                note(&mut failure, e);
            }
        }
        // A stub that died (it stops itself when it cannot record) leaves a clean-looking log.
        for stub in &mut self.stubs {
            if let Ok(Some(status)) = stub.try_wait() {
                note(
                    &mut failure,
                    e2e(format!("a DNS stub exited during the run ({status})")),
                );
            }
        }
        // The egress evidence is read once: the verdict and the failure share it.
        let egress = egress_with(&self.dir, &|| selftest::read_with(&self.dir, &limit::track));
        let counts = (egress.connections, egress.names);
        if let Some(e) = egress.failure {
            note(&mut failure, e);
        }
        // The verdict step is recorded once the egress evidence has been read (violations or
        // not); evidence that could not be read leaves the run incomplete.
        if egress.readable {
            self.done.push("verdict");
        }
        let rewritten = staged.map(|s| s.rewritten.clone()).unwrap_or_default();
        self.conclude(
            suite_passed,
            failure,
            (counts, &rewritten),
            (Path::new(isolate::SYSTEMD_DIR), &run),
        )
    }

    /// The end of the finish step: stops the stubs, tears down (unless `--keep`), and only then
    /// writes `summary.json`, so a teardown that stalls after a passing suite is saved as
    /// `passed: false`.
    fn conclude(
        &mut self,
        suite_passed: bool,
        mut failure: Option<XtaskError>,
        (counts, rewritten): ((usize, usize), &[String]),
        (systemd_dir, run): (&Path, &Runner<'_>),
    ) -> Result<()> {
        if !self.opts.keep {
            for stub in &mut self.stubs {
                let _ = stub.kill();
            }
            let stalls = teardown::teardown_all(systemd_dir, run);
            teardown::record_stalls(&mut failure, &stalls);
            if let Err(e) = super::binhome::remove(&self.dir) {
                note(&mut failure, e);
            }
        }
        let facts = Facts {
            suite: &self.opts.suite,
            passed: suite_passed && failure.is_none(),
            finish_clean: failure.is_none(),
            blocked_only: self.blocked_only,
            done: &self.done,
            accepted: &self.accepted,
            rewritten,
            connections: counts.0,
            names: counts.1,
            fixed_answers: fixed_answer_count(&self.dir),
        };
        let _ = std::fs::write(self.dir.join("summary.json"), summary::json(&facts));
        failure.map_or(Ok(()), Err)
    }
}

/// Keeps `e` as the run's failure unless an earlier one is set, and prints it either way: a
/// failure that comes second is still said, and so is every stall.
fn note(failure: &mut Option<XtaskError>, e: XtaskError) {
    eprintln!("xtask e2e: {e}");
    failure.get_or_insert(e);
}

/// The run's result: the setup or suite's, and the finish step's. Both are kept, so "the guard
/// is still up" is not lost behind a suite that failed.
fn combine(outcome: Result<()>, finished: Result<()>) -> Result<()> {
    match (outcome, finished) {
        (Err(a), Err(b)) => Err(e2e(format!("{a}; {b}"))),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// The runner's own egress verdict: what is left once exactly the self-test's records are
/// removed.
struct Egress {
    failure: Option<XtaskError>,
    connections: usize,
    names: usize,
    /// Whether the evidence could be read at all.
    readable: bool,
}

/// The verdict from the evidence `read` returns (called once). Evidence that cannot be read
/// fails the run.
fn egress_with(dir: &Path, read: &dyn Fn() -> std::result::Result<Seen, String>) -> Egress {
    match read() {
        Ok(seen) => {
            let left = selftest::unexpected(&seen);
            let (c, n) = (left.connections.len(), left.names.len());
            let failure = (c + n > 0).then(|| {
                e2e(format!(
                    "egress outside the allowlist: {c} connection(s), {n} name(s); see {}",
                    dir.display()
                ))
            });
            Egress {
                failure,
                connections: c,
                names: n,
                readable: true,
            }
        }
        Err(e) => Egress {
            failure: Some(e2e(format!("the egress verdict has no evidence: {e}"))),
            connections: 0,
            names: 0,
            readable: false,
        },
    }
}

/// A missing ledger export, or any artefact command that stalled, fails the run: `artefacts.log`
/// names it. A command that merely exited non-zero is only noted.
fn artefact_failure(notes: &str) -> Option<XtaskError> {
    if notes.contains("ledger-export.log") {
        return Some(e2e(
            "the ledger export could not be collected (artefacts.log)",
        ));
    }
    notes
        .lines()
        .find(|l| l.contains(": stalled: "))
        .map(|l| e2e(format!("an artefact command stalled (artefacts.log): {l}")))
}

/// `fort down`'s guarded call is `fort-e2e-cli-2001`, apart from the evidence's
/// ([`artefacts::UNIT_BASE`]).
pub const DOWN_UNIT_BASE: u32 = 2000;

/// `fort down` through the guarded CLI, within 5 minutes (a stall also kills its unit); a daemon
/// left running is a failure, since teardown removes the guard next.
fn stop_fort(fort: &str) -> Result<()> {
    let out = fort_e2e::cli::Cli::starting_at(DOWN_UNIT_BASE)
        .fort_within(
            fort,
            &["down"],
            Bound::new(std::time::Duration::from_mins(5)),
            &limit::track,
        )
        .map_err(|e| e2e(format!("fort down: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(e2e(format!(
            "fort down failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Runs the suite on this machine.
pub fn in_place(root: &Path, opts: &Opts) -> Result<()> {
    // Before anything starts: a signal during setup is seen, the finish step's commands are
    // covered by the second-signal force-quit, and a run that cannot watch is not started.
    limit::cancel()?;
    let mut run = Run {
        root,
        opts,
        dir: run_dir(root)?,
        stubs: Vec::new(),
        staged: None,
        done: Vec::new(),
        accepted: Vec::new(),
        blocked_only: false,
    };
    // A run killed from outside leaves this, not nothing.
    summary::write_initial(&run.dir, &opts.suite);
    let outcome = run.steps();
    let finished = run.finish(outcome.is_ok());
    combine(outcome, finished)
}

#[cfg(test)]
mod tests {
    use super::{docker0_cidr, fixed_answers};

    #[test]
    fn docker0_network_from_ip_output() {
        let out = "5: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever\n";
        assert_eq!(docker0_cidr(out).as_deref(), Some("172.17.0.0/16"));
        let odd = "5: docker0    inet 10.200.3.9/24 brd 10.200.3.255 scope global docker0\n";
        assert_eq!(docker0_cidr(odd).as_deref(), Some("10.200.3.0/24"));
        assert_eq!(docker0_cidr("5: docker0 no address"), None);
    }

    #[test]
    fn a_suites_fixed_answers_are_checked_before_the_stubs_start() {
        // contract: ARC-006
        let root = std::env::temp_dir().join(format!("fort-e2e-fixedrun-{}", std::process::id()));
        let suite = root.join("tests/e2e/demo");
        std::fs::create_dir_all(&suite).unwrap();
        let run = root.join("run");
        std::fs::create_dir_all(&run).unwrap();
        // None declared: nothing to pass to the stubs.
        assert_eq!(
            fixed_answers(&root, "demo", ("ghcr.io\n", &[]), &run).unwrap(),
            None
        );
        // A public address is refused before any stub starts.
        std::fs::write(suite.join("fixed-answers.txt"), "api.example 8.8.8.8\n").unwrap();
        assert!(fixed_answers(&root, "demo", ("ghcr.io\n", &[]), &run).is_err());
        // A test fake's address is copied into the run directory.
        std::fs::write(suite.join("fixed-answers.txt"), "api.example 198.19.0.10\n").unwrap();
        let copy = fixed_answers(&root, "demo", ("ghcr.io\n", &[]), &run)
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(copy).unwrap(),
            "api.example 198.19.0.10\n"
        );
        // SPA-681: no file, the machine's own names given: they alone are answered, at
        // loopback, tagged as own names.
        std::fs::remove_file(suite.join("fixed-answers.txt")).unwrap();
        let own = ["ci-host".to_owned(), "ci-host.example.internal".to_owned()];
        let copy = fixed_answers(&root, "demo", ("ghcr.io\n", &own), &run)
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(copy).unwrap(),
            "ci-host 127.0.1.1 own_name\nci-host.example.internal 127.0.1.1 own_name\n"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
#[path = "finish_tests.rs"]
mod finish_tests;
