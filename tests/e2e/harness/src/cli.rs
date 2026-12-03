//! Driving the product's CLI, Docker and `ss` (ARC-006). Every product CLI call runs as a
//! transient service `fort-e2e-cli-<n>.service` directly under `system.slice`, so it and its
//! children (doctor's `curl`) sit at the cgroup depth the guard compares, are put in the
//! guarded set by systemd and cannot reach resolved's interfaces; the test process itself is
//! not guarded.

use std::io;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::bounded::{self, Bound, Runner, Track};

/// The set systemd fills with a guarded unit's cgroup ID.
pub const CGROUP_SET: &str = "cgroup:inet:fort_e2e:guarded_cgroups";
/// resolved's varlink socket and the system bus, out of reach of Fort's units and of every CLI
/// call: the only way they have to resolve a name is port 53, which the guard rewrites. (Not
/// applied to `docker` and `containerd`: see `guard::RUNTIME_UNITS` in xtask.)
pub const HIDDEN_PATHS: &str =
    "-/run/systemd/resolve/io.systemd.Resolve -/run/dbus/system_bus_socket";

/// Where the harness puts the stand-in for `/usr/bin/timedatectl` (see [`shim_script`]). Not
/// under `/run`: Ubuntu mounts it `noexec`, and a bind mount keeps that.
pub const TIMEDATECTL_SHIM: &str = "/var/lib/fort-e2e/timedatectl";
/// The path `fort doctor` (check D18) runs it at.
pub const TIMEDATECTL: &str = "/usr/bin/timedatectl";

/// A stand-in for `timedatectl`, bind-mounted over `/usr/bin/timedatectl` in every guarded
/// call: `fort doctor` asks it whether time is synchronised, and the real one needs the system
/// bus, which a guarded call must not reach (resolved answers over it, outside the guard). It
/// prints what the real one printed on this host, measured before the guard went up.
pub fn shim_script(stdout: &str, code: i32) -> String {
    format!(
        "#!/bin/sh\nprintf '%s\\n' '{}'\nexit {code}\n",
        stdout.trim().replace('\'', "")
    )
}

/// Measures the host's `timedatectl show -p NTPSynchronized --value` and writes the shim.
pub fn write_timedatectl_shim() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let out = host(TIMEDATECTL, &["show", "-p", "NTPSynchronized", "--value"])?;
    let script = shim_script(
        &String::from_utf8_lossy(&out.stdout),
        out.status.code().unwrap_or(1),
    );
    let path = std::path::Path::new(TIMEDATECTL_SHIM);
    std::fs::create_dir_all(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    std::fs::write(path, script)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

/// The home directory of every guarded call: systemd gives a transient service no `HOME`, and
/// the CLI keeps its contexts under `$HOME/.config/fort`. The suite runs as root, so installing
/// and every later call (and the artefact export) agree on `/root`.
pub const GUARDED_HOME: &str = "/root";

/// The context `fort up` writes its bootstrap token and CA pin into; every later call selects it.
pub const BOOTSTRAP_CONTEXT: &str = "local";

/// The arguments of a `fort` call: `fort up` creates the context, every other call selects it.
pub fn with_context(args: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 2);
    if args.first() != Some(&"up") {
        out.extend(["--context", BOOTSTRAP_CONTEXT].map(str::to_owned));
    }
    out.extend(args.iter().map(|a| (*a).to_owned()));
    out
}

/// The transient unit's name for call `n`.
pub fn unit_name(n: u32) -> String {
    format!("fort-e2e-cli-{n}")
}

/// `systemd-run … -- <argv>` for call `n`.
pub fn guarded_command(n: u32, argv: &[String]) -> Vec<String> {
    guarded_command_env(n, &[], argv)
}

/// [`guarded_command`] with environment variables set in the unit (a secret read by
/// `--api-key-env`, say).
pub fn guarded_command_env(n: u32, env: &[(&str, &str)], argv: &[String]) -> Vec<String> {
    let mut out: Vec<String> = [
        "systemd-run",
        "--wait",
        "--pipe",
        "--collect",
        "--quiet",
        "--slice=system.slice",
    ]
    .map(str::to_owned)
    .to_vec();
    out.push(format!("--unit={}", unit_name(n)));
    out.push("-p".to_owned());
    out.push(format!("NFTSet={CGROUP_SET}"));
    out.push("-p".to_owned());
    out.push(format!("InaccessiblePaths={HIDDEN_PATHS}"));
    out.push("-p".to_owned());
    out.push(format!(
        "BindReadOnlyPaths={TIMEDATECTL_SHIM}:{TIMEDATECTL}"
    ));
    out.push(format!("--setenv=HOME={GUARDED_HOME}"));
    out.extend(env.iter().map(|(k, v)| format!("--setenv={k}={v}")));
    out.push("--".to_owned());
    out.extend(argv.iter().cloned());
    out
}

/// `systemctl kill` for call `n`'s unit: stopping the client of a guarded call leaves the unit
/// (and the real `fort` in it) running, so a stalled call's unit is killed too.
pub fn unit_stop_command(n: u32) -> Vec<String> {
    ["systemctl", "kill", "--signal=KILL"]
        .map(str::to_owned)
        .into_iter()
        .chain([format!("{}.service", unit_name(n))])
        .collect()
}

/// How long the unit kill may take.
const UNIT_STOP_LIMIT: Duration = Duration::from_secs(30);

/// Runs guarded calls, numbering their units.
#[derive(Debug, Default)]
pub struct Cli {
    next: AtomicU32,
}

impl Cli {
    /// A runner whose first call is `fort-e2e-cli-1`.
    pub fn new() -> Self {
        Self::default()
    }

    /// A runner whose first call is `fort-e2e-cli-<base + 1>`: two runners that can be alive at
    /// once (the evidence and `fort down`) must not share a unit name.
    pub fn starting_at(base: u32) -> Self {
        Self {
            next: AtomicU32::new(base),
        }
    }

    fn take(&self) -> u32 {
        self.next.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// `argv` as a guarded transient service's command line, for a caller that spawns it
    /// itself (to read its output as it goes).
    pub fn guarded(&self, argv: &[String]) -> Vec<String> {
        guarded_command(self.take(), argv)
    }

    /// Runs `argv` as a guarded transient service and waits for it.
    pub fn run(&self, argv: &[String]) -> io::Result<Output> {
        let n = self.take();
        let command = guarded_command(n, argv);
        let (head, tail) = command.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        Command::new(head).args(tail).output()
    }

    /// `fort <args>` through the staged binary (it installs `fortd` next to itself).
    pub fn fort(&self, bin: &str, args: &[&str]) -> io::Result<Output> {
        self.fort_env(bin, &[], args)
    }

    /// [`Self::fort`] with environment variables set in the call's unit.
    pub fn fort_env(&self, bin: &str, env: &[(&str, &str)], args: &[&str]) -> io::Result<Output> {
        let mut line = vec![bin.to_owned()];
        line.extend(with_context(args));
        let n = self.take();
        let command = guarded_command_env(n, env, &line);
        let (program, rest) = command.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        Command::new(program).args(rest).output()
    }
}

impl Cli {
    /// [`Self::run`] within `bound`; a stall also kills the call's unit.
    pub fn run_within(
        &self,
        argv: &[String],
        bound: Bound,
        track: &Track<'_>,
    ) -> io::Result<Output> {
        self.run_via(argv, bound, track, &bounded::run_within)
    }

    /// [`Self::fort`] within `bound`; a stall also kills the call's unit.
    pub fn fort_within(
        &self,
        bin: &str,
        args: &[&str],
        bound: Bound,
        track: &Track<'_>,
    ) -> io::Result<Output> {
        let mut line = vec![bin.to_owned()];
        line.extend(with_context(args));
        self.run_via(&line, bound, track, &bounded::run_within)
    }

    /// The guarded call, run by `run` (a stand-in in a test).
    fn run_via(
        &self,
        argv: &[String],
        bound: Bound,
        track: &Track<'_>,
        run: &Runner<'_>,
    ) -> io::Result<Output> {
        let n = self.take();
        let command = guarded_command(n, argv);
        let (head, tail) = command.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        match run(Command::new(head).args(tail), bound, track) {
            Err(e) if bounded::stalled(&e) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{e}; {}", kill_unit(n, run, track)),
            )),
            other => other,
        }
    }
}

/// Kills call `n`'s unit and says whether that worked. The kill reports its process group to
/// the caller's `track`, so a force-quit during it stops it too.
fn kill_unit(n: u32, run: &Runner<'_>, track: &Track<'_>) -> String {
    let stop = unit_stop_command(n);
    let unit = format!("{}.service", unit_name(n));
    let Some((head, tail)) = stop.split_first() else {
        return format!("killing the unit failed: no command for {unit}");
    };
    let bound = Bound::new(UNIT_STOP_LIMIT);
    match run(Command::new(head).args(tail), bound, track) {
        Ok(out) if out.status.success() => format!("unit {unit} killed"),
        Ok(out) => format!(
            "killing the unit failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => format!("killing the unit failed: {e}"),
    }
}

/// [`host`] within `bound`.
pub fn host_within(
    program: &str,
    args: &[&str],
    bound: Bound,
    track: &Track<'_>,
) -> io::Result<Output> {
    bounded::run_within(Command::new(program).args(args), bound, track)
}

/// [`host_stdout`] within `bound`; a stall is the `TimedOut` error of [`bounded::stalled`].
pub fn host_stdout_within(
    program: &str,
    args: &[&str],
    bound: Bound,
    track: &Track<'_>,
) -> io::Result<String> {
    let out = host_within(program, args, bound, track)?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// An unguarded host tool (`ss`, `docker`, `nft`): the test process observes, it is not
/// observed.
pub fn host(program: &str, args: &[&str]) -> io::Result<Output> {
    Command::new(program).args(args).output()
}

/// A host tool's stdout; a failing exit is an error carrying stderr.
pub fn host_stdout(program: &str, args: &[&str]) -> io::Result<String> {
    let out = host(program, args)?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, ExitStatus, Output};
    use std::time::Duration;

    use super::{
        CGROUP_SET, Cli, guarded_command, shim_script, unit_name, unit_stop_command, with_context,
    };
    use crate::bounded::{Bound, Track};

    #[test]
    fn the_real_wrapper_hides_resolver_and_bus_and_stands_in_for_timedatectl() {
        let argv = ["x".to_owned()];
        let cmd = guarded_command(1, &argv);
        // The wrapper every CLI call uses: both sockets out of reach, `timedatectl` replaced by
        // the shim (the real one needs the bus).
        assert!(cmd.iter().any(|a| a.starts_with("InaccessiblePaths=")
            && a.contains("io.systemd.Resolve")
            && a.contains("system_bus_socket")));
        assert!(cmd.contains(
            &"BindReadOnlyPaths=/var/lib/fort-e2e/timedatectl:/usr/bin/timedatectl".to_owned()
        ));
    }

    #[test]
    fn the_shim_repeats_what_the_host_answered() {
        assert_eq!(
            shim_script("yes\n", 0),
            "#!/bin/sh\nprintf '%s\\n' 'yes'\nexit 0\n"
        );
        // A quote cannot break out of the script.
        assert!(!shim_script("no'; rm -rf /; '", 0).contains("'; rm"));
        assert!(shim_script("", 1).ends_with("exit 1\n"));
    }

    #[test]
    fn fort_calls_select_the_bootstrap_context_except_up() {
        assert_eq!(
            with_context(&["doctor", "--json"]),
            ["--context", "local", "doctor", "--json"]
        );
        assert_eq!(with_context(&["up", "--yes"]), ["up", "--yes"]);
        assert_eq!(with_context(&[]), ["--context", "local"]);
    }

    #[test]
    fn every_cli_call_is_a_guarded_transient_service() {
        let argv = ["/opt/fort/fort".to_owned(), "doctor".to_owned()];
        let cmd = guarded_command(3, &argv);
        assert_eq!(cmd[0], "systemd-run");
        // Directly under system.slice (cgroup level 2), in the guarded set, resolver hidden.
        assert!(cmd.contains(&"--slice=system.slice".to_owned()));
        // systemd gives a transient service no HOME; the CLI's contexts live under it.
        assert!(cmd.contains(&"--setenv=HOME=/root".to_owned()));
        assert!(cmd.contains(&"--unit=fort-e2e-cli-3".to_owned()));
        assert!(cmd.contains(&format!("NFTSet={CGROUP_SET}")));
        assert!(
            cmd.iter()
                .any(|a| a.starts_with("InaccessiblePaths=") && a.contains("io.systemd.Resolve"))
        );
        // The wrapped command follows `--` unchanged.
        let at = cmd.iter().position(|a| a == "--").unwrap();
        assert_eq!(&cmd[at + 1..], &argv);
        assert_eq!(unit_name(3), "fort-e2e-cli-3");
    }

    #[test]
    fn unit_stop_command_names_the_unit() {
        assert_eq!(
            unit_stop_command(3),
            [
                "systemctl",
                "kill",
                "--signal=KILL",
                "fort-e2e-cli-3.service"
            ]
        );
    }

    #[test]
    fn starting_at_gives_distinct_unit_names() {
        // The evidence and `fort down` each have a runner: both started at 1 once.
        let (a, b) = (Cli::starting_at(1000), Cli::starting_at(2000));
        assert_eq!((a.take(), b.take()), (1001, 2001));
        assert_eq!(a.take(), 1002);
        assert_eq!(Cli::new().take(), 1);
    }

    fn ok(code: i32, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    /// Runs the guarded call `calls[0]` stalls; the unit kill (the second command) answers `stop`.
    fn stalled_call(stop: io::Result<Output>) -> (io::Error, Vec<String>) {
        let seen = RefCell::new(Vec::new());
        let stop = RefCell::new(Some(stop));
        let run = |command: &mut Command, _: Bound, _: &Track<'_>| {
            seen.borrow_mut().push(super::bounded::describe(command));
            if seen.borrow().len() == 1 {
                Err(io::Error::new(io::ErrorKind::TimedOut, "it ran past 1s"))
            } else {
                stop.borrow_mut().take().unwrap()
            }
        };
        let argv = ["/opt/fort/fort".to_owned(), "down".to_owned()];
        let bound = Bound::new(Duration::from_secs(1));
        let e = Cli::starting_at(41)
            .run_via(&argv, bound, &|_| {}, &run)
            .unwrap_err();
        (e, seen.into_inner())
    }

    #[test]
    fn a_guarded_stall_stops_its_unit() {
        // contract: ENF-011
        let (e, seen) = stalled_call(Ok(ok(0, "")));
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(seen[0].starts_with("systemd-run ") && seen[0].contains("--unit=fort-e2e-cli-42"));
        assert_eq!(
            seen[1],
            "systemctl kill --signal=KILL fort-e2e-cli-42.service"
        );
        assert!(
            e.to_string()
                .contains("unit fort-e2e-cli-42.service killed"),
            "{e}"
        );
    }

    #[test]
    fn a_failed_unit_kill_is_said_not_hidden() {
        let (e, _) = stalled_call(Ok(ok(1, "Unit not loaded.")));
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(
            e.to_string()
                .contains("killing the unit failed: Unit not loaded."),
            "{e}"
        );
        let (e, _) = stalled_call(Err(io::Error::other("no systemctl")));
        assert!(
            e.to_string()
                .contains("killing the unit failed: no systemctl"),
            "{e}"
        );
    }

    #[test]
    fn the_unit_kill_reports_its_group_to_the_callers_tracker() {
        // contract: ENF-011
        // A force-quit during the 30 s unit kill must reach it: the kill is tracked like the
        // call itself.
        let told = RefCell::new(Vec::new());
        let calls = RefCell::new(0);
        let run = |_: &mut Command, _: Bound, track: &Track<'_>| {
            *calls.borrow_mut() += 1;
            if *calls.borrow() == 1 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "it ran past 1s"));
            }
            track(Some(777));
            track(None);
            Ok(ok(0, ""))
        };
        let argv = ["/opt/fort/fort".to_owned(), "down".to_owned()];
        let tracker = |g: Option<u32>| told.borrow_mut().push(g);
        let bound = Bound::new(Duration::from_secs(1));
        Cli::starting_at(41)
            .run_via(&argv, bound, &tracker, &run)
            .unwrap_err();
        assert_eq!(told.into_inner(), [Some(777), None]);
    }
}
