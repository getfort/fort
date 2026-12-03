//! What a run leaves behind, on success or failure, in `target/e2e/<run>/`: `journalctl` for
//! the three units and the guard's lines, `fort ledger export`, `docker inspect` of every
//! container, `ss -ltnpx`, `nft list ruleset` and every Docker network. A command that fails
//! is noted in `artefacts.log` and never stops the others. Every command has a time limit
//! (SPA-548): one that runs past it is stopped, noted as stalled, and the rest go on.

use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use serde_json::Value;

use fort_e2e::bounded::{self, Bound};
use fort_e2e::cli::{Cli, with_context};

use super::guard::PREFIX;
use super::limit;

/// One artefact: its file name, the command that writes it to stdout, whether it is a
/// product CLI call, which runs through the guarded CLI like every other, and its time limit.
pub type Artefact = (&'static str, Vec<String>, bool, Duration);

/// Runs one command (argv, guarded, limit): [`real`], or a stand-in in a test.
pub type Runner<'a> = dyn Fn(&[String], bool, Duration) -> io::Result<Output> + 'a;

/// The artefacts, in the order they are collected.
pub fn commands(fort: &str, run_dir: &Path) -> Vec<Artefact> {
    let sh = |script: &str| {
        ["bash", "-o", "pipefail", "-c", script]
            .map(str::to_owned)
            .to_vec()
    };
    let export = run_dir
        .join("ledger-export.json")
        .to_string_lossy()
        .into_owned();
    let mut ledger = vec![fort.to_owned()];
    ledger.extend(with_context(&["ledger", "export", "--out", &export]));
    vec![
        (
            "journal.txt",
            [
                "journalctl",
                "-u",
                "fortd",
                "-u",
                "openshell-gateway",
                "-u",
                "fort-firewall",
                "--no-pager",
            ]
            .map(str::to_owned)
            .to_vec(),
            false,
            secs(120),
        ),
        (
            "guard.log",
            sh(&format!(
                "journalctl -k -o cat --no-pager | grep -F '{PREFIX}' || true"
            )),
            false,
            secs(60),
        ),
        // The export lands in `ledger-export.json`; its stdout is a note about it.
        ("ledger-export.log", ledger, true, secs(300)),
        (
            "containers.json",
            sh("docker ps -aq | xargs -r docker inspect"),
            false,
            secs(60),
        ),
        (
            "networks.json",
            sh("docker network ls -q | xargs -r docker network inspect"),
            false,
            secs(60),
        ),
        ("listeners.txt", sh("ss -ltnpx"), false, secs(30)),
        (
            "nft-ruleset.txt",
            ["nft", "list", "ruleset"].map(str::to_owned).to_vec(),
            false,
            secs(30),
        ),
    ]
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The evidence's guarded calls are `fort-e2e-cli-1001` on; `fort down` starts at 2001
/// ([`super::run::DOWN_UNIT_BASE`]), so a stalled export never blocks it by name.
pub const UNIT_BASE: u32 = 1000;

/// The runner the run uses: a bounded command whose group is reported to the process-wide
/// watcher.
pub fn real() -> impl Fn(&[String], bool, Duration) -> io::Result<Output> {
    let cli = Cli::starting_at(UNIT_BASE);
    move |argv, guarded, limit| {
        let bound = Bound::new(limit);
        if guarded {
            return cli.run_within(argv, bound, &limit::track);
        }
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "an empty command"))?;
        bounded::run_within(Command::new(program).args(args), bound, &limit::track)
    }
}

/// Collects every artefact into `run_dir`; each failure is noted in `artefacts.log`, and the
/// notes are returned so the run can fail on a missing ledger export.
pub fn collect(run_dir: &Path, fort: &str) -> String {
    collect_with(run_dir, &commands(fort, run_dir), &real())
}

/// [`collect`] over `commands`, each run by `run`. A command that stalls is noted as
/// `<file>: stalled: <what>` and the others still run.
pub fn collect_with(run_dir: &Path, commands: &[Artefact], run: &Runner<'_>) -> String {
    let mut notes = String::new();
    for (file, argv, guarded, limit) in commands {
        match run(argv, *guarded, *limit) {
            Ok(out) => {
                if let Err(e) = std::fs::write(run_dir.join(file), &out.stdout) {
                    let _ = writeln!(notes, "{file}: {e}");
                }
                if !out.status.success() {
                    let _ = writeln!(
                        notes,
                        "{file}: exit {:?}: {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
            Err(e) if bounded::stalled(&e) => {
                let _ = writeln!(notes, "{file}: stalled: {e}");
            }
            Err(e) => {
                let _ = writeln!(notes, "{file}: {e}");
            }
        }
    }
    let _ = std::fs::write(run_dir.join("artefacts.log"), &notes);
    notes
}

/// The Docker networks in `docker network inspect` JSON that use a driver which would bypass
/// the forward hook (macvlan, ipvlan, overlay, …). `bridge`, `host` and `null` (Docker's
/// built-in `none` network, which has no interface) are the only ones allowed.
/// Unreadable output is an error, never "no bad network" (fail closed).
pub fn bad_networks(inspect_json: &str) -> Result<Vec<String>, String> {
    let nets: Vec<Value> =
        serde_json::from_str(inspect_json).map_err(|e| format!("docker network inspect: {e}"))?;
    Ok(nets
        .iter()
        .filter_map(|n| {
            let driver = n.get("Driver")?.as_str()?;
            let name = n.get("Name")?.as_str()?;
            (!matches!(driver, "bridge" | "host" | "null")).then(|| format!("{name} ({driver})"))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};
    use std::time::Duration;

    use super::{Artefact, bad_networks, collect_with, commands};

    #[test]
    fn every_artefact_the_plan_names_is_collected() {
        let dir = std::path::Path::new("/r/run1");
        let all = commands("/opt/fort/fort", dir);
        let files: Vec<&str> = all.iter().map(|(f, ..)| *f).collect();
        for want in [
            "journal.txt",
            "guard.log",
            "ledger-export.log",
            "containers.json",
            "listeners.txt",
            "nft-ruleset.txt",
            "networks.json",
        ] {
            assert!(files.contains(&want), "{want}");
        }
        let mut sorted = files.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), files.len(), "file names are unique");
        // The ledger export is a guarded product CLI call in the bootstrap context, with the
        // destination `fort ledger export` requires.
        let (_, export, guarded, _) = all
            .into_iter()
            .find(|(f, ..)| *f == "ledger-export.log")
            .unwrap();
        assert!(guarded);
        assert_eq!(
            export,
            [
                "/opt/fort/fort",
                "--context",
                "local",
                "ledger",
                "export",
                "--out",
                "/r/run1/ledger-export.json"
            ]
        );
    }

    #[test]
    fn a_network_that_would_bypass_the_forward_hook_is_reported() {
        let json = r#"[{"Name":"bridge","Driver":"bridge"},{"Name":"host","Driver":"host"},
                      {"Name":"none","Driver":"null"},{"Name":"arc-tools0","Driver":"bridge"},
                      {"Name":"mv","Driver":"macvlan"},{"Name":"ov","Driver":"overlay"}]"#;
        assert_eq!(
            bad_networks(json).unwrap(),
            ["mv (macvlan)", "ov (overlay)"]
        );
        assert!(bad_networks("[]").unwrap().is_empty());
        assert!(bad_networks("not json").is_err());
    }

    #[allow(clippy::unnecessary_wraps)] // the shape of a runner's answer
    fn done(stdout: &str) -> io::Result<Output> {
        Ok(Output {
            status: ExitStatus::from_raw(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    #[test]
    fn a_stalled_artefact_is_noted_and_the_rest_are_collected() {
        // contract: ENF-011
        let dir = std::env::temp_dir().join(format!("artefacts-stall-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let limit = Duration::from_secs(5);
        let three: Vec<Artefact> = vec![
            ("a.txt", vec!["a".into()], false, limit),
            ("b.txt", vec!["b".into()], false, limit),
            ("c.txt", vec!["c".into()], true, limit),
        ];
        let notes = collect_with(&dir, &three, &|argv, _, _| {
            if argv[0] == "b" {
                Err(io::Error::new(io::ErrorKind::TimedOut, "`b` ran past 5s"))
            } else {
                done(&argv[0])
            }
        });
        // The first and third files exist, and the log names the stall.
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "a");
        assert_eq!(std::fs::read_to_string(dir.join("c.txt")).unwrap(), "c");
        assert!(!dir.join("b.txt").exists());
        assert!(notes.contains("b.txt: stalled: `b` ran past 5s"), "{notes}");
        assert_eq!(
            std::fs::read_to_string(dir.join("artefacts.log")).unwrap(),
            notes
        );
        // The guarded flag and the limit reach the runner for the ledger export only.
        let seen = std::cell::RefCell::new(Vec::new());
        let all = commands("/opt/fort/fort", &dir);
        collect_with(&dir, &all, &|argv, guarded, limit| {
            seen.borrow_mut().push((argv.join(" "), guarded, limit));
            done("")
        });
        let seen = seen.into_inner();
        assert_eq!(seen.len(), all.len());
        let guarded: Vec<_> = seen.iter().filter(|s| s.1).collect();
        assert_eq!(guarded.len(), 1);
        assert!(guarded[0].0.contains("ledger export"));
        assert_eq!(guarded[0].2, Duration::from_mins(5));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
