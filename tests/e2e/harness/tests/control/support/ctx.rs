//! The run's shared state for the `control` and `ops` suites (M18c): the paths `cargo xtask e2e`
//! sets, the guarded CLI, the fakes, the images staging built, and the step log. Each suite's
//! `setup.rs` fills it; `ledger.rs` (M18b's, through `#[path]`) needs only `artefact` and
//! `fort_ok`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use fort_e2e::cli::{Cli, guarded_command_env, with_context};
use fort_e2e::install;
use serde_json::Value;

use crate::common::Fakes;
use crate::support::StepLog;
use crate::util::{Context as _, Res, ensure, find_str, now_ms, wait_until};

/// Our own guarded units start here, far above the shared [`Cli`]'s numbering.
const OWN_UNITS: u32 = 200_000;

/// The run's paths, from the environment `cargo xtask e2e` sets.
pub struct Env {
    pub root: PathBuf,
    pub run: PathBuf,
    /// The staged `fort` (it installs the `fortd` next to it).
    pub fort: String,
    pub release_dir: PathBuf,
    pub tarball: PathBuf,
    pub images_dir: PathBuf,
    pub probe_image: String,
}

fn var(name: &str) -> Res<String> {
    std::env::var(name).ctx(&format!("{name} (set by cargo xtask e2e)"))
}

impl Env {
    /// Reads the environment.
    pub fn read() -> Res<Self> {
        let release_dir = PathBuf::from(var("FORT_E2E_RELEASE_DIR")?);
        Ok(Self {
            // Resolved once: `find` prints resolved paths, and `Path::starts_with` and `find -path`
            // compare text, so a root with `..` in it matches nothing (OPS-005, OPS-008).
            root: Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../..")
                .canonicalize()
                .map_err(|e| format!("the checkout root: {e}"))?,
            run: PathBuf::from(var("FORT_E2E_RUN")?),
            fort: release_dir.join("fort").to_string_lossy().into_owned(),
            release_dir,
            tarball: PathBuf::from(var("FORT_E2E_TARBALL")?),
            images_dir: PathBuf::from(var("FORT_E2E_IMAGES")?),
            probe_image: var("FORT_E2E_IMAGE")?,
        })
    }
}

/// The run.
pub struct Ctx {
    pub suite: &'static str,
    pub env: Env,
    pub cli: Cli,
    pub fakes: Fakes,
    /// `localhost/fort-e2e/<name>@sha256:…` of the images staging built.
    pub images: BTreeMap<String, String>,
    /// The project the steps work in, and its OpenShell workspace.
    pub project: String,
    pub workspace: String,
    /// The agents deployed now (every Ready wait covers them all).
    pub deployed: BTreeSet<String>,
    /// The approver's OS user, signed in through the fake IdP.
    pub approver: String,
    /// The OS user who applies and pre-approves the bundles: a different person from the
    /// approver, since whoever applies a policy that asks cannot decide its asks (API-013).
    pub applier: String,
    /// When the run began (epoch seconds), for journal windows.
    pub since_s: u64,
    pub steps: StepLog,
    /// Deployed agents left stopped on purpose (STP-002's `drv-stp`): no Ready wait covers them.
    pub stopped: BTreeSet<String>,
    /// The driver-image agents added to the SRE render beyond `drv`, in order.
    pub extras: Vec<crate::support::sre::Extra>,
    /// Output of commands a later step scans for secrets (the install that issued the
    /// bootstrap token); never written to the step log.
    pub captured: Vec<String>,
    /// Facts the run summary carries (`drift_source`).
    pub notes: BTreeMap<String, String>,
    /// The sha256 `gateway.toml` must have while the derived-supervisor switch is on (`None`:
    /// the switch is off and `install.json`'s record applies).
    pub switched: Option<String>,
    /// Files a step drifted on purpose (`config_drift` for them is expected).
    pub deliberate_drift: BTreeSet<String>,
    units: AtomicU32,
}

impl Ctx {
    /// A fresh context for `suite`; nothing is installed yet.
    pub fn new(suite: &'static str, env: Env, fakes: Fakes, plan: &[&str]) -> Res<Self> {
        let images = images(&env.run)?;
        let steps = StepLog::begin(&env, suite, plan)?;
        Ok(Self {
            suite,
            cli: Cli::new(),
            fakes,
            images,
            project: String::new(),
            workspace: String::new(),
            deployed: BTreeSet::new(),
            approver: "alice".to_owned(),
            applier: "pat".to_owned(),
            since_s: now_ms() / 1000,
            steps,
            stopped: BTreeSet::new(),
            extras: Vec::new(),
            captured: Vec::new(),
            notes: BTreeMap::new(),
            switched: None,
            deliberate_drift: BTreeSet::new(),
            units: AtomicU32::new(OWN_UNITS),
            env,
        })
    }

    /// A guarded `fort` call's output.
    pub fn fort(&self, args: &[&str]) -> Res<Output> {
        let what = format!("fort {}", args.first().unwrap_or(&""));
        self.cli.fort(&self.env.fort, args).ctx(&what)
    }

    /// A guarded `fort` call that must succeed; its stdout.
    pub fn fort_ok(&self, args: &[&str]) -> Res<String> {
        let out = self.fort(args)?;
        let err = String::from_utf8_lossy(&out.stderr);
        ensure(
            out.status.success(),
            format!("fort {} failed: {}", args.join(" "), err.trim()),
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// `fort <args> --json`, parsed.
    pub fn fort_json(&self, args: &[&str]) -> Res<Value> {
        let mut all = args.to_vec();
        all.push("--json");
        serde_json::from_str(&self.fort_ok(&all)?).ctx("fort --json output")
    }

    /// A guarded `fort` call with `input` on stdin (secrets travel only there, PRV-004).
    pub fn fort_stdin(&self, args: &[&str], input: &[u8]) -> Res<Output> {
        let mut line = vec![self.env.fort.clone()];
        line.extend(with_context(args));
        crate::util::with_stdin(&self.guarded(&line), input)
    }

    /// `argv` as our own guarded transient unit.
    pub fn guarded(&self, argv: &[String]) -> Vec<String> {
        guarded_command_env(self.units.fetch_add(1, Ordering::Relaxed), &[], argv)
    }

    /// The agent as `fort agent get` shows it.
    pub fn agent(&self, name: &str) -> Res<Value> {
        self.fort_json(&["agent", "get", &format!("{}/{name}", self.project)])
    }

    /// A string field of the agent (`id`, `state`, `sandbox_id`, `sandbox_name`, …).
    pub fn agent_field(&self, name: &str, field: &str) -> Res<String> {
        let a = self.agent(name)?;
        let camel = camel(field);
        Ok(find_str(&a, &[field, &camel])
            .unwrap_or_default()
            .to_owned())
    }

    /// The agent's live sandbox name.
    pub fn sandbox(&self, name: &str) -> Res<String> {
        let s = self.agent_field(name, "sandbox_name")?;
        ensure(!s.is_empty(), format!("{name} has no sandbox"))?;
        Ok(s)
    }

    /// Waits until every agent in `names` is running.
    pub fn wait_ready(&self, names: &[String], limit: Duration) -> Res<()> {
        for name in names {
            wait_until(limit, &format!("agent {name} running"), || {
                let state = self.agent_field(name, "state")?;
                if state.ends_with("RUNNING") {
                    Ok(Some(()))
                } else {
                    // What fortd holds for the agent, so a timeout shows why (no secrets in it).
                    let held = self.agent(name).map(|a| a.to_string()).unwrap_or_default();
                    let held: String = held.chars().take(700).collect();
                    Err(format!("state {state}; agent {held}"))
                }
            })?;
        }
        Ok(())
    }

    /// Every deployed agent running again (after a gateway or fortd restart, L-A8).
    pub fn wait_all_ready(&self) -> Res<()> {
        self.wait_all_ready_for(Duration::from_mins(2))
    }

    /// As [`Self::wait_all_ready`], with the limit given (per agent).
    pub fn wait_all_ready_for(&self, limit: Duration) -> Res<()> {
        let all: Vec<String> = self.deployed.difference(&self.stopped).cloned().collect();
        self.wait_ready(&all, limit)
    }

    /// A file under `<run>/<suite>/`.
    pub fn artefact(&self, name: &str) -> Res<PathBuf> {
        let dir = self.env.run.join(self.suite);
        std::fs::create_dir_all(&dir).ctx("artefact dir")?;
        Ok(dir.join(name))
    }

    /// `sudo -u <user> fort <args>` as a guarded call (the user's own default context).
    pub fn as_user(&self, user: &str, args: &[&str]) -> Res<Output> {
        let mut line: Vec<String> = ["sudo", "-u", user, &self.env.fort]
            .map(str::to_owned)
            .to_vec();
        line.extend(args.iter().map(|a| (*a).to_owned()));
        crate::util::with_stdin(&self.guarded(&line), b"")
    }

    /// Runs `argv` (guarded, stderr joined to stdout), approves the device code it prints as
    /// `sub`, and waits for it; everything it printed.
    pub fn device_flow(&self, argv: &[String], sub: &str) -> Res<String> {
        let mut joined: Vec<String> = ["sh", "-c", "exec \"$@\" 2>&1", "sh"]
            .map(str::to_owned)
            .to_vec();
        joined.extend(argv.iter().cloned());
        let command = self.guarded(&joined);
        let (program, rest) = command.split_first().ctx("command")?;
        let mut child = Command::new(program)
            .args(rest)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .ctx("spawn")?;
        let mut lines = BufReader::new(child.stdout.take().ctx("stdout")?).lines();
        let mut seen = String::new();
        for line in lines.by_ref().map_while(Result::ok) {
            seen.push_str(&line);
            seen.push('\n');
            if let Some(code) = install::parse_user_code(&line) {
                ensure(
                    self.fakes.idp.approve(&code, sub),
                    "the IdP did not know the code",
                )?;
                break;
            }
        }
        for line in lines.map_while(Result::ok) {
            seen.push_str(&line);
            seen.push('\n');
        }
        ensure(
            child.wait().ctx("wait")?.success(),
            format!("{} failed: {seen}", argv.join(" ")),
        )?;
        Ok(seen)
    }

    /// The applier signs in through the fake IdP's device flow as their own OS user and is bound
    /// `admin` at global scope: pre-approving a widening apply needs the permissions of the apply
    /// itself (O1, API-013), and the daemon refuses an apply from the bootstrap admin without it.
    /// Returns their principal id.
    pub fn sign_in_applier(&self) -> Res<String> {
        let principal = self.sign_in(&self.applier)?;
        self.fort_ok(&[
            "role", "bind", "admin", "--user", &principal, "--scope", "global",
        ])?;
        Ok(principal)
    }

    /// The approver signs in as their own OS user and is bound to `approver` in `project`.
    pub fn sign_in_approver(&self, project: &str) -> Res<()> {
        let principal = self.sign_in(&self.approver)?;
        let scope = format!("project:{project}");
        self.fort_ok(&[
            "role", "bind", "approver", "--user", &principal, "--scope", &scope,
        ])
        .map(drop)
    }

    /// `user` (an OS user made here) signs in through the fake IdP's device flow; their
    /// principal id.
    fn sign_in(&self, user: &str) -> Res<String> {
        let _ = crate::util::run("useradd", &["--create-home", "--shell", "/bin/bash", user]);
        let pin =
            std::fs::read_to_string("/root/.config/fort/credentials/local.json").ctx("CLI pin")?;
        let pin: Value = serde_json::from_str(&pin).ctx("CLI pin")?;
        let fp = find_str(&pin, &["ca_fingerprint"])
            .ctx("pinned CA fingerprint")?
            .to_owned();
        let mut argv = install::login_argv(user, &self.env.fort);
        argv.extend(["--no-browser", "--ca-fingerprint", &fp].map(str::to_owned));
        self.device_flow(&argv, user)?;
        let who: Value = serde_json::from_slice(&self.as_user(user, &["whoami", "--json"])?.stdout)
            .ctx("whoami")?;
        Ok(who
            .get("principal")
            .and_then(|p| find_str(p, &["id"]))
            .ctx("principal")?
            .to_owned())
    }

    /// A guarded `fort apply …` that must succeed. When the daemon wants a person to pre-approve
    /// the bundle, the approver does through the fake IdP and the apply is sent again.
    pub fn apply_ok(&self, args: &[&str]) -> Res<String> {
        let out = self.fort(args)?;
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() && fort_e2e::apply::needs_pre_approval(&stderr) {
            let dir = args.last().ctx("the bundle directory")?;
            let dir = fort_e2e::apply::readable_bundle(dir)?;
            let command = fort_e2e::apply::pre_approve_argv(
                &self.applier,
                fort_e2e::install::INSTALLED_FORT,
                &dir,
            );
            self.device_flow(&command, &self.applier)?;
            return self.fort_ok(args);
        }
        ensure(
            out.status.success(),
            format!("fort {} failed: {}", args.join(" "), stderr.trim()),
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn camel(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut up = false;
    for c in snake.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// `<run>/images.json` (staging): name → `localhost/fort-e2e/<name>@<digest>` (the reference
/// `ImageRef` accepts and the run saved the image under).
pub fn images(run: &Path) -> Res<BTreeMap<String, String>> {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(run.join("images.json")).ctx("images.json")?)
            .ctx("images.json")?;
    let map = doc
        .get("images")
        .and_then(Value::as_object)
        .ctx("images.json images")?;
    Ok(map
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), fort_e2e::local_image::pinned(k, v.as_str()?))))
        .collect())
}
