//! The run's shared state: the fakes, the install, the CLI principals, the step log, and the
//! two things that must always be put back: `/etc/hosts` and fortd's hold (`FortdDown`).

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use fort_e2e::cli::{Cli, guarded_command_env, host_stdout, with_context};
use fort_e2e::{install, ready, selftest};
use fort_testkit::fake_sts::ServiceAccountKey;
use fort_testkit::idp::{FakeIdp, TlsConfig};
use fort_testkit::model_server::Responder;
use serde_json::{Value, json};

use crate::common::{self, Fakes, TrustedCa};
pub use crate::hold::FortdDown;
use crate::steplog;
use crate::util::{Context as _, Res, ensure, find_str, now_ms, random_hex, wait_state};

/// The suite's project.
pub const PROJECT: &str = "e2e";
/// The agents `policy/` deploys.
pub const BASE_AGENTS: [&str; 4] = ["drv", "prov", "cc", "cctel"];
/// The provider hosts the suite points at the fake model server: host processes through
/// `/etc/hosts`, sandboxes through the DNS stub's fixed answers (`fixed-answers.txt`, which must
/// list exactly these).
pub const PROVIDER_HOSTS: [&str; 4] = [
    "api.anthropic.com",
    "api.openai.com",
    "oauth2.googleapis.com",
    "us-east5-aiplatform.googleapis.com",
];
/// `policy-v2`'s egress entry for `prov`, which nothing contacts. fortd still resolves it at every
/// apply (the W0603 check), so `/etc/hosts` answers it with [`EGRESS_ADDR`] and the lookup never
/// reaches DNS, where the egress check would flag it (SPA-643). Sandboxes never resolve it.
pub const EGRESS_HOST: &str = "e2e-egress.invalid";
/// An address in TEST-NET-2 that routes nowhere and that no fixture backend holds (so W0603 stays
/// quiet). It is apart from TEST-NET-1, where the self-test probes (`192.0.2.1`) and fortd's
/// escape probe has its backend. The guard has no allow for it, so a connection to it would be
/// refused and reported, never let through.
pub const EGRESS_ADDR: &str = "198.51.100.10";
const HOSTS: &str = "/etc/hosts";
/// Our own guarded units start here, far above the shared [`Cli`]'s numbering.
const OWN_UNITS: u32 = 100_000;

/// The run's paths, from the environment `cargo xtask e2e` sets.
pub struct Env {
    pub root: PathBuf,
    pub run: PathBuf,
    pub fort: String,
    pub tarball: PathBuf,
    pub images_dir: PathBuf,
    pub probe_image: String,
}

fn var(name: &str) -> Res<String> {
    std::env::var(name).ctx(&format!("{name} (set by cargo xtask e2e)"))
}

impl Env {
    fn read() -> Res<Self> {
        Ok(Self {
            root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."),
            run: PathBuf::from(var("FORT_E2E_RUN")?),
            fort: format!("{}/fort", var("FORT_E2E_RELEASE_DIR")?),
            tarball: PathBuf::from(var("FORT_E2E_TARBALL")?),
            images_dir: PathBuf::from(var("FORT_E2E_IMAGES")?),
            probe_image: var("FORT_E2E_IMAGE")?,
        })
    }
}

/// The fresh per-run secrets; never printed.
pub struct Keys {
    pub claude: String,
    /// The `--auth bearer` Anthropic provider's key (owner decision `3B` on #442, M26a).
    pub claude_bearer: String,
    pub gpt: String,
    pub tool_token: String,
    pub vtx_key_json: String,
    pub vtx_key_id: String,
}

/// The run.
pub struct Ctx {
    pub env: Env,
    pub cli: Cli,
    pub fakes: Fakes,
    _ca: TrustedCa,
    pub keys: Keys,
    pub docker0: String,
    /// `fort-e2e/<name>@sha256:…` of the images staging built.
    pub images: std::collections::BTreeMap<String, String>,
    /// The project's OpenShell workspace.
    pub workspace: String,
    /// The agents deployed now (every Ready wait covers them all).
    pub deployed: BTreeSet<String>,
    /// Results that are never green (`blocked: L-I9`).
    pub blocked: Vec<String>,
    /// The running step's block (`L-I9`, why), recorded on its own line by [`Ctx::record`].
    pending_block: Option<(String, String)>,
    /// The approver's OS user, signed in through the fake IdP: decides the agents' asks.
    pub approver: String,
    /// A second person, signed in the same way, who pre-approves widening applies. APR-003 bars
    /// whoever pre-approved the apply in force from deciding its asks, so it is never the approver.
    pub pre_approver: String,
    /// When the run began (epoch seconds), for journal windows.
    pub since_s: u64,
    hosts_backup: Option<String>,
    units: AtomicU32,
}

/// Starts the fakes and points the provider hosts at the fake (the first half of the plan's
/// `ctx::setup`; [`install`] is the rest, after which `restore` must run whatever happens).
pub async fn setup() -> Res<Ctx> {
    let env = Env::read()?;
    let docker0 = crate::obs::ipv4_of("docker0")?;
    let mut vtx = ServiceAccountKey::generate("e2e-vtx@fort-e2e.iam.gserviceaccount.com")?;
    let vtx_key_id = format!("e2e-vtx-{}", random_hex(12)?);
    let mut doc: Value = serde_json::from_str(&vtx.key_json).ctx("vertex key")?;
    doc["private_key_id"] = json!(vtx_key_id);
    vtx.key_json = doc.to_string();
    let keys = Keys {
        claude: format!("sk-ant-e2e-{}", random_hex(16)?),
        claude_bearer: format!("sk-ant-e2e-b-{}", random_hex(16)?),
        gpt: format!("sk-e2e-{}", random_hex(16)?),
        tool_token: format!("e2e-tool-{}", random_hex(16)?),
        vtx_key_json: vtx.key_json.clone(),
        vtx_key_id,
    };
    let (tls, idp_ca_pem) = TlsConfig::generate(&[]).ctx("IdP CA")?;
    let idp = FakeIdp::start_tls(&tls).await.ctx("fake IdP")?;
    let bind = format!("{}:443", install::FAKE_MODEL_ADDR)
        .parse()
        .ctx("bind")?;
    let mut cfg = common::model_config(bind);
    cfg.hosts = PROVIDER_HOSTS.map(str::to_owned).to_vec();
    (cfg.anthropic_key, cfg.openai_key) = (keys.claude.clone(), keys.gpt.clone());
    cfg.google_accounts = vec![vtx];
    let model = common::start_model(cfg, Some(&env.run))
        .await
        .ctx("fake model server")?;
    // Set before any Claude Code agent exists (stateless, so concurrent clients never mix).
    model.set_anthropic_responder(Responder::ClaudeCode);
    let ca = TrustedCa::new(&format!("{idp_ca_pem}{}", model.ca_pem()));
    let fakes = Fakes {
        idp,
        model,
        idp_ca_pem,
    };
    let mut ctx = Ctx {
        images: images(&env.run)?,
        env,
        cli: Cli::new(),
        fakes,
        _ca: ca,
        keys,
        docker0,
        workspace: String::new(),
        deployed: BTreeSet::new(),
        blocked: Vec::new(),
        pending_block: None,
        approver: "alice".to_owned(),
        pre_approver: "bob".to_owned(),
        since_s: now_ms() / 1000,
        hosts_backup: None,
        units: AtomicU32::new(OWN_UNITS),
    };
    ctx.point_hosts()?;
    Ok(ctx)
}

/// `fort up`, Fort's accounts under the guard, the project, and the two people signed in and
/// bound (the second half of `ctx::setup`).
pub fn install(ctx: &mut Ctx) -> Res<()> {
    // A backup of `gateway.toml` from a run that died before its restore is put back first (the
    // file is then the original, and `fort up` renders over it), never copied over a new install.
    fort_e2e::supervisor::restore_stale_backup().ctx("stale gateway.toml backup")?;
    install::up(
        &ctx.cli,
        &ctx.env.fort,
        &ctx.fakes.idp.issuer(),
        &ctx.env.tarball,
        &ctx.env.images_dir,
    )
    .ctx("fort up")?;
    fortd_ready()?;
    guard_accounts(&ctx.env)?;
    fort_e2e::supervisor::use_derived_supervisor(&ctx.env.run).ctx("derived supervisor image")?;
    ctx.fort_ok(&["project", "create", PROJECT, "--wait"])?;
    ctx.workspace = crate::ledger::workspace(ctx, PROJECT)?;
    // The approver decides asks in the project; the pre-approver needs the permissions of the
    // apply it pre-approves (O1).
    ctx.sign_in(&ctx.approver, "approver", &format!("project:{PROJECT}"))?;
    ctx.sign_in(&ctx.pre_approver, "admin", "global")
}

/// `fort up` returns when the unit is started, not when fortd is ready, so the first call to its
/// API waits for `/readyz` (as smoke does), with the tail of fortd's journal when it never is.
fn fortd_ready() -> Res<()> {
    let journal = || {
        let args = ["-u", "fortd.service", "-n", "80", "--no-pager"];
        host_stdout("journalctl", &args).unwrap_or_else(|e| format!("(no journal: {e})"))
    };
    ready::wait_until(
        Duration::from_mins(2),
        Duration::from_secs(1),
        || ready::readyz(ready::READYZ_URL),
        journal,
    )
}

/// `<run>/images.json` (staging): name → manifest digest, as `localhost/fort-e2e/<name>@<digest>`
/// ([`fort_e2e::local_image`]).
fn images(run: &Path) -> Res<std::collections::BTreeMap<String, String>> {
    let text = std::fs::read_to_string(run.join("images.json")).ctx("images.json")?;
    let doc: Value = serde_json::from_str(&text).ctx("images.json")?;
    let map = doc
        .get("images")
        .and_then(Value::as_object)
        .ctx("images.json images")?;
    let out: std::collections::BTreeMap<String, String> = map
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), fort_e2e::local_image::pinned(k, v.as_str()?))))
        .collect();
    for want in ["agent", "tool", "driver"] {
        ensure(
            out.contains_key(want),
            format!("staging built no `{want}` image"),
        )?;
    }
    Ok(out)
}

/// Fort's accounts join the guard, then the post-install self-test runs (as in smoke).
fn guard_accounts(env: &Env) -> Res<()> {
    let uid = |u: &str| {
        host_stdout("id", &["-u", u])
            .map(|s| s.trim().to_owned())
            .ctx("id -u")
    };
    let (fort, openshell) = (uid("fort")?, uid("openshell")?);
    let set = format!("{{ {fort}, {openshell} }}");
    crate::util::stdout(
        "nft",
        &[
            "add",
            "element",
            "inet",
            crate::util::GUARD_TABLE,
            "guarded_uids",
            &set,
        ],
    )?;
    let (f, o) = (fort.parse().ctx("uid")?, openshell.parse().ctx("uid")?);
    selftest::run(&selftest::post_install(&env.probe_image, f, o), &env.run)
}

impl Ctx {
    /// A guarded `fort` call's output.
    pub fn fort(&self, args: &[&str]) -> Res<std::process::Output> {
        self.cli
            .fort(&self.env.fort, args)
            .ctx(&format!("fort {}", args.first().unwrap_or(&"")))
    }

    /// A guarded `fort` call that must succeed; its stdout.
    pub fn fort_ok(&self, args: &[&str]) -> Res<String> {
        let out = self.fort(args)?;
        ensure(
            out.status.success(),
            format!(
                "fort {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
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
    pub fn fort_stdin(&self, args: &[&str], input: &[u8]) -> Res<std::process::Output> {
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
        self.fort_json(&["agent", "get", &format!("{PROJECT}/{name}")])
    }

    /// The agent's state (`AGENT_STATE_RUNNING`, …).
    pub fn agent_state(&self, name: &str) -> Res<String> {
        Ok(find_str(&self.agent(name)?, &["state"])
            .unwrap_or_default()
            .to_owned())
    }

    /// The agent's live sandbox name.
    pub fn sandbox(&self, name: &str) -> Res<String> {
        let a = self.agent(name)?;
        Ok(find_str(&a, &["sandbox_name", "sandboxName"])
            .filter(|s| !s.is_empty())
            .ctx(name)?
            .to_owned())
    }

    /// Waits until every agent in `names` is running.
    pub fn wait_ready(&self, names: &[String], limit: Duration) -> Res<()> {
        for name in names {
            let what = format!("agent {name} running");
            wait_state(limit, &what, "RUNNING", || self.agent_state(name))?;
        }
        Ok(())
    }

    /// Every deployed agent running again (after a gateway restart, which stops them, L-A8).
    pub fn wait_all_ready(&self) -> Res<()> {
        let all: Vec<String> = self.deployed.iter().cloned().collect();
        self.wait_ready(&all, Duration::from_mins(2))
    }

    /// A file under `<run>/enforcement/`.
    pub fn artefact(&self, name: &str) -> Res<PathBuf> {
        let dir = self.env.run.join("enforcement");
        std::fs::create_dir_all(&dir).ctx("artefact dir")?;
        Ok(dir.join(name))
    }

    /// The running step is `blocked: <reason>` (never green) unless it fails.
    pub fn block(&mut self, reason: &str, why: &str) {
        self.pending_block = Some((reason.to_owned(), why.to_owned()));
    }

    /// Appends one step's line to `steps.jsonl` (`start`: when it began and fortd's sha256
    /// then); passes the result on.
    pub fn record(&mut self, name: &str, start: &(Instant, String), result: Res<()>) -> Res<()> {
        let short = steplog::short(name);
        let blocked = self.pending_block.take();
        let status = steplog::result_of(&result, blocked.as_ref());
        if result.is_ok() && blocked.is_some() {
            self.blocked
                .push(format!("{short}: {} ({})", status.0, status.1));
        }
        eprintln!("== e2e_enforcement: {short}: {}", status.0);
        let end = steplog::sha256_file(Path::new(steplog::LIVE_FORTD));
        let line = steplog::line(short, status, (&start.1, &end), start.0.elapsed());
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.artefact("steps.jsonl")?)
            .ctx("steps.jsonl")?;
        std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes()).ctx("steps.jsonl")?;
        result.map_err(|e| format!("{short}: {e}"))
    }

    /// The provider hosts resolve to the fake on the host, and [`EGRESS_HOST`] to
    /// [`EGRESS_ADDR`] (backed up; restored by `restore`).
    fn point_hosts(&mut self) -> Res<()> {
        let old = std::fs::read_to_string(HOSTS).ctx("read /etc/hosts")?;
        let added = format!(
            "{old}\n# fort-e2e (M18b)\n{} {}\n{EGRESS_ADDR} {EGRESS_HOST}\n",
            install::FAKE_MODEL_ADDR,
            PROVIDER_HOSTS.join(" ")
        );
        self.hosts_backup = Some(old);
        std::fs::write(HOSTS, added).ctx("write /etc/hosts")
    }

    /// `user` signs in through the fake IdP's device flow as their own OS user, and is bound to
    /// `role` at `scope`.
    fn sign_in(&self, user: &str, role: &str, scope: &str) -> Res<()> {
        let _ = crate::util::run("useradd", &["--create-home", "--shell", "/bin/bash", user]);
        let pin: Value = serde_json::from_str(
            &std::fs::read_to_string("/root/.config/fort/credentials/local.json").ctx("CLI pin")?,
        )
        .ctx("CLI pin")?;
        let fp = find_str(&pin, &["ca_fingerprint"])
            .ctx("pinned CA fingerprint")?
            .to_owned();
        let mut argv = install::login_argv(user, install::INSTALLED_FORT);
        argv.extend(["--no-browser", "--ca-fingerprint", &fp].map(str::to_owned));
        self.device_flow(&argv, user)?;
        let who = self.as_user(user, &["whoami", "--json"])?;
        let doc: Value = serde_json::from_slice(&who.stdout).ctx("whoami")?;
        let principal = doc
            .get("principal")
            .and_then(|p| find_str(p, &["id"]))
            .ctx("principal")?
            .to_owned();
        self.fort_ok(&["role", "bind", role, "--user", &principal, "--scope", scope])
            .map(drop)
    }

    /// A guarded `fort apply …` that must succeed. When the daemon wants a person to pre-approve
    /// the bundle (it widens, O1, API-013), the pre-approver does through the fake IdP and the
    /// apply is sent again.
    pub fn apply_ok(&self, args: &[&str]) -> Res<String> {
        let out = self.fort(args)?;
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() && fort_e2e::apply::needs_pre_approval(&stderr) {
            let dir = args.last().ctx("the bundle directory")?;
            let dir = fort_e2e::apply::readable_bundle(dir)?;
            let command = fort_e2e::apply::pre_approve_argv(
                &self.pre_approver,
                fort_e2e::install::INSTALLED_FORT,
                &dir,
            );
            self.device_flow(&command, &self.pre_approver)?;
            return self.fort_ok(args);
        }
        ensure(
            out.status.success(),
            format!("fort {} failed: {}", args.join(" "), stderr.trim()),
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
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
        let stdout = child.stdout.take().ctx("stdout")?;
        let mut seen = String::new();
        let mut lines = BufReader::new(stdout).lines();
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
        let status = child.wait().ctx("wait")?;
        ensure(
            status.success(),
            format!("{} failed: {seen}", argv.join(" ")),
        )?;
        Ok(seen)
    }

    /// `sudo -u <user> fort <args>` as a guarded call (the user's own default context).
    pub fn as_user(&self, user: &str, args: &[&str]) -> Res<std::process::Output> {
        let mut line: Vec<String> = ["sudo", "-u", user, install::INSTALLED_FORT]
            .map(str::to_owned)
            .to_vec();
        line.extend(args.iter().map(|a| (*a).to_owned()));
        let command = self.guarded(&line);
        crate::util::with_stdin(&command, b"")
    }
}

/// Puts back what the run changed, whatever failed: fortd's hold, the gateway's client CA and
/// `/etc/hosts`. Every part runs; the first error is returned.
pub fn restore(ctx: &Ctx) -> Res<()> {
    let mut first: Res<()> = Ok(());
    let mut keep = |r: Res<()>| {
        if first.is_ok() {
            first = r;
        }
    };
    keep(crate::hold::release());
    keep(crate::settle::restore_gateway(ctx));
    if let Some(old) = &ctx.hosts_backup {
        keep(std::fs::write(HOSTS, old).ctx("restore /etc/hosts"));
    }
    first
}
