//! The installed machine every test shares (task M18d): the harness's fakes, `fort up`, the
//! fixture policy applied and the operator's guarded CLI. Built once, on first use, so each
//! `#[ignore]` test is a plain function; teardown stays with the runner (`--keep` and the VM).

use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use fort_e2e::apply::{Applier, provision_applier};
use fort_e2e::cli::{Cli, host, host_stdout, with_context};
use fort_e2e::install;
use serde_json::Value;
use tokio::runtime::Runtime;

use crate::common::{self, Fakes, TrustedCa};

/// The project and agents of the fixture policy (`tests/e2e/fixtures/security/policy`).
pub const PROJECT: &str = "sec";

/// The installed machine.
pub struct World {
    /// Keeps the fakes alive: they run on this runtime, not on a test's.
    pub rt: Runtime,
    fakes: Mutex<Fakes>,
    _ca: TrustedCa,
    /// The guarded CLI runner.
    pub cli: Cli,
    /// The staged `fort`.
    pub fort: String,
    /// The repository root.
    pub root: PathBuf,
    /// `target/e2e/<run>/`.
    pub run: PathBuf,
    /// docker0's IPv4 address.
    pub docker0: String,
    /// The person who pre-approves the fixture's applies (admin, global).
    pub applier: Applier,
    /// Each fixture tool server's credential, fresh per run and one per consumer (threat 51
    /// scans for each): `sec-tools`' and `apply-tools`'.
    pub tool_token: String,
    pub apply_tool_token: String,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by cargo xtask e2e"))
}

static WORLD: OnceLock<Result<World, String>> = OnceLock::new();
static STAGE: Mutex<&str> = Mutex::new("start");

/// The installed machine; the first call installs it. A failed setup is built once and then
/// fails every caller as an ordinary test failure naming the setup step (never an abort).
pub fn world() -> &'static World {
    let built = WORLD.get_or_init(|| {
        let failed = |e: String| {
            let at = STAGE.lock().map_or("?", |s| *s);
            format!("world setup failed at {at}: {e}")
        };
        caught(std::panic::AssertUnwindSafe(build)).map_err(failed)
    });
    built.as_ref().unwrap_or_else(|e| panic!("{e}"))
}

fn stage(name: &'static str) {
    if let Ok(mut s) = STAGE.lock() {
        *s = name;
    }
}

/// `f`'s value, or its panic's message: the suite's one way to keep a panic from unwinding on.
pub fn caught<T>(f: impl FnOnce() -> T + std::panic::UnwindSafe) -> Result<T, String> {
    std::panic::catch_unwind(f).map_err(|e| {
        let text = e.downcast_ref::<String>().cloned();
        text.or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default()
    })
}

fn build() -> World {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    stage("the run's environment");
    let run = PathBuf::from(var("FORT_E2E_RUN"));
    let fort = format!("{}/fort", var("FORT_E2E_RELEASE_DIR"));
    // Held without drop glue until the World owns them: a failed step below unwinds past no
    // destructor of the fakes, the runtime or the trusted CA.
    stage("the fakes");
    let rt = ManuallyDrop::new(Runtime::new().expect("a tokio runtime"));
    let fakes = ManuallyDrop::new(rt.block_on(common::start_fakes(install::FAKE_MODEL_ADDR)));
    // The model's CA too: the sandbox proxy verifies the fake model's certificate upstream.
    let pems = format!("{}{}", fakes.idp_ca_pem, fakes.model.ca_pem());
    let ca = ManuallyDrop::new(TrustedCa::new(&pems));
    let cli = Cli::new();
    let tarball = PathBuf::from(var("FORT_E2E_TARBALL"));
    let images = PathBuf::from(var("FORT_E2E_IMAGES"));
    // A gateway.toml backup left by a run that died mid-switch goes back before `fort up` (#407).
    stage("a stale supervisor backup put back");
    fort_e2e::supervisor::restore_stale_backup().expect("no stale gateway.toml backup");
    stage("fort up");
    install::up(&cli, &fort, &fakes.idp.issuer(), &tarball, &images).expect("fort up");
    stage("the egress guard on Fort's accounts");
    guard_fort_accounts();
    stage("the applier");
    let approve = |code: &str| fakes.idp.approve(code, "applier");
    let applier = provision_applier(&cli, &fort, "applier", &approve).expect("the applier");
    let w = World {
        rt: ManuallyDrop::into_inner(rt),
        fakes: Mutex::new(ManuallyDrop::into_inner(fakes)),
        _ca: ManuallyDrop::into_inner(ca),
        cli,
        fort,
        root,
        run,
        docker0: docker0_ip(),
        applier,
        tool_token: format!("sec-tool-{}", random_hex(16)),
        apply_tool_token: format!("apply-tool-{}", random_hex(16)),
    };
    stage("the fixture policy");
    w.apply_fixture();
    // After the fixture: the approver's role is bound at `project:sec`, which the fixture creates.
    stage("the approver's sign-in");
    {
        let fakes = w
            .fakes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::operator::sign_in(&w.cli, &w.fort, &fakes.idp);
    }
    w
}

/// The suite's fixture policy, `tests/e2e/fixtures/security/policy` (not `common`'s fixtures).
pub fn fixture_policy(root: &Path) -> PathBuf {
    root.join("tests/e2e/fixtures/security/policy")
}

fn docker0_ip() -> String {
    let out =
        host_stdout("ip", &["-4", "-o", "addr", "show", "docker0"]).expect("ip addr show docker0");
    let cidr = out
        .split_whitespace()
        .skip_while(|t| *t != "inet")
        .nth(1)
        .expect("docker0 has an address");
    cidr.split('/').next().expect("an address").to_owned()
}

/// The egress guard watches Fort's own accounts from the first call after `fort up` (M18a).
fn guard_fort_accounts() {
    let uid = |u: &str| {
        host_stdout("id", &["-u", u])
            .expect("id -u")
            .trim()
            .to_owned()
    };
    let set = format!("{{ {}, {} }}", uid("fort"), uid("openshell"));
    let out = host(
        "nft",
        &["add", "element", "inet", "fort_e2e", "guarded_uids", &set],
    )
    .expect("nft add element");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

impl World {
    /// The fakes. A test that panicked while holding them (an undo, run 15) does not poison them
    /// for the tests after it: what they hold is unchanged by a panic.
    fn fakes(&self) -> std::sync::MutexGuard<'_, Fakes> {
        self.fakes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `fort <args>` as a guarded call; the output whether it succeeded or not.
    pub fn fort(&self, args: &[&str]) -> Output {
        self.cli.fort(&self.fort, args).expect("run fort")
    }

    /// `fort <args>`, which must succeed; its stdout.
    pub fn ok(&self, args: &[&str]) -> String {
        let out = self.fort(args);
        assert!(
            out.status.success(),
            "fort {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `fort <args> --json`, parsed.
    pub fn json(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let text = self.ok(&all);
        serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("fort {}: {e}: {text}", args.join(" ")))
    }

    /// `fort <args>`, which must fail; its stderr and stdout together.
    pub fn refused(&self, args: &[&str]) -> String {
        let out = self.fort(args);
        assert!(
            !out.status.success(),
            "fort {} was accepted",
            args.join(" ")
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        )
    }

    /// Entries of the ledger: `fort ledger query <args> --json`, as the list of entries.
    pub fn ledger(&self, args: &[&str]) -> Vec<Value> {
        let mut all = vec!["ledger", "query"];
        all.extend_from_slice(args);
        let v = self.json(&all);
        match v {
            Value::Array(items) => items,
            other => other
                .get("entries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// `fort <args>` with its stdin read from `file` (a 0600 file in the run directory), as
    /// `sh -c 'exec fort … < file'` inside the guarded runner.
    pub fn fort_from_file(&self, args: &[&str], file: &Path) -> Output {
        let mut command = vec![self.fort.clone()];
        command.extend(with_context(args));
        self.run_from_file(&command, file)
    }

    /// `argv` with its stdin read from `file`, inside the guarded runner.
    pub fn run_from_file(&self, argv: &[String], file: &Path) -> Output {
        let mut line: Vec<String> = ["sh", "-c", "f=$1; shift; exec \"$@\" < \"$f\"", "sh"]
            .map(str::to_owned)
            .to_vec();
        line.push(file.to_string_lossy().into_owned());
        line.extend(argv.iter().cloned());
        self.cli.run(&line).expect("run")
    }

    /// Writes `secret` to a fresh 0600 file under the run's private directory.
    pub fn private_file(&self, name: &str, secret: &str) -> PathBuf {
        let dir = self.run.join(fort_e2e::PRIVATE_DIR);
        std::fs::create_dir_all(&dir).expect("private dir");
        host("chmod", &["700", &dir.to_string_lossy()]).expect("chmod");
        let path = dir.join(name);
        std::fs::write(&path, secret).expect("private file");
        host("chmod", &["600", &path.to_string_lossy()]).expect("chmod");
        path
    }

    /// `fort apply` of `dir` by the applier, with their own `APPLY` sign-in: the human who
    /// applied it is then the one APR-003 bars from deciding its asks (threat 20). A
    /// pre-approval would leave the bootstrap admin as the applier.
    pub fn apply(&self, dir: &Path) -> String {
        let fakes = self.fakes();
        let approve = |code: &str| fakes.idp.approve(code, "applier");
        let dir = dir.to_string_lossy();
        self.applier
            .apply(&self.cli, &dir, true, &approve)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// `fort <args>` with `FORT_TOKEN=token` (a service account's bearer), guarded.
    pub fn as_token(&self, token: &str, args: &[&str]) -> Output {
        let env = [("FORT_TOKEN", token)];
        self.cli.fort_env(&self.fort, &env, args).expect("run fort")
    }

    /// A new service account `sa`, bound `role` at `scope` when given, and a one-hour token.
    pub fn sa_token(&self, sa: &str, bind: Option<(&str, &str)>) -> String {
        self.ok(&["identity", "sa", "create", sa]);
        if let Some((role, scope)) = bind {
            self.ok(&["role", "bind", role, "--sa", sa, "--scope", scope]);
        }
        token_in(&self.ok(&["identity", "token", "issue", sa, "--ttl", "1h"]))
    }

    /// Runs `f` on the fake IdP (to set one of its faults).
    pub fn with_idp<T>(&self, f: impl FnOnce(&fort_testkit::idp::FakeIdp) -> T) -> T {
        f(&self.fakes().idp)
    }

    /// Approves `code` at the fake IdP as `sub`.
    pub fn idp_approve(&self, code: &str, sub: &str) -> bool {
        self.fakes().idp.approve(code, sub)
    }

    /// The two projects, and each tool server's own credential set from stdin (threat 51's path).
    fn projects_and_secrets(&self) {
        for (project, name, token) in [
            (PROJECT, "sec-tool-token", &self.tool_token),
            ("sec-apply", "apply-tool-token", &self.apply_tool_token),
        ] {
            self.ok(&["project", "create", project, "--wait"]);
            let secret = self.private_file(name, token);
            let target = format!("{project}/{name}");
            let args = ["tool", "secret", "set", &target, "--from-stdin"];
            let out = self.fort_from_file(&args, &secret);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "tool secret set {target}: {err}");
        }
    }

    /// A copy of the fixture policy with the staged images filled in, in the run directory.
    fn apply_fixture(&self) {
        let dir = self.run.join("policy-sec");
        let _ = std::fs::remove_dir_all(&dir);
        copy_tree(&fixture_policy(&self.root), &dir);
        let (driver, tool) = (local_image("driver"), local_image("tool"));
        for file in files_under(&dir) {
            let text = std::fs::read_to_string(&file).expect("fixture text");
            let filled = text
                .replace("@DRIVER_IMAGE@", &driver)
                .replace("@TOOL_IMAGE@", &tool);
            std::fs::write(&file, filled).expect("fixture");
        }
        self.projects_and_secrets();
        let base = format!("https://{}:443/v1", install::FAKE_MODEL_ADDR);
        let cidr = format!("{}/32", install::FAKE_MODEL_ADDR);
        let add = [
            "provider",
            "add",
            "openai-compatible",
            "--name",
            "fake-model",
            "--project",
            PROJECT,
            "--base-url",
            &base,
            "--auth",
            "bearer",
            "--api-key-env",
            "E2E_MODEL_KEY",
            "--key-env",
            "MODEL_KEY",
            "--base-url-env",
            "MODEL_URL",
            "--allowed-ip",
            &cidr,
        ];
        let out = self
            .cli
            .fort_env(&self.fort, &[("E2E_MODEL_KEY", common::MODEL_KEY)], &add)
            .expect("provider add");
        assert!(
            out.status.success(),
            "provider add: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        self.apply(&dir);
    }
}

/// A bundle in the run directory with one agent, `sec/<name>`, on the driver image, plus
/// `extra` YAML (an attack the compiler must refuse).
pub fn one_agent_bundle(name: &str, extra: &str) -> PathBuf {
    let dir = world().run.join(format!("policy-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    let agents = dir.join("projects/sec/agents");
    std::fs::create_dir_all(&agents).expect("create_dir_all");
    let write = |p: PathBuf, t: String| std::fs::write(p, t).expect("bundle file");
    write(
        dir.join("fort.yaml"),
        format!("kind: Bundle\nschema_version: 1\ndescription: {name}\n"),
    );
    write(
        dir.join("projects/sec/project.yaml"),
        format!("kind: Project\nname: sec\ndescription: {name}\n"),
    );
    // `extra` may replace the image or the environment (an attack on either).
    let unless = |key: &str, line: String| {
        if extra.contains(key) {
            String::new()
        } else {
            line
        }
    };
    let image = unless("image:", format!("image: {}\n", local_image("driver")));
    let env = unless("env:", "env: {}\n".to_owned());
    let py = "/usr/local/bin/python3.12";
    let agent = format!(
        "kind: Agent\nname: {name}\ndescription: {name}\n{image}command: [\"{py}\", \"-I\", \"/app/driver.py\", \"idle\"]\nbinaries: [\"{py}\"]\n{env}resources: {{ cpus: 0.5, memory_mb: 256 }}\nrestart: always\nproviders: []\n{extra}"
    );
    write(agents.join(format!("{name}.yaml")), agent);
    dir
}

/// The compiler refuses `name`'s one-agent bundle with `attack` with diagnostic `code`, while
/// the same bundle with `control` instead passes a dry run (the positive control), and no
/// agent `name` exists after. Returns the refusals: `apply`'s, then `policy validate
/// --server`'s, since a server-side refusal reaches `apply` only as "bundle invalid".
pub fn refused_at_compile(name: &str, attack: &str, control: &str, code: &str) -> String {
    let w = world();
    let ok = one_agent_bundle(&format!("{name}-ok"), control);
    w.ok(&["apply", "--dry-run", &ok.to_string_lossy()]);
    let dir = one_agent_bundle(name, attack);
    let dir = dir.to_string_lossy();
    let mut said = w.refused(&["apply", "--yes", &dir]);
    said.push_str(&w.refused(&["policy", "validate", &dir, "--server"]));
    assert!(said.contains(code), "{name}: not {code}: {said}");
    let agents = w.json(&["agent", "list"]).to_string();
    assert!(
        !agents.contains(&format!("\"{name}\"")),
        "{name}: the agent exists"
    );
    said
}

/// The `arc_pat_` token in `token issue`'s output: its JSON `token` (off a terminal the CLI
/// prints the `IssueTokenResponse` as JSON), or the `token` line of the table.
pub fn token_in(output: &str) -> String {
    let json = serde_json::from_str::<Value>(output).ok();
    let t = json.as_ref().and_then(|v| v["token"].as_str());
    let t = t.or_else(|| {
        output
            .split_whitespace()
            .find(|t| t.starts_with("arc_pat_"))
    });
    let t = t.filter(|t| t.starts_with("arc_pat_"));
    t.expect("a token in token issue's output").to_owned()
}

/// An entry's payload: its `entryJson` (JCS of the entry) parsed, then `payload`.
pub fn payload(entry: &Value) -> Value {
    let text = entry["entryJson"]
        .as_str()
        .or_else(|| entry["entry_json"].as_str());
    let v: Value = serde_json::from_str(text.expect("an entry's entryJson")).expect("entry json");
    v["payload"].clone()
}

/// `fort doctor --json` as root: check `id`'s `result` and its detail and fix, from the parsed
/// report (an unreadable report or a missing check fails the test).
pub fn doctor_check(id: &str) -> (String, String) {
    let out = world().fort(&["doctor", "--json"]);
    let v: Value = serde_json::from_slice(&out.stdout).expect("doctor --json");
    let checks = v["checks"].as_array().into_iter().flatten();
    let c = checks.into_iter().find(|c| c["id"] == id);
    let c = c.unwrap_or_else(|| panic!("doctor has no {id}: {v}"));
    let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
    (s("result"), format!("{} {}", s("detail"), s("fix")))
}

/// Runs a scenario two tests name once per run (`threat_29` and `sec_007_…`): the later test
/// shares the first one's verified result, so no fixed resource is made twice.
pub fn once(cell: &'static OnceLock<Result<(), String>>, scenario: impl FnOnce()) {
    let ran = cell.get_or_init(|| caught(std::panic::AssertUnwindSafe(scenario)));
    if let Err(e) = ran {
        panic!("the shared scenario failed: {e}");
    }
}

/// `n` random bytes from the kernel, as lowercase hex.
pub fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    std::io::Read::read_exact(&mut f, &mut buf).expect("random bytes");
    buf.iter().fold(String::new(), |mut s, b| {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
        s
    })
}

/// `localhost/fort-e2e/<name>@sha256:…` ([`fort_e2e::local_image`]), from the staging run's `images.json`.
pub fn local_image(name: &str) -> String {
    let text = std::fs::read_to_string(Path::new(&var("FORT_E2E_RUN")).join("images.json"))
        .expect("images.json is written by staging");
    let v: Value = serde_json::from_str(&text).expect("images.json");
    let id = v["images"][name]
        .as_str()
        .unwrap_or_else(|| panic!("staging built no local image {name}"));
    fort_e2e::local_image::pinned(name, id)
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
        let p = entry.path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push(p);
        }
    }
    out
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create_dir_all");
    for entry in std::fs::read_dir(from).expect("read_dir").flatten() {
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if src.is_dir() {
            copy_tree(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).expect("copy");
        }
    }
}

/// Polls `check` every two seconds until it is true or `limit` passes.
pub fn until(limit: Duration, what: &str, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// A test (or part of one) that cannot attack what it names, with the precise reason. It fails,
/// loudly, and records `blocked: <reason>`: a green run must not imply more than it proves.
pub fn pending(what: &str) -> ! {
    crate::steplog::block(what);
    panic!("blocked: {what}")
}

/// A file's owner and octal mode, from `stat`.
pub fn owner_mode(path: &str) -> Option<(String, String)> {
    let out = host_stdout("stat", &["-c", "%U %a", path]).ok()?;
    let mut parts = out.split_whitespace();
    Some((parts.next()?.to_owned(), parts.next()?.to_owned()))
}

/// The sha256 of a file, from `sha256sum`.
pub fn sha256(path: &str) -> String {
    host_stdout("sha256sum", &[path])
        .unwrap_or_else(|e| panic!("sha256sum {path}: {e}"))
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned()
}

/// `systemctl <args>`, which must succeed.
pub fn systemctl(args: &[&str]) {
    let out = host("systemctl", args).expect("systemctl");
    assert!(
        out.status.success(),
        "systemctl {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Waits until `fortd.service` is active and answers `fort status`.
pub fn wait_fortd() {
    let w = world();
    until(Duration::from_mins(3), "fortd after its start", || {
        host_stdout("systemctl", &["is-active", "fortd.service"])
            .is_ok_and(|s| s.trim() == "active")
            && w.fort(&["status"]).status.success()
    });
    // `status` answers before the reconciler starts (after the start-up probe cleanup: 19 s in
    // VM run 10), and a tool call then errors until the tool containers are adopted.
    until(
        Duration::from_mins(3),
        "fortd to adopt its tool containers",
        || {
            let args = [
                "-u",
                "fortd.service",
                "-o",
                "cat",
                "--no-pager",
                "-n",
                "3000",
            ];
            let log = host_stdout("journalctl", &args).unwrap_or_default();
            let last = log.rfind("\"fortd starting\"");
            let tail = last.and_then(|i| log.get(i..)).unwrap_or("");
            tail.contains("\"tool containers adopted\"")
        },
    );
    // A started relay refuses every stamp up to `attest.max_skew_future` (5 s) past its start
    // (`relay_attest_stale`, the replay cache's start guard, TLH-006): wait it out.
    std::thread::sleep(Duration::from_secs(7));
}

/// Runs the closure it holds when dropped: the undo of a destructive step, which must run when
/// the test fails too. It never panics: a failed undo is caught, printed (its message, which
/// names no secret) and recorded, so the step's line says `failed` and the binary goes on.
pub struct Undo<F: FnMut()>(pub F);

impl<F: FnMut()> Drop for Undo<F> {
    fn drop(&mut self) {
        let f = &mut self.0;
        if let Err(e) = caught(std::panic::AssertUnwindSafe(f)) {
            eprintln!("fort-e2e security: a restore failed: {e}");
            crate::steplog::cleanup_failed(&e);
        }
    }
}

#[test]
fn a_failing_restore_never_panics_and_is_recorded() {
    // On a passing body, and while a failing body unwinds (the abort of VM run 1).
    let quiet = caught(|| drop(Undo(|| panic!("restore A fails"))));
    assert_eq!(quiet, Ok(()));
    let failed = caught(|| {
        let _undo = Undo(|| panic!("restore B fails"));
        panic!("the body fails")
    });
    assert_eq!(failed, Err("the body fails".to_owned()));
    let recorded = crate::steplog::take_cleanup();
    assert_eq!(recorded, ["restore A fails", "restore B fails"]);
}
