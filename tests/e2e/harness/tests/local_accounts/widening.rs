//! The second half of the no-SSO acceptance (M25d, with M08h5's
//! `e2e_local_approver_preapproves_first_widening_policy`): the operational account sets up a
//! project, a provider and a tool secret, a widening apply is refused until a named local person
//! confirms it with their password in the console, and then applies once. A second local person
//! repeats it; stale, session-only and cross-site proofs are refused.
//!
//! Contracts proved here: API-013 (a service account's widening apply commits only after a
//! person's live pre-approval of that bundle), AUTH-019 (the pre-approval is a page and proof of
//! its own, single-use, for exactly this change), AUTH-017 (a fresh password, Origin and CSRF),
//! AUTH-016 (a reset ends the person's sessions and voids their unused pre-approval).
//!
//! Not proved here, and so not tagged: APR-021 (a two-person approval) and AUTH-014 (an
//! OIDC-only rule refusing a local confirmation). Both are rules of an agent's `ask` approval,
//! which this suite cannot create: it stages no driver agent, tool server or enforcement bundle.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use fort_e2e::apply::{first_str, needs_pre_approval};
use fort_e2e::cli::{BOOTSTRAP_CONTEXT, Cli, guarded_command_env};
use fort_e2e::install;

use super::{Browser, CHANGED, CONSOLE, common, csrf_of, delivered, form, fort, step};

/// The operational account's credentials context (set when it was created).
const OPS: &str = "ops";
/// The second approver, a plain global administrator made by root.
const BOB: &str = "bob";
const BOB_PASSWORD: &str = "bobs-own-long-passphrase-number-one";
const ALICE_PASSWORD: &str = "alices-own-long-passphrase-number-one";
/// The tool secret's value, given on stdin and nowhere else.
const SECRET: &str = "e2e-tool-secret-value-that-is-never-printed";

/// Unit numbers for the calls here; the runner of the parent suite counts from 1.
static UNIT: AtomicU32 = AtomicU32::new(5000);

fn unit() -> u32 {
    UNIT.fetch_add(1, Ordering::Relaxed)
}

/// `fort --context <ctx> <args>` as a guarded call, with `env` and `stdin` if given.
fn run_as(
    ctx: &str,
    bin: &str,
    env: &[(&str, &str)],
    stdin: Option<&str>,
    args: &[&str],
) -> Output {
    let mut line = vec![bin.to_owned(), "--context".to_owned(), ctx.to_owned()];
    line.extend(args.iter().map(|a| (*a).to_owned()));
    let command = guarded_command_env(unit(), env, &line);
    let (head, tail) = command.split_first().expect("a command");
    let mut child = Command::new(head)
        .args(tail)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fort");
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait for fort")
}

fn ok(out: &Output, what: &str) -> String {
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A running `fort apply --pre-approve --approver <login> <dir>`: its output as it comes.
struct Waiting {
    child: Child,
    lines: Receiver<String>,
    seen: String,
}

impl Waiting {
    fn start(bin: &str, dir: &str, approver: &str) -> Self {
        let line: Vec<String> = [
            "sh",
            "-c",
            "exec \"$@\" 2>&1",
            "sh",
            bin,
            // Piped output is JSON by default; this test reads the command's own sentence.
            "--output",
            "table",
            "--context",
            OPS,
            "apply",
            "--pre-approve",
            "--approver",
            approver,
            dir,
        ]
        .map(str::to_owned)
        .to_vec();
        let argv = guarded_command_env(unit(), &[], &line);
        let (head, tail) = argv.split_first().expect("a command");
        let mut child = Command::new(head)
            .args(tail)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn fort apply");
        let out = child.stdout.take().expect("stdout");
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            seen: String::new(),
        }
    }

    /// The confirmation link's path, from the command's output.
    fn link(&mut self) -> String {
        let end = Instant::now() + Duration::from_mins(2);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no confirmation link; output so far: {}", self.seen));
            self.seen.push_str(&line);
            self.seen.push('\n');
            if let Some(at) = line.find("/auth/local/apply/") {
                let tail = &line[at..];
                return tail.split_whitespace().next().unwrap_or(tail).to_owned();
            }
        }
    }

    /// Still waiting for the person: the command has not ended.
    fn still_waiting(&mut self) -> bool {
        self.child.try_wait().expect("try_wait").is_none()
    }

    /// Waits for the command to end; everything it printed, and whether it succeeded.
    fn finish(mut self) -> (bool, String) {
        let status = self.child.wait().expect("wait");
        while let Ok(l) = self.lines.recv_timeout(Duration::from_secs(5)) {
            self.seen.push_str(&l);
            self.seen.push('\n');
        }
        (status.success(), self.seen)
    }
}

/// Signs `user` in with `password`; whether a session started (not the first-sign-in setup).
fn sign_in(b: &Browser, user: &str, password: &str) -> bool {
    let (_, page) = b.get("/auth/local/login");
    let csrf = csrf_of(&page);
    let login = form(&[("username", user), ("password", password)]);
    let (code, body) = b.post("/auth/local/login", CONSOLE, &csrf, &login);
    assert_eq!(code, 200, "{user}: {body}");
    !body.contains("/auth/local/setup")
}

/// A person's first sign-in with their temporary password: forced setup, then a session.
fn first_sign_in(b: &Browser, user: &str, temp: &str, chosen: &str) {
    assert!(
        !sign_in(b, user, temp),
        "{user}: the first sign-in asks for setup"
    );
    let (code, page) = b.get("/auth/local/setup");
    assert_eq!(code, 200);
    let csrf = csrf_of(&page);
    let new = form(&[("new", chosen), ("confirm", chosen)]);
    let (code, body) = b.post("/auth/local/setup", CONSOLE, &csrf, &new);
    assert_eq!(code, 200, "{body}");
    let (code, _) = b.get("/auth/session");
    assert_eq!(code, 200, "{user} has a session after setup");
}

/// The confirmation page for `link`, then a post of `password` with the page's CSRF token.
fn confirm(b: &Browser, link: &str, password: &str) -> (u16, String) {
    let (code, page) = b.get(link);
    assert_eq!(code, 200, "the confirmation page: {page}");
    let csrf = csrf_of(&page);
    b.post(link, CONSOLE, &csrf, &form(&[("password", password)]))
}

fn generation(bin: &str) -> Option<String> {
    let out = run_as(
        OPS,
        bin,
        &[],
        None,
        &["agent", "get", "smoke/smoke-agent", "--json"],
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    first_str(&v, "generation").map(str::to_owned)
}

fn until(limit: Duration, what: &str, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// A widening apply as the operational account is refused with the pre-approval message and
/// nothing is applied.
fn refused(bin: &str, dir: &str, why: &str) {
    let out = run_as(OPS, bin, &[], None, &["apply", "--yes", dir]);
    assert!(!out.status.success(), "{why}: the apply was accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        needs_pre_approval(&stderr),
        "{why}: not the pre-approval refusal: {stderr}"
    );
    assert_eq!(generation(bin), None, "{why}: an agent exists");
}

/// The operational account applies `dir` and the agent appears.
fn apply_widening(bin: &str, dir: &str) {
    let out = run_as(OPS, bin, &[], None, &["apply", "--yes", "--wait", dir]);
    ok(&out, "the widening apply");
    until(Duration::from_mins(3), "the agent", || {
        generation(bin).is_some()
    });
}

/// An apply that removes the agent needs no proof (no widening), but it needs `agents:delete`,
/// which the provisioner preset does not hold: the test's administrator service account (made by
/// the parent suite in the bootstrap context) does it. Afterwards the next widening apply is a
/// widening again.
fn remove_agent(bin: &str, empty: &str) {
    let args = ["apply", "--yes", "--wait", empty];
    let out = run_as(BOOTSTRAP_CONTEXT, bin, &[], None, &args);
    ok(&out, "the removing apply");
    until(Duration::from_mins(3), "the agent's removal", || {
        generation(bin).is_none()
    });
}

/// The principal id in `fort admin local create`'s line: `local account bob (<id>): …`.
fn principal_of(out: &str) -> String {
    let open = out.find('(').expect("a principal id in parentheses") + 1;
    let close = out[open..].find(')').expect("a closing parenthesis") + open;
    out[open..close].to_owned()
}

/// The policy directories the scenario applies.
struct Dirs {
    widening: String,
    empty: String,
}

/// The project, the provider and the tool secret, set up by the operational account.
fn set_up(bin: &str) {
    step("the operational account sets up a project, a provider and a tool secret");
    ok(
        &run_as(
            OPS,
            bin,
            &[],
            None,
            &["project", "create", "smoke", "--wait"],
        ),
        "project create",
    );
    let base = format!("https://{}:443/v1", install::FAKE_MODEL_ADDR);
    let cidr = format!("{}/32", install::FAKE_MODEL_ADDR);
    let add = [
        "provider",
        "add",
        "openai-compatible",
        "--name",
        "fake-model",
        "--project",
        "smoke",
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
    let env = [("E2E_MODEL_KEY", common::MODEL_KEY)];
    ok(&run_as(OPS, bin, &env, None, &add), "provider add");
    let set = ["tool", "secret", "set", "smoke/e2e-token", "--from-stdin"];
    let out = run_as(OPS, bin, &[], Some(SECRET), &set);
    let printed = ok(&out, "tool secret set");
    assert!(!printed.contains(SECRET), "the secret is never printed");
}

/// The first administrator pre-approves; the operational account applies once.
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "one scenario, read top to bottom"
)]
fn first_person(bin: &str, run_dir: &Path, d: &Dirs, alice_temp: &str) {
    let (widening, empty) = (d.widening.as_str(), d.empty.as_str());
    // contract: API-013
    step("the operational account alone cannot apply a widening bundle");
    refused(bin, widening, "no pre-approval");

    step("a viewer cannot be asked to pre-approve: the named person needs the permissions");
    let viewer = run_as(
        OPS,
        bin,
        &[],
        None,
        &["apply", "--pre-approve", "--approver", "alice", widening],
    );
    assert!(!viewer.status.success(), "alice holds only viewer");
    assert_eq!(generation(bin), None);

    // contract: AUTH-017
    // contract: AUTH-019
    step("the first administrator confirms with their password: a fresh proof for this change");
    let mut waiting = Waiting::start(bin, widening, "admin");
    let link = waiting.link();
    let anyone = Browser::new(run_dir, "anyone");
    let (code, page) = anyone.get(&link);
    assert_eq!(code, 401, "no session: only a request to sign in");
    assert!(
        !page.contains("What it widens"),
        "no details without a session"
    );
    let admin = Browser::new(run_dir, "admin2");
    assert!(
        sign_in(&admin, "admin", CHANGED),
        "the changed password signs in"
    );
    assert!(waiting.still_waiting(), "signing in is not a confirmation");
    refused(bin, widening, "a session alone");
    let (code, page) = admin.get(&link);
    assert_eq!(code, 200);
    assert!(
        page.contains("What it widens"),
        "the exact ask is shown: {page}"
    );
    let csrf = csrf_of(&page);
    let pw = form(&[("password", CHANGED)]);
    let (code, _) = admin.post(&link, "https://evil.example", &csrf, &pw);
    assert_eq!(code, 403, "a cross-site post is refused");
    let (code, _) = admin.post(&link, CONSOLE, "wrong-csrf", &pw);
    assert!(
        matches!(code, 401 | 403),
        "a post without the session's CSRF token: {code}"
    );
    let (code, body) = admin.post(
        &link,
        CONSOLE,
        &csrf,
        &form(&[("password", "not-the-password")]),
    );
    assert_eq!(code, 401, "a wrong password: {body}");
    assert!(
        waiting.still_waiting(),
        "nothing was recorded by the refused posts"
    );
    refused(bin, widening, "refused confirmations");

    step("another local person cannot confirm someone else's pre-approval");
    let alice = Browser::new(run_dir, "alice");
    first_sign_in(&alice, "alice", alice_temp, ALICE_PASSWORD);
    let (code, page) = alice.get(&link);
    assert_ne!(code, 200, "alice is not the named approver");
    assert!(!page.contains("What it widens"));
    let (_, page) = alice.get("/auth/local/password");
    let alice_csrf = csrf_of(&page);
    let (code, _) = alice.post(
        &link,
        CONSOLE,
        &alice_csrf,
        &form(&[("password", ALICE_PASSWORD)]),
    );
    assert_ne!(code, 200, "alice cannot confirm it");
    assert!(waiting.still_waiting());
    refused(bin, widening, "someone else's confirmation");

    step("the named person confirms; the operational account applies once");
    let (code, body) = admin.post(&link, CONSOLE, &csrf, &pw);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("Pre-approved"), "{body}");
    let (done, text) = waiting.finish();
    assert!(done, "the pre-approval command ended: {text}");
    assert!(text.contains("Pre-approved bundle"), "{text}");
    assert!(!text.contains(CHANGED));
    apply_widening(bin, widening);
    remove_agent(bin, empty);

    step("a spent pre-approval does not apply the widening bundle again");
    refused(bin, widening, "a spent pre-approval");
}

/// A second local administrator, and the stale proof after a reset.
fn second_person(cli: &Cli, bin: &str, run_dir: &Path, d: &Dirs) {
    let (widening, empty) = (d.widening.as_str(), d.empty.as_str());
    // contract: API-013
    step("a second local administrator repeats it; neither person is the applying account");
    let made = fort(
        cli,
        bin,
        &[
            "admin",
            "local",
            "create",
            BOB,
            "--person",
            "bob@example.com",
            "--role",
            "admin",
        ],
    );
    let bob_id = principal_of(&made);
    let bob = Browser::new(run_dir, "bob");
    let bob_file = delivered(BOB);
    let bob_temp = bob_file["temporary_password"].as_str().expect("a password");
    first_sign_in(&bob, BOB, bob_temp, BOB_PASSWORD);
    let mut waiting = Waiting::start(bin, widening, BOB);
    let link = waiting.link();
    let (code, body) = confirm(&bob, &link, BOB_PASSWORD);
    assert_eq!(code, 200, "{body}");
    let (done, text) = waiting.finish();
    assert!(done, "{text}");
    apply_widening(bin, widening);
    remove_agent(bin, empty);

    // contract: AUTH-016
    step("a reset voids an unused pre-approval and ends the person's sessions");
    let mut waiting = Waiting::start(bin, widening, BOB);
    let link = waiting.link();
    let (code, body) = confirm(&bob, &link, BOB_PASSWORD);
    assert_eq!(code, 200, "{body}");
    let (done, text) = waiting.finish();
    assert!(done, "{text}");
    fort(cli, bin, &["admin", "local", "reset", &bob_id]);
    let (code, _) = bob.get("/auth/session");
    assert_eq!(code, 401, "the reset ended bob's sessions");
    refused(bin, widening, "a pre-approval made before the reset");
}

pub(super) async fn run(cli: &Cli, bin: &str, run_dir: &Path, alice_temp: &str) {
    let _fakes = common::start_fakes(install::FAKE_MODEL_ADDR).await;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let fixture = common::fixture(&root, "smoke");
    let dir = |name: &str| fixture.join(name).to_string_lossy().into_owned();
    let d = Dirs {
        widening: dir("policy"),
        empty: dir("policy-empty"),
    };
    set_up(bin);
    first_person(bin, run_dir, &d, alice_temp);
    second_person(cli, bin, run_dir, &d);
}
