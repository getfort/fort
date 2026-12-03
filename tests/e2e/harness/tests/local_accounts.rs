//! The local-accounts suite (task M25d): a fresh host, no identity provider, `fort up
//! --local-auth` once. The first administrator's one-time password lands in a private file; the
//! person signs in at the console, is forced to choose a password, can change it, and an
//! operational account is created with a private token. Run only by `cargo xtask e2e --suite
//! local_accounts`, as root on a disposable machine, with the staged files named in `FORT_E2E_*`.
//!
//! The second half is in `local_accounts/widening.rs`: a provider and a tool secret set up by
//! the operational account, a widening apply that a local person pre-approves with their
//! password (M08h5's `e2e_local_approver_preapproves_first_widening_policy`, moved here), a
//! second approver, and stale, session-only and cross-site proofs refused.
//!
//! Not here: an agent's `ask` approval confirmed and retried once. It needs the enforcement
//! suite's driver agent and tool server, which this suite does not stage; it is covered below the
//! e2e by M25c's console and API tests (`local_confirm_real`, `approval_tests::local`).
//!
//! The browser is `curl` with a cookie jar kept by hand (the console's `Secure` cookies are sent
//! over its loopback HTTP address the way a browser sends them to localhost).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support: a failed step fails the test"
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fort_e2e::cli::{BOOTSTRAP_CONTEXT, Cli, host};
use fort_e2e::{install, ready};

#[path = "../../common/mod.rs"]
mod common;
#[path = "local_accounts/widening.rs"]
mod widening;

const CONSOLE: &str = "http://127.0.0.1:7451";
/// The first administrator's name (the default) and the password they choose, then change to.
const ADMIN: &str = "admin";
const CHOSEN: &str = "a-long-passphrase-only-admin-knows";
const CHANGED: &str = "another-long-passphrase-for-admin-2";

fn step(name: &str) {
    eprintln!("== e2e_local_accounts: {name}");
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by cargo xtask e2e"))
}

/// A browser: `curl` against the console, with the cookies kept by name.
struct Browser {
    cookies: RefCell<BTreeMap<String, String>>,
    headers: PathBuf,
}

impl Browser {
    fn new(dir: &Path, name: &str) -> Self {
        Self {
            cookies: RefCell::new(BTreeMap::new()),
            headers: dir.join(format!("{name}.headers")),
        }
    }

    /// The status and body of one request. Everything sensitive (the cookies, the form with its
    /// password) goes to curl as a config on its standard input, never on its command line, and a
    /// failure reports curl's own error text only: no argument, cookie or body (SEC-002, AUTH-015).
    /// `extra` are further config lines as `(option, value)`.
    fn send(&self, path: &str, extra: &[(&str, &str)]) -> (u16, String) {
        let jar = self
            .cookies
            .borrow()
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let dump = self.headers.to_string_lossy().into_owned();
        let url = format!("{CONSOLE}{path}");
        let mut lines = vec![
            ("url", url.as_str()),
            ("dump-header", dump.as_str()),
            ("write-out", "\\n%{http_code}"),
        ];
        let cookie = format!("Cookie: {jar}");
        if !jar.is_empty() {
            lines.push(("header", cookie.as_str()));
        }
        lines.extend_from_slice(extra);
        let out = curl_with(&lines).unwrap_or_else(|why| panic!("{why}"));
        let (body, code) = out.rsplit_once('\n').expect("a status line");
        self.keep_cookies();
        (code.trim().parse().expect("a status code"), body.to_owned())
    }

    /// Applies the last answer's `Set-Cookie` lines: a value sets, an empty one deletes.
    fn keep_cookies(&self) {
        let text = std::fs::read_to_string(&self.headers).unwrap_or_default();
        let mut jar = self.cookies.borrow_mut();
        for line in text.lines() {
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let first = rest.trim().split(';').next().unwrap_or_default();
            if let Some((k, v)) = first.split_once('=') {
                if v.is_empty() {
                    jar.remove(k);
                } else {
                    jar.insert(k.to_owned(), v.to_owned());
                }
            }
        }
    }

    fn get(&self, path: &str) -> (u16, String) {
        self.send(path, &[])
    }

    /// A form post the way the console's script makes it: Origin, the CSRF header, the form.
    fn post(&self, path: &str, origin: &str, csrf: &str, form: &str) -> (u16, String) {
        let origin = format!("Origin: {origin}");
        let csrf = format!("x-fort-csrf: {csrf}");
        let extra = [
            ("request", "POST"),
            ("header", origin.as_str()),
            ("header", csrf.as_str()),
            ("header", "content-type: application/x-www-form-urlencoded"),
            ("data-raw", form),
        ];
        self.send(path, &extra)
    }
}

/// A value as curl's config file reads it: double-quoted, with `\` and `"` escaped. A line break
/// would end the option, so it is refused rather than escaped.
fn config_value(v: &str) -> String {
    assert!(
        !v.contains(['\n', '\r']),
        "a config value holds a line break"
    );
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Runs `curl` with `lines` as its config on standard input (`-K -`): the options, including any
/// password or cookie, never appear in a process list or in an error. Returns stdout; an error is
/// curl's exit status and its own message, nothing from the request.
fn curl_with(lines: &[(&str, &str)]) -> Result<String, String> {
    let mut config = String::from("silent\nshow-error\n");
    for (option, value) in lines {
        let _ = writeln!(config, "{option} = {}", config_value(value));
    }
    let mut child = std::process::Command::new("curl")
        .args(["-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start curl: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("curl's standard input")?
        .write_all(config.as_bytes())
        .map_err(|e| format!("could not give curl its config: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("could not wait for curl: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "curl to the console failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The CSRF token a local page carries in its `<meta name="fort-csrf">`.
fn csrf_of(page: &str) -> String {
    let tag = "name=\"fort-csrf\" content=\"";
    let at = page.find(tag).expect("a csrf meta tag") + tag.len();
    page[at..].split('"').next().expect("a value").to_owned()
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", v.replace('%', "%25").replace('&', "%26")))
        .collect::<Vec<_>>()
        .join("&")
}

fn wait_console() {
    let url = format!("{CONSOLE}/auth/local/login");
    ready::wait_until(
        Duration::from_mins(2),
        Duration::from_secs(1),
        || {
            let args = [
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "5",
                &url,
            ];
            let out = host("curl", &args).map_err(|e| format!("curl: {e}"))?;
            ready::code_of(&String::from_utf8_lossy(&out.stdout))
        },
        || "the console's sign-in page did not answer 200".to_owned(),
    )
    .unwrap_or_else(|why| panic!("{why}"));
}

/// Makes the sign-in attempt budget explicit for this suite, so the scenario does not depend on
/// how fast a healthy runner is. The product defaults (5 attempts a minute for one account, 30
/// for one source) stay as they are; here one administrator signs in, sets a password, changes it
/// and confirms several times inside a minute, and every request comes from one address. The
/// test-only values are the highest the settings allow (100 and 1000 a minute); fortd restarts
/// to read them.
fn raise_attempt_budget() {
    const FILE: &str = "/etc/fort/fortd.toml";
    let config = std::fs::read_to_string(FILE).expect("fortd.toml");
    let raised = config
        .replace(
            "account_attempts_per_minute = 5",
            "account_attempts_per_minute = 100",
        )
        .replace(
            "source_attempts_per_minute = 30",
            "source_attempts_per_minute = 1000",
        );
    assert!(
        raised.contains("account_attempts_per_minute = 100")
            && raised.contains("source_attempts_per_minute = 1000"),
        "fortd.toml names the default sign-in budgets, so they can be raised: {config}"
    );
    std::fs::write(FILE, raised).expect("write fortd.toml");
    let out = host("systemctl", &["restart", "fortd"]).expect("systemctl");
    assert!(
        out.status.success(),
        "restart fortd: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    wait_console();
}

/// The delivered file for `name` in root's home (the suite runs as root, so `sudo` is root).
fn delivered(name: &str) -> serde_json::Value {
    let dir = Path::new("/root/.config/fort/local-accounts");
    let file = dir.join(format!("{name}.json"));
    let mode = std::fs::metadata(&file)
        .expect("the delivery file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "{} is private", file.display());
    let dmode = std::fs::metadata(dir)
        .expect("the directory")
        .permissions()
        .mode();
    assert_eq!(dmode & 0o777, 0o700, "{} is private", dir.display());
    serde_json::from_slice(&std::fs::read(&file).expect("read the file")).expect("JSON")
}

/// Runs `fort <args>` as a guarded call, requires success and returns its stdout.
/// The first administrator's principal id, as `fort up` prints it: `local administrator <name>
/// (<id>): …`.
fn up_principal(up: &str) -> String {
    let at = up
        .find("local administrator ")
        .expect("the administrator line");
    let open = up[at..].find('(').expect("a principal id") + at + 1;
    let close = up[open..].find(')').expect("a closing parenthesis") + open;
    up[open..close].to_owned()
}

fn fort(cli: &Cli, bin: &str, args: &[&str]) -> String {
    let out = cli.fort(bin, args).expect("run fort");
    assert!(
        out.status.success(),
        "fort {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
async fn e2e_local_accounts() {
    let fort_bin = format!("{}/fort", var("FORT_E2E_RELEASE_DIR"));
    let tarball = PathBuf::from(var("FORT_E2E_TARBALL"));
    let images = PathBuf::from(var("FORT_E2E_IMAGES"));
    let run = PathBuf::from(var("FORT_E2E_RUN"));
    let cli = Cli::new();

    step("a fresh host with no identity provider: one fort up --local-auth");
    let up = install::up_local(&cli, &fort_bin, &tarball, &images).expect("fort up");
    let config = std::fs::read_to_string("/etc/fort/fortd.toml").expect("fortd.toml");
    assert!(
        config.contains("issuers = []"),
        "no identity provider is configured"
    );
    wait_console();
    step("the suite's own sign-in budget: test-only values, the product default untouched");
    raise_attempt_budget();

    step("the first administrator's password is in a private file and nowhere else");
    let file = delivered(ADMIN);
    let temp = file["temporary_password"]
        .as_str()
        .expect("a password")
        .to_owned();
    assert!(!up.contains(&temp), "the password is never printed");
    assert_eq!(file["console_url"], format!("{CONSOLE}/auth/local/login"));
    assert!(
        !Path::new("/root/.config/fort/credentials/local.json").exists(),
        "no bootstrap token is issued in local mode"
    );

    // contract: APR-003 (SPA-636: `fort up` made the first administrator with no person, so it
    // cannot confirm anything yet; root records one, once, and it is never changed)
    step("root records the person of the first administrator; a recorded person never changes");
    let admin_id = up_principal(&up);
    fort(
        &cli,
        &fort_bin,
        &[
            "admin",
            "local",
            "attest",
            &admin_id,
            "--person",
            "admin@example.com",
        ],
    );
    let change = [
        "admin",
        "local",
        "attest",
        &admin_id,
        "--person",
        "x@example.com",
    ];
    let again = cli.fort(&fort_bin, &change).expect("run fort");
    assert!(
        !again.status.success(),
        "a recorded person is never changed"
    );

    // Local mode makes no bootstrap context, but the runner's artefact collection (`fort
    // --context local ledger export`, which needs `ledger:export`) and this suite's cleanup (an
    // apply that removes the agent needs `agents:delete`) call the CLI in it, and the provisioner
    // preset holds neither. A test-only administrator service account stands in for the missing
    // bootstrap identity, made now so the export works even if a later step fails. It is a
    // service account: it cannot confirm a widening apply or decide an approval.
    step("a test-only administrator service account serves the runner's export and the cleanup");
    let args = [
        "admin",
        "ops-account",
        "create",
        "e2e-admin",
        "--role",
        "admin",
        "--ttl",
        "1d",
        "--context",
        BOOTSTRAP_CONTEXT,
    ];
    fort(&cli, &fort_bin, &args);

    step("a cross-site post is refused");
    let b = Browser::new(&run, "admin");
    let (_, page) = b.get("/auth/local/login");
    let csrf = csrf_of(&page);
    let login = form(&[("username", ADMIN), ("password", &temp)]);
    let (code, _) = b.post("/auth/local/login", "https://evil.example", &csrf, &login);
    assert_eq!(code, 403, "a foreign Origin");

    step("first sign-in leads to forced setup, not a session");
    let (_, page) = b.get("/auth/local/login");
    let csrf = csrf_of(&page);
    let (code, body) = b.post("/auth/local/login", CONSOLE, &csrf, &login);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("/auth/local/setup"), "{body}");
    let (code, _) = b.get("/auth/session");
    assert_eq!(code, 401, "no console session until the password is chosen");
    let (code, _) = b.post("/auth/local/login", CONSOLE, &csrf, &login);
    assert_eq!(code, 403, "the sign-in context is single use");

    step("setup chooses the permanent password and signs in; the console loads");
    let (code, page) = b.get("/auth/local/setup");
    assert_eq!(code, 200);
    let csrf = csrf_of(&page);
    let new = form(&[("new", CHOSEN), ("confirm", CHOSEN)]);
    let (code, body) = b.post("/auth/local/setup", CONSOLE, &csrf, &new);
    assert_eq!(code, 200, "{body}");
    let (code, body) = b.get("/auth/session");
    assert_eq!(code, 200, "{body}");
    assert!(!body.contains(CHOSEN) && !body.contains(&temp));
    let (code, _) = b.get("/");
    assert_eq!(
        code, 200,
        "the console shell loads for the signed-in person"
    );

    step("the old temporary password no longer works");
    let (_, page) = b.get("/auth/local/login");
    let csrf = csrf_of(&page);
    let (code, _) = b.post("/auth/local/login", CONSOLE, &csrf, &login);
    assert_eq!(code, 401, "the temporary password was used up by setup");

    step("the change-password page, and a change ends the session");
    let (code, page) = b.get("/auth/local/password");
    assert_eq!(code, 200);
    assert!(page.contains("Change your password"), "{page}");
    let csrf = csrf_of(&page);
    let change = form(&[("current", CHOSEN), ("new", CHANGED), ("confirm", CHANGED)]);
    let (code, body) = b.post("/auth/local/password", CONSOLE, &csrf, &change);
    assert_eq!(code, 200, "{body}");
    let (code, _) = b.get("/auth/session");
    assert_eq!(code, 401, "every session ended");
    let (code, page) = b.get("/auth/local/password");
    assert_eq!(code, 401);
    assert!(!page.contains("<form"), "no form without a session");

    step("a second person is added by root and gets their own private file");
    let out = fort(
        &cli,
        &fort_bin,
        &[
            "admin",
            "local",
            "create",
            "alice",
            "--person",
            "alice@example.com",
            "--role",
            "viewer",
        ],
    );
    let alice = delivered("alice");
    let alice_pw = alice["temporary_password"]
        .as_str()
        .expect("a password")
        .to_owned();
    assert!(!out.contains(&alice_pw), "the password is never printed");
    // contract: APR-003 (SPA-636: one person, one local account)
    let twin = [
        "admin",
        "local",
        "create",
        "alice-two",
        "--person",
        "Alice@Example.com",
        "--role",
        "viewer",
    ];
    let refused = cli.fort(&fort_bin, &twin).expect("run fort");
    assert!(
        !refused.status.success(),
        "a second account for alice is refused"
    );

    step("the operational account's credential is private and never printed");
    let args = [
        "admin",
        "ops-account",
        "create",
        "ops-ci",
        "--preset",
        "provisioner",
        "--context",
        "ops",
    ];
    let out = fort(&cli, &fort_bin, &args);
    let cred = Path::new("/root/.config/fort/credentials/ops.json");
    let mode = std::fs::metadata(cred)
        .expect("the credential")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = std::fs::read_to_string(cred).expect("read the credential");
    let token = text
        .split('"')
        .find(|t| t.starts_with("arc_pat_"))
        .unwrap_or_default();
    assert!(
        token.is_empty() || !out.contains(token),
        "the token is never printed"
    );
    let again = cli.fort(&fort_bin, &args).expect("run fort");
    assert!(
        !again.status.success(),
        "an existing credential file or account is never overwritten"
    );

    widening::run(&cli, &fort_bin, &run, &alice_pw).await;
}

#[test]
fn sec_002_curl_gets_secrets_on_stdin_and_errors_name_none() {
    // contract: SEC-002 (the suite's browser never puts a password or cookie on a command line or
    // in a failure message)
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        let mut got = vec![0u8; 4096];
        let n = conn.read(&mut got).expect("read");
        let _ =
            conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        String::from_utf8_lossy(&got[..n]).into_owned()
    });
    // A value with a quote, a backslash and a semicolon survives the config's quoting.
    let secret = "pw\"x\\y;z&w";
    let url = format!("http://127.0.0.1:{port}/p");
    let out = curl_with(&[
        ("url", url.as_str()),
        ("write-out", "\\n%{http_code}"),
        ("request", "POST"),
        ("header", "Cookie: sid=cookie-secret"),
        ("data-raw", &format!("password={secret}")),
    ])
    .expect("the request");
    assert!(out.ends_with("\n200"), "{out}");
    let seen = server.join().expect("server");
    assert!(seen.contains("Cookie: sid=cookie-secret"), "{seen}");
    assert!(seen.ends_with(&format!("password={secret}")), "{seen}");
    // A failure (nothing listens now) says what curl says and nothing of the request.
    let err = curl_with(&[
        ("url", url.as_str()),
        ("header", "Cookie: sid=cookie-secret"),
        ("data-raw", &format!("password={secret}")),
    ])
    .expect_err("nothing listens");
    assert!(
        !err.contains("cookie-secret") && !err.contains(secret),
        "{err}"
    );
}
