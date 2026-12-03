//! The secret-input corpus (impl-plan §13): each input path puts a fresh marker into Fort and
//! checks what it is also expected to show. `scrub` then requires that no marker is in any log
//! or artefact (tool-call arguments aside in ledger data, which keeps them). A path that reads stdin runs `sh -c '… < file'` in the guarded runner.

use std::process::Output;

use serde_json::json;

use crate::common::MODEL_KEY;
use crate::driver::{self, now_ms};
use crate::relay_direct::{assert_refused, post, signature_of, signed_call};
use crate::shared::Outcome;
use crate::world::{World, payload, random_hex, token_in};

/// Where a path is covered: here, on the installed machine, or by a named test elsewhere.
#[derive(Debug, PartialEq, Eq)]
pub enum Covered {
    Here,
    Elsewhere(&'static str),
}

/// Every input path of §13's table, in its order.
pub const PATHS: &[(&str, Covered)] = &[
    ("provider-key-env", Covered::Here),
    ("provider-key-stdin", Covered::Here),
    ("issued-token", Covered::Here),
    ("token-stdin-login", Covered::Here),
    ("tool-secret", Covered::Here),
    ("relay-token", Covered::Here),
    ("forged-bearer", Covered::Here),
    ("attestation", Covered::Here),
    (
        "slack-token-files",
        Covered::Elsewhere("sec_002_slack_token_files_scrubbed"),
    ),
    ("refused-request-body", Covered::Here),
    ("tool-call-arguments", Covered::Here),
];

/// A fresh marker for `path`.
pub fn marker(path: &str) -> String {
    format!("scrub-{path}-{}", random_hex(12))
}

/// Fails if `out` shows `marker` (every command's own output is scanned too).
pub fn quiet(out: &Output, marker: &str, what: &str) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !text.contains(marker),
        "{what}: the command printed the secret"
    );
}

fn provider_args<'a>(
    name: &'a str,
    base: &'a str,
    cidr: &'a str,
    source: &[&'a str],
) -> Vec<&'a str> {
    let mut v = vec![
        "provider",
        "add",
        "openai-compatible",
        "--name",
        name,
        "--project",
        "sec",
    ];
    v.extend([
        "--base-url",
        base,
        "--auth",
        "bearer",
        "--key-env",
        "MODEL_KEY",
    ]);
    v.extend(["--base-url-env", "MODEL_URL", "--allowed-ip", cidr]);
    v.extend_from_slice(source);
    v
}

fn provider_list_hides(w: &World, m: &str) {
    let list = w.ok(&["provider", "list", "--project", "sec", "--json"]);
    assert!(!list.contains(m), "provider list shows the key");
}

/// The provider key paths: from the environment, and from stdin.
pub fn provider_keys(w: &World) -> Vec<String> {
    let base = format!("https://{}:443/v1", fort_e2e::install::FAKE_MODEL_ADDR);
    let cidr = format!("{}/32", fort_e2e::install::FAKE_MODEL_ADDR);
    let (env, stdin) = (marker("provider-key-env"), marker("provider-key-stdin"));
    let args = provider_args("scrub-env", &base, &cidr, &["--api-key-env", "SCRUB_KEY"]);
    let out = w
        .cli
        .fort_env(&w.fort, &[("SCRUB_KEY", &env)], &args)
        .expect("provider add");
    assert!(
        out.status.success(),
        "provider add: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    quiet(&out, &env, "provider add --api-key-env");
    let file = w.private_file("provider-key", &stdin);
    let args = provider_args("scrub-stdin", &base, &cidr, &["--api-key-stdin"]);
    let out = w.fort_from_file(&args, &file);
    assert!(
        out.status.success(),
        "provider add: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    quiet(&out, &stdin, "provider add --api-key-stdin");
    provider_list_hides(w, &env);
    provider_list_hides(w, &stdin);
    vec![env, stdin, MODEL_KEY.to_owned()]
}

/// An issued token (printed once, to its caller: that output is the exception), and a second
/// one used for `fort login --token-stdin` by a fresh OS user.
pub fn tokens(w: &World) -> Vec<String> {
    let issued = w.sa_token("scrub-sa", None);
    let login = token_in(&w.ok(&["identity", "token", "issue", "scrub-sa", "--ttl", "2h"]));
    let _ = std::process::Command::new("useradd")
        .args(["--create-home", "scrub"])
        .output();
    let file = w.private_file("login-token", &login);
    let argv: Vec<String> = ["sudo", "-u", "scrub", &w.fort, "login", "--token-stdin"]
        .map(str::to_owned)
        .to_vec();
    let out = w.run_from_file(&argv, &file);
    assert!(
        out.status.success(),
        "login --token-stdin: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    quiet(&out, &login, "login --token-stdin");
    // The credentials file is 0600 and the only place under the user's home that holds it.
    // `grep` directly, judged by its exit code: no failure message ever carries the token
    // (`host_stdout` would echo a failed command's arguments).
    let held = fort_e2e::cli::host("grep", &["-rlF", "--", &login, "/home/scrub"]);
    let held = held.expect("run grep over the home");
    assert_eq!(
        held.status.code(),
        Some(0),
        "grep over /home/scrub found no copy, or failed"
    );
    let held = String::from_utf8_lossy(&held.stdout);
    let files: Vec<&str> = held.lines().collect();
    assert_eq!(
        files.len(),
        1,
        "the login token is stored in {} files",
        files.len()
    );
    assert!(
        files[0].contains("/.config/fort/credentials/"),
        "stored outside the credentials file"
    );
    let mode = crate::world::owner_mode(files[0]).map(|m| m.1);
    assert_eq!(mode.as_deref(), Some("600"), "the credentials file's mode");
    vec![issued, login]
}

/// Each tool secret (set from stdin when the world was built): sealed in the store (whose read
/// is shown to see real content), never shown by the CLI, and present only in its own tool
/// server's containers (threat 51 runs the same checks).
pub fn tool_secret(w: &World) -> Vec<String> {
    let secrets = [
        ("sec", "sec-sec-tools", w.tool_token.clone()),
        (
            "sec-apply",
            "sec-apply-apply-tools",
            w.apply_tool_token.clone(),
        ),
    ];
    let grep =
        |m: &str, db: &str| fort_e2e::cli::host("grep", &["-qaF", "--", m, db]).expect("grep");
    for (db, required) in [
        ("/var/lib/fort/state.db", true),
        ("/var/lib/fort/state.db-wal", false),
    ] {
        if !required && !std::path::Path::new(db).exists() {
            continue;
        }
        // Positive control: the store holds the tool server's name (0 is a match, 2 an error).
        assert_eq!(
            grep("sec-tools", db).status.code(),
            Some(0),
            "{db} was not read"
        );
        for (_, _, m) in &secrets {
            assert_eq!(
                grep(m, db).status.code(),
                Some(1),
                "a tool secret is in {db}"
            );
        }
    }
    let ps = fort_e2e::cli::host_stdout("docker", &["ps", "-a", "--format", "{{.Names}}"])
        .expect("docker ps");
    for (project, owner, m) in &secrets {
        let list = w.fort(&["tool", "secret", "list", project]);
        assert!(list.status.success(), "tool secret list {project} failed");
        quiet(&list, m, "tool secret list");
        let mut held = 0;
        for c in ps.lines() {
            let env =
                fort_e2e::cli::host_stdout("docker", &["inspect", "-f", "{{.Config.Env}}", c])
                    .unwrap_or_else(|e| panic!("docker inspect {c}: {e}"));
            let mine = c.starts_with(&format!("arc-tool-{owner}-"));
            assert_eq!(
                env.contains(m.as_str()),
                mine,
                "{c}: its tool secret ({owner}'s)"
            );
            held += usize::from(mine);
        }
        assert!(held > 0, "no container of {owner} holds its secret");
    }
    // The tool record is read (success, and it names the server), then has no secret.
    let got = w.fort(&["tool", "get", "sec/sec-tools", "--json"]);
    let text = String::from_utf8_lossy(&got.stdout);
    assert!(
        got.status.success() && text.contains("sec-tools"),
        "tool get sec/sec-tools: {}",
        String::from_utf8_lossy(&got.stderr)
    );
    quiet(&got, &secrets[0].2, "tool get");
    secrets.into_iter().map(|s| s.2).collect()
}

/// The running `sec-tools` container and its environment (`docker inspect`).
pub fn tool_container_env() -> (String, String) {
    let c = tool_container("arc-tool-sec-sec-tools-");
    let env = fort_e2e::cli::host_stdout("docker", &["inspect", "-f", "{{.Config.Env}}", &c])
        .expect("docker inspect");
    (c, env)
}

/// The address on the tools network of the running tool container whose name starts with
/// `prefix`.
pub fn tool_container_ip(prefix: &str) -> String {
    let f = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}";
    let ip = fort_e2e::cli::host_stdout("docker", &["inspect", "-f", f, &tool_container(prefix)]);
    ip.expect("a tool container's address").trim().to_owned()
}

/// The running tool container whose name starts with `prefix` (`arc-tool-<project>-<server>-`).
pub fn tool_container(prefix: &str) -> String {
    let ps = fort_e2e::cli::host_stdout("docker", &["ps", "--format", "{{.Names}}"]).expect("ps");
    ps.lines()
        .find(|n| n.starts_with(prefix))
        .unwrap_or_else(|| panic!("a running {prefix}* container"))
        .to_owned()
}

/// The relay token, a forged bearer and attestations, through §2b's relay client.
pub fn relay(_w: &World) -> Vec<String> {
    let (_, env) = tool_container_env();
    let token = env
        .split_whitespace()
        .find_map(|e| e.trim_matches(['[', ']']).strip_prefix("FORT_RELAY_TOKEN="))
        .expect("the container's FORT_RELAY_TOKEN")
        .to_owned();
    let bearer = marker("forged-bearer");
    let auth = format!("Bearer {bearer}");
    let sent = signed_call(
        "sec/driver-a",
        "sec-tools",
        "echo",
        &json!({"text": "hi"}),
        &[("Authorization", &auth)],
    );
    assert_eq!(
        sent.status, 200,
        "the forwarded call (the relay token was used): {sent:?}"
    );
    let bad = marker("attestation");
    let refused = post(
        "/tools/sec-tools/mcp",
        &[("x-fort-attest", &format!("v1.{bad}.x"))],
        b"{}",
    );
    assert_refused(&refused, "relay_attest_invalid", "a malformed attestation");
    let path = "/tools/sec-tools/mcp";
    let body = crate::relay_direct::call_body("echo", &json!({"text": "sig"}));
    let att = crate::relay_direct::attest("sec/driver-a", path, &body);
    let ok = post(path, &[("x-fort-attest", &att)], &body);
    assert_eq!(ok.status, 200, "a signed call: {ok:?}");
    vec![token, bearer, bad, signature_of(&att).to_owned()]
}

/// A bundle refused at apply for a reserved env name (E0605) whose value is a marker: the
/// refusal names the rule, not the value. The CLI's excerpt echoes the caller's own source line
/// unless it looks like a secret (design/01 §2.12), so the name says it holds one. The bundle
/// lives in the run's private directory.
pub fn refused_body(w: &World) -> Vec<String> {
    vec![refused_by_the_server(w), refused_by_the_cli(w)]
}

/// The server path: a widening that compiles, sent by a project-admin service account, so the
/// request carries the marker (in an agent's description) into fortd, which refuses it for its
/// missing human step-up (exit 6, naming `fort apply --pre-approve`; threat 24's refusal). The
/// CLI's own E0605 refusal (below) sends nothing, so it cannot test the server's logs.
fn refused_by_the_server(w: &World) -> String {
    let m = marker("refused-request-body");
    let token = w.sa_token("scrub-refused-sa", Some(("admin", "project:sec")));
    let dir = w.run.join(fort_e2e::PRIVATE_DIR).join("policy-scrub-widen");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.parent().expect("a parent")).expect("private dir");
    let from = w.run.join("policy-sec");
    let copy = [from.to_string_lossy(), dir.to_string_lossy()];
    fort_e2e::cli::host_stdout("cp", &["-r", &copy[0], &copy[1]]).expect("cp");
    let file = dir.join("projects/sec/agents/stopme.yaml");
    let text = std::fs::read_to_string(&file).expect("stopme");
    let text = text.replacen(
        "description: M18d driver agent",
        &format!("description: M18d driver agent {m}"),
        1,
    );
    assert!(text.contains(&m), "the marker is in the bundle");
    let widened = text + "      - { id: scrub-widen, tools: [guarded], outcome: allow }\n";
    std::fs::write(&file, widened).expect("widen");
    let out = w.as_token(&token, &["apply", "--yes", &dir.to_string_lossy()]);
    let said = String::from_utf8_lossy(&out.stderr).replace(&m, "<marker>");
    assert_eq!(
        (out.status.code(), said.contains("fort apply --pre-approve")),
        (Some(6), true),
        "the server did not refuse the widening for its step-up: {said}"
    );
    quiet(&out, &m, "the server-refused apply");
    m
}

/// The local path: the CLI refuses the bundle in its own compile (E0605) and its excerpt hides
/// the value; nothing is sent.
fn refused_by_the_cli(w: &World) -> String {
    let m = marker("refused-request-body");
    let extra = format!("env: {{ FORT_SCRUB_TOKEN: {m} }}\negress: []\n");
    let dir = crate::world::one_agent_bundle("scrub", &extra);
    let private = w.run.join("private/policy-scrub");
    let _ = std::fs::remove_dir_all(&private);
    std::fs::rename(&dir, &private).expect("move the bundle");
    let out = w.fort(&["apply", "--yes", &private.to_string_lossy()]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .replace(&m, "<marker>");
    assert!(
        !out.status.success() && said.contains("E0605"),
        "not refused for the env name: {said}"
    );
    assert!(
        said.contains("(not shown: "),
        "the excerpt is shown: {said}"
    );
    quiet(&out, &m, "the refused apply");
    m
}

/// Governed tool-call arguments through the gate: one allowed, one denied, both shown to have
/// run. The driver's report and the tool server see arguments by design and are not scanned.
pub fn tool_call_args(w: &World) -> Vec<String> {
    let (allowed, denied) = (marker("tool-call-allowed"), marker("tool-call-denied"));
    let since = now_ms();
    let (aid, _, _) = driver::ident("sec/driver-a");
    let script = driver::script()
        .call("allowed", "echo", &json!({"text": allowed}))
        .call(
            "denied",
            "guarded",
            &json!({"target": "protected", "note": denied}),
        );
    let report = driver::drive("sec/driver-a", &script, &[]);
    assert_eq!(
        report.one("allowed").expect("allowed").outcome,
        Outcome::Allowed
    );
    let d = report.one("denied").expect("denied");
    assert_eq!(d.outcome, Outcome::Denied, "{d:?}");
    assert!(
        driver::forwarded(since, &aid, "echo") >= 1,
        "the allowed call never reached the tool server"
    );
    // The two decisions, read from the agent's stream: echo allowed, guarded denied by its rule.
    // The entries may hold the arguments: the ledger keeps them by default (design/04 §3.3,
    // `ledger.store_tool_arguments`), and SEC-002 covers logs, not the evidence store.
    let args = [
        "--agent",
        "sec/driver-a",
        "--kind",
        "tool_call_decided",
        "--since",
        "3m",
    ];
    let read = || -> Vec<(String, String, String)> {
        let decided = w.ledger(&[&args[..], &["--limit", "200"]].concat());
        decided
            .iter()
            .flat_map(|e| payload(e)["items"].as_array().cloned().unwrap_or_default())
            .map(|i| {
                let s = |k: &str| i[k].as_str().unwrap_or_default().to_ascii_lowercase();
                (s("tool"), s("verdict"), s("reason_code"))
            })
            .collect()
    };
    let allow = |i: &(String, String, String)| (i.0.as_str(), i.1.as_str()) == ("echo", "allow");
    let deny = ("guarded", "deny", "arc_deny_sec_protected");
    let deny = |i: &(String, String, String)| (i.0.as_str(), i.1.as_str(), i.2.as_str()) == deny;
    // A deny's entry may commit after its answer (VM run 10 read it 0.6 s too soon): wait for
    // both, up to 30 s.
    let both =
        |items: &[(String, String, String)]| items.iter().any(allow) && items.iter().any(deny);
    let mut items = read();
    for _ in 0..15 {
        if both(&items) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        items = read();
    }
    assert!(both(&items), "{items:?}");
    vec![allowed, denied]
}
