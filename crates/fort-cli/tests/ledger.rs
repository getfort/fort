//! `fort ledger …` (design/04 §2.11): the offline verifier needs no config and no network
//! (LED-003), its exit codes, `--stream` (decision 4a), export to a directory or a tar, and
//! queries.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fort_cli::Sink;
use fort_proto::v1::{Agent, LedgerEntry, Project, VerifyReport};
use support::{Fake, config_dir, run, scratch};
use tonic::Code;

const AGENT_STREAM: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const CHILD: &str = "FORT_CLI_LED003_CHILD";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ledger")
        .join(name)
}

fn key() -> String {
    format!("@{}", fixture("key.hex").display())
}

fn verify_line(path: &str, extra: &str) -> String {
    format!(
        "ledger verify {} --key {} {extra}",
        fixture(path).display(),
        key()
    )
}

/// `fort <line>` with no config directory at all.
async fn run_without_config(line: &str) -> (u8, String) {
    let out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (o, e): (Sink, Sink) = (out.clone(), Arc::new(Mutex::new(Vec::<u8>::new())));
    let mut ctx = support::ctx(&config_dir(), "", None, o, e);
    ctx.config_dir = None;
    let args = std::iter::once("fort").chain(line.split_whitespace());
    let code = fort_cli::run_args(args, &ctx).await;
    (
        code,
        String::from_utf8(out.lock().unwrap().clone()).unwrap(),
    )
}

/// Re-runs this test in a new network namespace with no interface up, when the host allows it.
fn rerun_without_network() {
    if !cfg!(target_os = "linux") || std::env::var_os(CHILD).is_some() {
        return;
    }
    let ok = |c: &mut std::process::Command| c.status().is_ok_and(|s| s.success());
    if !ok(std::process::Command::new("unshare").args(["-rn", "true"])) {
        return;
    }
    let me = std::env::current_exe().unwrap();
    let child = std::process::Command::new("unshare")
        .arg("-rn")
        .arg(me)
        .args([
            "cli_ledger_verify_offline_no_network",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .status()
        .unwrap();
    assert!(child.success(), "verify without a network: {child}");
}

#[tokio::test]
async fn cli_ledger_verify_offline_no_network() {
    // contract: LED-003
    let (code, out) = run_without_config(&verify_line("export", "-o table")).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(": valid"), "{out}");
    let (code, _) = run_without_config(&format!(
        "--server 127.0.0.1:1 {}",
        verify_line("export.tar", "")
    ))
    .await;
    assert_eq!(code, 0);
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    // A signed-in context pointing at a running server: nothing is sent to it.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let r = run(&cfg, &verify_line("export", ""), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
    rerun_without_network();
}

#[tokio::test]
async fn ledger_verify_exit_codes() {
    let cfg = config_dir();
    let code = |line: String| {
        let cfg = cfg.clone();
        async move { run(&cfg, &line, "", None).await }
    };
    let r = code(verify_line("tampered", "-o table")).await;
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.out.contains("invalid"), "{}", r.out);
    let r = code(verify_line("warn", "--json")).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("\"uncovered_tail\""), "{}", r.out);
    let r = code(verify_line("warn", "--strict --json")).await;
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(
        r.out.contains("\"uncovered_tail\""),
        "the warning that made it 3"
    );
    // Decision 4a: only the streams asked for are judged.
    assert_eq!(
        code(verify_line("warn", "--strict --stream system"))
            .await
            .code,
        0
    );
    let r = code(verify_line(
        "warn",
        &format!("--strict --stream {AGENT_STREAM}"),
    ))
    .await;
    assert_eq!(r.code, 3);
    assert_eq!(
        code(verify_line("warn", "--stream agent:nosuch"))
            .await
            .code,
        2
    );
    // Usage and I/O are 2; a key that did not sign it is invalid.
    assert_eq!(code(verify_line("missing", "")).await.code, 2);
    let r = code(format!(
        "ledger verify {} --key abc",
        fixture("export").display()
    ))
    .await;
    assert_eq!(r.code, 2, "{}", r.err);
    // RFC 8032 test 2's key; the fixture is signed with test 1's.
    let other = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    let r = code(format!(
        "ledger verify {} --key {other}",
        fixture("export").display()
    ))
    .await;
    assert_eq!(r.code, 1, "{}", r.out);
    // With no key, the export's own keys are used, and the person is told so.
    let r = code(format!("ledger verify {}", fixture("export").display())).await;
    assert_eq!(r.code, 0, "{}", r.out);
    assert!(r.err.contains("no --key"), "{}", r.err);
}

/// One ustar header; enough for the refusal cases.
fn header(path: &str, size: usize, kind: u8) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..path.len()].copy_from_slice(path.as_bytes());
    for (at, v) in [
        (100, "0000644"),
        (108, "0000000"),
        (116, "0000000"),
        (136, "00000000000"),
    ] {
        h[at..at + v.len()].copy_from_slice(v.as_bytes());
    }
    let size = format!("{size:011o}");
    h[124..135].copy_from_slice(size.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[156] = kind;
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h
}

#[tokio::test]
async fn ledger_export_dir_and_tar() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let tar = std::fs::read(fixture("export.tar")).unwrap();
    fake.adm(|a| a.export = tar.clone());

    let dir = scratch("export-dir");
    let r = run(
        &cfg,
        &format!("ledger export --out {}", dir.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(dir.join("streams").is_dir() && dir.join("checkpoints").is_dir());
    let r = run(
        &cfg,
        &format!("ledger verify {} --key {}", dir.display(), key()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.out);
    // Never over what exists.
    let r = run(
        &cfg,
        &format!("ledger export --out {}", dir.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.err);

    let file = scratch("export.tar");
    let r = run(
        &cfg,
        &format!("ledger export --out {}", file.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(std::fs::read(&file).unwrap(), tar);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // An entry that leaves the directory, or a link, is refused and nothing is left behind.
    for bad in [header("../x", 0, b'0'), header("streams", 0, b'2')] {
        let mut t = bad;
        t.extend([0u8; 1024]);
        fake.adm(|a| a.export = t);
        let out = scratch("export-bad");
        let r = run(
            &cfg,
            &format!("ledger export --out {}", out.display()),
            "",
            None,
        )
        .await;
        assert_eq!(r.code, 1, "{}", r.err);
        assert!(!out.exists(), "removed after a refused entry");
    }
}

#[tokio::test]
async fn ledger_query_resolves_agent() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let r = run(&cfg, "ledger query --since yesterday", "", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(fake.calls().is_empty());
    fake.ctl(|c| {
        c.agents = vec![Agent {
            id: "01JB8Z5Q3W4X6Y7Z8A9BAGENT1".into(),
            name: "sre-agent".into(),
            project_name: "sre".into(),
            ..Agent::default()
        }];
    });
    let r = run(
        &cfg,
        "ledger query --agent sre/sre-agent --since 1h --limit 5",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let q = fake.adm(|a| a.queries[0].clone());
    assert_eq!(q.stream_ids, ["agent:01JB8Z5Q3W4X6Y7Z8A9BAGENT1"]);
    assert_eq!(q.page_size, 5);
    let since = q.from_ts.unwrap().seconds;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    assert!((now - 3600 - since).abs() < 60, "an hour ago");
    let r = run(&cfg, "ledger query --until 2026-11-01T10:00:00Z", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
}

#[tokio::test]
async fn ledger_verify_online() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.adm(|a| {
        a.verify = VerifyReport {
            valid: true,
            entries_checked: 3,
            ..VerifyReport::default()
        };
    });
    let r = run(
        &cfg,
        "ledger verify --online --stream system -o table",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("3 entries"), "{}", r.out);
    fake.adm(|a| a.verify.valid = false);
    assert_eq!(
        run(&cfg, "ledger verify --online --stream system", "", None)
            .await
            .code,
        1
    );
    let two = "ledger verify --online --stream system --stream gateway";
    assert_eq!(run(&cfg, two, "", None).await.code, 2);
    fake.ctl(|c| c.fail.insert("VerifyRange", Code::Unavailable));
    assert_eq!(
        run(&cfg, "ledger verify --online --stream system", "", None)
            .await
            .code,
        2
    );
}

#[tokio::test]
async fn ledger_query_takes_a_large_page() {
    // A 1,000-entry page past tonic's 4 MiB default, within the API's 16 MiB (design/04 §3.11).
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let entry = LedgerEntry {
        stream_id: "system".into(),
        entry_json: "x".repeat(6 * 1024),
        ..LedgerEntry::default()
    };
    fake.adm(|a| a.entries = vec![entry; 1000]);
    let r = run(&cfg, "ledger query --limit 1000 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out.lines().count(), 1001, "a header and every entry");
}

#[tokio::test]
async fn ledger_uses_the_context_project() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.projects = vec![Project {
            id: "01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE".into(),
            name: "sre".into(),
            ..Project::default()
        }];
    });
    // The context's default project narrows the query (design/06 §2.11), as --project does.
    support::set_context_project(&cfg, "sre");
    let r = run(&cfg, "ledger query", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        fake.adm(|a| a.queries[0].project_id.clone()),
        "01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE"
    );
    // Stream-only reads never look the project up.
    fake.ctl(|c| c.seen.clear());
    assert_eq!(
        run(&cfg, "ledger checkpoint system", "", None).await.code,
        0
    );
    assert_eq!(
        run(&cfg, "ledger verify --online --stream system", "", None)
            .await
            .code,
        1
    );
    assert!(fake.ctl(|c| c.seen.iter().all(|(n, _)| n != "GetProject")));
    let r = run(&cfg, "role bindings", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let seen = fake.ctl(|c| c.seen.clone());
    let listed = seen.iter().find(|(n, _)| n == "ListRoleBindings").unwrap();
    assert!(
        listed.1.contains("01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE"),
        "{}",
        listed.1
    );
}

#[tokio::test]
async fn ledger_verify_reports_a_bad_manifest_under_stream() {
    // A manifest that fails its schema is an export-wide error with no stream reports; asking
    // for one stream still reports it (exit 1), not "not in the export" (decision 4a).
    let dir = scratch("bad-manifest");
    support::copy(&fixture("export"), &dir);
    let path = dir.join("manifest.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    m.as_object_mut().unwrap().remove("epoch");
    std::fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
    let cfg = config_dir();
    for extra in ["", "--stream system"] {
        let line = format!(
            "ledger verify {} --key {} --json {extra}",
            dir.display(),
            key()
        );
        let r = run(&cfg, &line, "", None).await;
        assert_eq!(r.code, 1, "{extra}: {}{}", r.out, r.err);
        assert!(r.out.contains("\"error\""), "{extra}: {}", r.out);
    }
}

#[tokio::test]
async fn ledger_named_streams_ignore_the_context_project() {
    // Filters are ANDed (design/04 §3.11): a context project would hide `--stream system`.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.projects = vec![Project {
            id: "01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE".into(),
            name: "sre".into(),
            ..Project::default()
        }];
    });
    support::set_context_project(&cfg, "sre");
    assert_eq!(
        run(&cfg, "ledger query --stream system", "", None)
            .await
            .code,
        0
    );
    assert_eq!(fake.adm(|a| a.queries[0].project_id.clone()), "");
    let out = scratch("named-export.tar");
    fake.adm(|a| a.export = std::fs::read(fixture("export.tar")).unwrap());
    let line = format!("ledger export --stream system --out {}", out.display());
    assert_eq!(run(&cfg, &line, "", None).await.code, 0);
    assert_eq!(fake.adm(|a| a.exports[0].project_id.clone()), "");
    // An explicit --project always applies.
    let r = run(&cfg, "ledger query --stream system --project sre", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        fake.adm(|a| a.queries[1].project_id.clone()),
        "01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE"
    );
}

#[tokio::test]
async fn ledger_tar_export_is_checked_like_a_directory() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let tar = std::fs::read(fixture("export.tar")).unwrap();
    // Cut short, or holding a link: refused and removed, as the directory form is.
    let mut link = header("streams", 0, b'2');
    link.extend([0u8; 1024]);
    for bad in [tar[..tar.len() - 2048].to_vec(), link] {
        fake.adm(|a| a.export = bad);
        let out = scratch("bad.tar");
        let r = run(
            &cfg,
            &format!("ledger export --out {}", out.display()),
            "",
            None,
        )
        .await;
        assert_eq!(r.code, 1, "{}", r.err);
        assert!(!out.exists());
    }
    // A key with a sign in its hex is not a key.
    let plus = format!("+{}", "0".repeat(63));
    let r = run(
        &cfg,
        &format!("ledger verify {} --key {plus}", fixture("export").display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 2, "{}", r.err);
}

#[tokio::test]
async fn ledger_takes_a_project_id_without_get_project() {
    // A ledger auditor has ledger:read but not projects:read (GetProject).
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.fail.insert("GetProject", Code::PermissionDenied));
    let r = run(
        &cfg,
        "ledger query --project 01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        fake.adm(|a| a.queries[0].project_id.clone()),
        "01JB8Z5Q3W4X6Y7Z8A9BPRJ5RE"
    );
    assert_eq!(
        run(&cfg, "ledger query --project sre", "", None).await.code,
        4
    );
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_over_tls_is_refused_before_any_connection() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    // Without `--socket`: exit 2, an explanation, and the fake never saw a call.
    let r = run(&cfg, "ledger accept-heads", "", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(r.err.contains("admin socket only"), "{}", r.err);
    assert!(
        !fake.ctl(|c| c.seen.iter().any(|(m, _)| m == "AcceptHeads")),
        "nothing reached the server"
    );
}

#[test]
fn accept_heads_prints_what_was_accepted() {
    use fort_proto::v1::AcceptHeadsResponse;
    let text = fort_cli::cmd::ledger::render_accept_heads(&AcceptHeadsResponse {
        entry_seq: 41,
        epoch: 2,
        streams: 5,
    });
    assert!(text.contains("5 stream head(s) saved at epoch 2"), "{text}");
    assert!(text.contains("system entry 41"), "{text}");
    assert!(text.contains("fort doctor"), "{text}");
}
