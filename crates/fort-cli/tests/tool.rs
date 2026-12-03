//! `fort tool …` (design/06 §2.11, design/10 §2.4): a secret never comes from argv and never
//! appears in output (PRV-004), log streaming, and `project/server` resolution.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::io::IsTerminal as _;

use fort_proto::v1::{
    GetToolLogsResponse, Heartbeat, PutToolSecretRequest, ToolSecretKind, ToolSecretMeta,
    ToolServer, get_tool_logs_response, put_tool_secret_request,
};
use support::{Fake, config_dir, run, run_tty};

const TS: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGT";

/// The header and the value a `PutToolSecret` stream carried.
fn received(parts: &[PutToolSecretRequest]) -> (fort_proto::v1::ToolSecretHeader, Vec<u8>) {
    let mut header = None;
    let mut value = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        match p.part.clone().unwrap() {
            put_tool_secret_request::Part::Header(h) => {
                assert_eq!(i, 0, "one header, first");
                header = Some(h);
            }
            put_tool_secret_request::Part::Chunk(c) => {
                assert!(
                    i > 0 && c.len() <= 16 * 1024,
                    "chunk {i}: {} bytes",
                    c.len()
                );
                value.extend(c);
            }
        }
    }
    (header.unwrap(), value)
}

/// `tool secret set` has no argument that takes the value itself.
fn assert_no_value_argument() {
    let cmd = fort_cli::command();
    let set = cmd
        .find_subcommand("tool")
        .and_then(|t| t.find_subcommand("secret"))
        .and_then(|s| s.find_subcommand("set"))
        .unwrap();
    let globals: Vec<String> = cmd
        .get_arguments()
        .map(|a| a.get_id().to_string())
        .collect();
    let own: Vec<(String, bool)> = set
        .get_arguments()
        .filter(|a| !globals.contains(&a.get_id().to_string()) && a.get_id() != "help")
        .map(|a| (a.get_id().to_string(), a.is_positional()))
        .collect();
    let want = [
        ("secret", true),
        ("kind", false),
        ("from_file", false),
        ("from_stdin", false),
        ("from_env", false),
    ];
    let want: Vec<(String, bool)> = want.iter().map(|(n, p)| ((*n).to_owned(), *p)).collect();
    assert_eq!(own, want, "no argument takes the value itself");
    let stdin = set
        .get_arguments()
        .find(|a| a.get_id() == "from_stdin")
        .unwrap();
    assert!(matches!(stdin.get_action(), clap::ArgAction::SetTrue));
}

#[tokio::test]
async fn cli_tool_secret_never_argv() {
    // contract: PRV-004
    assert_no_value_argument();

    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let marker = "s3cr3t-VALUE-never-printed";
    let mut value = marker.as_bytes().to_vec();
    value.extend((0..40_000u32).map(|i| b'a' + u8::try_from(i % 26).unwrap()));
    let file = config_dir().with_file_name("secret");
    std::fs::write(&file, &value).unwrap();

    let r = run(
        &cfg,
        &format!("tool secret set p/db --from-file {}", file.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains(marker) && !r.err.contains(marker));
    // --from-env reads a variable this process has; its value is not printed either.
    let path = std::env::var("PATH").unwrap();
    let r = run(
        &cfg,
        "tool secret set p/env --from-env PATH --kind opaque",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains(&path) && !r.err.contains(&path));
    assert_eq!(
        run(
            &cfg,
            "tool secret set p/env --from-env FORT_NO_SUCH_VAR_M13B",
            "",
            None
        )
        .await
        .code,
        2
    );

    let puts = fake.ctl(|c| c.puts.clone());
    let (h, got) = received(&puts[0]);
    assert_eq!((h.project.as_str(), h.name.as_str()), ("p", "db"));
    assert_eq!(h.kind, i32::from(ToolSecretKind::Opaque));
    assert_eq!(got, value);
    assert_eq!(received(&puts[1]).1, path.as_bytes());

    // Piped stdin is read to EOF; on a terminal it would be refused (decision 2).
    if !std::io::stdin().is_terminal() {
        let r = run(&cfg, "tool secret set p/in --from-stdin", marker, None).await;
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(!r.out.contains(marker) && !r.err.contains(marker));
        let puts = fake.ctl(|c| c.puts.clone());
        assert_eq!(received(&puts[2]).1, marker.as_bytes());
    }
}

fn server(id: &str, name: &str) -> ToolServer {
    ToolServer {
        id: id.into(),
        project_id: "P".into(),
        name: name.into(),
        ..ToolServer::default()
    }
}

#[tokio::test]
async fn tool_logs_streams_chunks() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let chunk = |b: &[u8]| GetToolLogsResponse {
        failed_startup: false,
        part: Some(get_tool_logs_response::Part::Chunk(b.to_vec())),
    };
    let beat = GetToolLogsResponse {
        failed_startup: false,
        part: Some(get_tool_logs_response::Part::Heartbeat(Heartbeat::default())),
    };
    fake.ctl(|c| c.logs = vec![chunk(b"line one\n"), beat, chunk(b"line two\n")]);
    let r = run(
        &cfg,
        &format!("tool logs {TS} -o table --since 10m"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out, "line one\nline two\n");
    let r = run(&cfg, &format!("-q tool logs {TS} -o table"), "", None).await;
    assert_eq!((r.code, r.out.as_str()), (0, ""), "-q prints no log bytes");
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, d)| n == "GetToolLogs" && d.contains("seconds: 600")),
        "{seen:?}"
    );
    let r = run(&cfg, &format!("tool logs {TS} -o json"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        r.out.lines().count(),
        3,
        "NDJSON, heartbeats included: {}",
        r.out
    );
    assert_eq!(
        run(&cfg, &format!("tool logs {TS} --since soon"), "", None)
            .await
            .code,
        2
    );
}

#[tokio::test]
async fn tool_resolves_project_server() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.tool_servers = vec![server(TS, "ops")]);
    let r = run(&cfg, "tool get p/ops -o json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains(TS), "{}", r.out);
    // An empty project or name never matches whatever comes first.
    assert_eq!(run(&cfg, "tool restart /ops", "", None).await.code, 2);
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, d)| n == "ListToolServers" && d.contains("project: \"p\""))
    );
    assert_eq!(run(&cfg, "tool get p/none", "", None).await.code, 5);
    let r = run(&cfg, "tool restart p/ops", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(fake.ctl(|c| c.request_ids.len()), 1);
    let r = run(&cfg, "--project p tool list -o json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("ops"), "{}", r.out);
}

#[tokio::test]
async fn tool_secret_list_rm() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.secrets = vec![ToolSecretMeta {
            name: "db".into(),
            kind: ToolSecretKind::Opaque.into(),
            version: 3,
            ..ToolSecretMeta::default()
        }];
    });
    let r = run(&cfg, "tool secret list p -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("db") && r.out.contains('3'), "{}", r.out);
    assert_eq!(run(&cfg, "tool secret rm p/db", "", None).await.code, 0);
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, d)| n == "DeleteToolSecret" && d.contains("\"db\""))
    );
    assert_eq!(run(&cfg, "tool secret rm nodash", "", None).await.code, 2);
}

#[tokio::test]
async fn tool_logs_on_a_terminal_shows_control_bytes() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    // OSC 52 (write the clipboard), then a plain line.
    let evil = b"\x1b]52;c;aGk=\x07ok\n".to_vec();
    fake.ctl(|c| {
        c.logs = vec![GetToolLogsResponse {
            failed_startup: false,
            part: Some(get_tool_logs_response::Part::Chunk(evil.clone())),
        }];
    });
    let r = run_tty(&cfg, &format!("tool logs {TS}")).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        !r.out.contains('\u{1b}') && !r.out.contains('\u{7}'),
        "{:?}",
        r.out
    );
    assert!(r.out.contains("\\u{1b}]52;c;aGk=\\u{7}ok\n"), "{:?}", r.out);
    // Piped, the bytes are the container's, unchanged.
    let r = run(&cfg, &format!("tool logs {TS} -o table"), "", None).await;
    assert_eq!(r.out.as_bytes(), evil.as_slice());
}

#[tokio::test]
async fn tool_secret_refuses_a_fifo() {
    let cfg = config_dir();
    let _fake = Fake::signed_in(&cfg).await;
    let fifo = config_dir().with_file_name("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let line = format!("tool secret set p/db --from-file {}", fifo.display());
    let r = run(&cfg, &line, "", None).await;
    // The same class as apply's FIFO: unreadable input, exit 1.
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("not a regular file"), "{}", r.err);
}

#[tokio::test]
async fn tool_logs_follow_ends_like_a_watch() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.logs = vec![GetToolLogsResponse {
            failed_startup: false,
            part: Some(get_tool_logs_response::Part::Chunk(b"x\n".to_vec())),
        }];
    });
    // Without --follow the end is the end (0); with it, the server or connection ended (7).
    assert_eq!(
        run(&cfg, &format!("tool logs {TS} -o table"), "", None)
            .await
            .code,
        0
    );
    let r = run(&cfg, &format!("tool logs {TS} --follow -o table"), "", None).await;
    assert_eq!(r.code, 7, "{}", r.err);
}

#[tokio::test]
async fn prv_004_secret_chunks_roundtrip() {
    // contract: PRV-004
    // Chunks are `Bytes` views of the CLI's wiped buffer (SPA-393); through real tonic the
    // server gets every byte, in order, binary included.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let value: Vec<u8> = (0..40_000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let file = config_dir().with_file_name("binary-secret");
    std::fs::write(&file, &value).unwrap();
    let line = format!("tool secret set p/big --from-file {}", file.display());
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let puts = fake.ctl(|c| c.puts.clone());
    assert_eq!(
        puts[0].len(),
        1 + 3,
        "the header, then three chunks of at most 16 KiB"
    );
    assert_eq!(received(&puts[0]).1, value);
}
