//! `fort provider add` on a real terminal (SPA-501): the whole command, with the real prompt on a
//! pseudoterminal, against the fake admin server. The test binary runs itself as the "fort"
//! process (`provider_add_pty_child`), with stdin, stdout and stderr on the terminal's slave
//! side, so `prepare`, the terminal check and the hidden prompt are the production ones.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fort_proto::v1::{RegisterProviderRequest, SecretField, register_provider_request as reg};
use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{self, LocalModes};
use support::{Fake, config_dir, scratch, set_context_project};

const DIR: &str = "FORT_PTY_DIR";
const ARGS: &str = "FORT_PTY_ARGS";
const PROMPT: &str = "API key: ";
const LIMIT: Duration = Duration::from_secs(30);

/// The "fort" process: does nothing unless the parent set the variables.
#[tokio::test]
async fn provider_add_pty_child() {
    let (Ok(dir), Ok(args)) = (std::env::var(DIR), std::env::var(ARGS)) else {
        return;
    };
    let out: fort_cli::Sink = Arc::new(Mutex::new(std::io::stdout()));
    let err: fort_cli::Sink = Arc::new(Mutex::new(std::io::stderr()));
    let mut ctx = support::ctx(Path::new(&dir), "", None, out, err);
    ctx.stdin_tty = true;
    let args = std::iter::once("fort").chain(args.split_whitespace());
    let code = fort_cli::run_args(args, &ctx).await;
    std::process::exit(i32::from(code));
}

struct Pty {
    master: File,
    slave: OwnedFd,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl Pty {
    fn open() -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)
            .expect("a pseudoterminal (/dev/ptmx) to test the real command on");
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = rustix::fs::open(
            name.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .unwrap();
        let master = File::from(master);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (mut reader, sink) = (master.try_clone().unwrap(), Arc::clone(&seen));
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            master,
            slave,
            seen,
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen.lock().unwrap()).into_owned()
    }

    fn echo_is_on(&self) -> bool {
        termios::tcgetattr(&self.slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO)
    }

    fn type_bytes(&self, bytes: &[u8]) {
        (&self.master).write_all(bytes).unwrap();
    }

    /// The "fort" child on this terminal; `stderr` replaces its stderr when given.
    fn spawn(&self, dir: &Path, args: &str, stderr: Option<File>) -> Child {
        let dup = || Stdio::from(self.slave.try_clone().unwrap());
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "provider_add_pty_child",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(DIR, dir)
            .env(ARGS, args)
            .stdin(dup())
            .stdout(dup())
            .stderr(stderr.map_or_else(dup, Stdio::from))
            .spawn()
            .unwrap()
    }

    fn wait_for_prompt(&self, child: &mut Child) {
        let start = Instant::now();
        while !self.text().contains(PROMPT) {
            assert!(start.elapsed() < LIMIT, "no prompt: {:?}", self.text());
            assert!(
                child.try_wait().unwrap().is_none(),
                "the command ended: {:?}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The child's exit code, killing it when it outlives the limit.
fn finish(child: &mut Child) -> i32 {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code().unwrap_or(-1);
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            panic!("the command did not end within {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The provider kind and each secret a `RegisterProvider` stream carried.
fn registered(parts: &[RegisterProviderRequest]) -> (String, Vec<(i32, Vec<u8>)>) {
    let mut kind = String::new();
    let mut fields: Vec<(i32, Vec<u8>)> = Vec::new();
    for p in parts {
        match p.msg.clone().unwrap() {
            reg::Msg::Header(h) => {
                if let Some(prost_types::value::Kind::StringValue(k)) = h
                    .params
                    .as_ref()
                    .and_then(|p| p.fields.get("kind")?.kind.clone())
                {
                    kind = k;
                }
            }
            reg::Msg::Secret(s) => match fields.last_mut() {
                Some((f, v)) if *f == s.field => v.extend(s.chunk),
                _ => fields.push((s.field, s.chunk.to_vec())),
            },
        }
    }
    (kind, fields)
}

async fn signed_in() -> (std::path::PathBuf, Fake) {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    set_context_project(&cfg, "p");
    (cfg, fake)
}

fn api_key() -> i32 {
    i32::from(SecretField::ApiKey)
}

// contract: PRV-004
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_add_prompts_on_a_real_terminal_and_sends_the_typed_key() {
    let rows = [
        ("provider add anthropic", "anthropic"),
        ("provider add openai", "openai"),
        (
            "provider add azure-openai --name az --endpoint https://r.openai.azure.com",
            "azure-openai",
        ),
        (
            "provider add openai-compatible --name oc --base-url https://llm.internal",
            "openai-compatible",
        ),
        (
            "provider add openai-compatible --name oh --base-url https://llm.internal --auth header:x-key",
            "openai-compatible",
        ),
    ];
    for (i, (args, kind)) in rows.into_iter().enumerate() {
        let (cfg, fake) = signed_in().await;
        let pty = Pty::open();
        let mut child = pty.spawn(&cfg, args, None);
        pty.wait_for_prompt(&mut child);
        assert!(
            !pty.echo_is_on(),
            "{args}: echo is on while the key is asked for"
        );
        let typed = format!("sk-typed-{i}");
        pty.type_bytes(format!("{typed}\n").as_bytes());
        assert_eq!(finish(&mut child), 0, "{args}: {:?}", pty.text());
        let calls = fake.adm(|a| a.registers.clone());
        assert_eq!(calls.len(), 1, "{args}");
        let (got, fields) = registered(&calls[0]);
        assert_eq!(got, kind, "{args}");
        assert_eq!(fields, [(api_key(), typed.clone().into_bytes())], "{args}");
        assert!(!pty.text().contains(&typed), "{args}: the key was echoed");
        assert!(pty.echo_is_on(), "{args}: echo is back on");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_add_pty_kinds_without_a_key_never_prompt() {
    let sa = scratch("pty-sa.json");
    let json = serde_json::json!({"type": "service_account", "client_email": "sa@p.iam.gserviceaccount.com", "private_key": "-----BEGIN PRIVATE KEY-----\nMARKER\n-----END PRIVATE KEY-----\n"});
    std::fs::write(&sa, json.to_string()).unwrap();
    let rows = [
        "provider add openai-compatible --name n --base-url https://llm.internal --auth none"
            .to_owned(),
        "provider add bedrock --name b --region us-east-1 --role-arn arn:aws:iam::1:role/r"
            .to_owned(),
        format!(
            "provider add vertex --name v --project-id g --region us-east5 --service-account-key-file {}",
            sa.display()
        ),
    ];
    for args in rows {
        let (cfg, fake) = signed_in().await;
        let pty = Pty::open();
        let mut child = pty.spawn(&cfg, &args, None);
        assert_eq!(finish(&mut child), 0, "{args}: {:?}", pty.text());
        assert!(!pty.text().contains(PROMPT), "{args}: {:?}", pty.text());
        assert_eq!(fake.adm(|a| a.registers.len()), 1, "{args}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_add_pty_with_a_key_flag_never_prompts() {
    let key = scratch("pty-key");
    std::fs::write(&key, "sk-file\n").unwrap();
    let ok = [
        "provider add anthropic --api-key-env PATH".to_owned(),
        format!("provider add anthropic --api-key-file {}", key.display()),
    ];
    for args in ok {
        let (cfg, fake) = signed_in().await;
        let pty = Pty::open();
        let mut child = pty.spawn(&cfg, &args, None);
        assert_eq!(finish(&mut child), 0, "{args}: {:?}", pty.text());
        assert!(!pty.text().contains(PROMPT), "{args}");
        assert_eq!(fake.adm(|a| a.registers.len()), 1, "{args}");
    }
    // `--api-key-stdin` on a terminal keeps its own refusal.
    let (cfg, fake) = signed_in().await;
    let pty = Pty::open();
    let mut child = pty.spawn(&cfg, "provider add anthropic --api-key-stdin", None);
    assert_eq!(finish(&mut child), 2, "{:?}", pty.text());
    assert!(!pty.text().contains(PROMPT));
    assert!(fake.adm(|a| a.registers.is_empty()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_add_pty_stderr_redirected_is_the_usage_error() {
    // `fort provider add anthropic 2>log` with stdin still a terminal: both must be terminals
    // for a prompt, so this is the usage error, and it never waits for a key.
    let (cfg, fake) = signed_in().await;
    let pty = Pty::open();
    let log = scratch("pty-stderr.log");
    let mut child = pty.spawn(
        &cfg,
        "provider add anthropic",
        Some(File::create(&log).unwrap()),
    );
    assert_eq!(finish(&mut child), 2, "{:?}", pty.text());
    let said = std::fs::read_to_string(&log).unwrap();
    assert!(
        said.contains("give the API key with --api-key-file"),
        "{said}"
    );
    assert!(!said.contains(PROMPT) && !pty.text().contains(PROMPT));
    assert!(fake.adm(|a| a.registers.is_empty()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_add_pty_ctrl_c_sends_nothing_and_restores_echo() {
    let (cfg, fake) = signed_in().await;
    let pty = Pty::open();
    let mut child = pty.spawn(&cfg, "provider add anthropic", None);
    pty.wait_for_prompt(&mut child);
    assert!(!pty.echo_is_on());
    pty.type_bytes(b"sk-half-typed");
    let pid = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    assert_eq!(finish(&mut child), 130, "{:?}", pty.text());
    assert!(fake.adm(|a| a.registers.is_empty()), "nothing was sent");
    assert!(pty.echo_is_on(), "echo is back on after Ctrl-C");
    assert!(!pty.text().contains("sk-half-typed"));
}
