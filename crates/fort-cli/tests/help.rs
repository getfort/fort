//! The `fort` command tree: R44 spelling, the `--help` snapshot, and the skeleton's answer.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use clap::FromArgMatches;
use fort_cli::{Cli, CliError, Ctx, command, exit, run};

/// Every command of design/06 §2.11 and design/11 §2.1, as typed (R44), with the smallest
/// valid arguments, and the path the CLI reports for it.
const DOCUMENTED: &[(&str, &str)] = &[
    ("login", "login"),
    ("logout", "logout"),
    ("whoami", "whoami"),
    ("status", "status"),
    ("init", "init"),
    ("policy validate", "policy validate"),
    ("policy diff", "policy diff"),
    ("policy compile --emit ir --out out", "policy compile"),
    ("policy hash", "policy hash"),
    ("policy show", "policy show"),
    ("explain agent sre/sre-agent", "explain agent"),
    ("apply", "apply"),
    ("project list", "project list"),
    ("project create sre", "project create"),
    ("project get sre", "project get"),
    ("agent list", "agent list"),
    ("agent get sre/sre-agent", "agent get"),
    ("agent watch", "agent watch"),
    ("agent restart sre/sre-agent", "agent restart"),
    ("agent stop sre/sre-agent", "agent stop"),
    ("agent stop --all --yes", "agent stop --all"),
    ("agent release sre/sre-agent", "agent release"),
    ("agent release --all", "agent release --all"),
    ("tool list", "tool list"),
    ("tool get sre/ops", "tool get"),
    ("tool secret set sre/token --from-stdin", "tool secret set"),
    ("tool secret list sre", "tool secret list"),
    ("tool secret rm sre/token", "tool secret rm"),
    ("tool logs sre/ops --follow --since 10m", "tool logs"),
    ("tool restart sre/ops", "tool restart"),
    ("approval list", "approval list"),
    ("approval get 01J", "approval get"),
    ("approval watch", "approval watch"),
    ("approval approve 01J --for-run", "approval approve"),
    ("approval deny 01J", "approval deny"),
    ("ledger query", "ledger query"),
    ("ledger streams", "ledger streams"),
    ("ledger checkpoint system", "ledger checkpoint"),
    ("ledger verify ./export", "ledger verify"),
    (
        "ledger verify --online --stream system",
        "ledger verify --online",
    ),
    ("ledger export --out ./export", "ledger export"),
    ("provider list", "provider list"),
    ("provider get anthropic", "provider get"),
    ("provider add anthropic --api-key-stdin", "provider add"),
    (
        "provider rotate anthropic --api-key-stdin",
        "provider rotate",
    ),
    ("provider delete anthropic --yes", "provider delete"),
    ("identity principals", "identity principals"),
    (
        "identity principal disable p1",
        "identity principal disable",
    ),
    ("identity principal enable p1", "identity principal enable"),
    ("identity sa create ci", "identity sa create"),
    ("identity sa delete ci", "identity sa delete"),
    ("identity token issue ci --ttl 30d", "identity token issue"),
    ("identity token list", "identity token list"),
    ("identity token revoke t1", "identity token revoke"),
    ("identity slack link", "identity slack link"),
    ("identity slack unlink", "identity slack unlink"),
    ("role list", "role list"),
    ("role put role.yaml", "role put"),
    ("role delete auditor", "role delete"),
    (
        "role bind operator --group corp/sre --scope project:sre",
        "role bind",
    ),
    ("role bindings", "role bindings"),
    ("role unbind b1", "role unbind"),
    ("system info", "system info"),
    ("system stats", "system stats"),
    ("mcp --read-only", "mcp"),
    ("doctor --probe --keep-on-failure", "doctor"),
    ("up --dry-run", "up"),
    ("upgrade --to 0.2.0", "upgrade"),
    ("upgrade --rollback", "upgrade"),
    ("backup create", "backup create"),
    ("backup verify b.tar.zst", "backup verify"),
    ("backup restore b.tar.zst --yes", "backup restore"),
    ("admin bootstrap", "admin bootstrap"),
    ("admin recover", "admin recover"),
    ("logs --gateway --since 1h --follow", "logs"),
    ("down", "down"),
    ("uninstall --purge --confirm-purge=host1", "uninstall"),
];

fn parse(line: &str) -> Result<Cli, clap::Error> {
    let args = std::iter::once("fort").chain(line.split_whitespace());
    let m = command().try_get_matches_from(args)?;
    Cli::from_arg_matches(&m)
}

#[test]
fn fort_help_lists_every_command() {
    let help = command().render_long_help().to_string();
    insta::assert_snapshot!("fort_help", help);
    for (line, path) in DOCUMENTED {
        let cmd = path
            .split(' ')
            .take_while(|w| !w.starts_with("--"))
            .collect::<Vec<_>>();
        let listed = format!("fort {}", cmd.join(" "));
        assert!(
            help.contains(&listed),
            "`{listed}` ({line}) missing from fort --help"
        );
    }
}

/// The commands M13a, M13b and M11b (`mcp`) implement (a group name covers its subcommands),
/// `up`, `down` and `admin bootstrap` (M15b) and `backup` (M15e1; they need root and change
/// the host, so they are not run here), M13c's groups, `doctor` (M15d, which reads the real
/// host) and M16a's `explain`; every other one is still the skeleton's.
const IMPLEMENTED: [&str; 23] = [
    "login",
    "logout",
    "whoami",
    "status",
    "up",
    "mcp",
    "init",
    "policy",
    "apply",
    "project",
    "agent",
    "tool",
    "down",
    "admin bootstrap",
    "backup",
    "approval",
    "ledger",
    "provider",
    "identity",
    "role",
    "system",
    "doctor",
    "explain",
];

fn implemented(path: &str) -> bool {
    IMPLEMENTED
        .iter()
        .any(|i| path == *i || path.strip_prefix(i).is_some_and(|r| r.starts_with(' ')))
}

#[tokio::test]
async fn every_documented_command_parses_and_is_not_implemented() {
    let ctx = Ctx::from_process();
    for (line, path) in DOCUMENTED {
        let cli = parse(line).unwrap_or_else(|e| panic!("`fort {line}`: {e}"));
        assert_eq!(cli.command.path(), *path, "fort {line}");
        if implemented(path) {
            continue;
        }
        let err = run(&cli, &ctx).await.unwrap_err();
        assert_eq!(err, CliError::NotImplemented { command: path });
        // `policy diff` exit 1 means "changes without widening": never a failure's code.
        let want = if matches!(*path, "policy validate" | "policy diff") {
            exit::POLICY_IO
        } else {
            exit::ERROR
        };
        assert_eq!(err.exit_code(), want, "fort {line}");
    }
}

#[test]
fn global_flags_reach_every_command() {
    let cli = parse("agent list --context prod --server h:7443 -o yaml --project sre --timeout 5s --no-color -q --socket").unwrap();
    assert_eq!(cli.global.context.as_deref(), Some("prod"));
    assert_eq!(cli.global.output, Some(fort_cli::OutputFormat::Yaml));
    assert!(cli.global.quiet && cli.global.socket && cli.global.no_color);
    assert!(
        parse("status --json -o table").is_err(),
        "--json conflicts with -o"
    );
}

#[test]
fn policy_validate_server_flag_needs_no_address() {
    let cli = parse("policy validate ./policy --server").unwrap();
    assert!(cli.global.server_flag());
    assert_eq!(cli.global.server_addr(), None);
    let cli = parse("policy validate ./policy --server h:7443").unwrap();
    assert_eq!(cli.global.server_addr(), Some("h:7443"));
    let cli = parse("login --server h:7443").unwrap();
    assert_eq!(cli.global.server_addr(), Some("h:7443"));
    assert!(!parse("policy validate").unwrap().global.server_flag());
    // A word that is not HOST:PORT after a bare --server fails loudly, never becomes the address.
    for line in [
        "policy validate --server ./policy",
        "policy validate --server prod",
        "--server agent list",
    ] {
        let err = parse(line)
            .err()
            .unwrap_or_else(|| panic!("`fort {line}` parsed"));
        assert_eq!(err.exit_code(), i32::from(exit::USAGE), "fort {line}");
    }
}

#[test]
fn secrets_are_never_positional_arguments() {
    for line in [
        "tool secret set sre/token hunter2",
        "tool secret set sre/token",
        "provider add anthropic sk-ant-123",
    ] {
        let err = parse(line)
            .err()
            .unwrap_or_else(|| panic!("`fort {line}` parsed"));
        assert_eq!(err.exit_code(), i32::from(exit::USAGE), "fort {line}");
    }
}

#[test]
fn either_or_forms_are_enforced() {
    for line in [
        "agent stop",
        "agent stop a --all",
        "agent release",
        "ledger verify",
        "ledger verify --online",
        "ledger verify ./x --online --stream system",
        "role bind operator --scope global",
        "upgrade",
        "uninstall --purge",
        "doctor --keep-on-failure",
    ] {
        assert!(parse(line).is_err(), "`fort {line}` parsed");
    }
}

#[test]
fn main_exits_one_for_a_skeleton_command_and_two_for_bad_usage() {
    let code = |line: &str| {
        let args = std::iter::once("fort").chain(line.split_whitespace());
        format!("{:?}", fort_cli::main_with(args))
    };
    assert_eq!(
        code("logs"),
        format!("{:?}", std::process::ExitCode::from(1))
    );
    assert_eq!(
        code("no-such-command"),
        format!("{:?}", std::process::ExitCode::from(2))
    );
}

/// D20: the `--rotate` prompt reads stdin, so it needs stdin to be a terminal, whatever stdout
/// is; piped input never confirms a rotation.
#[tokio::test]
async fn rotate_prompt_needs_a_terminal_stdin() {
    let mut ctx = Ctx::from_process();
    ctx.is_tty = true;
    ctx.stdin_tty = false;
    let cli = parse("up --rotate otlp").unwrap();
    let err = run(&cli, &ctx).await.unwrap_err();
    assert_eq!(err.exit_code(), exit::USAGE, "{err:?}");
}
