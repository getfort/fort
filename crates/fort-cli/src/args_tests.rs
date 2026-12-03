#![allow(clippy::unwrap_used)]

use clap::FromArgMatches;
use fort_config::cli::CliContext;

use super::*;

fn global(line: &str) -> GlobalArgs {
    let args = std::iter::once("fort").chain(line.split_whitespace());
    let m = crate::command().try_get_matches_from(args).unwrap();
    Cli::from_arg_matches(&m).unwrap().global
}

fn config() -> CliConfig {
    let mut cfg = CliConfig::default();
    cfg.contexts.insert(
        "prod".into(),
        CliContext {
            server: "10.0.0.5:7443".into(),
            project: Some("billing".into()),
            output: Some(Output::Yaml),
            ..CliContext::default()
        },
    );
    cfg
}

#[test]
fn settings_resolution() {
    let cfg = config();
    // Defaults: no context saved.
    let s = Settings::resolve(&global("status"), &cfg, false).unwrap();
    assert_eq!(s.context, "default");
    assert_eq!(s.server, DEFAULT_SERVER);
    assert_eq!(s.format, OutputFormat::Json);
    assert_eq!(s.timeout, DEFAULT_TIMEOUT);
    assert!(!s.color);
    let s = Settings::resolve(&global("status"), &cfg, true).unwrap();
    assert_eq!(s.format, OutputFormat::Table);
    assert!(s.color);
    assert!(
        !Settings::resolve(&global("--no-color status"), &cfg, true)
            .unwrap()
            .color
    );
}

#[test]
fn settings_flags_override_the_context() {
    let cfg = config();
    // The context's values, then the flags over them.
    let s = Settings::resolve(&global("--context prod status"), &cfg, true).unwrap();
    assert_eq!(s.server, "10.0.0.5:7443");
    assert_eq!(s.project.as_deref(), Some("billing"));
    assert_eq!(s.format, OutputFormat::Yaml);
    let s = Settings::resolve(
        &global("--context prod --server h:1 --project sre --json --timeout 2m -q status"),
        &cfg,
        true,
    )
    .unwrap();
    assert_eq!(s.server, "h:1");
    assert_eq!(s.project.as_deref(), Some("sre"));
    assert_eq!(s.format, OutputFormat::Json);
    assert_eq!(s.timeout, Duration::from_mins(2));
    assert!(s.quiet);
}

#[test]
fn settings_bare_server_and_bad_values() {
    let cfg = config();
    // A bare `--server` keeps the context's address.
    let s = Settings::resolve(&global("--context prod status --server"), &cfg, true).unwrap();
    assert_eq!(s.server, "10.0.0.5:7443");

    for bad in [
        "--timeout 30 status",
        "--timeout 0s status",
        "--context Bad status",
    ] {
        let err = Settings::resolve(&global(bad), &cfg, true).unwrap_err();
        assert_eq!(err.exit_code(), crate::exit::USAGE, "{bad}");
    }
}
