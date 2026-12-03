#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_config::CliContext;
use fort_config::cli::{CliConfig, StepUpFallback};
use fort_core::SystemClock;
use fort_core::policy_ir::ProjectName;

use super::{McpArgs, config};
use crate::args::GlobalArgs;
use crate::client::store;
use crate::{CliError, Ctx};

fn ctx(name: &str) -> Ctx {
    let base = std::env::temp_dir().join(format!("fort-cli-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    Ctx {
        config_dir: Some(base.join("fort")),
        fort_token: None,
        stdin: Mutex::new(Box::new(std::io::empty())),
        out: Arc::new(Mutex::new(Vec::<u8>::new())),
        err: Arc::new(Mutex::new(Vec::<u8>::new())),
        is_tty: false,
        stdin_tty: false,
        clock: Arc::new(SystemClock),
        admin_socket: PathBuf::from("/nonexistent"),
        browser: false,
    }
}

#[test]
fn fort_mcp_builds_its_config_from_the_context() {
    let ctx = ctx("config");
    let st = store(&ctx).unwrap();
    let mut file = CliConfig::default();
    let prod = CliContext {
        server: "fort.example:7443".into(),
        ca_fingerprint: Some("ab".repeat(32)),
        project: Some("ops".into()),
        ..CliContext::default()
    };
    file.contexts.insert("prod".into(), prod);
    file.mcp.step_up_fallback = StepUpFallback::CliOnly;
    file.mcp.confirm_ttl_secs = 30;
    file.mcp.policy_roots = vec![PathBuf::from("/srv/policy")];
    st.save_config(&file).unwrap();

    let g = GlobalArgs {
        context: Some("prod".into()),
        ..GlobalArgs::default()
    };
    let cfg = config(&McpArgs { read_only: true }, &g, &ctx).unwrap();
    assert!(cfg.read_only);
    assert_eq!(cfg.context.server, "fort.example:7443");
    assert_eq!(
        cfg.context.ca_fingerprint.as_deref(),
        Some("ab".repeat(32).as_str())
    );
    assert_eq!(cfg.credentials, st.dir().join("credentials/prod.json"));
    assert_eq!(
        cfg.default_project.as_ref().map(ProjectName::as_str),
        Some("ops")
    );
    assert_eq!(cfg.step_up_fallback, StepUpFallback::CliOnly);
    assert_eq!(
        (cfg.confirm_ttl, cfg.rpc_timeout),
        (Duration::from_secs(30), Duration::from_secs(10))
    );
    assert_eq!(cfg.policy_roots, [PathBuf::from("/srv/policy")]);

    // `--server` and `--project` override the context.
    let g = GlobalArgs {
        context: Some("prod".into()),
        server: Some("other:7443".into()),
        project: Some("sre".into()),
        ..GlobalArgs::default()
    };
    let cfg = config(&McpArgs { read_only: false }, &g, &ctx).unwrap();
    assert_eq!(
        (cfg.context.server.as_str(), cfg.read_only),
        ("other:7443", false)
    );
    assert_eq!(cfg.default_project.unwrap().as_str(), "sre");
}

#[test]
fn fort_mcp_refuses_the_admin_socket_and_project_ids() {
    let ctx = ctx("refuse");
    for g in [
        GlobalArgs {
            socket: true,
            ..GlobalArgs::default()
        },
        GlobalArgs {
            project: Some("01JB8Z5Q3W4X6Y7Z8A9BCDEPRJ".into()),
            ..GlobalArgs::default()
        },
    ] {
        let e = config(&McpArgs { read_only: false }, &g, &ctx).unwrap_err();
        assert!(matches!(e, CliError::Usage(_)), "{e:?}");
    }
}
