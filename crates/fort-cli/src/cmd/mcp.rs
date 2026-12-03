//! `fort mcp` (design/09 §2.1): the operator MCP server on stdin and stdout, talking to the
//! context's API with the operator's own credential. Never the admin socket (OPM-008).

use std::time::Duration;

use clap::Args;
use fort_core::policy_ir::ProjectName;
use fort_operator_mcp::{McpConfig, McpError};

use crate::args::{GlobalArgs, Settings};
use crate::client::store;
use crate::{CliError, Ctx};

/// `fort mcp`.
#[derive(Args, Debug)]
pub struct McpArgs {
    /// Leave out approve, deny, stop_agent and stop_all.
    #[arg(long)]
    pub read_only: bool,
}

/// Runs the server until the client disconnects. It runs on a thread of its own, not a
/// runtime's blocking pool: on Ctrl-C this future is dropped and the command returns, and the
/// runtime's shutdown does not wait for a server still reading stdin.
pub async fn mcp(a: &McpArgs, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let cfg = config(a, g, ctx)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("fort-mcp".into())
        .spawn(move || {
            let _ = tx.send(fort_operator_mcp::serve(cfg));
        })
        .map_err(|_| CliError::Internal("cannot start the MCP server"))?;
    rx.await
        .map_err(|_| CliError::Internal("the MCP server stopped unexpectedly"))?
        .map_err(|e| match e {
            McpError::Config { key, why } => {
                CliError::Usage(format!("invalid configuration `{key}`: {why}"))
            }
            McpError::Io(_) => CliError::Internal("stdin or stdout failed"),
        })
}

/// The server's configuration: the context, its credential file, `--project`, `--read-only`
/// and the `[mcp]` section of `config.toml`.
pub(crate) fn config(a: &McpArgs, g: &GlobalArgs, ctx: &Ctx) -> Result<McpConfig, CliError> {
    let store = store(ctx)?;
    let file = store.load_config()?;
    let s = Settings::resolve(g, &file, ctx.is_tty)?;
    if s.socket {
        return Err(CliError::Usage(
            "`fort mcp` uses your own credential over TLS, never the admin socket".to_owned(),
        ));
    }
    let mut context = file.contexts.get(&s.context).cloned().unwrap_or_default();
    context.server.clone_from(&s.server);
    let default_project = s
        .project
        .as_deref()
        .map(|p| {
            ProjectName::new(p)
                .map_err(|_| CliError::Usage(format!("`fort mcp` needs a project name, not `{p}`")))
        })
        .transpose()?;
    let m = &file.mcp;
    Ok(McpConfig {
        context,
        credentials: store
            .dir()
            .join("credentials")
            .join(format!("{}.json", s.context)),
        default_project,
        read_only: a.read_only,
        limits: m.limits.clone(),
        step_up_fallback: m.step_up_fallback,
        policy_roots: m.policy_roots.clone(),
        export_roots: m.export_roots.clone(),
        rpc_timeout: Duration::from_secs(u64::from(m.rpc_timeout_secs)),
        confirm_ttl: Duration::from_secs(u64::from(m.confirm_ttl_secs)),
    })
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
