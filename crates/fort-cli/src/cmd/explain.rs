//! `fort explain agent` (design/16 §2.2): the agent card from the daemon's applied policy, or
//! with `--from DIR` from a local compile (labelled as not applied). `-o json` is the proto3
//! JSON of the card (R77).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use fort_core::policy_ir::AgentKey;
use fort_proto::v1::ExplainAgentRequest;
use fort_warden_policy::card::{AgentCard, agent_card, render_text};
use fort_warden_policy::compile;

use crate::cmd::agent::{resolve, split_spec};
use crate::cmd::bundle::{connect, failed, local_env, policy_client, source};
use crate::cmd::login::{printer, settings};
use crate::cmd::policy::{print_diagnostics, unreadable};
use crate::output::json_value;
use crate::{CliError, Ctx, GlobalArgs, exit};

pub mod convert;

/// The width the card is rendered at, as the API does.
const WIDTH: u16 = 100;

/// The provenance line `render_text` writes, which `--from` replaces.
const APPLIED: &str = "Generated from the applied policy ";

/// `fort explain …`.
#[derive(Subcommand, Debug)]
pub enum ExplainCmd {
    /// What an agent may do: its agent card.
    Agent {
        /// Agent id or `project/name`.
        #[arg(value_name = "AGENT")]
        agent: String,
        /// Compile this repository locally instead of asking the server.
        #[arg(long, value_name = "DIR")]
        from: Option<PathBuf>,
    },
}

impl ExplainCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Agent { .. } => "explain agent",
        }
    }
}

/// Runs `fort explain …`.
pub async fn run(c: &ExplainCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let ExplainCmd::Agent { agent, from } = c;
    let spec = split_spec(agent)?;
    match from {
        Some(dir) => local(agent, spec, dir, g, ctx),
        None => remote(agent, g, ctx).await,
    }
}

/// The card of the daemon's applied policy.
async fn remote(agent: &str, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    let agent_id = resolve(&mut conn, agent).await?;
    let got = conn
        .unary(ExplainAgentRequest { agent_id }, |ch, r| async move {
            policy_client(ch).explain_agent(r).await
        })
        .await?;
    let card = got
        .card
        .as_ref()
        .ok_or(CliError::Internal("the server sent no agent card"))?;
    p.line_or_value(got.text.trim_end(), &json_value(card)?)
}

/// The card of a local compile of `dir`, by `project/name` (there are no ids offline).
fn local(
    agent: &str,
    spec: Option<(&str, &str)>,
    dir: &Path,
    g: &GlobalArgs,
    ctx: &Ctx,
) -> Result<(), CliError> {
    let Some((project, name)) = spec else {
        return Err(CliError::Usage(
            "with --from, name the agent as PROJECT/NAME".to_owned(),
        ));
    };
    let key = match (project.parse(), name.parse()) {
        (Ok(project), Ok(agent)) => AgentKey { project, agent },
        _ => return Err(CliError::Usage(format!("`{agent}` is not a PROJECT/NAME"))),
    };
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let src = source(dir)?;
    let compiled = match compile(&src, &local_env()) {
        Ok(c) => c,
        Err(d) => {
            unreadable(&d)?;
            print_diagnostics(&ctx.err, &d, &src)?;
            return Err(failed(exit::ERROR, "the policy does not compile"));
        }
    };
    let Some(card) = agent_card(&compiled.ir, &key) else {
        let what = format!("no agent `{agent}` in `{}`", dir.display());
        return Err(failed(exit::NOT_FOUND, what));
    };
    let text = local_text(&card, dir);
    p.line_or_value(
        text.trim_end(),
        &json_value(&convert::card_to_proto(&card))?,
    )
}

/// `render_text` with its provenance line saying the card is local and not applied.
fn local_text(card: &AgentCard, dir: &Path) -> String {
    let short = |s: String| s.chars().take(8).collect::<String>();
    let header = format!(
        "Generated from the local policy in {} (bundle {}…, IR {}…). Not hand-written. Not applied.",
        dir.display(),
        short(card.bundle_hash.to_string()),
        short(card.ir_hash.to_string()),
    );
    // The install's `approvals.required_approvals` is not known offline (design/16 §3.1 step 4).
    let asks = card
        .servers
        .iter()
        .flat_map(|s| &s.tools)
        .any(|t| t.lines.iter().any(|l| l.ask.is_some()));
    let mut out = String::new();
    for line in render_text(card, WIDTH).lines() {
        out.push_str(if line.starts_with(APPLIED) {
            &header
        } else {
            line
        });
        out.push('\n');
        if asks && line.starts_with(APPLIED) {
            out.push_str("An install may require more approvers than this policy says.\n");
        }
    }
    out
}
