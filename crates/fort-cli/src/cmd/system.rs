//! `fort system` (design/06 §2.11): `GetRuntimeInfo` and `GetStats`.

use clap::Subcommand;
use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{
    GetRuntimeInfoRequest, GetRuntimeInfoResponse, GetStatsRequest, GetStatsResponse,
};

use crate::cmd::bundle::connect;
use crate::cmd::login::{printer, settings};
use crate::output::Table;
use crate::{CliError, Ctx, GlobalArgs};

/// `fort system …`.
#[derive(Subcommand, Debug)]
pub enum SystemCmd {
    /// Runtime and version information.
    Info,
    /// Counters.
    Stats,
}

impl SystemCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Info => "system info",
            Self::Stats => "system stats",
        }
    }
}

/// Runs `fort system …`.
pub async fn run(c: &SystemCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    match c {
        SystemCmd::Info => {
            let got = conn
                .unary(GetRuntimeInfoRequest {}, |ch, r| async move {
                    SystemServiceClient::new(ch).get_runtime_info(r).await
                })
                .await?;
            p.message(&got, info)
        }
        SystemCmd::Stats => {
            let got = conn
                .unary(GetStatsRequest {}, |ch, r| async move {
                    SystemServiceClient::new(ch).get_stats(r).await
                })
                .await?;
            p.message(&got, stats)
        }
    }
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn info(i: &GetRuntimeInfoResponse) -> Table {
    let extensions: Vec<String> = i
        .extensions
        .iter()
        .map(|e| format!("{} {}", e.implementation_name, e.implementation_version))
        .collect();
    Table::new(&["FIELD", "VALUE"])
        .row(["runtime", i.runtime.as_str()])
        .row(["connected", yes(i.connected)])
        .row(["governed", yes(i.governed)])
        .row(["gateway version", i.gateway_version.as_str()])
        .row(["compute driver", i.compute_driver.as_str()])
        .row(["extensions".to_owned(), extensions.join(", ")])
        .row([
            "missing extensions".to_owned(),
            i.missing_extensions.join(", "),
        ])
        .row(["global policy active", yes(i.global_policy_active)])
        .row([
            "last contact".to_owned(),
            when(i.last_contact_time.as_ref()),
        ])
        .row(["last error", i.last_error.as_str()])
}

fn stats(st: &GetStatsResponse) -> Table {
    let agents: Vec<String> = st
        .agents_by_state
        .iter()
        .map(|c| format!("{} {}", c.state, c.count))
        .collect();
    Table::new(&["FIELD", "VALUE"])
        .row(["agents".to_owned(), agents.join(", ")])
        .row(["projects".to_owned(), st.projects.to_string()])
        .row(["tool servers".to_owned(), st.tool_servers.to_string()])
        .row([
            "approvals pending".to_owned(),
            st.approvals_pending.to_string(),
        ])
        .row(["ledger entries".to_owned(), st.ledger_entries.to_string()])
        .row(["ledger streams".to_owned(), st.ledger_streams.to_string()])
        .row([
            "gate decisions since boot".to_owned(),
            st.gate_decisions_since_boot.to_string(),
        ])
        .row(["boot time".to_owned(), when(st.boot_time.as_ref())])
}

/// A timestamp as RFC 3339, blank when absent.
pub(crate) fn when(t: Option<&prost_types::Timestamp>) -> String {
    t.map(ToString::to_string).unwrap_or_default()
}
