//! `fort status`: `Health`, then `GetRuntimeInfo` and `GetStats` (design/06 §2.11).

use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{
    GetRuntimeInfoRequest, GetRuntimeInfoResponse, GetStatsRequest, GetStatsResponse,
    HealthRequest, HealthResponse, ServingStatus,
};
use serde_json::json;

use crate::client::Conn;
use crate::cmd::login::{printer, settings};
use crate::output::{Table, json_value};
use crate::trust::Mode;
use crate::{CliError, Ctx, GlobalArgs};

/// `fort status`.
pub async fn status(g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let (mut conn, _) = Conn::open(ctx, &s, &Mode::Verify).await?;
    let health = conn
        .unary(HealthRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).health(req).await
        })
        .await?;
    let mut conn = conn.with_cached(ctx, &s).await?;
    let info = conn
        .unary(GetRuntimeInfoRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).get_runtime_info(req).await
        })
        .await?;
    let stats = conn
        .unary(GetStatsRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).get_stats(req).await
        })
        .await?;
    let value = json!({
        "health": json_value(&health)?,
        "runtimeInfo": json_value(&info)?,
        "stats": json_value(&stats)?,
    });
    printer(&s, ctx).value(&value, &table(&health, &info, &stats))
}

fn table(h: &HealthResponse, i: &GetRuntimeInfoResponse, st: &GetStatsResponse) -> Table {
    let serving = match ServingStatus::try_from(h.status) {
        Ok(ServingStatus::Serving) => "serving",
        Ok(ServingStatus::Starting) => "starting",
        Ok(ServingStatus::ShuttingDown) => "shutting down",
        _ => "unknown",
    };
    let yes = |b: bool| if b { "yes" } else { "no" };
    let agents: Vec<String> = st
        .agents_by_state
        .iter()
        .map(|c| format!("{} {}", c.state, c.count))
        .collect();
    Table::new(&["FIELD", "VALUE"])
        .row(["status", serving])
        .row(["version", h.version.as_str()])
        .row(["runtime connected", yes(i.connected)])
        .row(["runtime governed", yes(i.governed)])
        .row(["agents".to_owned(), agents.join(", ")])
        .row([
            "approvals pending".to_owned(),
            st.approvals_pending.to_string(),
        ])
}
