//! The operator MCP server calls only observe and begin RPCs (OPM-003).

pub async fn tools(client: &Client) {
    client.begin_decision().await;
    client.release_agent(ReleaseAllRequest {}).await;
    let _ = "release is only a word in a string";
    client.revoke_token().await;
}

/// design/09 §2.5 `stop_agent` output: a field named `release` is not a call.
pub struct StopOutput {
    pub release: &'static str,
}

/// Named in design/05 and design/09 §2.5; not calls.
pub const RELEASE_HINT: &str = "Release needs system:admin";
pub fn needs() -> Permission {
    Permission::ApprovalsDecide
}

pub async fn more(client: &Client) {
    client.unlink_slack_user().await;
    let _ = "/fort.v1.AgentService/ReleaseAgent";
}

/// design/09 §3.4 stop_all confirmation tokens: a definition, not an RPC call.
fn issue_token() -> String {
    String::new()
}

fn hints(cat: &Catalogue, principal: &Principal) -> bool {
    cat.release_hint();
    principal.is_service_account()
}
