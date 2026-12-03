//! The operator tools of design/09 §2.5: 14 tools, 10 of them in read-only mode. Each tool is a
//! plain async function of a [`Cx`] and its typed input; [`route!`] wires it to rmcp with its
//! hand-written schema. `server.rs` removes the four mutating tools in
//! read-only mode, and its size backstop still checks every result (owner decision O1).
//!
//! rmcp does not validate input against the schema, so every pattern, range and `oneOf` is
//! checked again here (`invalid_argument`).

use std::future::Future;

use rmcp::RoleServer;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::{CallToolResult, JsonObject};
use rmcp::service::Peer;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::errors::{ErrorCode, ToolError};
use crate::server::OperatorMcp;

/// One tool as an rmcp route: parses the input, runs `$handler`, and sends its value as
/// `structuredContent` plus the same JSON as text, or its error.
macro_rules! route {
    ($tool:expr, $handler:path) => {{
        #[allow(clippy::type_complexity)]
        fn call(
            ctx: rmcp::handler::server::tool::ToolCallContext<'_, $crate::server::OperatorMcp>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<rmcp::model::CallToolResponse, rmcp::ErrorData>,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let cx = $crate::tools::Cx {
                    mcp: ctx.service,
                    peer: ctx.request_context.peer.clone(),
                };
                let reply = match $crate::tools::parse(ctx.arguments) {
                    Ok(p) => $handler(cx, p).await,
                    Err(e) => Err(e),
                };
                Ok($crate::tools::respond(reply).into())
            })
        }
        rmcp::handler::server::router::tool::ToolRoute::new_dyn($tool, call)
    }};
}

mod agents;
mod approvals;
mod explain;
mod explain_agent;
mod ledger;
mod policy;
mod progress;
mod schema;
mod stats;
mod stop;
pub(crate) mod views;

/// A tool's outcome: its result object, or the error sent instead.
pub(crate) type Reply = Result<Value, ToolError>;

/// What a tool runs with: the server and the client that called it.
pub(crate) struct Cx<'a> {
    pub(crate) mcp: &'a OperatorMcp,
    pub(crate) peer: Peer<RoleServer>,
}

/// Every tool.
pub(crate) fn router() -> ToolRouter<OperatorMcp> {
    let mut r = ToolRouter::new();
    let all = [
        agents::routes(),
        approvals::routes(),
        stop::routes(),
        ledger::routes(),
        policy::routes(),
        explain::routes(),
        explain_agent::routes(),
        stats::routes(),
    ];
    for route in all.into_iter().flatten() {
        r.add_route(route);
    }
    r
}

/// State the tools keep in the server process. `stop_all`'s confirmation tokens live in
/// `confirm.rs` (plan decision 1); the challenge map is `OperatorMcp::challenges`.
#[derive(Debug, Default)]
pub(crate) struct ToolState;

pub(crate) fn parse<P: DeserializeOwned>(args: Option<JsonObject>) -> Result<P, ToolError> {
    serde_json::from_value(Value::Object(args.unwrap_or_default()))
        .map_err(|_| ToolError::invalid_argument())
}

pub(crate) fn respond(reply: Reply) -> CallToolResult {
    match reply {
        Ok(v) => CallToolResult::structured(v),
        Err(e) => e.into_result(),
    }
}

/// An error of `code` with its fixed message (the codes `errors.rs` has no constructor for).
pub(crate) fn error(code: ErrorCode, message: &'static str) -> ToolError {
    ToolError {
        code,
        message,
        retryable: false,
        required_permission: None,
        hint: None,
    }
}

pub(crate) fn not_found() -> ToolError {
    error(ErrorCode::NotFound, "not found")
}

/// The daemon's answer lacked a field or held a value outside the API's lists.
pub(crate) fn malformed() -> ToolError {
    ToolError::internal("the daemon sent an incomplete answer")
}

/// `n` (default `default`) when it is within `1..=max`.
pub(crate) fn page(n: Option<u32>, default: u32, max: u32) -> Result<u32, ToolError> {
    let n = n.unwrap_or(default);
    if (1..=max).contains(&n) {
        Ok(n)
    } else {
        Err(ToolError::invalid_argument())
    }
}

/// A `PageToken` (`maxLength: 2048`).
pub(crate) fn token(t: Option<String>) -> Result<String, ToolError> {
    let t = t.unwrap_or_default();
    if t.len() <= MAX_TOKEN {
        Ok(t)
    } else {
        Err(ToolError::invalid_argument())
    }
}

const MAX_TOKEN: usize = 2_048;

/// One daemon page, already rendered.
pub(crate) struct Page {
    pub(crate) rows: Vec<Value>,
    pub(crate) next: String,
}

/// A page of `key` that fits `limits.result` without losing a row. When only the first `k` rows
/// fit, the same `token` is fetched again with `page_size = k`, so the daemon's own token for
/// that shorter page resumes right after row `k`. When not even one row fits, nothing partial
/// is sent (`internal`).
pub(crate) async fn fit_page<F, Fut>(
    cx: &Cx<'_>,
    key: &str,
    token: String,
    size: u32,
    fetch: F,
) -> Reply
where
    F: Fn(String, u32) -> Fut,
    Fut: Future<Output = Result<Page, ToolError>>,
{
    let cap = cx.mcp.settings.limits.result;
    let first = fetch(token.clone(), size).await?;
    if let Some(v) = fits(key, &first.rows, &first.next, cap) {
        return Ok(v);
    }
    let k = prefix_fitting(key, &first.rows, cap);
    let too_large = || ToolError::internal("result too large");
    let k32 = u32::try_from(k).map_err(|_| too_large())?;
    if k32 == 0 {
        return Err(too_large());
    }
    let again = fetch(token, k32).await?;
    if again.rows.len() > k {
        return Err(malformed());
    }
    fits(key, &again.rows, &again.next, cap).ok_or_else(too_large)
}

fn page_value(key: &str, rows: &[Value], next: &str) -> Value {
    let mut m = Map::new();
    m.insert(key.into(), Value::Array(rows.to_vec()));
    if !next.is_empty() {
        m.insert("next_page_token".into(), next.into());
    }
    Value::Object(m)
}

pub(crate) fn size(v: &Value) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

fn fits(key: &str, rows: &[Value], next: &str, cap: usize) -> Option<Value> {
    let v = page_value(key, rows, next);
    (size(&v) <= cap).then_some(v)
}

/// How many leading rows fit with room for the longest token the schema allows.
fn prefix_fitting(key: &str, rows: &[Value], cap: usize) -> usize {
    let mut total = size(&page_value(key, &[], &"x".repeat(MAX_TOKEN)));
    for (i, r) in rows.iter().enumerate() {
        total = total
            .saturating_add(size(r))
            .saturating_add(usize::from(i > 0));
        if total > cap {
            return i;
        }
    }
    rows.len()
}

/// Drops items of `v[key]` from the end, setting `<key>_truncated`, until `v` fits `cap`.
pub(crate) fn fit_list(v: &mut Value, key: &str, cap: usize) {
    let flag = format!("{key}_truncated");
    while size(v) > cap {
        let Some(obj) = v.as_object_mut() else { return };
        obj.insert(flag.clone(), Value::Bool(true));
        let Some(Value::Array(a)) = obj.get_mut(key) else {
            return;
        };
        if a.pop().is_none() {
            return;
        }
    }
}

/// Sets `v[key]` when `v` is an object (JSON indexing would panic on any other value).
pub(crate) fn set(v: &mut Value, key: &str, x: Value) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert(key.into(), x);
    }
}

/// The `project` input, or `fort mcp --project`'s default when it is left out (design/09 §2.1).
pub(crate) fn project_or_default(cx: &Cx<'_>, project: Option<String>) -> String {
    let default = cx.mcp.settings.default_project.as_ref();
    project
        .or_else(|| default.map(|p| p.as_str().to_owned()))
        .unwrap_or_default()
}

/// `^[a-z][a-z0-9-]{0,max_rest}$`.
pub(crate) fn slug(s: &str, max_rest: usize) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && s.len() <= max_rest + 1
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

#[cfg(test)]
mod apr_025_tests;
#[cfg(test)]
mod harness_tests;
#[cfg(test)]
mod stop_tests;
#[cfg(test)]
mod tools_edge_tests;
#[cfg(test)]
mod tools_more_tests;
#[cfg(test)]
mod tools_tests;
