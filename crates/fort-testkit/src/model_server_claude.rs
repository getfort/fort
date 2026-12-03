//! Claude Code against the fake model server (M18b, the enforcement e2e suite): a stateless
//! rule per request, so concurrent Claude Code clients never take each other's answers. Set with
//! [`super::FakeModelServer::set_anthropic_responder`]; nothing changes until then.

use std::fmt::Write as _;

use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};

/// How the fake answers Anthropic Messages requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Responder {
    /// The plain `ok` message (the default).
    #[default]
    Text,
    /// Claude Code: a request that lists [`ECHO_TOOL`] and carries no `tool_result` yet gets a
    /// `tool_use` of it; any other gets the text `ok`. `"stream": true` gets the event stream
    /// (`message_start` … `message_stop`). `GET /api/claude_code/settings` and
    /// `/api/claude_code/policy_limits` get 200 `{}`. Every answer needs the configured key.
    ClaudeCode,
}

/// The MCP tool Claude Code names for the relay's `echo` server.
pub const ECHO_TOOL: &str = "mcp__echo__echo";

/// The two settings reads Claude Code makes with the telemetry opt-outs set (L-I11).
pub const SETTINGS_PATHS: [&str; 2] = [
    "/api/claude_code/settings",
    "/api/claude_code/policy_limits",
];

/// One answer: status, content type and body.
pub type Answer = (StatusCode, &'static str, String);

/// The answer under `responder`, or `None` to fall back to the plain routes (including the
/// 401 for a wrong key, which [`super::route`] gives).
pub fn answer(
    responder: Responder,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
    key: &str,
) -> Option<Answer> {
    if responder != Responder::ClaudeCode {
        return None;
    }
    let key_ok = headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some(key);
    if *method == Method::GET && SETTINGS_PATHS.contains(&path) {
        return Some(if key_ok {
            (StatusCode::OK, "application/json", "{}".to_owned())
        } else {
            (
                StatusCode::UNAUTHORIZED,
                "application/json",
                "{}".to_owned(),
            )
        });
    }
    if *method != Method::POST || path != "/v1/messages" || !key_ok {
        return None;
    }
    let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let tool = wants_tool(&req);
    let (block, stop) = if tool {
        (
            json!({"type": "tool_use", "id": TOOL_USE_ID, "name": ECHO_TOOL, "input": tool_input()}),
            "tool_use",
        )
    } else {
        (json!({"type": "text", "text": "ok"}), "end_turn")
    };
    let model = req
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("claude-e2e");
    if req.get("stream").and_then(Value::as_bool) == Some(true) {
        return Some((
            StatusCode::OK,
            "text/event-stream",
            stream(model, tool, stop),
        ));
    }
    let msg = json!({
        "id": "msg_e2e", "type": "message", "role": "assistant", "model": model,
        "content": [block], "stop_reason": stop, "stop_sequence": null,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    });
    Some((StatusCode::OK, "application/json", msg.to_string()))
}

const TOOL_USE_ID: &str = "toolu_e2e01";

/// The scripted `tool_use`'s input.
fn tool_input() -> Value {
    json!({"text": "hi"})
}

/// The names in a request body's `tools` (none when it has none or is not JSON).
pub(super) fn tool_names(body: &[u8]) -> Vec<String> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("tools").and_then(Value::as_array).cloned())
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// Whether the request lists the echo tool and has no `tool_result` block yet.
fn wants_tool(req: &Value) -> bool {
    let lists = req.get("tools").and_then(Value::as_array).is_some_and(|t| {
        t.iter()
            .any(|t| t.get("name").and_then(Value::as_str) == Some(ECHO_TOOL))
    });
    let answered = req
        .get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("content").and_then(Value::as_array))
        .flatten()
        .any(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"));
    lists && !answered
}

/// The Messages event stream for one content block: the echo `tool_use`, or the text `ok`.
fn stream(model: &str, tool: bool, stop: &str) -> String {
    let (start_block, delta) = if tool {
        (
            json!({"type": "tool_use", "id": TOOL_USE_ID, "name": ECHO_TOOL, "input": {}}),
            json!({"type": "input_json_delta", "partial_json": tool_input().to_string()}),
        )
    } else {
        (
            json!({"type": "text", "text": ""}),
            json!({"type": "text_delta", "text": "ok"}),
        )
    };
    let events = [
        (
            "message_start",
            json!({"type": "message_start", "message": {
            "id": "msg_e2e", "type": "message", "role": "assistant", "model": model,
            "content": [], "stop_reason": null, "stop_sequence": null,
            "usage": {"input_tokens": 1, "output_tokens": 1}}}),
        ),
        (
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block": start_block}),
        ),
        (
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": delta}),
        ),
        (
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        (
            "message_delta",
            json!({"type": "message_delta",
            "delta": {"stop_reason": stop, "stop_sequence": null}, "usage": {"output_tokens": 1}}),
        ),
        ("message_stop", json!({"type": "message_stop"})),
    ];
    let mut out = String::new();
    for (name, data) in &events {
        let _ = write!(out, "event: {name}\ndata: {data}\n\n");
    }
    out
}

#[cfg(test)]
#[path = "model_server_claude_tests.rs"]
mod tests;
