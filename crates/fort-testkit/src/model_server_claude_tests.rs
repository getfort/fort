use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};

use super::{ECHO_TOOL, Responder, SETTINGS_PATHS, answer};

const KEY: &str = "sk-ant-e2e";

/// The Claude Code answer to `method path` with `key` and `body`.
fn cc(method: &Method, path: &str, key: &str, body: &Value) -> Option<super::Answer> {
    let mut h = HeaderMap::new();
    h.insert("x-api-key", HeaderValue::from_str(key).unwrap());
    let raw = serde_json::to_vec(body).unwrap();
    answer(Responder::ClaudeCode, method, path, &h, &raw, KEY)
}

fn message(body: &Value) -> Value {
    let (status, ctype, text) = cc(&Method::POST, "/v1/messages", KEY, body).unwrap();
    assert_eq!((status, ctype), (StatusCode::OK, "application/json"));
    serde_json::from_str(&text).unwrap()
}

fn listing_echo(messages: &Value, stream: bool) -> Value {
    json!({"model": "claude-x", "stream": stream, "messages": messages,
           "tools": [{"name": "Bash"}, {"name": ECHO_TOOL}]})
}

#[test]
fn nothing_changes_until_claude_code_is_set() {
    let mut h = HeaderMap::new();
    h.insert("x-api-key", HeaderValue::from_static(KEY));
    let raw = br#"{"tools":[{"name":"mcp__echo__echo"}]}"#;
    for responder in [Responder::Text, Responder::default()] {
        assert!(answer(responder, &Method::POST, "/v1/messages", &h, raw, KEY).is_none());
        assert!(answer(responder, &Method::GET, SETTINGS_PATHS[0], &h, b"", KEY).is_none());
    }
}

#[test]
fn a_listed_echo_tool_without_a_result_gets_a_tool_use_and_then_text() {
    let first = message(&listing_echo(
        &json!([{"role": "user", "content": "hi"}]),
        false,
    ));
    assert_eq!(
        (&first["stop_reason"], &first["model"]),
        (&json!("tool_use"), &json!("claude-x"))
    );
    assert_eq!(first["content"][0]["name"], ECHO_TOOL);
    let result = json!([{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_e2e01"}]}]);
    let answered = message(&listing_echo(&result, false));
    assert_eq!(
        (&answered["content"][0]["text"], &answered["stop_reason"]),
        (&json!("ok"), &json!("end_turn"))
    );
    let plain = message(&json!({"messages": [{"role": "user", "content": "hi"}]}));
    assert_eq!(plain["content"][0]["type"], "text");
}

#[test]
fn a_streamed_request_gets_the_event_stream_in_order() {
    let (status, ctype, body) = cc(
        &Method::POST,
        "/v1/messages",
        KEY,
        &listing_echo(&json!([]), true),
    )
    .unwrap();
    assert_eq!((status, ctype), (StatusCode::OK, "text/event-stream"));
    let names: Vec<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("event: "))
        .collect();
    let want = [
        "message_start",
        "content_block_start",
        "content_block_delta",
    ];
    assert_eq!(
        names,
        [
            &want[..],
            &["content_block_stop", "message_delta", "message_stop"]
        ]
        .concat()
    );
    let data: Vec<Value> = body
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .map(|d| serde_json::from_str(d).unwrap())
        .collect();
    assert_eq!(data[1]["content_block"]["name"], ECHO_TOOL);
    assert_eq!(data[2]["delta"]["type"], "input_json_delta");
    assert_eq!(data[4]["delta"]["stop_reason"], "tool_use");
}

#[test]
fn the_settings_reads_need_the_key_and_anything_else_falls_back() {
    for path in SETTINGS_PATHS {
        let ok = cc(&Method::GET, path, KEY, &Value::Null).unwrap();
        assert_eq!((ok.0, ok.2.as_str()), (StatusCode::OK, "{}"));
        assert_eq!(
            cc(&Method::GET, path, "wrong", &Value::Null).unwrap().0,
            StatusCode::UNAUTHORIZED
        );
    }
    // A wrong key, a telemetry path or another method: the plain routes answer (401, 404).
    let tools = listing_echo(&json!([]), false);
    assert!(cc(&Method::POST, "/v1/messages", "wrong", &tools).is_none());
    assert!(
        cc(
            &Method::POST,
            "/api/event_logging/v2/batch",
            KEY,
            &json!({})
        )
        .is_none()
    );
    assert!(cc(&Method::GET, "/v1/messages", KEY, &Value::Null).is_none());
}

#[test]
fn a_messages_request_s_tool_names_are_recorded() {
    let body = json!({"tools": [{"name": "Bash"}, {"name": ECHO_TOOL}, {"no": "name"}]});
    assert_eq!(
        super::tool_names(body.to_string().as_bytes()),
        ["Bash", ECHO_TOOL]
    );
    assert!(super::tool_names(b"{}").is_empty());
    assert!(super::tool_names(b"not json").is_empty());
}
