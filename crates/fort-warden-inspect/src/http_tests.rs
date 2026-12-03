use serde_json::Value;

use super::*;
use crate::jsonrpc::JsonRpcItem;
use crate::revision::McpRevisionSel;

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn parse(method: &str, pairs: &[(&str, &str)], body: &[u8]) -> Result<McpMessage, ParseError> {
    let headers = headers(pairs);
    let req = HttpView {
        method,
        headers: &headers,
        body,
    };
    parse_mcp(&req, &ParseLimits::default())
}

const SSE: (&str, &str) = ("accept", "application/json, text/event-stream");
const JSON: (&str, &str) = ("content-type", "application/json");

// contract: MCP-009 (GET and DELETE are transport operations, never calls; a body is refused)
#[test]
fn mcp_009_transport_vectors() {
    let v = |r| ("mcp-protocol-version", r);
    // P1–P5.
    assert_eq!(
        parse("GET", &[SSE], b""),
        Ok(McpMessage::ReceiveStream {
            revision: McpRevision::V2025_03_26
        })
    );
    assert_eq!(parse("GET", &[], b""), Err(ParseError::HttpMethod));
    assert_eq!(
        parse("GET", &[SSE], b"{}"),
        Err(ParseError::BodyOnBodylessMethod)
    );
    assert_eq!(
        parse("DELETE", &[v("2025-11-25")], b""),
        Ok(McpMessage::SessionDelete {
            revision: McpRevision::V2025_11_25
        })
    );
    assert_eq!(
        parse("DELETE", &[v("2026-07-28")], b""),
        Err(ParseError::HttpMethod)
    );
    assert_eq!(
        parse("DELETE", &[], b"{}"),
        Err(ParseError::BodyOnBodylessMethod)
    );
    // The accept media type is matched without case and without parameters.
    for accept in [
        "TEXT/Event-Stream; q=0.9",
        "application/json,text/event-stream",
    ] {
        assert!(
            matches!(
                parse("GET", &[("accept", accept)], b""),
                Ok(McpMessage::ReceiveStream { .. })
            ),
            "{accept}"
        );
    }
    assert_eq!(
        parse("GET", &[("accept", "text/event-streams")], b""),
        Err(ParseError::HttpMethod)
    );
    for method in ["PUT", "PATCH", "get", "post", ""] {
        assert_eq!(
            parse(method, &[JSON], b"{}"),
            Err(ParseError::HttpMethod),
            "{method}"
        );
    }
}

// contract: MCP-001 (a POST is JSON-RPC in UTF-8 `application/json`, or a typed refusal)
#[test]
fn post_content_type_and_size() {
    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    // P17, a missing type, two types; a charset parameter is fine.
    assert_eq!(
        parse("POST", &[("content-type", "text/plain")], ping),
        Err(ParseError::ContentType)
    );
    assert_eq!(parse("POST", &[], ping), Err(ParseError::ContentType));
    assert_eq!(
        parse("POST", &[JSON, JSON], ping),
        Err(ParseError::ContentType)
    );
    assert!(
        parse(
            "POST",
            &[("Content-Type", "Application/JSON; charset=utf-8")],
            ping
        )
        .is_ok()
    );
    // A charset other than UTF-8 is refused: a server decoding it could read another call (#116).
    for ct in [
        r#"application/json; charset="UTF-8""#,
        "application/json;charset=Utf-8 ; boundary=x",
    ] {
        assert!(parse("POST", &[("content-type", ct)], ping).is_ok(), "{ct}");
    }
    for ct in [
        "application/json; charset=utf-7",
        "application/json; charset=UTF-16",
        "application/json; charset=latin1",
        "application/json; charset=",
        "application/json; charset=utf-8; charset=utf-7",
        "application/json; charset=utf-8; charset=utf-8",
        // RFC 2231 extended and continuation forms (Codex gate 3).
        "application/json; charset*=us-ascii''utf-7",
        "application/json; charset*=utf-8''utf-8",
        "application/json; charset*0=utf-7",
        "application/json; charset*0*=us-ascii''utf-7",
        "application/json; CHARSET*=''utf-8",
        "application/json; charset=utf-8; charset*=us-ascii''utf-7",
    ] {
        assert_eq!(
            parse("POST", &[("content-type", ct)], ping),
            Err(ParseError::ContentType),
            "{ct}"
        );
    }
    let headers = headers(&[JSON]);
    let small = ParseLimits {
        max_body_bytes: ping.len() - 1,
        ..ParseLimits::default()
    };
    let req = HttpView {
        method: "POST",
        headers: &headers,
        body: ping,
    };
    assert_eq!(parse_mcp(&req, &small), Err(ParseError::TooLarge));
    // The strict JSON rules apply to the body.
    assert_eq!(
        parse("POST", &[JSON], br#"{"jsonrpc":"2.0","jsonrpc":"2.0"}"#),
        Err(ParseError::DuplicateKey)
    );
}

/// A body for a request the spike recorded only by method (the TS SDK rows).
fn body_for(method: &str) -> String {
    match method {
        "tools/call" => r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#.into(),
        m if m.starts_with("notifications/") => format!(r#"{{"jsonrpc":"2.0","method":"{m}"}}"#),
        m => format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{m}"}}"#),
    }
}

/// The extracted call is the body's `params.name` with all of `params.arguments`.
fn check_call(call: &crate::toolcall::McpToolCall, body: &str, what: &str) {
    let raw: Value = serde_json::from_str(body).unwrap();
    assert_eq!(call.name, raw["params"]["name"].as_str().unwrap(), "{what}");
    let crate::json::JsonValue::Object(args) = &call.arguments else {
        panic!("{what}: arguments not an object");
    };
    let want = raw["params"]["arguments"]
        .as_object()
        .map_or(0, serde_json::Map::len);
    assert_eq!(args.len(), want, "{what}");
    for (k, _) in args {
        assert!(raw["params"]["arguments"].get(k).is_some(), "{what}: {k}");
    }
}

// contract: MCP-001 (the requests real clients sent through OpenShell in the M0 spike parse)
#[test]
fn mcp_001_observed_clients() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/clients.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let requests = doc["requests"].as_array().unwrap();
    // 15 recorded bodies (Claude Code, Python SDK, LangGraph) and 7 TS SDK method rows.
    assert_eq!(requests.len(), 22);
    for r in requests {
        let method = r["method"].as_str().unwrap();
        let mut pairs: Vec<(String, String)> = r["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
            .collect();
        let body = match r["body"].as_str() {
            Some(body) => body.to_owned(),
            // Recorded as method + version only: add what the transport needs.
            None if method == "GET" => {
                pairs.push(("accept".into(), "text/event-stream".into()));
                String::new()
            }
            None => {
                pairs.push(("content-type".into(), "application/json".into()));
                body_for(r["jsonrpc_method"].as_str().unwrap())
            }
        };
        let req = HttpView {
            method,
            headers: &pairs,
            body: body.as_bytes(),
        };
        let got = parse_mcp(&req, &ParseLimits::default());
        let what = format!("{} {} {:?}", r["client"], method, got);
        match got {
            Ok(McpMessage::ReceiveStream { revision }) => {
                assert_eq!(revision, McpRevision::V2025_11_25, "{what}");
            }
            Ok(McpMessage::Single { revision, item }) => {
                let want = if item.method() == Some("initialize") {
                    McpRevisionSel::Initialization
                } else {
                    McpRevisionSel::Selected(McpRevision::V2025_11_25)
                };
                assert_eq!(revision, want, "{what}");
                if let JsonRpcItem::Request { method, call, .. } = &item {
                    assert_eq!(method == "tools/call", call.is_some(), "{what}");
                }
                if let JsonRpcItem::Request {
                    call: Some(call), ..
                } = &item
                {
                    check_call(call, &body, &what);
                }
            }
            _ => panic!("{what}"),
        }
    }
}
