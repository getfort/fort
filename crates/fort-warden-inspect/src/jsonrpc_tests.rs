use super::*;
use crate::http::{HttpView, parse_mcp};

fn post(body: &str) -> Result<McpMessage, ParseError> {
    let headers = [("content-type".to_owned(), "application/json".to_owned())];
    let req = HttpView {
        method: "POST",
        headers: &headers,
        body: body.as_bytes(),
    };
    parse_mcp(&req, &ParseLimits::default())
}

fn single(body: &str) -> JsonRpcItem {
    match post(body) {
        Ok(McpMessage::Single { item, .. }) => item,
        other => panic!("{body}: {other:?}"),
    }
}

const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

// contract: MCP-001 (single items and 1–64 item batches parse; everything else is refused, typed)
#[test]
fn mcp_001_parse_vectors() {
    // P8, P9, and the 64-item edge.
    let batch = |n: usize| format!("[{}]", vec![PING; n].join(","));
    assert_eq!(post(&batch(65)), Err(ParseError::BatchTooLarge));
    assert_eq!(post("[]"), Err(ParseError::EmptyBatch));
    assert!(
        matches!(post(&batch(64)), Ok(McpMessage::Batch { ref items, .. }) if items.len() == 64)
    );
    // P11, P12, P13.
    assert_eq!(
        single(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        JsonRpcItem::Notification {
            method: "notifications/initialized".into(),
            params: None
        }
    );
    assert_eq!(
        post(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}"#),
        Err(ParseError::ToolCallNotification)
    );
    assert_eq!(
        single(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#),
        JsonRpcItem::Response {
            id: JsonRpcId::Int(9),
            is_error: false
        }
    );
    assert_eq!(
        single(r#"{"jsonrpc":"2.0","id":"s","error":{"code":-1,"message":"m"}}"#),
        JsonRpcItem::Response {
            id: JsonRpcId::Str("s".into()),
            is_error: true
        }
    );
    // A request keeps its params.
    assert!(matches!(
        single(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"c"}}"#),
        JsonRpcItem::Request {
            call: None,
            params: Some(JsonValue::Object(_)),
            ..
        }
    ));
}

// contract: MCP-001 (ids: strings up to 256 bytes or integers within ±2^53 − 1)
#[test]
fn mcp_001_ids() {
    let with_id = |id: &str| format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#);
    // P18 and other non-ids.
    for id in ["null", "1.5", "true", "{}", "[]", "-0.5"] {
        assert_eq!(post(&with_id(id)), Err(ParseError::BadId), "{id}");
    }
    let long = format!(r#""{}""#, "a".repeat(257));
    assert_eq!(post(&with_id(&long)), Err(ParseError::BadId));
    let edge = format!(r#""{}""#, "a".repeat(256));
    assert!(post(&with_id(&edge)).is_ok());
    for (id, want) in [
        ("9007199254740991", 9_007_199_254_740_991),
        ("-9007199254740991", -9_007_199_254_740_991),
        ("0", 0),
        ("1e3", 1000),
    ] {
        assert!(
            matches!(single(&with_id(id)), JsonRpcItem::Request { id: JsonRpcId::Int(n), .. } if n == want),
            "{id}"
        );
    }
    assert_eq!(
        post(r#"{"jsonrpc":"2.0","id":null,"result":{}}"#),
        Err(ParseError::BadId)
    );
}

// contract: MCP-001 (anything that is not exactly a request, notification or response)
#[test]
fn mcp_001_not_json_rpc() {
    let not = [
        "1",
        r#""ping""#,
        "[1]",
        r#"{"id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0"}"#,
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#,
        r#"{"jsonrpc":"2.0","method":"ping","result":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":""}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":7}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":"p"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/x","params":null}"#,
        r#"{"jsonrpc":"2.0","result":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{},"params":{}}"#,
        // Members JSON-RPC does not define (#116): a case-insensitive server could read them.
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","Params":{"name":"x"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","x":1}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized","ID":1}"#,
        r#"{"jsonrpc":"2.0","id":9,"result":{},"Error":{}}"#,
    ];
    for body in not {
        assert_eq!(post(body), Err(ParseError::NotJsonRpc), "{body}");
    }
    // `Method` beside `method` is already a duplicate key ignoring case (SPA-329).
    assert_eq!(
        post(r#"{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}"#),
        Err(ParseError::DuplicateKey)
    );
    for version in [r#""1.0""#, "2", "null"] {
        let body = format!(r#"{{"jsonrpc":{version},"id":1,"method":"ping"}}"#);
        assert_eq!(post(&body), Err(ParseError::BadJsonRpcVersion), "{version}");
    }
    let method = |n: usize| format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{}"}}"#, "m".repeat(n));
    assert_eq!(post(&method(129)), Err(ParseError::MethodTooLong));
    assert!(post(&method(128)).is_ok());
    // One bad item refuses the batch.
    assert_eq!(post(&format!("[{PING},1]")), Err(ParseError::NotJsonRpc));
}
