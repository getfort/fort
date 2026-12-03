use super::*;
use crate::http::{HttpView, parse_mcp};
use crate::jsonrpc::{JsonRpcItem, McpMessage};

fn call(params: &str) -> Result<McpToolCall, ParseError> {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{params}}}"#);
    let headers = [("content-type".to_owned(), "application/json".to_owned())];
    let req = HttpView {
        method: "POST",
        headers: &headers,
        body: body.as_bytes(),
    };
    match parse_mcp(&req, &ParseLimits::default())? {
        McpMessage::Single {
            item: JsonRpcItem::Request {
                call: Some(call), ..
            },
            ..
        } => Ok(call),
        other => panic!("{other:?}"),
    }
}

// contract: ENF-021 (a tools/call `params` key other than name, arguments and _meta is refused)
#[test]
fn enf_021_params_extra_keys_rejected() {
    // R7.
    assert_eq!(
        call(r#"{"name":"x","arguments":{},"task":{"ttl":1000}}"#),
        Err(ParseError::ToolCallParamsUnsupported)
    );
    for extra in [
        r#""cursor":"c""#,
        r#""label":"y""#,
        r#""":1"#,
        r#""_meta ":{}"#,
    ] {
        let params = format!(r#"{{"name":"x",{extra}}}"#);
        assert_eq!(
            call(&params),
            Err(ParseError::ToolCallParamsUnsupported),
            "{params}"
        );
    }
    let ok = call(r#"{"_meta":{"progressToken":7},"name":"x","arguments":{"a":1}}"#).unwrap();
    assert_eq!(ok.name, "x");
    assert_eq!(
        ok.arguments,
        JsonValue::Object(vec![("a".into(), JsonValue::Number(1.0))])
    );
}

#[test]
fn tool_call_shape_and_name_rules() {
    // R8, the length edge, and characters outside the rule.
    assert_eq!(call(r#"{"name":"rm -rf"}"#), Err(ParseError::ToolName));
    let name = |n: usize| format!(r#"{{"name":"{}"}}"#, "a".repeat(n));
    assert_eq!(call(&name(129)), Err(ParseError::ToolName));
    assert_eq!(call(&name(128)).unwrap().name.len(), 128);
    for bad in ["", "a/b", "é", "a b"] {
        assert_eq!(
            call(&format!(r#"{{"name":"{bad}"}}"#)),
            Err(ParseError::ToolName),
            "{bad}"
        );
    }
    assert_eq!(
        call(r#"{"name":"db.query_v-2"}"#).unwrap().name,
        "db.query_v-2"
    );
    // `params` and `arguments` shapes, through `parse_mcp`.
    for params in [
        "null",
        "1",
        "[]",
        r#""x""#,
        "{}",
        r#"{"name":1}"#,
        r#"{"name":null}"#,
        r#"{"name":"x","arguments":null}"#,
        r#"{"name":"x","arguments":[]}"#,
        r#"{"name":"x","arguments":"a=1"}"#,
    ] {
        assert_eq!(call(params), Err(ParseError::ToolCallShape), "{params}");
    }
    // Absent `params` too; absent `arguments` is `{}`.
    let headers = [("content-type".to_owned(), "application/json".to_owned())];
    let req = HttpView {
        method: "POST",
        headers: &headers,
        body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#,
    };
    assert_eq!(
        parse_mcp(&req, &ParseLimits::default()),
        Err(ParseError::ToolCallShape)
    );
    assert_eq!(
        call(r#"{"name":"list_pods"}"#).unwrap().arguments,
        JsonValue::Object(Vec::new())
    );
}
