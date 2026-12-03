use super::*;
use crate::http::{HttpView, parse_mcp};
use crate::jsonrpc::JsonRpcId;
use crate::limits::ParseLimits;

fn post(version: &[&str], body: &str) -> Result<McpMessage, ParseError> {
    let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
    headers.extend(version.iter().map(|v| (HEADER.to_owned(), (*v).to_owned())));
    let req = HttpView {
        method: "POST",
        headers: &headers,
        body: body.as_bytes(),
    };
    parse_mcp(&req, &ParseLimits::default())
}

const CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#;
const INIT: &str =
    r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;

fn selected(revision: McpRevision) -> McpRevisionSel {
    McpRevisionSel::Selected(revision)
}

fn revision_of(got: &Result<McpMessage, ParseError>) -> Option<McpRevisionSel> {
    match got {
        Ok(McpMessage::Single { revision, .. }) => Some(*revision),
        Ok(McpMessage::Batch { revision, .. }) => Some(selected(*revision)),
        _ => None,
    }
}

// contract: MCP-008 (header selection as OpenShell v0.1.5)
#[test]
fn mcp_008_revision_vectors() {
    // No header → 2025-03-26; each exact value → its revision.
    assert_eq!(
        revision_of(&post(&[], CALL)),
        Some(selected(McpRevision::V2025_03_26))
    );
    for r in [
        McpRevision::V2025_06_18,
        McpRevision::V2025_11_25,
        McpRevision::V2026_07_28,
    ] {
        assert_eq!(revision_of(&post(&[r.as_str()], CALL)), Some(selected(r)));
    }
    // P15, P16; empty, a list, padding.
    assert_eq!(
        post(&["2025-11-25", "2025-11-25"], CALL),
        Err(ParseError::VersionHeader)
    );
    assert_eq!(
        post(&["2024-11-05"], CALL),
        Err(ParseError::UnsupportedVersion("2024-11-05".into()))
    );
    assert_eq!(post(&[""], CALL), Err(ParseError::VersionHeader));
    assert_eq!(post(&[" \t"], CALL), Err(ParseError::VersionHeader));
    assert_eq!(
        post(&["2025-11-25, 2025-06-18"], CALL),
        Err(ParseError::VersionHeader)
    );
    assert_eq!(
        revision_of(&post(&[" 2025-11-25\t"], CALL)),
        Some(selected(McpRevision::V2025_11_25))
    );
    assert_eq!(
        post(&["2025-11-25 x"], CALL),
        Err(ParseError::UnsupportedVersion("2025-11-25 x".into()))
    );
    // Header names compare without case; a connection-nominated header is refused.
    let named = [
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("MCP-Protocol-Version".to_owned(), "2025-06-18".to_owned()),
    ];
    let req = |h: &[(String, String)]| {
        parse_mcp(
            &HttpView {
                method: "POST",
                headers: h,
                body: CALL.as_bytes(),
            },
            &ParseLimits::default(),
        )
    };
    assert_eq!(
        revision_of(&req(&named)),
        Some(selected(McpRevision::V2025_06_18))
    );
    let mut nominated = named.to_vec();
    nominated.push((
        "connection".into(),
        "keep-alive, MCP-Protocol-Version".into(),
    ));
    assert_eq!(req(&nominated), Err(ParseError::VersionHeader));
}

// contract: MCP-008 (batches only under 2025-03-26, 1–64 items, no initialize)
#[test]
fn mcp_008_batch_rules() {
    let two = format!("[{CALL},{CALL}]");
    // P6, P7.
    assert!(matches!(
        post(&[], &two),
        Ok(McpMessage::Batch { revision: McpRevision::V2025_03_26, ref items }) if items.len() == 2
    ));
    for r in ["2025-06-18", "2025-11-25", "2026-07-28"] {
        assert_eq!(post(&[r], &two), Err(ParseError::BatchNotAllowed), "{r}");
    }
    // P10, and an initialize notification too.
    assert_eq!(
        post(&[], &format!("[{CALL},{INIT}]")),
        Err(ParseError::InitializeInBatch)
    );
    assert_eq!(
        post(
            &[],
            &format!(r#"[{CALL},{{"jsonrpc":"2.0","method":"initialize"}}]"#)
        ),
        Err(ParseError::InitializeInBatch)
    );
}

// contract: MCP-008 (initialize negotiates in the body, except for 2026-07-28; `_meta` agrees)
#[test]
fn mcp_008_initialize_and_meta() {
    // P14: no header, and any legacy header, is initialization.
    for v in [&[][..], &["2025-11-25"], &["2025-03-26"]] {
        assert_eq!(
            revision_of(&post(v, INIT)),
            Some(McpRevisionSel::Initialization)
        );
    }
    // A 2026-07-28 header or `_meta` takes no exemption.
    assert_eq!(
        revision_of(&post(&["2026-07-28"], INIT)),
        Some(selected(McpRevision::V2026_07_28))
    );
    let modern = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
    assert_eq!(
        post(&[], modern),
        Err(ParseError::UnsupportedVersion("2026-07-28".into()))
    );
    assert_eq!(
        revision_of(&post(&["2026-07-28"], modern)),
        Some(selected(McpRevision::V2026_07_28))
    );
    // An initialize notification is not initialization.
    assert_eq!(
        revision_of(&post(&[], r#"{"jsonrpc":"2.0","method":"initialize"}"#)),
        Some(selected(McpRevision::V2025_03_26))
    );
    // P19, a non-string version, and a batch item.
    let meta = |v: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":{v}}}}}}}"#
        )
    };
    assert_eq!(
        post(&["2025-11-25"], &meta(r#""2025-06-18""#)),
        Err(ParseError::UnsupportedVersion("2025-06-18".into()))
    );
    assert_eq!(
        post(&["2025-11-25"], &meta("1")),
        Err(ParseError::UnsupportedVersion(String::new()))
    );
    assert!(post(&["2025-11-25"], &meta(r#""2025-11-25""#)).is_ok());
    assert_eq!(
        post(&[], &format!("[{CALL},{}]", meta(r#""2025-11-25""#))),
        Err(ParseError::UnsupportedVersion("2025-11-25".into()))
    );
    // A tools/call request carries its own `_meta` (MCP progress tokens): it is checked too.
    let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":"2025-03-26"}}}"#;
    assert_eq!(
        post(&["2025-11-25"], call),
        Err(ParseError::UnsupportedVersion("2025-03-26".into()))
    );
    let Ok(McpMessage::Single { item, .. }) = post(&["2025-03-26"], call) else {
        panic!("not a single item");
    };
    assert!(matches!(
        item,
        JsonRpcItem::Request {
            id: JsonRpcId::Int(3),
            ..
        }
    ));
}
