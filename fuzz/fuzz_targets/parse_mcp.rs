//! `parse_mcp` (design/02 §5, MCP-001, MCP-005) on arbitrary requests: never panics, and what it
//! accepts keeps the transport and batch rules. The first byte picks the method, the next up to
//! four bytes pick headers from a fixed set, and the rest is the body.

#![no_main]

use fort_warden_inspect::{HttpView, JsonRpcItem, McpMessage, McpRevision, ParseLimits, parse_mcp};
use libfuzzer_sys::fuzz_target;

const METHODS: [&str; 5] = ["POST", "GET", "DELETE", "PUT", "get"];

const HEADERS: [(&str, &str); 12] = [
    ("content-type", "application/json"),
    ("content-type", "text/plain"),
    ("accept", "application/json, text/event-stream"),
    ("accept", "application/json"),
    ("mcp-protocol-version", "2025-03-26"),
    ("mcp-protocol-version", "2025-06-18"),
    ("mcp-protocol-version", "2025-11-25"),
    ("mcp-protocol-version", "2026-07-28"),
    ("mcp-protocol-version", ""),
    ("mcp-protocol-version", "2024-11-05"),
    ("connection", "mcp-protocol-version"),
    ("Content-Type", "application/json; charset=utf-8"),
];

// contract: MCP-005 (parsing never panics on any input)
fuzz_target!(|data: &[u8]| {
    let Some((&m, rest)) = data.split_first() else {
        return;
    };
    let method = METHODS[usize::from(m) % METHODS.len()];
    let count = rest.first().map_or(0, |n| usize::from(*n % 5));
    let picks = rest.get(1..=count).unwrap_or_default();
    let body = rest.get(count + 1..).unwrap_or_default();
    let headers: Vec<(String, String)> = picks
        .iter()
        .map(|p| HEADERS[usize::from(*p) % HEADERS.len()])
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let req = HttpView {
        method,
        headers: &headers,
        body,
    };
    match parse_mcp(&req, &ParseLimits::default()) {
        Ok(McpMessage::ReceiveStream { .. }) => assert!(method == "GET" && body.is_empty()),
        Ok(McpMessage::SessionDelete { .. }) => assert!(method == "DELETE" && body.is_empty()),
        Ok(McpMessage::Batch { revision, items }) => {
            assert_eq!(revision, McpRevision::V2025_03_26);
            assert!((1..=64).contains(&items.len()));
            items.iter().for_each(check_item);
        }
        Ok(McpMessage::Single { item, .. }) => check_item(&item),
        Err(_) => {}
    }
});

/// Every `tools/call` request carries its call; no other request does.
fn check_item(item: &JsonRpcItem) {
    if let JsonRpcItem::Request { method, call, .. } = item {
        assert_eq!(method == "tools/call", call.is_some());
    }
}
