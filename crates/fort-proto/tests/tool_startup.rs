//! Additive selector compatibility; no captured output enters Debug.
use fort_proto::v1::{GetToolLogsRequest, GetToolLogsResponse, get_tool_logs_response::Part};
use prost::Message;

#[test]
fn api_003_startup_wire_defaults() {
    // contract: API-003
    let old = GetToolLogsRequest::decode(&b"\x0a\x01x"[..]).unwrap();
    assert!(!old.failed_startup);
    let selected = GetToolLogsRequest {
        failed_startup: true,
        ..old
    };
    assert!(selected.encode_to_vec().windows(2).any(|b| b == [0x28, 1]));
    let old = GetToolLogsResponse::decode(&b"\x0a\x01x"[..]).unwrap();
    assert!(!old.failed_startup);
    let selected = GetToolLogsResponse {
        failed_startup: true,
        ..old
    };
    assert!(selected.encode_to_vec().windows(2).any(|b| b == [0x18, 1]));
}

#[test]
fn sec_002_selected_output_debug_is_redacted() {
    // contract: SEC-002
    let response = GetToolLogsResponse {
        part: Some(Part::Chunk(b"synthetic-output-marker".to_vec())),
        failed_startup: true,
    };
    assert!(!format!("{response:?}").contains("synthetic-output-marker"));
}
