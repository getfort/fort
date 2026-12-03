//! `stop_agent`'s `runtime_stop_pending` (SPA-364, design/09 §2.5): the daemon's `!already`,
//! so `false` means "already stopped before this call", never "the sandbox stopped".

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use fort_testkit::mcp_client::ClientOptions;
use serde_json::{Value, json};
use tonic::Code;

use super::harness_tests::{AGENT_ID, FakeDaemon, start};
use super::schema;

/// Every key of `out` is a property of `stop_agent`'s output schema, and every required key
/// is there.
fn fits_schema(out: &Value) {
    let tool = schema::stop_agent();
    let s = tool.output_schema.unwrap();
    let props = s["properties"].as_object().unwrap();
    for key in out.as_object().unwrap().keys() {
        assert!(props.contains_key(key), "{key} is not in the output schema");
    }
    for key in s["required"].as_array().unwrap() {
        assert!(out.get(key.as_str().unwrap()).is_some(), "{key} missing");
    }
}

#[tokio::test]
async fn stop_agent_reports_runtime_stop_pending() {
    let d = FakeDaemon::new();
    *d.remember_stops.lock().unwrap() = true;
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let first = h.ok("stop_agent", json!({"agent": "ops/sre"})).await;
    assert_eq!(first["stopped"], true);
    assert_eq!(first["already_stopped"], false);
    assert_eq!(
        first["runtime_stop_pending"], true,
        "this call engaged the stop"
    );
    fits_schema(&first);
    // The sandbox still runs (status `running`): `false` says only "already stopped".
    let again = h.ok("stop_agent", json!({"agent": "ops/sre"})).await;
    assert_eq!(again["agent"]["status"], "running");
    assert_eq!(again["already_stopped"], true);
    assert_eq!(again["runtime_stop_pending"], false);
    fits_schema(&again);
    // By id without agents:read: the field is still reported; already_stopped is unknown.
    let d = FakeDaemon::new();
    d.fail_with("get_agent", Code::PermissionDenied);
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let by_id = h.ok("stop_agent", json!({"agent": AGENT_ID})).await;
    assert_eq!(by_id["runtime_stop_pending"], true);
    assert!(by_id.get("already_stopped").is_none());
    fits_schema(&by_id);
}
