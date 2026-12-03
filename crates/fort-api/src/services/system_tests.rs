//! M08h tests (see docs/plans/M08h/impl-plan.md): `SystemService`'s `Health`, `GetAuthConfig`,
//! `GetRuntimeInfo` and `GetStats` through `router()`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_config::auth::OidcIssuer;
use fort_core::TimestampMs;
use fort_core::identity::{Permission, Scope};
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, ENTRY_VERSION, EntryCore, Hash32, SealedEntry, Seq, StreamId};
use fort_core::runtime::{RuntimeError, RuntimeExtension, RuntimeInfo};
use fort_proto::v1::{
    GetAuthConfigRequest, GetAuthConfigResponse, GetRuntimeInfoRequest, GetRuntimeInfoResponse,
    GetStatsRequest, GetStatsResponse, HealthRequest, HealthResponse, ServingStatus,
};
use fort_store::repos::LedgerRepo;
use fort_store::types::AppendBatch;
use fort_testkit::repos::FakeStore;
use fort_testkit::runtime::RuntimeMethod;
use serde_json::json;

use super::state::RuntimeStatus;
use super::system_stats::baseline;
use super::test_world::{World, world, world_config};
use crate::Readiness;
use crate::watch::{parse_resume, resume_token};

const HEALTH: &str = "/fort.v1.SystemService/Health";
const AUTH: &str = "/fort.v1.SystemService/GetAuthConfig";
const INFO: &str = "/fort.v1.SystemService/GetRuntimeInfo";
const STATS: &str = "/fort.v1.SystemService/GetStats";

const T0: i64 = 1_700_000_000_000;
const AGENT_A: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const AGENT_B: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9D";

/// A world whose caller 1 holds `system:read` globally.
fn reader(w: World) -> World {
    w.authz.grant(1, Permission::SystemRead, Scope::Global);
    w
}

/// `kind` entry `seq` of `stream` at `ts`, chained by hash `[seq; 32]` (the fake checks only
/// seq and chain). A decision body is a one-item `tools/call` deny.
fn entry(stream: &str, seq: u8, kind: &str, ts: i64) -> SealedEntry {
    let hex = |b: u8| Hash32::from_bytes([b; 32]).to_string();
    let server = json!({"host": "h", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"});
    let body = if kind == "global_policy_cleared" {
        json!({"kind": kind, "payload": {}})
    } else {
        json!({"kind": kind, "payload": {"batch": false,
            "decision_id": "01JB2K70000000000000000D01", "http_method": "POST",
            "latency_us": 840, "request_id": "r-1", "sandbox_id": "sbx-1", "server": server,
            "transport": "post", "items": [{"call_hash": hex(seq), "index": 0, "kind": "call",
                "method": "tools/call", "rule_ids": ["ops.deny"], "tool": "t",
                "verdict": "deny"}]}})
    };
    let body: EntryBody = serde_json::from_value(body).unwrap();
    let stream_id = StreamId::new(stream).unwrap();
    let core = EntryCore {
        v: ENTRY_VERSION,
        payload_version: 1,
        stream_id,
        seq: Seq::new(u64::from(seq)).unwrap(),
        ts: TimestampMs::from_millis(ts),
        prev_hash: Hash32::from_bytes([seq - 1; 32]),
        actor: Actor::System {},
        decision: None,
        body,
    };
    SealedEntry {
        jcs: serde_json::to_vec(&core).unwrap(),
        core,
        hash: Hash32::from_bytes([seq; 32]),
    }
}

async fn append(store: &FakeStore, entries: Vec<SealedEntry>) {
    let batch = AppendBatch {
        entries: entries.into_iter().map(|e| (e, None)).collect(),
        ..AppendBatch::default()
    };
    store.append_batch(&batch).await.unwrap();
}

async fn stats(w: &World) -> GetStatsResponse {
    w.unary(STATS, &GetStatsRequest {}).await.unwrap()
}

// GetStats counts gate decisions by per-stream seq from the boot heads: decisions before boot
// are not counted, decisions after boot are (on a known stream and on a new one), a decision
// stamped two minutes in the past after a clock jump is still counted, and none twice.
#[tokio::test]
async fn stats_count_gate_decisions() {
    let w = reader(world());
    append(
        &w.store,
        vec![
            entry("system", 1, "global_policy_cleared", T0),
            entry(AGENT_A, 1, "tool_call_decided", T0 + 1),
            entry(AGENT_A, 2, "mcp_decided", T0 + 2),
        ],
    )
    .await;
    baseline(&w.deps.services_handle().unwrap().0).await;
    assert_eq!(
        stats(&w).await.gate_decisions_since_boot,
        0,
        "decisions before boot are not counted"
    );

    append(
        &w.store,
        vec![
            entry("system", 2, "global_policy_cleared", T0 + 10),
            entry(AGENT_A, 3, "tool_call_decided", T0 + 11),
            entry(AGENT_B, 1, "mcp_decided", T0 + 12),
        ],
    )
    .await;
    let got = stats(&w).await;
    assert_eq!(
        got.gate_decisions_since_boot, 2,
        "decisions after boot count"
    );
    assert_eq!((got.ledger_entries, got.ledger_streams), (6, 3));

    // The clock jumps back two minutes: the entry's ts is before every other, its seq is not.
    append(
        &w.store,
        vec![entry(AGENT_A, 4, "tool_call_decided", T0 - 120_000)],
    )
    .await;
    assert_eq!(stats(&w).await.gate_decisions_since_boot, 3);
    assert_eq!(
        stats(&w).await.gate_decisions_since_boot,
        3,
        "nothing is counted twice"
    );
}

// GetStats on an empty store: zero counts and the boot time.
#[tokio::test]
async fn stats_empty_store_reports_boot_time() {
    let w = reader(world());
    let got = stats(&w).await;
    assert!(got.agents_by_state.is_empty());
    assert_eq!(
        (got.projects, got.tool_servers, got.approvals_pending),
        (0, 0, 0)
    );
    assert_eq!(got.boot_time.unwrap().seconds, 1_700_000_000);
}

// GetRuntimeInfo merges `Runtime::info` with the reconciler's status: a global policy in force
// is reported, with the last contact.
#[tokio::test]
async fn runtime_info_reports_global_policy() {
    let w = reader(world());
    w.runtime.set_info(RuntimeInfo {
        runtime: "openshell",
        version: "0.1.5".to_owned(),
        compute_driver: "docker".to_owned(),
        extensions: vec![RuntimeExtension {
            name: "fort-gate".to_owned(),
            version: "1".to_owned(),
        }],
        governed: false,
        missing: vec!["supervisor_middleware".to_owned()],
    });
    *w.status.0.lock().unwrap() = RuntimeStatus {
        connected: true,
        last_contact: Some(TimestampMs::from_millis(T0)),
        last_error: None,
        global_policy_active: true,
    };
    let got: GetRuntimeInfoResponse = w.unary(INFO, &GetRuntimeInfoRequest {}).await.unwrap();
    assert!(got.connected && got.global_policy_active);
    assert!(!got.governed);
    assert_eq!(got.missing_extensions, ["supervisor_middleware"]);
    assert_eq!(
        (got.runtime.as_str(), got.gateway_version.as_str()),
        ("openshell", "0.1.5")
    );
    assert_eq!(got.compute_driver, "docker");
    assert_eq!(got.extensions[0].implementation_name, "fort-gate");
    assert_eq!(got.last_contact_time.unwrap().seconds, T0 / 1000);
    assert!(got.last_error.is_empty());
}

// GetRuntimeInfo with the runtime unreachable: not connected, a fixed error text, and the
// reconciler's view still reported.
#[tokio::test]
async fn runtime_info_unreachable() {
    let w = reader(world());
    let err = RuntimeError::Unavailable {
        retry_after: Duration::from_secs(1),
    };
    w.runtime.fail_next(RuntimeMethod::Info, err, 1);
    w.status.0.lock().unwrap().global_policy_active = true;
    let got: GetRuntimeInfoResponse = w.unary(INFO, &GetRuntimeInfoRequest {}).await.unwrap();
    assert!(!got.connected && !got.governed);
    assert_eq!(got.last_error, "runtime unreachable");
    assert!(got.global_policy_active);
    assert!(got.runtime.is_empty() && got.extensions.is_empty());
}

// Health.boot_id is the agent hub's boot: a WatchAgents resume token of this boot parses
// against it. The status follows readiness.
#[tokio::test]
async fn health_boot_id_matches_resume_token() {
    let w = world();
    let got: HealthResponse = w.unary(HEALTH, &HealthRequest {}).await.unwrap();
    assert_eq!(got.status, i32::from(ServingStatus::Starting));
    assert_eq!(got.version, env!("CARGO_PKG_VERSION"));
    let boot = w.deps.services_handle().unwrap().0.boot();
    let token = resume_token(boot, 7);
    assert_eq!(parse_resume(&token, got.boot_id.parse().unwrap()), Some(7));
    assert!(token.starts_with(&format!("{}.", got.boot_id)));

    w.deps.readiness.send_replace(Readiness::Ready);
    let got: HealthResponse = w.unary(HEALTH, &HealthRequest {}).await.unwrap();
    assert_eq!(got.status, i32::from(ServingStatus::Serving));
    w.deps
        .readiness
        .send_replace(Readiness::NotReady("store_write_probe"));
    let got: HealthResponse = w.unary(HEALTH, &HealthRequest {}).await.unwrap();
    assert_ne!(got.status, i32::from(ServingStatus::Serving));
}

fn corp() -> OidcIssuer {
    serde_json::from_value(json!({
        "name": "corp",
        "issuer": "https://idp.example.com",
        "client_id": "fort-cli",
        "audience": "aud-private-value",
        "required_groups": ["group-private-value"],
        "step_up_params": {"acr_values": "param-private-value"},
        "default": true,
    }))
    .unwrap()
}

// GetAuthConfig returns each issuer's public fields only: no audience, group rule or step-up
// parameter reaches an unauthenticated caller.
#[tokio::test]
async fn auth_config_has_no_secrets() {
    let mut config = DaemonConfig::default();
    config.auth.oidc.issuers = vec![corp()];
    let w = world_config(Arc::new(FakeStore::new()), config);
    let got: GetAuthConfigResponse = w.unary(AUTH, &GetAuthConfigRequest {}).await.unwrap();
    assert_eq!(got.issuers.len(), 1);
    let i = &got.issuers[0];
    assert_eq!(
        (i.name.as_str(), i.issuer.as_str(), i.client_id.as_str()),
        ("corp", "https://idp.example.com", "fort-cli")
    );
    assert!(i.default);
    assert_eq!(i.bearer, "id_token");
    assert!(i.scopes.contains(&"openid".to_owned()));
    let text = format!("{got:?}");
    for private in [
        "aud-private-value",
        "group-private-value",
        "param-private-value",
    ] {
        assert!(!text.contains(private), "{private} leaked");
    }
}

// GetAuthConfig with no issuer configured: an empty list (OIDC disabled).
#[tokio::test]
async fn auth_config_empty_without_oidc() {
    let w = world();
    let got: GetAuthConfigResponse = w.unary(AUTH, &GetAuthConfigRequest {}).await.unwrap();
    assert!(got.issuers.is_empty());
}
