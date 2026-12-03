#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt as _;

use super::*;

async fn get(app: Router, path: &str) -> (StatusCode, String) {
    let resp = app
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

struct Extra;

impl MetricsSource for Extra {
    fn render(&self) -> String {
        "fort_reconciler_queue_depth 3\n".into()
    }
}

#[tokio::test]
async fn health_and_metrics_endpoints() {
    let (tx, rx) = watch::channel(Readiness::Starting);
    let app = health_routes(rx, ReadyDetails::default());
    assert_eq!(
        get(app.clone(), "/healthz").await,
        (StatusCode::OK, "ok".into())
    );
    let (code, body) = get(app.clone(), "/readyz").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, r#"{"status":"not_ready","reason":"starting"}"#);
    tx.send_replace(Readiness::Ready);
    assert_eq!(get(app.clone(), "/readyz").await.0, StatusCode::OK);
    tx.send_replace(Readiness::NotReady("store_write_probe"));
    assert!(get(app, "/readyz").await.1.contains("store_write_probe"));

    let m = Arc::new(ApiMetrics::new(
        "0.1.0",
        "v0.1.5",
        TimestampMs::from_millis(1_700_000_000_000),
    ));
    m.request("/fort.v1.AgentService/GetAgent", tonic::Code::Ok, 0.02);
    m.request(
        "/attacker/controlled\"path",
        tonic::Code::Unimplemented,
        0.001,
    );
    m.denied(Permission::AgentsRead);
    m.streams("WatchAgents", 1);
    let (code, text) = get(metrics_routes(m, vec![Arc::new(Extra)]), "/metrics").await;
    assert_eq!(code, StatusCode::OK);
    for line in [
        r#"fort_build_info{version="0.1.0",openshell_version="v0.1.5"} 1"#,
        "fort_start_time_seconds 1700000000",
        r#"fort_api_requests_total{service="fort.v1.AgentService",method="GetAgent",code="Ok"} 1"#,
        r#"fort_api_requests_total{service="unknown",method="unknown",code="Unimplemented"} 1"#,
        r#"fort_api_request_duration_seconds_bucket{service="fort.v1.AgentService",method="GetAgent",le="0.025"} 1"#,
        r#"fort_api_request_duration_seconds_count{service="fort.v1.AgentService",method="GetAgent"} 1"#,
        r#"fort_api_streams_active{method="WatchAgents"} 1"#,
        r#"fort_authz_denied_total{permission="agents:read"} 1"#,
        "fort_reconciler_queue_depth 3",
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}\n{text}");
    }
    assert!(!text.contains("attacker"));
}

// contract: OPS-012 (the reconciler's step allowance is visible to an operator)
#[tokio::test]
async fn readyz_exposes_lease_allowance() {
    let (tx, rx) = watch::channel(Readiness::Starting);
    let details = ReadyDetails {
        reconciler_lease_allowance: Some(Duration::from_mins(30)),
    };
    let app = health_routes(rx, details);
    let header = |app: Router| async move {
        let resp = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        (
            resp.status(),
            resp.headers()
                .get(LEASE_ALLOWANCE_HEADER)
                .map(|v| v.to_str().unwrap().to_owned()),
        )
    };
    // On the 503 and, once ready, on the 200; the body is unchanged.
    assert_eq!(
        header(app.clone()).await,
        (StatusCode::SERVICE_UNAVAILABLE, Some("1800".to_owned()))
    );
    tx.send_replace(Readiness::Ready);
    assert_eq!(
        header(app.clone()).await,
        (StatusCode::OK, Some("1800".to_owned()))
    );
    assert_eq!(get(app, "/readyz").await, (StatusCode::OK, "ok".into()));
    // No details: no header.
    let (_, rx) = watch::channel(Readiness::Ready);
    let none = health_routes(rx, ReadyDetails::default());
    assert_eq!(header(none).await, (StatusCode::OK, None));
}
