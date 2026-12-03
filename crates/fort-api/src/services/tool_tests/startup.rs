use super::startup_host::StartupWorld;
use super::*;
use fort_toolhost::{
    ToolHost,
    logs::{FailedStartupLogs, StartupLogsRefusal},
};
const LOGS: &str = "/fort.v1.ToolService/GetToolLogs";
#[tokio::test(start_paused = true)]
async fn api_002_selected_startup_is_a_genuine_redacted_snapshot() {
    // contract: API-002
    let w = StartupWorld::new().await;
    w.fail("OPS_ALLOWED_NAMESPACES missing fixture-credential\n")
        .await;
    let got: Vec<GetToolLogsResponse> = w.world.call(LOGS, &w.request()).await.unwrap();
    assert!(!got.is_empty());
    let mut text = String::new();
    for r in got {
        assert!(r.failed_startup);
        if let Some(Part::Chunk(b)) = r.part {
            text.push_str(&String::from_utf8(b).unwrap());
        }
    }
    assert!(text.contains("OPS_ALLOWED_NAMESPACES"));
    assert!(!text.contains("fixture-credential"));
    let shown: Vec<GetToolServerResponse> = w
        .world
        .call(
            "/fort.v1.ToolService/GetToolServer",
            &GetToolServerRequest {
                tool_server_id: w.spec.id.to_string(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        shown[0].tool_server.as_ref().unwrap().state_reason,
        "startup_exited"
    );
}
#[tokio::test(start_paused = true)]
async fn api_startup_verified_empty() {
    let w = StartupWorld::new().await;
    w.fail("").await;
    let got: Vec<GetToolLogsResponse> = w.world.call(LOGS, &w.request()).await.unwrap();
    assert_eq!(got.len(), 1);
    assert!(got[0].failed_startup);
    assert!(text(&got[0]).contains("empty=true"));
}
#[tokio::test(start_paused = true)]
async fn api_005_snapshot_invalidation_and_query_preconditions() {
    // contract: API-005
    let w = StartupWorld::new().await;
    w.fail("failure\n").await;
    for (since, follow, reason) in [
        (
            Some(prost_types::Duration::default()),
            false,
            "failed_startup_since_unsupported",
        ),
        (None, true, "failed_startup_follow_unsupported"),
    ] {
        let req = GetToolLogsRequest {
            since,
            follow,
            ..w.request()
        };
        let e = w
            .world
            .call::<GetToolLogsResponse>(LOGS, &req)
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition);
        assert_eq!(detail_of(&e).reason, reason);
    }
    let hold = w.hold_snapshot();
    let req = w.request();
    let invalidate = async {
        hold.entered().await;
        w.host.remove(&w.spec.id).await.unwrap();
        hold.release();
    };
    let (result, ()) = tokio::join!(w.world.call::<GetToolLogsResponse>(LOGS, &req), invalidate);
    let err = result.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(detail_of(&err).reason, "failed_startup_unavailable");
}
#[tokio::test(start_paused = true)]
async fn rbac_004_selected_startup_project_scope() {
    // contract: RBAC-004
    let w = StartupWorld::new().await;
    let id = w.world.id("b-hidden").await;
    let req = GetToolLogsRequest {
        tool_server_id: id.to_string(),
        ..w.request()
    };
    let e = w
        .world
        .call::<GetToolLogsResponse>(LOGS, &req)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
}

#[tokio::test(start_paused = true)]
async fn sec_002_startup_output_never_logged_or_ledgered() {
    // contract: SEC-002
    #[derive(Clone)]
    struct Writer(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let target = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || Writer(target.clone()))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let w = StartupWorld::new().await;
    w.fail("synthetic-raw-output fixture-credential\n").await;
    let got: Vec<GetToolLogsResponse> = w.world.call(LOGS, &w.request()).await.unwrap();
    let logs = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    let shown = format!(
        "{got:?} {:?} {:?}",
        w.ledger.records(),
        w.host.view(&w.spec.id).await
    );
    for marker in ["synthetic-raw-output", "fixture-credential"] {
        assert!(!logs.contains(marker));
        assert!(!shown.contains(marker));
    }
}

#[tokio::test(start_paused = true)]
async fn api_005_selected_startup_reader_admission() {
    // contract: API-005
    let w = StartupWorld::new().await;
    w.fail("failure\n").await;
    let mut leases = Vec::new();
    for _ in 0..4 {
        let result = w
            .host
            .failed_startup_logs(&w.spec.id, LogsQuery::default())
            .await
            .unwrap();
        assert!(matches!(
            result,
            fort_toolhost::logs::FailedStartupLogs::Snapshot(_)
        ));
        leases.push(result);
    }
    let err = w
        .world
        .call::<GetToolLogsResponse>(LOGS, &w.request())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(detail_of(&err).reason, "failed_startup_busy");
    drop(leases);
    assert!(
        !w.world
            .call::<GetToolLogsResponse>(LOGS, &w.request())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn selected_startup_drop_stall_and_shutdown_release_reader() {
    for mode in [0, 1, 2] {
        let w = StartupWorld::new().await;
        w.fail("payload\n").await;
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(selected_read(&w).await);
        }
        let closing = tokio_util::sync::CancellationToken::new();
        let stream = super::super::tool_startup::stream(
            w.world.deps.tools.as_ref().unwrap(),
            closing.clone(),
            w.spec.id,
            &w.request(),
        )
        .await
        .unwrap();
        assert!(matches!(
            selected_read(&w).await,
            FailedStartupLogs::Refused(StartupLogsRefusal::Busy)
        ));
        // Let the real producer fill its one-slot queue and block on its data record.
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        let stream = if mode == 0 {
            drop(stream);
            None
        } else {
            Some(stream)
        };
        if mode == 1 {
            tokio::time::advance(std::time::Duration::from_secs(3)).await;
        }
        if mode == 2 {
            closing.cancel();
        }
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            selected_read(&w).await,
            FailedStartupLogs::Snapshot(_)
        ));
        drop(stream);
        drop(held);
    }
}
async fn selected_read(w: &StartupWorld) -> FailedStartupLogs {
    w.host
        .failed_startup_logs(&w.spec.id, LogsQuery::default())
        .await
        .unwrap()
}
