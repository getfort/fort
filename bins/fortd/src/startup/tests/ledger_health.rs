//! `GetStats` reports fortd's own ledger writer (FU-SPA-461): the real writer answers, not a
//! fake, over the admin socket.

use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{GetStatsRequest, LedgerWriterState};

use super::api;
use super::support::{Install, stop};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_stats_reports_the_ledger_writer() {
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let stats = SystemServiceClient::new(ch)
        .get_stats(GetStatsRequest {})
        .await
        .unwrap()
        .into_inner();
    let writer = stats
        .ledger_writer
        .expect("the writer's health is reported");
    assert_eq!(writer.state(), LedgerWriterState::Ok);
    assert_eq!(writer.decision_queue_capacity, 8192);
    assert!(writer.decision_queue_depth < writer.decision_queue_capacity);
    stop(running).await;
}
