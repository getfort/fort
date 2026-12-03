//! The OTLP receiver's beats (OPS-012) on its real guard and its real accept loop.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use fort_core::Heartbeat;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tonic::body::Body;
use tonic::codegen::Service;
use tonic::codegen::http::{self, HeaderValue, header::AUTHORIZATION};

use super::OtlpCounters;
use super::guard::Guard;
use crate::beats::tests::TokioClock;

type Response = http::Response<Body>;

/// An inner service whose handling never finishes until told.
#[derive(Clone)]
struct Hang(Arc<Notify>);

impl Service<http::Request<Body>> for Hang {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Request<Body>) -> Self::Future {
        let release = Arc::clone(&self.0);
        Box::pin(async move {
            release.notified().await;
            Ok(Response::new(Body::empty()))
        })
    }
}

fn request(token: &str) -> http::Request<Body> {
    let mut r = http::Request::new(Body::empty());
    let value = HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
    r.headers_mut().insert(AUTHORIZATION, value);
    r
}

// contract: OPS-012
#[tokio::test(start_paused = true)]
async fn heartbeat_otlp_stuck_request_goes_stale_and_recovers() {
    let release = Arc::new(Notify::new());
    let requests = Heartbeat::with_clock(Arc::new(TokioClock::new()), true);
    let digest: [u8; 32] = Sha256::digest(b"tok").into();
    let mut guard = Guard::new(
        Hang(Arc::clone(&release)),
        digest,
        4,
        Arc::new(OtlpCounters::default()),
        requests.clone(),
    );
    assert_eq!(requests.age(), Duration::ZERO, "an idle receiver is fresh");
    let pending = tokio::spawn(guard.call(request("tok")));
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(
        requests.age() >= Duration::from_secs(15),
        "a request stuck in handling still read fresh: {:?}",
        requests.age()
    );
    // A request refused for its bearer never holds the beat.
    let refused = guard.call(request("wrong")).await.unwrap();
    assert_eq!(
        refused.status(),
        http::StatusCode::OK,
        "gRPC carries the refusal in a header"
    );
    assert!(
        requests.age() >= Duration::from_secs(15),
        "the refusal refreshed the beat"
    );
    // The handling ends: the unit of work is the progress, and the beat is fresh again.
    release.notify_one();
    pending.await.unwrap().unwrap();
    assert_eq!(requests.age(), Duration::ZERO);
}

/// Takes nothing from the ledger: the receiver here only has to serve.
struct NoIngest;

#[async_trait::async_trait]
impl fort_core::ledger::EvidenceIngest for NoIngest {
    async fn ingest(
        &self,
        _: fort_core::ledger::IngestBatch,
    ) -> Result<fort_core::ledger::IngestAck, fort_core::ledger::IngestError> {
        Err(fort_core::ledger::IngestError::Busy)
    }
}

/// A receiver on an ephemeral loopback port.
fn receiver() -> super::OtlpReceiver {
    let cfg = super::OtlpConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        token: fort_core::provider::SecretString::new("tok".into()),
        max_message_bytes: 4 << 20,
        max_concurrent_requests: 4,
        max_records_per_request: 4096,
        durable_ack_timeout: Duration::from_secs(1),
        ocsf_max_body_bytes: 1 << 20,
    };
    super::OtlpReceiver::new(cfg, Arc::new(NoIngest)).unwrap()
}

// contract: OPS-012
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_otlp_accept_beat_follows_the_serving_loop() {
    let receiver = receiver();
    let beats = receiver.beats();
    assert!(
        beats.accept.age() > Duration::from_hours(1),
        "never ticked: stale"
    );
    let shutdown = tokio_util::sync::CancellationToken::new();
    let serve = receiver.bind(shutdown.clone()).unwrap();
    let task = tokio::spawn(serve);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        beats.accept.age() < Duration::from_secs(5),
        "{:?}",
        beats.accept.age()
    );
    shutdown.cancel();
    let _ = task.await;
}
