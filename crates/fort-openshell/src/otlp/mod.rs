//! The OTLP logs receiver: the `LogsService` OpenShell's gateway and supervisors push OCSF events
//! to (`127.0.0.1:7417`, cleartext HTTP/2). A guard in front of the generated service checks the
//! bearer (LED-007) and takes one of the global request slots before any byte of the body is
//! decoded; the handler maps the request to a neutral `IngestBatch` (`map.rs`, design/04 §3.6)
//! and answers OK only after the injected [`EvidenceIngest`] committed it (LED-011). Any ingest
//! error or timeout answers `UNAVAILABLE`, so OpenShell retries; a partial success is never
//! returned. The only user of `opentelemetry-proto` (R22, ARC-001).

#[cfg(feature = "testing")]
pub mod client;
mod guard;
mod map;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::beats::{IDLE_TICK, ServerBeats, Ticked};
use fort_config::ledger::LedgerConfig;
use fort_core::ledger::{EvidenceIngest, IngestError, IngestItem};
use fort_core::provider::SecretString;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tonic::codec::CompressionEncoding;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status};

use guard::Guard;
use map::MapLimits;

/// The receiver's decode-and-map step on arbitrary bytes, for the OTLP fuzz target (MCP-005,
/// task M18d). Present only in fuzz builds (`cargo fuzz` sets `--cfg fuzzing`), so normal and
/// release builds gain no public surface; no OpenShell type appears in the signature (ARC-001).
/// Returns how many items the mapping produced, or `None` when the bytes are not a request.
#[cfg(fuzzing)]
pub fn fuzz_map(bytes: &[u8]) -> Option<usize> {
    use prost::Message as _;

    let req = ExportLogsServiceRequest::decode(bytes).ok()?;
    let lim = MapLimits {
        max_records: 64,
        max_body_bytes: 4096,
    };
    Some(map::map_request(&req, lim).items.len())
}

/// Concurrent requests on one connection (design/04 §3.5).
const PER_CONNECTION: usize = 16;
/// tonic's per-request timeout, and the cutoff after shutdown (D16).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The receiver's settings: `[ledger.otlp]` plus `ledger.ocsf_max_body_bytes` and the token read
/// from `token_path` (design/04 §5). No `Default` and no `Clone`: a listener never starts
/// unauthenticated or off loopback by omission, and the token is not copied. `Debug` prints the
/// token as `[redacted]`.
#[derive(Debug)]
pub struct OtlpConfig {
    /// Listen address; loopback only (ARC-007).
    pub listen: SocketAddr,
    /// The bearer token OpenShell sends.
    pub token: SecretString,
    /// Largest decoded message; larger is refused by tonic before the handler runs (D7).
    pub max_message_bytes: u32,
    /// Requests in flight at once; more wait up to 1 s for a slot, then `UNAVAILABLE`.
    pub max_concurrent_requests: u32,
    /// Records per request; above it every OCSF record becomes `oversized` loss (E3).
    pub max_records_per_request: u32,
    /// How long a request waits for its commit before `UNAVAILABLE`.
    pub durable_ack_timeout: Duration,
    /// The largest OCSF body; larger is `oversized` loss.
    pub ocsf_max_body_bytes: u32,
}

impl OtlpConfig {
    /// The settings of `ledger`, with `token`.
    pub fn from_config(ledger: &LedgerConfig, token: SecretString) -> Self {
        let o = &ledger.otlp;
        Self {
            listen: o.listen,
            token,
            max_message_bytes: o.max_message_bytes,
            max_concurrent_requests: o.max_concurrent_requests,
            max_records_per_request: o.max_records_per_request,
            durable_ack_timeout: Duration::from_millis(u64::from(o.durable_ack_timeout_ms)),
            ocsf_max_body_bytes: ledger.ocsf_max_body_bytes,
        }
    }
}

/// The receiver could not start, or stopped with an error. No variant carries request data.
#[derive(Debug, thiserror::Error)]
pub enum OtlpError {
    /// The token is empty.
    #[error("the OTLP bearer token is empty")]
    EmptyToken,
    /// `listen` is not a loopback address (ARC-007).
    #[error("the OTLP listener must be on loopback, not {addr}")]
    NotLoopback {
        /// The address.
        addr: SocketAddr,
    },
    /// The address could not be bound.
    #[error("cannot bind the OTLP listener on {addr}: {source}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// Why.
        source: std::io::Error,
    },
    /// The server stopped with a transport error (tonic's text, which holds no request data).
    #[error("the OTLP receiver stopped: {0}")]
    Serve(String),
}

/// The receiver's counts, read by tests and later by health.
#[derive(Debug, Default)]
pub struct OtlpCounters {
    /// Requests refused for a missing or wrong bearer (LED-007).
    pub auth_failures: AtomicU64,
    /// Requests refused after waiting 1 s for a slot.
    pub overloaded: AtomicU64,
    /// Requests the ingest refused as busy (its queue or byte budget is full).
    pub ingest_busy: AtomicU64,
    /// Requests the ingest refused as unavailable (store, closed writer, low disk).
    pub ingest_unavailable: AtomicU64,
    /// Requests whose commit did not happen within the ack timeout.
    pub ingest_timeout: AtomicU64,
    /// Records turned into `loss` in acknowledged requests.
    pub rejected_records: AtomicU64,
    /// Requests acknowledged.
    pub accepted_requests: AtomicU64,
}

/// The receiver, built by fortd with the ledger's ingest.
pub struct OtlpReceiver {
    listen: SocketAddr,
    /// SHA-256 of the token; the token itself is dropped (zeroised) in [`Self::new`].
    digest: [u8; 32],
    slots: u32,
    max_message_bytes: u32,
    handler: Handler,
    beats: ServerBeats,
}

impl std::fmt::Debug for OtlpReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpReceiver")
            .field("listen", &self.listen)
            .finish_non_exhaustive()
    }
}

impl OtlpReceiver {
    /// A receiver that hands every request's batch to `ingest`. Refuses an empty token.
    pub fn new(cfg: OtlpConfig, ingest: Arc<dyn EvidenceIngest>) -> Result<Self, OtlpError> {
        if cfg.token.expose().is_empty() {
            return Err(OtlpError::EmptyToken);
        }
        let receiver = Self {
            listen: cfg.listen,
            digest: Sha256::digest(cfg.token.expose().as_bytes()).into(),
            slots: cfg.max_concurrent_requests.max(1),
            max_message_bytes: cfg.max_message_bytes,
            beats: ServerBeats::fresh(),
            handler: Handler {
                ingest,
                counters: Arc::new(OtlpCounters::default()),
                limits: MapLimits {
                    max_records: cfg.max_records_per_request,
                    max_body_bytes: cfg.ocsf_max_body_bytes,
                },
                ack_timeout: cfg.durable_ack_timeout,
            },
        };
        drop(cfg); // zeroises the token
        Ok(receiver)
    }

    /// The accept loop's and the handlers' beats, for the watchdog (OPS-012).
    pub fn beats(&self) -> ServerBeats {
        self.beats.clone()
    }

    /// The counts.
    pub fn counters(&self) -> Arc<OtlpCounters> {
        Arc::clone(&self.handler.counters)
    }

    /// Binds `listen` now, so a busy port or a non-loopback address stops fortd from starting.
    /// The future serves until `shutdown`, and at most 10 s after it.
    pub fn bind(
        self,
        shutdown: CancellationToken,
    ) -> Result<impl Future<Output = Result<(), OtlpError>> + Send, OtlpError> {
        let addr = self.listen;
        if !addr.ip().is_loopback() {
            return Err(OtlpError::NotLoopback { addr });
        }
        let listener = std::net::TcpListener::bind(addr)
            .and_then(|l| {
                l.set_nonblocking(true)?;
                TcpListener::from_std(l)
            })
            .map_err(|source| OtlpError::Bind { addr, source })?;
        self.start(listener, shutdown)
    }

    /// As [`Self::bind`], on an already bound listener (tests bind `127.0.0.1:0`).
    pub fn start(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<impl Future<Output = Result<(), OtlpError>> + Send, OtlpError> {
        let counters = Arc::clone(&self.handler.counters);
        let beats = self.beats.clone();
        let logs = LogsServiceServer::new(self.handler)
            .max_decoding_message_size(usize::try_from(self.max_message_bytes).unwrap_or(0))
            .accept_compressed(CompressionEncoding::Gzip);
        let service = Guard::new(
            logs,
            self.digest,
            self.slots,
            counters,
            beats.requests.clone(),
        );
        let serve = Server::builder()
            .concurrency_limit_per_connection(PER_CONNECTION)
            .timeout(REQUEST_TIMEOUT)
            .add_service(service)
            .serve_with_incoming_shutdown(
                Ticked::new(TcpIncoming::from(listener), beats.accept.clone(), IDLE_TICK),
                {
                    let shutdown = shutdown.clone();
                    async move { shutdown.cancelled().await }
                },
            );
        // Graceful shutdown waits for open connections without a limit; this bounds it.
        let cutoff = async move {
            shutdown.cancelled().await;
            tokio::time::sleep(REQUEST_TIMEOUT).await;
        };
        Ok(async move {
            tokio::select! {
                served = serve => served.map_err(|e| OtlpError::Serve(e.to_string())),
                () = cutoff => Ok(()),
            }
        })
    }
}

/// The `LogsService` handler; the guard has already checked the bearer and holds a slot.
struct Handler {
    ingest: Arc<dyn EvidenceIngest>,
    counters: Arc<OtlpCounters>,
    limits: MapLimits,
    ack_timeout: Duration,
}

impl Handler {
    /// Counts a refused request and answers `UNAVAILABLE` (the exporter retries).
    fn refused(&self, e: IngestError) -> Status {
        let c = &self.counters;
        let counter = match e {
            IngestError::Busy => &c.ingest_busy,
            IngestError::Unavailable => &c.ingest_unavailable,
            IngestError::Timeout => &c.ingest_timeout,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(cause = ?e, "OTLP request not committed; answered UNAVAILABLE");
        Status::unavailable("ledger busy")
    }
}

#[tonic::async_trait]
impl LogsService for Handler {
    async fn export(
        &self,
        req: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        let req = req.into_inner();
        let limits = self.limits;
        // An 8 MiB JSON parse never blocks the async threads (D15).
        let batch = tokio::task::spawn_blocking(move || map::map_request(&req, limits))
            .await
            .map_err(|_| self.refused(IngestError::Unavailable))?;
        let rejected = batch
            .items
            .iter()
            .filter(|i| matches!(i, IngestItem::Rejected { .. }))
            .count();
        match tokio::time::timeout(self.ack_timeout, self.ingest.ingest(batch)).await {
            Ok(Ok(_)) => {
                let c = &self.counters;
                c.accepted_requests.fetch_add(1, Ordering::Relaxed);
                c.rejected_records.fetch_add(
                    u64::try_from(rejected).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
                // Never a partial success (LED-011): bad records are already `loss` entries.
                Ok(Response::new(ExportLogsServiceResponse {
                    partial_success: None,
                }))
            }
            Ok(Err(e)) => Err(self.refused(e)),
            Err(_) => Err(self.refused(IngestError::Timeout)),
        }
    }
}

#[cfg(test)]
mod beat_tests;
#[cfg(test)]
mod tests;
