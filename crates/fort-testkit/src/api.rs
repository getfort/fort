//! A fake Fort API for client tests (M11a): tonic over TLS, served as leaf + CA like fortd. One
//! generic handler records every call (`Service.Method`, ASCII metadata, request bytes), even of
//! RPCs a client must never make, and answers from the method's script, else `UNIMPLEMENTED`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::extract::State;
use fort_proto::v1::ErrorDetail;
use prost::Message;
use prost::bytes::{Buf, BufMut, Bytes};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::metadata::KeyAndValueRef;
use tonic::server::{Grpc, UnaryService};
use tonic::service::Routes;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tonic::{Code, Request, Response, Status};

/// One call the fake received.
#[derive(Clone, Debug)]
pub struct RecordedCall {
    /// `Service.Method`, e.g. `AgentService.ListAgents`.
    pub method: String,
    /// The ASCII metadata, by lowercase name.
    pub metadata: BTreeMap<String, String>,
    /// The encoded request.
    pub request: Vec<u8>,
}

#[derive(Default)]
struct Script {
    reply: Option<Bytes>,
    fail: Option<(Code, ErrorDetail)>,
    fail_next: VecDeque<(Code, ErrorDetail)>,
    delay: Option<Duration>,
    stall_body: bool,
}

#[derive(Default)]
struct Inner {
    calls: Vec<RecordedCall>,
    scripts: HashMap<String, Script>,
}

/// The fake's scripts and records; clones share them.
#[derive(Clone, Default)]
pub struct FakeApi {
    inner: Arc<Mutex<Inner>>,
}

impl FakeApi {
    /// An API with nothing scripted.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn script(&self, method: &str, f: impl FnOnce(&mut Script)) {
        f(self.lock().scripts.entry(method.to_owned()).or_default());
    }

    /// `method` answers `msg` (once failures are used up).
    pub fn reply<M: Message>(&self, method: &str, msg: &M) {
        let bytes = Bytes::from(msg.encode_to_vec());
        self.script(method, |s| s.reply = Some(bytes));
    }

    /// `method` fails with `code` and `detail` until changed.
    pub fn fail(&self, method: &str, code: Code, detail: ErrorDetail) {
        self.script(method, |s| s.fail = Some((code, detail)));
    }

    /// The next `n` calls of `method` fail with `code` and `detail`.
    pub fn fail_next(&self, method: &str, n: usize, code: Code, detail: &ErrorDetail) {
        self.script(method, |s| {
            s.fail_next.extend((0..n).map(|_| (code, detail.clone())));
        });
    }

    /// Drops `method`'s failures and delay; its reply stays.
    pub fn clear(&self, method: &str) {
        self.script(method, |s| {
            s.fail = None;
            s.fail_next.clear();
            s.delay = None;
        });
    }

    /// `method` sends its response headers, then never its body.
    pub fn stall_body(&self, method: &str) {
        self.script(method, |s| s.stall_body = true);
    }

    /// `method` waits `d` before answering.
    pub fn delay(&self, method: &str, d: Duration) {
        self.script(method, |s| s.delay = Some(d));
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.lock().calls.clone()
    }

    /// The request of `call`, decoded.
    pub fn decode<M: Message + Default>(call: &RecordedCall) -> Result<M, prost::DecodeError> {
        M::decode(call.request.as_slice())
    }

    async fn answer(&self, method: String, req: Request<Bytes>) -> Result<Response<Bytes>, Status> {
        let metadata = req
            .metadata()
            .iter()
            .filter_map(|kv| match kv {
                KeyAndValueRef::Ascii(k, v) => {
                    Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned()))
                }
                KeyAndValueRef::Binary(..) => None,
            })
            .collect();
        let request = req.into_inner().to_vec();
        let (delay, outcome) = {
            let mut inner = self.lock();
            inner.calls.push(RecordedCall {
                method: method.clone(),
                metadata,
                request,
            });
            let s = inner.scripts.entry(method).or_default();
            let outcome = match s.fail_next.pop_front().or_else(|| s.fail.clone()) {
                Some((code, d)) => Err(status(code, &d)),
                None => s
                    .reply
                    .clone()
                    .ok_or_else(|| Status::unimplemented("not scripted")),
            };
            (s.delay, outcome)
        };
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        outcome.map(Response::new)
    }

    /// Serves TLS on `127.0.0.1:0` with a fresh CA and a leaf for `127.0.0.1` and `localhost`.
    pub fn serve(&self) -> std::io::Result<FakeApiServer> {
        let tls = std::io::Error::other;
        let ca_key = rcgen::KeyPair::generate().map_err(tls)?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(tls)?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).map_err(tls)?;
        let leaf_key = rcgen::KeyPair::generate().map_err(tls)?;
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()])
            .and_then(|p| p.signed_by(&leaf_key, &ca))
            .map_err(tls)?;
        let identity = Identity::from_pem(
            format!("{}{}", leaf.pem(), ca.pem()),
            leaf_key.serialize_pem(),
        );
        let ca_der = ca.der().to_vec();
        let ca_fingerprint = Sha256::digest(&ca_der)
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });

        let incoming = TcpIncoming::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let addr = incoming.local_addr()?;
        // tonic's TLS needs a process-level rustls provider; already installed is fine.
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let router = axum::Router::new().fallback(route).with_state(self.clone());
        let server = Server::builder()
            .tls_config(ServerTlsConfig::new().identity(identity))
            .map_err(std::io::Error::other)?
            .add_routes(Routes::from(router));
        let (stop, rx) = oneshot::channel::<()>();
        let serving = server.serve_with_incoming_shutdown(incoming, async { drop(rx.await) });
        let task = tokio::spawn(async move { drop(serving.await) });
        let stop = Some(stop);
        Ok(FakeApiServer {
            addr,
            ca_der,
            ca_fingerprint,
            stop,
            task,
        })
    }
}

/// A running fake API; dropping it stops the server.
pub struct FakeApiServer {
    /// Where it listens.
    pub addr: SocketAddr,
    /// The CA's DER.
    pub ca_der: Vec<u8>,
    /// SHA-256 of the CA's DER, lowercase hex (the CLI pin format).
    pub ca_fingerprint: String,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Drop for FakeApiServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task.abort();
    }
}

/// A status carrying `detail` in `grpc-status-details-bin`, as fort-api builds it.
pub fn status(code: Code, detail: &ErrorDetail) -> Status {
    let rpc = tonic_types::pb::Status {
        code: code as i32,
        message: detail.message.clone(),
        details: vec![prost_types::Any {
            type_url: fort_proto::ERROR_DETAIL_TYPE_URL.to_owned(),
            value: detail.encode_to_vec(),
        }],
    };
    Status::with_details(code, detail.message.clone(), rpc.encode_to_vec().into())
}

async fn route(
    State(api): State<FakeApi>,
    req: axum::extract::Request,
) -> axum::response::Response {
    let method = req
        .uri()
        .path()
        .trim_start_matches('/')
        .split_once('/')
        .map(|(svc, m)| format!("{}.{m}", svc.rsplit('.').next().unwrap_or(svc)))
        .unwrap_or_default();
    let stall = api
        .lock()
        .scripts
        .get(&method)
        .is_some_and(|s| s.stall_body);
    let resp = Grpc::new(RawCodec).unary(Answer { api, method }, req).await;
    if stall {
        let never = tonic::codegen::tokio_stream::pending::<Result<Bytes, std::io::Error>>();
        return resp.map(|_| axum::body::Body::from_stream(never));
    }
    resp.map(axum::body::Body::new)
}

struct Answer {
    api: FakeApi,
    method: String,
}

type AnswerFuture = Pin<Box<dyn Future<Output = Result<Response<Bytes>, Status>> + Send>>;

impl UnaryService<Bytes> for Answer {
    type Response = Bytes;
    type Future = AnswerFuture;

    fn call(&mut self, req: Request<Bytes>) -> Self::Future {
        let (api, method) = (self.api.clone(), self.method.clone());
        Box::pin(async move { api.answer(method, req).await })
    }
}

/// Moves message bytes in and out unchanged.
#[derive(Clone, Copy, Default)]
struct RawCodec;

impl Codec for RawCodec {
    type Encode = Bytes;
    type Decode = Bytes;
    type Encoder = Self;
    type Decoder = Self;

    fn encoder(&mut self) -> Self {
        *self
    }

    fn decoder(&mut self) -> Self {
        *self
    }
}

impl Encoder for RawCodec {
    type Item = Bytes;
    type Error = Status;

    fn encode(&mut self, item: Bytes, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        dst.put(item);
        Ok(())
    }
}

impl Decoder for RawCodec {
    type Item = Bytes;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Bytes>, Status> {
        let n = src.remaining();
        Ok(Some(src.copy_to_bytes(n)))
    }
}
