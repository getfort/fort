//! A `LedgerService` world for the ledger tests: a real `LedgerWriter` over `FakeStore`, keyed,
//! with entries in `system`, `gateway`, an agent's stream in `sre` and in `billing`, and `sre`'s
//! tool server; served through `router()` with fake authn, authz and scopes. The service reads
//! through [`Flaky`], whose reads can be made to fail.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_config::ledger::LedgerConfig;
use fort_core::identity::{Permission, Scope};
use fort_core::ledger::DecisionSink as _;
use fort_core::ledger::payload::{
    Ed25519PublicKey, EntryBody, EntryKind, GlobalPolicyCleared, KeyAlg, KeyIntroduced, KeyPurpose,
};
use fort_core::ledger::{
    Actor, Hash32, LedgerId, LedgerRecord, SealedEntry, Seq, StreamId, StreamRef, TimestampMs,
};
use fort_ledger::keys::LedgerKey;
use fort_ledger::writer::{LedgerWriter, WriterDeps};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    StreamHead, StreamSummary,
};
use fort_testkit::TestClock;
use fort_testkit::repos::FakeStore;
use hyper::body::Body as _;
use prost::Message;
use serde_json::json;
use sha2::{Digest, Sha256};
use tonic::body::Body;
use tonic::codegen::http;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::ledger::LedgerApi;
use crate::authz::layer_tests::grpc;
use crate::authz::test_support::{
    BILLING_AGENT, FakeAuthn, FakeAuthz, FakeScopes, RecordingSink, SRE_AGENT, SRE_TOOLS,
};
use crate::{ApiDeps, router};

pub(crate) const QUERY: &str = "/fort.v1.LedgerService/QueryLedger";
pub(crate) const LIST: &str = "/fort.v1.LedgerService/ListStreams";
pub(crate) const CHECKPOINT: &str = "/fort.v1.LedgerService/GetCheckpoint";
pub(crate) const VERIFY: &str = "/fort.v1.LedgerService/VerifyRange";
pub(crate) const EXPORT: &str = "/fort.v1.LedgerService/ExportLedger";
pub(crate) const WAIT: Duration = Duration::from_mins(1);
const T0: i64 = 1_792_659_600_000;

pub(crate) fn sre_agent() -> StreamId {
    StreamId::new(format!("agent:{SRE_AGENT}")).unwrap()
}
pub(crate) fn billing_agent() -> StreamId {
    StreamId::new(format!("agent:{BILLING_AGENT}")).unwrap()
}
pub(crate) fn sre_tools() -> StreamId {
    StreamId::new(format!("tools:{SRE_TOOLS}")).unwrap()
}
pub(crate) fn system() -> StreamId {
    StreamRef::System.id()
}
pub(crate) fn gateway() -> StreamId {
    StreamRef::Gateway.id()
}

/// A `loss` body.
pub(crate) fn loss() -> EntryBody {
    serde_json::from_value(
        json!({"kind": "loss", "payload": {"source": "openshell_otlp",
        "cause": "openshell_reported", "dropped": 1}}),
    )
    .unwrap()
}

/// A `tool_server_unhealthy` body.
pub(crate) fn unhealthy() -> EntryBody {
    serde_json::from_value(
        json!({"kind": "tool_server_unhealthy", "payload": {"rev": 1,
        "container_id": "c1", "consecutive_failures": 3}}),
    )
    .unwrap()
}

/// An `ocsf` body with OCSF uid `uid` whose body text is `text`.
pub(crate) fn ocsf(uid: &str, text: &str) -> EntryBody {
    let sha = Hash32::from_bytes(Sha256::digest(text.as_bytes()).into());
    serde_json::from_value(json!({"kind": "ocsf", "payload": {"origin": "supervisor",
        "routing": "record_attribute", "metadata_uid": uid, "class_uid": 4001,
        "activity_id": 6, "severity_id": 1, "time_ms": T0, "observed_ms": T0,
        "summary": {"provider": "anthropic"}, "body": text, "body_sha256": sha.to_string()}}))
    .unwrap()
}

/// `FakeStore` as the service reads it: every read but `streams` and `meta` fails while
/// `fail` is set.
pub(crate) struct Flaky {
    pub(crate) store: Arc<FakeStore>,
    pub(crate) fail: AtomicBool,
}

impl Flaky {
    fn gate(&self) -> Result<(), StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(StoreError::Io)
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl LedgerRepo for Flaky {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.store.meta().await
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.store.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.gate()?;
        self.store.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.gate()?;
        self.store.last_checkpoints().await
    }
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        self.store.append_batch(b).await
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.store.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(&self, t: TimestampMs, n: u32) -> Result<u64, StoreError> {
        self.store.prune_ocsf_seen(t, n).await
    }
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        p: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.store.purge_prefix(s, to, p).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        self.gate()?;
        self.store.query(q).await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        self.gate()?;
        self.store.range(s, a, b).await
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.gate()?;
        self.store.checkpoints(s, a, b).await
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.store.streams().await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        self.gate()?;
        self.store.snapshot().await
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.store.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.store.free_bytes().await
    }
}

pub(crate) struct World {
    pub(crate) deps: ApiDeps,
    pub(crate) authz: Arc<FakeAuthz>,
    pub(crate) store: Arc<FakeStore>,
    pub(crate) repo: Arc<Flaky>,
    pub(crate) writer: LedgerWriter,
    pub(crate) key: Arc<LedgerKey>,
    pub(crate) clock: TestClock,
}

/// A keyed `ledger.db` (meta only) and its running writer.
async fn ledger() -> (Arc<FakeStore>, TestClock, Arc<LedgerKey>, LedgerWriter) {
    let store = Arc::new(FakeStore::new());
    let ledger_id = LedgerId::parse_upper("01JB2K6Y8Q9V3W4X5Y6Z7A8B90").unwrap();
    let meta = LedgerMeta {
        ledger_id,
        epoch: 1,
        created_at: TimestampMs::from_millis(T0),
    };
    store.init_meta(&meta).await.unwrap();
    let clock = TestClock::new(TimestampMs::from_millis(T0));
    let key = Arc::new(LedgerKey::from_seed(&[9; 32]).unwrap());
    let writer = LedgerWriter::start(WriterDeps {
        ledger: store.clone(),
        outbox: Arc::new(FakeStore::new()),
        clock: Arc::new(clock.clone()),
        key: key.clone(),
        config: LedgerConfig::default(),
    })
    .await
    .unwrap();
    (store, clock, key, writer)
}

/// `system`: the key and 2 entries; `gateway` 2, the `sre` agent 3 and the `billing` agent 3
/// `loss` entries; `sre`'s tool server 2.
pub(crate) async fn world() -> World {
    let (store, clock, key, writer) = ledger().await;
    let repo = Arc::new(Flaky {
        store: store.clone(),
        fail: AtomicBool::new(false),
    });
    let authz = Arc::new(FakeAuthz::default());
    let mut deps = ApiDeps::new(
        Arc::new(DaemonConfig::default()),
        Arc::new(FakeAuthn::default()),
        authz.clone(),
        Arc::new(FakeScopes::default()),
        Arc::new(RecordingSink::default()),
        Arc::new(clock.clone()),
    );
    deps.ledger = Some(LedgerApi {
        repo: repo.clone(),
        sink: Arc::new(writer.clone()),
        heads: store.clone(),
        key: key.clone(),
        clock: Arc::new(clock.clone()),
        durable_timeout: WAIT,
        ledger_schema_version: 1,
    });
    let w = World {
        deps,
        authz,
        store,
        repo,
        writer,
        key,
        clock,
    };
    let introduced = EntryBody::KeyIntroduced(KeyIntroduced {
        key_id: w.key.key_id().clone(),
        alg: KeyAlg::Ed25519,
        public_key: Ed25519PublicKey::from_bytes(w.key.verifying_key().to_bytes()),
        purpose: KeyPurpose::Checkpoint,
    });
    w.add(&system(), vec![introduced]).await;
    let cleared = || EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    w.add(&system(), vec![cleared(), cleared()]).await;
    w.add(&gateway(), vec![loss(), loss()]).await;
    w.add(&sre_agent(), vec![loss(), loss(), loss()]).await;
    w.add(&sre_tools(), vec![unhealthy(), unhealthy()]).await;
    w.add(&billing_agent(), vec![loss(), loss(), loss()]).await;
    w
}

impl World {
    /// Appends `bodies` to `stream`, 1 ms apart, and waits until they are committed.
    pub(crate) async fn add(&self, stream: &StreamId, bodies: Vec<EntryBody>) {
        let mut tickets = Vec::with_capacity(bodies.len());
        for body in bodies {
            self.clock.advance(Duration::from_millis(1));
            let actor = match StreamRef::from(stream) {
                StreamRef::System | StreamRef::Tools(_) => Actor::System {},
                StreamRef::Agent(_) | StreamRef::Gateway => Actor::Runtime {},
            };
            let at = self.clock_now();
            let rec = LedgerRecord::new(StreamRef::from(stream), at, actor, None, body, None);
            tickets.push(self.writer.try_record(rec.unwrap()).unwrap());
        }
        for t in tickets {
            t.durable(WAIT).await.unwrap();
        }
    }

    fn clock_now(&self) -> TimestampMs {
        fort_core::Clock::now(&self.clock)
    }

    pub(crate) fn grant(&self, caller: u8, p: Permission, s: Scope) {
        self.authz.grant(caller, p, s);
    }

    /// Every message of `caller`'s call, or its status; `pause` between frames.
    pub(crate) async fn call<M: Message + Default>(
        &self,
        caller: u8,
        path: &str,
        req: &impl Message,
        pause: Duration,
    ) -> Result<Vec<M>, Status> {
        let bearer = format!("Bearer {caller}");
        let resp = router(&self.deps)
            .oneshot(grpc(path, req, Some(&bearer)))
            .await
            .unwrap();
        messages(resp, pause).await
    }

    /// The one message of a unary call.
    pub(crate) async fn unary<M: Message + Default>(
        &self,
        caller: u8,
        path: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        let mut got = self.call(caller, path, req, Duration::ZERO).await?;
        assert_eq!(got.len(), 1);
        Ok(got.remove(0))
    }

    /// `ledger_exported` entries in `system`.
    pub(crate) async fn exported(&self) -> usize {
        let all = Seq::new(Seq::MAX).unwrap();
        let entries = self.store.range(&system(), Seq::FIRST, all).await.unwrap();
        let kind = |e: &SealedEntry| e.core.body.kind() == EntryKind::LedgerExported;
        entries.iter().filter(|e| kind(e)).count()
    }
}

/// The messages of a response, read a frame at a time with `pause` between frames, or its
/// status.
pub(crate) async fn messages<M: Message + Default>(
    resp: http::Response<Body>,
    pause: Duration,
) -> Result<Vec<M>, Status> {
    if let Some(st) = Status::from_header_map(resp.headers()).filter(|s| s.code() != Code::Ok) {
        return Err(st);
    }
    let mut body = resp.into_body();
    let mut bytes = Vec::new();
    let status = loop {
        match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(f)) => match f.into_trailers() {
                Ok(t) => break Status::from_header_map(&t).unwrap(),
                Err(f) => bytes.extend_from_slice(&f.into_data().unwrap()),
            },
            other => panic!("body ended without trailers: {}", other.is_some()),
        }
        if !pause.is_zero() {
            tokio::time::sleep(pause).await;
        }
    };
    if status.code() != Code::Ok {
        return Err(status);
    }
    let mut out = Vec::new();
    let mut unread = bytes.as_slice();
    while let Some((head, tail)) = unread.split_at_checked(5) {
        let len = u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize;
        let (msg, tail) = tail.split_at(len);
        out.push(M::decode(msg).unwrap());
        unread = tail;
    }
    Ok(out)
}

/// The members of a ustar archive by path.
pub(crate) fn members(tar: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut pos = 0;
    while tar[pos..pos + 512].iter().any(|b| *b != 0) {
        let h = &tar[pos..pos + 512];
        let name = h[..100].split(|b| *b == 0).next().unwrap();
        let prefix = h[345..500].split(|b| *b == 0).next().unwrap();
        let size = std::str::from_utf8(&h[124..135]).unwrap();
        let size = usize::from_str_radix(size, 8).unwrap();
        let mut path = String::from_utf8(prefix.to_vec()).unwrap();
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(std::str::from_utf8(name).unwrap());
        out.insert(path, tar[pos + 512..pos + 512 + size].to_vec());
        pos += 512 + size.div_ceil(512) * 512;
    }
    out
}

/// The member of `tar` at `path`, below the archive's top directory if it has one.
pub(crate) fn member(tar: &[u8], path: &str) -> Vec<u8> {
    let all = members(tar);
    let nested = format!("/{path}");
    let found = all
        .into_iter()
        .find(|(p, _)| p == path || p.ends_with(&nested));
    found.unwrap_or_else(|| panic!("no {path}")).1
}

/// The manifest's streams by id.
pub(crate) fn manifest_streams(tar: &[u8]) -> BTreeMap<String, serde_json::Value> {
    let m: serde_json::Value = serde_json::from_slice(&member(tar, "manifest.json")).unwrap();
    let streams = m["streams"].as_array().unwrap().iter();
    streams
        .map(|s| (s["stream_id"].as_str().unwrap().to_owned(), s.clone()))
        .collect()
}
