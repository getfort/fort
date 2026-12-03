//! `LedgerService.AcceptHeads` (SEC-007, SPA-474) over the ledger world: a real `LedgerWriter`
//! over `FakeStore`, and the real store step. Faults are injected by wrapping the writer (a
//! commit or a checkpoint that fails or does not cover the entry) and the heads repository.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_authn::peercred::{AdmittedPeer, PeerCred};
use fort_core::OrgId;
use fort_core::TimestampMs;
use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, Permission, PermissionCheck, ProjectSet, Scope,
};
use fort_core::ledger::payload::{EntryBody, EntryKind};
use fort_core::ledger::{
    Actor, CheckpointRef, DurableSink, EntryRef, LedgerError, LedgerRecord, StreamId,
};
use fort_proto::v1::{AcceptHeadsRequest, AcceptHeadsResponse};
use fort_store::StoreError;
use fort_store::repos::{CheckpointHeadRepo, LedgerRepo};
use fort_store::types::SavedHeads;
use fort_testkit::repos::FakeStore;
use tonic::transport::server::TcpConnectInfo;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::ledger_accept::admin_socket_uid;
use super::ledger_fixture_tests::{World, messages, system, world};
use crate::authz::layer_tests::grpc;
use crate::authz::test_support::FakeAuthz;

const ACCEPT: &str = "/fort.v1.LedgerService/AcceptHeads";
const T0: TimestampMs = TimestampMs::from_millis(1_792_659_000_000);

/// The authoriser of the fixture, except that break-glass holds every permission, as the real
/// authoriser's does.
struct WithBreakGlass(Arc<FakeAuthz>);

impl PermissionCheck for WithBreakGlass {
    fn check(&self, c: &Caller, p: Permission, t: AuthzTarget) -> bool {
        matches!(c.principal, CallerPrincipal::BreakGlass) || self.0.check(c, p, t)
    }

    fn allowed_projects(&self, c: &Caller, p: Permission) -> ProjectSet {
        match c.principal {
            CallerPrincipal::BreakGlass => ProjectSet::All,
            CallerPrincipal::Principal { .. } => self.0.allowed_projects(c, p),
        }
    }
}

/// How the writer is made to misbehave.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// `record_durable` fails.
    Record,
    /// `force_checkpoint` fails.
    Checkpoint,
    /// `force_checkpoint` answers a checkpoint below the entry.
    ShortCheckpoint,
}

struct FaultySink {
    inner: Arc<dyn DurableSink>,
    fault: Fault,
}

#[async_trait]
impl DurableSink for FaultySink {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        if self.fault == Fault::Record {
            return Err(LedgerError::Storage);
        }
        self.inner.record_durable(rec, timeout).await
    }

    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError> {
        match self.fault {
            Fault::Checkpoint => Err(LedgerError::Storage),
            Fault::ShortCheckpoint => {
                let mut cp = self.inner.force_checkpoint(stream, timeout).await?;
                cp.head_seq = fort_core::ledger::Seq::new(1).unwrap();
                Ok(cp)
            }
            Fault::None | Fault::Record => self.inner.force_checkpoint(stream, timeout).await,
        }
    }
}

/// The heads repository of `inner`, whose `accept_heads` can be made to fail once.
struct FlakyHeads {
    inner: Arc<FakeStore>,
    fail_accept: AtomicBool,
}

#[async_trait]
impl CheckpointHeadRepo for FlakyHeads {
    async fn all(&self, org: &OrgId) -> Result<Vec<CheckpointRef>, StoreError> {
        self.inner.all(org).await
    }
    async fn save(
        &self,
        org: &OrgId,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.save(org, heads, at).await
    }
    async fn saved(&self, org: &OrgId) -> Result<SavedHeads, StoreError> {
        self.inner.saved(org).await
    }
    async fn replace_all(
        &self,
        org: &OrgId,
        epoch: u32,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.replace_all(org, epoch, heads, at).await
    }
    async fn accept_heads(
        &self,
        org: &OrgId,
        epoch: u32,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.fail_accept.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.inner.accept_heads(org, epoch, heads, at).await
    }
    async fn mark_rollback_suspected(&self, at: TimestampMs) -> Result<(), StoreError> {
        self.inner.mark_rollback_suspected(at).await
    }
    async fn rollback_suspected(&self) -> Result<Option<TimestampMs>, StoreError> {
        self.inner.rollback_suspected().await
    }
}

/// A world whose store holds heads saved at epoch 1 and a rollback flag set at `T0`.
async fn flagged(fault: Fault) -> (World, Arc<FlakyHeads>, SavedHeads) {
    let mut w = world().await;
    let head = |stream: &str, seq: u64, tag: u8| CheckpointRef {
        stream_id: StreamId::new(stream).unwrap(),
        head_seq: fort_core::ledger::Seq::new(seq).unwrap(),
        head_hash: fort_core::ledger::Hash32::from_bytes([tag; 32]),
    };
    let org = OrgId::default();
    w.store
        .replace_all(
            &org,
            1,
            &[head("system", 99, 1), head("gateway", 98, 2)],
            T0,
        )
        .await
        .unwrap();
    w.store.mark_rollback_suspected(T0).await.unwrap();
    let before = w.store.saved(&org).await.unwrap();
    let heads = Arc::new(FlakyHeads {
        inner: w.store.clone(),
        fail_accept: AtomicBool::new(false),
    });
    w.deps.authz = Arc::new(WithBreakGlass(w.authz.clone()));
    let mut api = w.deps.ledger.clone().unwrap();
    api.sink = Arc::new(FaultySink {
        inner: api.sink.clone(),
        fault,
    });
    api.heads = heads.clone();
    w.deps.ledger = Some(api);
    (w, heads, before)
}

/// `AcceptHeads` as the admin-socket peer `uid`.
async fn on_the_socket(w: &World, uid: u32) -> Result<AcceptHeadsResponse, Status> {
    let mut req = grpc(ACCEPT, &AcceptHeadsRequest {}, None);
    req.extensions_mut().remove::<TcpConnectInfo>();
    req.extensions_mut().insert(AdmittedPeer {
        cred: PeerCred {
            uid,
            gid: 0,
            pid: 4242,
        },
        groups: vec![],
    });
    let resp = crate::router(&w.deps).oneshot(req).await.unwrap();
    let mut got = messages::<AcceptHeadsResponse>(resp, Duration::ZERO).await?;
    Ok(got.remove(0))
}

async fn accepted_entries(w: &World) -> Vec<fort_core::ledger::SealedEntry> {
    let all = fort_core::ledger::Seq::new(fort_core::ledger::Seq::MAX).unwrap();
    let entries = w
        .store
        .range(&system(), fort_core::ledger::Seq::FIRST, all)
        .await
        .unwrap();
    entries
        .into_iter()
        .filter(|e| e.core.body.kind() == EntryKind::LedgerHeadsAccepted)
        .collect()
}

async fn unchanged(w: &World, heads: &FlakyHeads, before: &SavedHeads, why: &str) {
    let org = OrgId::default();
    assert_eq!(
        &heads.saved(&org).await.unwrap(),
        before,
        "{why}: saved heads"
    );
    assert_eq!(
        heads.rollback_suspected().await.unwrap(),
        Some(T0),
        "{why}: flag"
    );
    let _ = w;
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_clears_the_flag_after_a_signed_entry() {
    let (w, heads, _) = flagged(Fault::None).await;
    // What the ledger had checkpointed before the call: what the entry says was accepted.
    let accepted_before = w.store.last_checkpoints().await.unwrap();
    let resp = on_the_socket(&w, 0).await.unwrap();
    // The flag is gone and the saved heads are the ledger's, including the checkpoint that
    // covers the acceptance entry (a snapshot taken before it would put `system` below it).
    assert_eq!(heads.rollback_suspected().await.unwrap(), None);
    let org = OrgId::default();
    let saved = heads.saved(&org).await.unwrap();
    assert_eq!(saved.epoch, Some(1));
    let system_head = saved
        .heads
        .iter()
        .find(|h| h.stream_id == system())
        .expect("system is saved");
    assert!(
        system_head.head_seq.get() >= resp.entry_seq,
        "saved system head {} below the entry {}",
        system_head.head_seq.get(),
        resp.entry_seq
    );
    let last = w.store.last_checkpoints().await.unwrap();
    let last_system = last.iter().find(|c| c.stream_id == system()).unwrap();
    assert_eq!(system_head.head_hash, last_system.head_hash);
    assert_eq!(u32::try_from(saved.heads.len()).unwrap(), resp.streams);
    // The entry names the session's caller, when it was first suspected, and what was accepted.
    let entries = accepted_entries(&w).await;
    let [entry] = entries.as_slice() else {
        panic!("exactly one acceptance entry")
    };
    assert_eq!(entry.core.seq.get(), resp.entry_seq);
    assert_eq!(entry.core.actor, Actor::BreakGlass { uid: 0 });
    let EntryBody::LedgerHeadsAccepted(body) = &entry.core.body else {
        panic!("wrong body")
    };
    assert_eq!(body.suspected_since, T0);
    assert_eq!(body.epoch, 1);
    let listed: Vec<_> = body
        .heads
        .iter()
        .map(|h| (h.stream_id.clone(), h.seq, h.hash))
        .collect();
    let before: Vec<_> = accepted_before
        .iter()
        .map(|c| (c.stream_id.clone(), c.seq, c.head_hash))
        .collect();
    assert_eq!(listed, before);
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_refused_off_the_admin_socket() {
    // An OIDC principal holding `system:admin` passes the layer and is refused by the handler,
    // before anything is read or written.
    let (w, heads, before) = flagged(Fault::None).await;
    w.grant(1, Permission::SystemAdmin, Scope::Global);
    let err = w
        .unary::<AcceptHeadsResponse>(1, ACCEPT, &AcceptHeadsRequest {})
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err:?}");
    unchanged(&w, &heads, &before, "an OIDC admin").await;
    assert!(accepted_entries(&w).await.is_empty());
}

// contract: SEC-007
#[test]
fn accept_heads_caller_table_covers_every_auth_via() {
    use fort_core::identity::{IssuerName, PrincipalId, PrincipalKind, TokenId};
    let principal = || CallerPrincipal::Principal {
        id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFG1".parse::<PrincipalId>().unwrap(),
        kind: PrincipalKind::User,
    };
    let vias = [
        AuthVia::Oidc {
            issuer: "corp".parse::<IssuerName>().unwrap(),
        },
        AuthVia::LocalToken {
            token: TokenId::from_ulid(ulid::Ulid::nil()),
        },
        AuthVia::LocalSession {
            session: fort_core::local_auth::LocalSessionId::from_ulid(ulid::Ulid(42)),
            credential_epoch: fort_core::local_auth::CredentialEpoch::new(1).unwrap(),
        },
        AuthVia::BreakGlass { uid: 7, pid: 1 },
    ];
    // One expectation per `AuthVia`, by an exhaustive match: a new variant breaks this build.
    let admitted = |via: &AuthVia, principal: &CallerPrincipal| match (principal, via) {
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => Some(*uid),
        (
            _,
            AuthVia::Oidc { .. }
            | AuthVia::LocalToken { .. }
            | AuthVia::LocalSession { .. }
            | AuthVia::BreakGlass { .. },
        ) => None,
    };
    for via in &vias {
        for p in [principal(), CallerPrincipal::BreakGlass] {
            let c = Caller {
                principal: p,
                via: via.clone(),
                groups: vec![],
                credential_expires_at: None,
            };
            assert_eq!(
                admin_socket_uid(&c),
                admitted(via, &c.principal),
                "{via:?} {:?}",
                c.principal
            );
        }
    }
    // Only the socket's break-glass is admitted, and as its own uid.
    let c = Caller {
        principal: CallerPrincipal::BreakGlass,
        via: AuthVia::BreakGlass { uid: 7, pid: 1 },
        groups: vec![],
        credential_expires_at: None,
    };
    assert_eq!(admin_socket_uid(&c), Some(7));
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_no_flag_is_refused() {
    let (w, heads, _) = flagged(Fault::None).await;
    // Clear it by accepting once; a second acceptance has nothing to accept.
    on_the_socket(&w, 0).await.unwrap();
    let before = heads.saved(&OrgId::default()).await.unwrap();
    let entries = accepted_entries(&w).await.len();
    let err = on_the_socket(&w, 0).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{err:?}");
    assert_eq!(heads.saved(&OrgId::default()).await.unwrap(), before);
    assert_eq!(accepted_entries(&w).await.len(), entries, "no second entry");
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_seal_failure_leaves_flag_set() {
    let (w, heads, before) = flagged(Fault::Record).await;
    let err = on_the_socket(&w, 0).await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable, "{err:?}");
    unchanged(&w, &heads, &before, "the entry could not be committed").await;
    assert!(accepted_entries(&w).await.is_empty());
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_checkpoint_failure_leaves_both_unchanged() {
    for fault in [Fault::Checkpoint, Fault::ShortCheckpoint] {
        let (w, heads, before) = flagged(fault).await;
        let err = on_the_socket(&w, 0).await.unwrap_err();
        assert_eq!(err.code(), Code::Unavailable, "{err:?}");
        unchanged(&w, &heads, &before, "no checkpoint covered the entry").await;
    }
}

// contract: SEC-007
#[tokio::test]
async fn accept_heads_store_failure_keeps_flag_and_retry_succeeds() {
    let (w, heads, before) = flagged(Fault::None).await;
    heads.fail_accept.store(true, Ordering::SeqCst);
    let err = on_the_socket(&w, 0).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal, "{err:?}");
    unchanged(&w, &heads, &before, "the store step failed").await;
    // The signed entry exists (an honest record of the attempt), and the retry writes a second.
    assert_eq!(accepted_entries(&w).await.len(), 1);
    on_the_socket(&w, 0).await.unwrap();
    assert_eq!(heads.rollback_suspected().await.unwrap(), None);
    assert_eq!(accepted_entries(&w).await.len(), 2);
}
