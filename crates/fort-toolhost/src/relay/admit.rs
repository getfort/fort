//! Steps 8–14 for an allow (design/10 §3.7): sandbox, stop, route and grant, endpoint and its
//! body limit, session, permits and the ledger slot. Every failure is a fixed `RelayError`; nothing
//! is forwarded before all of them pass (defence in depth behind the gate).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use fort_core::Clock;
use fort_core::ProjectId;
use fort_core::approval::StopSwitch;
use fort_core::attest::AllowClaims;
use fort_core::ids::{AgentId, AgentRef, Generation, SandboxId};
use fort_core::ledger::{DecisionSink, RecordSlot};
use fort_core::toolhost::ToolServerName;
use fort_store::repos::{AgentRepo, SandboxMapRepo};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use super::RelayError;
use super::cuts::Cuts;
use super::grants::Grants;
use super::route::Route;
use super::session::{SessionKey, Sessions};
use crate::endpoints::{EndpointTable, InFlight, Serving};
use crate::lifecycle::DockerToolHost;

/// A live sandbox: its agent and its own generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SandboxView {
    pub agent: AgentRef,
    pub generation: Generation,
}

/// The sandbox index of step 8 (plan decision 2).
#[async_trait]
pub(crate) trait SandboxIndex: Send + Sync {
    /// The live sandbox `sid`, if any; a store error is `Busy` (fail closed, retryable).
    async fn view(&self, sid: &SandboxId) -> Result<Option<SandboxView>, RelayError>;
}

/// The store-backed index: read per request, so it is always current.
pub(crate) struct StoreIndex {
    pub sandboxes: Arc<dyn SandboxMapRepo>,
    pub agents: Arc<dyn AgentRepo>,
}

#[async_trait]
impl SandboxIndex for StoreIndex {
    async fn view(&self, sid: &SandboxId) -> Result<Option<SandboxView>, RelayError> {
        let busy = |_| RelayError::Busy;
        let Some(s) = self.sandboxes.by_sandbox_id(sid).await.map_err(busy)? else {
            return Ok(None);
        };
        if s.ended_at.is_some() {
            return Ok(None);
        }
        let agent = self.agents.get(s.agent_id).await.map_err(busy)?;
        Ok(agent.map(|a| SandboxView {
            agent: a.agent,
            generation: s.generation,
        }))
    }
}

/// The serving rev of a tool server.
pub(crate) trait Endpoints: Send + Sync {
    fn serving(&self, p: &ProjectId, n: &ToolServerName) -> Option<(Serving, InFlight)>;
}

impl Endpoints for DockerToolHost {
    fn serving(&self, p: &ProjectId, n: &ToolServerName) -> Option<(Serving, InFlight)> {
        self.endpoints().serving(p, n)
    }
}

impl Endpoints for EndpointTable {
    fn serving(&self, p: &ProjectId, n: &ToolServerName) -> Option<(Serving, InFlight)> {
        EndpointTable::serving(self, p, n)
    }
}

/// What a request that passed steps 8–14 holds until it completes.
pub(crate) struct Admitted {
    pub agent: AgentRef,
    pub server: ToolServerName,
    pub serving: Serving,
    pub slot: RecordSlot,
    /// Cancelled when a stop covers the agent: the send and the response pump end at once.
    pub cut: CancellationToken,
    /// Held for the request's life; released with `Admitted`.
    pub _held: Held,
}

/// Released on drop: the rev's in-flight count and both permits.
pub(crate) struct Held {
    _in_flight: InFlight,
    _agent: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

pub(crate) struct Checks {
    pub stop: Arc<dyn StopSwitch>,
    pub cuts: Cuts,
    pub grants: Grants,
    pub endpoints: Arc<dyn Endpoints>,
    pub sessions: Sessions,
    pub sink: Arc<dyn DecisionSink>,
    pub clock: Arc<dyn Clock>,
    pub per_agent: u32,
    pub total: Arc<Semaphore>,
    pub agents: Mutex<HashMap<AgentId, Arc<Semaphore>>>,
}

impl Checks {
    /// Steps 8–14, in order.
    pub fn admit(
        &self,
        claims: &AllowClaims,
        view: Option<SandboxView>,
        route: &Route,
        body_len: usize,
        session_id: Option<&[u8]>,
    ) -> Result<Admitted, RelayError> {
        let view = view
            .filter(|v| v.agent.id == claims.aid && v.generation == claims.generation)
            .ok_or(RelayError::UnknownSandbox)?;
        // The token first, then the check: a stop landing after the check reaches the token, and
        // one landing before it is refused. No token (the relay can no longer cut) admits nothing.
        let cut = self.cuts.token(claims.aid).ok_or(RelayError::Busy)?;
        if self.stop.is_stopped(claims.aid).is_some() {
            return Err(RelayError::AgentStopped);
        }
        let server = match route {
            Route::Agent => return Err(RelayError::RouteReserved),
            Route::Tool(s) => s,
        };
        self.grants.granted(&view.agent, server)?;
        let (serving, in_flight) = self
            .endpoints
            .serving(&view.agent.project_id, server)
            .ok_or(RelayError::ToolNotReady)?;
        if u64::try_from(body_len).unwrap_or(u64::MAX) > u64::from(serving.route.max_body_bytes) {
            return Err(RelayError::BodyTooLarge);
        }
        if let Some(id) = session_id {
            let key = SessionKey::new(view.agent.project_id, server.clone(), serving.rev, id);
            self.sessions
                .check_or_bind(key, claims.aid, self.clock.monotonic())?;
        }
        let agent_sem = self.agent_semaphore(claims.aid);
        let a = agent_sem
            .try_acquire_owned()
            .map_err(|_| RelayError::Busy)?;
        let t = self
            .total
            .clone()
            .try_acquire_owned()
            .map_err(|_| RelayError::Busy)?;
        let slot = self
            .sink
            .try_reserve()
            .map_err(|_| RelayError::LedgerBackpressure)?;
        Ok(Admitted {
            agent: view.agent,
            server: server.clone(),
            serving,
            slot,
            cut,
            _held: Held {
                _in_flight: in_flight,
                _agent: a,
                _total: t,
            },
        })
    }

    fn agent_semaphore(&self, a: AgentId) -> Arc<Semaphore> {
        let mut m = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        let max = usize::try_from(self.per_agent).unwrap_or(usize::MAX);
        m.entry(a)
            .or_insert_with(|| Arc::new(Semaphore::new(max)))
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use fort_core::runtime::{IntentHashes, OpId, SandboxName, WorkspaceRef};
    use fort_core::{BundleHash, TimestampMs};
    use fort_store::StoreError;
    use fort_store::types::{LinkSandbox, OrgId, RecordPolicy, SandboxRecord};
    use fort_testkit::FakeStore;

    use super::*;

    // The store adapter: unknown → none; a store error → Busy (fail closed).
    #[tokio::test]
    async fn admit_store_index_fails_closed() {
        let store = Arc::new(FakeStore::new());
        let idx = StoreIndex {
            sandboxes: store.clone(),
            agents: store.clone(),
        };
        let sid = SandboxId::new("sbx-none").unwrap();
        assert_eq!(idx.view(&sid).await, Ok(None));
        store.fail_next(StoreError::Io);
        assert_eq!(idx.view(&sid).await, Err(RelayError::Busy));
    }

    /// One sandbox row, ended.
    struct Ended(SandboxRecord);

    #[async_trait]
    impl SandboxMapRepo for Ended {
        async fn live_for_agent(&self, _: AgentId) -> Result<Option<SandboxRecord>, StoreError> {
            Ok(None)
        }
        async fn by_sandbox_id(&self, _: &SandboxId) -> Result<Option<SandboxRecord>, StoreError> {
            Ok(Some(self.0.clone()))
        }
        async fn by_name(
            &self,
            _: &WorkspaceRef,
            _: &SandboxName,
        ) -> Result<Option<SandboxRecord>, StoreError> {
            Ok(None)
        }
        async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError> {
            Ok(Vec::new())
        }
        async fn link(&self, _: LinkSandbox) -> Result<SandboxRecord, StoreError> {
            Err(StoreError::Io)
        }
        async fn record_policy(&self, _: RecordPolicy) -> Result<(), StoreError> {
            Err(StoreError::Io)
        }
        async fn end(&self, _: &SandboxId, _: TimestampMs) -> Result<(), StoreError> {
            Err(StoreError::Io)
        }
    }

    // contract: TLH-007 (an ended sandbox is not live: the store index returns none, so the
    // relay refuses its claims)
    #[tokio::test]
    async fn tlh_007_ended_sandbox_not_live() {
        let row = SandboxRecord {
            sandbox_id: SandboxId::new("sbx-ended").unwrap(),
            org_id: OrgId::default(),
            agent_id: AgentId::from_ulid(ulid::Ulid(1)),
            generation: Generation::FIRST,
            name: SandboxName::new("a000000000000000001").unwrap(),
            workspace: WorkspaceRef::new("sre").unwrap(),
            policy_version: 0,
            policy_hash: String::new(),
            bundle_hash: BundleHash::from_bytes([0; 32]),
            hashes: IntentHashes {
                static_hash: [0; 32],
                network_hash: [0; 32],
                intent_hash: [0; 32],
            },
            last_op_id: OpId::from_random([2; 16]),
            adopted: false,
            created_at: TimestampMs::from_millis(1),
            ended_at: Some(TimestampMs::from_millis(2)),
        };
        let idx = StoreIndex {
            sandboxes: Arc::new(Ended(row)),
            agents: Arc::new(FakeStore::new()),
        };
        assert_eq!(
            idx.view(&SandboxId::new("sbx-ended").unwrap()).await,
            Ok(None)
        );
    }
}
