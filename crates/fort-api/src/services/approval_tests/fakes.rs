//! The test doubles `World` is built from: a wall clock that follows tokio's paused clock, a
//! scripted `OidcStepUp`, store wrappers that park or fault chosen calls, an authoriser that
//! lets break-glass through the layer, and a reader for server-streamed responses.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, BindingDigest, ChallengeState, GrantKey, RefusalReason,
    SlackRef, StepUpChallenge, StepUpFailure,
};
use fort_core::identity::{
    AuthzTarget, Caller, CallerPrincipal, IssuerUrl, Permission, PermissionCheck, ProjectSet,
};
use fort_core::ledger::LedgerDraft;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::stepup::{
    DeviceStart, OidcStepUp, PrincipalOidc, StepUpError, StepUpEvidence, StepUpProof,
};
use fort_core::{
    AgentId, ApprovalId, ChallengeId, Clock, Generation, GrantId, MonotonicInstant, TimestampMs,
};
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, StepUpRepo};
use fort_store::types::{ApprovalFilter, DecideRow, DecisionUnit, OpenRow, Page, PageOf};
use fort_testkit::repos::FakeStore;
use tokio::sync::{Notify, watch};

use crate::authz::test_support::FakeAuthz;

/// Wall time that moves with tokio's (paused) clock, plus what [`PausedClock::jump`] added.
pub(crate) struct PausedClock {
    base_ms: AtomicI64,
    start: tokio::time::Instant,
}

impl PausedClock {
    pub(crate) fn new(base: TimestampMs) -> Self {
        Self {
            base_ms: AtomicI64::new(base.as_millis()),
            start: tokio::time::Instant::now(),
        }
    }

    /// Moves the wall clock alone (not tokio's timers, not the IdP's clock).
    pub(crate) fn jump(&self, d: Duration) {
        let ms = i64::try_from(d.as_millis()).unwrap();
        self.base_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for PausedClock {
    fn now(&self) -> TimestampMs {
        let ms = i64::try_from(self.start.elapsed().as_millis()).unwrap();
        TimestampMs::from_millis(self.base_ms.load(Ordering::SeqCst) + ms)
    }

    fn monotonic(&self) -> MonotonicInstant {
        MonotonicInstant(u64::try_from(self.start.elapsed().as_nanos()).unwrap() + 1)
    }
}

type Outcome = Option<Result<StepUpProof, StepUpError>>;

#[derive(Default)]
struct ScriptState {
    begun: Vec<StepUpChallenge>,
    held: HashSet<ChallengeId>,
    awaited: u32,
    begin_fault: Option<StepUpError>,
    outcomes: Vec<(ChallengeId, watch::Sender<Outcome>)>,
}

/// A device flow the test drives: `begin` holds a "device code" per challenge, `await_proof`
/// waits for the test's [`Script::resolve`] or the challenge's expiry, `forget` drops the code.
pub(crate) struct Script {
    state: Mutex<ScriptState>,
    clock: Arc<dyn Clock>,
    pub(crate) expires_in: Mutex<Duration>,
}

impl Script {
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            state: Mutex::default(),
            clock,
            expires_in: Mutex::new(Duration::from_mins(10)),
        }
    }

    fn sender(&self, id: ChallengeId) -> watch::Sender<Outcome> {
        let mut s = self.state.lock().unwrap();
        if let Some((_, tx)) = s.outcomes.iter().find(|(c, _)| *c == id) {
            return tx.clone();
        }
        let tx = watch::channel(None).0;
        s.outcomes.push((id, tx.clone()));
        tx
    }

    /// The next `begin` fails with `e`.
    pub(crate) fn fail_begin(&self, e: StepUpError) {
        self.state.lock().unwrap().begin_fault = Some(e);
    }

    /// The last challenge `begin` was called with.
    pub(crate) fn last(&self) -> StepUpChallenge {
        self.state.lock().unwrap().begun.last().unwrap().clone()
    }

    /// `begin` calls so far.
    pub(crate) fn begins(&self) -> usize {
        self.state.lock().unwrap().begun.len()
    }

    /// `await_proof` calls so far.
    pub(crate) fn awaited(&self) -> u32 {
        self.state.lock().unwrap().awaited
    }

    /// The flow still holds `id`'s device code.
    pub(crate) fn holds(&self, id: ChallengeId) -> bool {
        self.state.lock().unwrap().held.contains(&id)
    }

    /// `id`'s `await_proof` answers `r`.
    pub(crate) fn resolve(&self, id: ChallengeId, r: Result<StepUpProof, StepUpError>) {
        self.sender(id).send_replace(Some(r));
    }

    /// The IdP returns a valid proof for `c`.
    pub(crate) fn approve(&self, c: &StepUpChallenge) {
        self.resolve(c.id, Ok(proof(c, c.binding_digest, self.clock.now())));
    }
}

/// A proof over challenge `c` claiming `digest`.
pub(crate) fn proof(c: &StepUpChallenge, digest: BindingDigest, now: TimestampMs) -> StepUpProof {
    StepUpProof {
        challenge: Some(c.id),
        method: c.method.clone(),
        principal: c.principal_id,
        binding_digest: digest,
        verified_at: now,
        auth_time: Some(now),
        groups: Vec::new(),
        evidence: StepUpEvidence::Oidc {
            issuer: IssuerUrl::new(super::support::ISSUER).unwrap(),
            subject: "s".to_owned(),
            id_token_sha256: [7; 32],
            nonce_echoed: true,
            acr: None,
        },
    }
}

#[async_trait]
impl OidcStepUp for Script {
    async fn begin(
        &self,
        c: &StepUpChallenge,
        _: &PrincipalOidc,
    ) -> Result<DeviceStart, StepUpError> {
        let n = {
            let mut s = self.state.lock().unwrap();
            s.begun.push(c.clone());
            if let Some(e) = s.begin_fault.take() {
                return Err(e);
            }
            s.held.insert(c.id);
            s.begun.len()
        };
        self.sender(c.id);
        Ok(DeviceStart {
            user_code: format!("CODE-{n}"),
            verification_uri: format!("{}/activate", super::support::ISSUER),
            verification_uri_complete: None,
            expires_in: *self.expires_in.lock().unwrap(),
            interval: Duration::from_secs(5),
        })
    }

    async fn await_proof(
        &self,
        c: &StepUpChallenge,
        _: &PrincipalOidc,
    ) -> Result<StepUpProof, StepUpError> {
        {
            let mut s = self.state.lock().unwrap();
            if !s.held.contains(&c.id) || c.state != ChallengeState::Waiting {
                return Err(StepUpError::Expired);
            }
            s.awaited += 1;
        }
        let mut rx = self.sender(c.id).subscribe();
        let left = c
            .expires_at
            .duration_since(self.clock.now())
            .unwrap_or_default();
        tokio::select! {
            got = rx.wait_for(Option::is_some) => {
                got.ok().and_then(|o| o.clone()).unwrap_or(Err(StepUpError::Internal))
            }
            () = tokio::time::sleep(left) => Err(StepUpError::Expired),
        }
    }

    fn forget(&self, id: ChallengeId) {
        self.state.lock().unwrap().held.remove(&id);
    }
}

/// Parks the next call it is armed for until the test releases it, optionally failing it then.
#[derive(Default)]
pub(crate) struct Gate {
    armed: AtomicBool,
    entered: Notify,
    release: Notify,
    fail: Mutex<Option<StoreError>>,
}

impl Gate {
    pub(crate) fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Waits until an armed call is parked.
    pub(crate) async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the parked call go on; with `fail`, it answers that instead.
    pub(crate) fn release(&self, fail: Option<StoreError>) {
        *self.fail.lock().unwrap() = fail;
        self.release.notify_one();
    }

    async fn pass(&self) -> Result<(), StoreError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
            if let Some(e) = self.fail.lock().unwrap().take() {
                return Err(e);
            }
        }
        Ok(())
    }
}

/// A `FakeStore` behind switches: `get` and `create` can be parked (`Hold<R>` in the plan),
/// `decide_and_grant` and `fail` made persistently busy, and the next `get`s scripted.
#[derive(Default)]
pub(crate) struct Hold {
    pub(crate) inner: Arc<FakeStore>,
    pub(crate) get_gate: Gate,
    pub(crate) create_gate: Gate,
    pub(crate) decide_busy: AtomicBool,
    pub(crate) fail_busy: AtomicBool,
    pub(crate) decides: AtomicU32,
    /// How many times `get` (which reads the stored call) has been asked.
    pub(crate) get_calls: AtomicU32,
    /// How many challenges `create` was asked to store.
    pub(crate) creates: AtomicU32,
    /// Answers of the next `get`s: `Some(e)` fails one, `None` lets it through.
    pub(crate) gets: Mutex<VecDeque<Option<StoreError>>>,
}

impl Hold {
    pub(crate) fn new(inner: Arc<FakeStore>) -> Self {
        Self {
            inner,
            ..Self::default()
        }
    }

    pub(crate) fn script_gets(&self, answers: impl IntoIterator<Item = Option<StoreError>>) {
        self.gets.lock().unwrap().extend(answers);
    }
}

#[async_trait]
impl ApprovalRepo for Hold {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        self.inner.open(a, outbox).await
    }
    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        self.decides.fetch_add(1, Ordering::SeqCst);
        if self.decide_busy.load(Ordering::SeqCst) {
            return Err(StoreError::Busy);
        }
        self.inner.decide_and_grant(u).await
    }
    async fn expire_due(&self, now: TimestampMs, n: u32) -> Result<Vec<ApprovalId>, StoreError> {
        ApprovalRepo::expire_due(&*self.inner, now, n).await
    }
    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.inner.refuse_for_agent(a, before, r, now).await
    }
    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        self.inner
            .refuse_and_revoke(approvals, grants, r, now)
            .await
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError> {
        self.inner.set_slack_ref(id, r).await
    }
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        self.inner.load_pending().await
    }
    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        self.inner.load_declined_since(since).await
    }
    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.get_gate.pass().await?;
        if let Some(Some(e)) = self.gets.lock().unwrap().pop_front() {
            return Err(e);
        }
        ApprovalRepo::get(&*self.inner, id).await
    }
    async fn project_of(&self, id: ApprovalId) -> Result<Option<fort_core::ProjectId>, StoreError> {
        ApprovalRepo::project_of(&*self.inner, id).await
    }
    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError> {
        ApprovalRepo::list(&*self.inner, f, page).await
    }
    async fn purge_terminal_before(&self, t: TimestampMs, n: u32) -> Result<u64, StoreError> {
        ApprovalRepo::purge_terminal_before(&*self.inner, t, n).await
    }
}

#[async_trait]
impl StepUpRepo for Hold {
    async fn create(&self, c: &StepUpChallenge, max_open: u32) -> Result<(), StoreError> {
        self.creates.fetch_add(1, Ordering::SeqCst);
        self.create_gate.pass().await?;
        StepUpRepo::create(&*self.inner, c, max_open).await
    }
    async fn get(&self, id: ChallengeId) -> Result<Option<StepUpChallenge>, StoreError> {
        StepUpRepo::get(&*self.inner, id).await
    }
    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        t: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.fail_busy.load(Ordering::SeqCst) {
            return Err(StoreError::Busy);
        }
        StepUpRepo::fail(&*self.inner, id, f, t).await
    }
    async fn cancel(&self, id: ChallengeId, t: TimestampMs) -> Result<ChallengeState, StoreError> {
        StepUpRepo::cancel(&*self.inner, id, t).await
    }
    async fn abandon_waiting(&self, now: TimestampMs) -> Result<u32, StoreError> {
        StepUpRepo::abandon_waiting(&*self.inner, now).await
    }
    async fn expire_due(&self, t: TimestampMs, n: u32) -> Result<Vec<ChallengeId>, StoreError> {
        StepUpRepo::expire_due(&*self.inner, t, n).await
    }
    async fn purge_finished_before(&self, t: TimestampMs, n: u32) -> Result<u64, StoreError> {
        StepUpRepo::purge_finished_before(&*self.inner, t, n).await
    }
}

/// `FakeAuthz`, except that break-glass holds every permission (as the real authoriser's
/// break-glass does), so its calls reach the handlers.
pub(crate) struct Authz(pub(crate) Arc<FakeAuthz>);

impl PermissionCheck for Authz {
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

/// Drops every notification.
pub(crate) struct Quiet;

impl ApprovalNotifier for Quiet {
    fn notify(&self, _: ApprovalEvent) {}
}

/// A reconciler that is never kicked.
pub(crate) struct NoKick;

impl fort_core::runtime::ReconcileTrigger for NoKick {
    fn enqueue(&self, _: AgentId) {}
}
