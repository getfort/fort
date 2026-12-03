//! In-memory fakes of every `fort-store` repository trait (engineering-standards §2): one
//! [`FakeStore`] holds every table of `state.db` and `ledger.db` behind one lock and implements
//! every trait over that shared state, so the conformance suites, which create the rows a case
//! needs through other tables' traits, run against it unchanged.
//!
//! Each method is one transaction: `FakeStore::write` runs the method's body on a copy of the
//! state and keeps the copy only when the body returns `Ok`, so a refused write leaves nothing
//! behind, as a rolled-back SQLite transaction would. Bodies that refuse with an `Ok` row value
//! (`DecideRow::Expired`, `OpenRow::Existing`, …) check before they change anything.
//!
//! The fake seeds the built-in roles that migration 0001 seeds. It has no `settings`, `plugins`
//! or `integration_outbox` table: those have no repository in v0 (R66).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use fort_core::approval::{Approval, ApprovalDecisionRecord, Grant, StepUpChallenge, StopRecord};
use fort_core::identity::{BindingId, PrincipalId, SlackTeamId, SlackUserId, TokenId};
use fort_core::ledger::{LedgerDraft, SealedEntry, Seq, SourceRef, StreamId};
use fort_core::provider::ProviderId;
use fort_core::runtime::{ApplyId, OpId};
use fort_core::toolhost::{SecretMeta, SecretName, ToolServerId};
use fort_core::{
    AgentId, ApprovalId, BundleHash, ChallengeId, GrantId, OrgId, ProjectId, SandboxId, StopId,
};
use fort_store::StoreError;
use fort_store::types::{
    ActiveBundle, AgentRecord, ApplyRecord, Binding, Checkpoint, EntityKind, Label, LedgerKey,
    LedgerMeta, OutboxId, OutboxItem, Page, PageOf, PageToken, Principal, Project, ProviderRow,
    Role, RuntimeOp, SandboxRecord, SealedBlob, StoredBundle, StoredToken, TimestampMs,
    ToolServerRecord,
};
use ulid::Ulid;

mod agents;
mod apply_step_ups;
mod approvals;
mod bundles;
mod commit;
mod decide;
mod drafts;
mod grants;
mod heads;
mod identity;
mod identity_roles;
mod identity_tokens;
mod ledger;
mod ledger_query;
mod local_accounts;
mod meta;
pub use meta::DrainingOutbox;
mod probe;
mod providers;
mod refuse;
mod requests;
mod runtime_stop;
mod sandboxes;
mod seed;
mod tools;

/// The fake's ids: ULIDs with this timestamp part and a counter, so they never collide with the
/// ids a test makes from its own clock.
const FAKE_ID_MS: u64 = 2;
/// Project `fort-probe` (R79).
pub(crate) const PROBE_PROJECT: &str = "fort-probe";
/// The label that groups probe rows by run (R101).
pub(crate) const PROBE_LABEL: &str = "fort.io/probe";

/// Which transactions a queued fault fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Any,
    Read,
    Write,
}

/// Every repository trait of `fort-store`, in memory. `Default` is an empty, migrated store.
#[derive(Debug)]
pub struct FakeStore {
    state: Mutex<State>,
    faults: Mutex<VecDeque<(Kind, StoreError)>>,
}

impl Default for FakeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeStore {
    /// An empty store with the built-in roles migration 0001 seeds.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::migrated()),
            faults: Mutex::new(VecDeque::new()),
        }
    }

    /// The next repository call (any method) returns `e` and changes nothing; faults queue up
    /// (design/02 §13.3 `enf_011_fault_injection`).
    pub fn fail_next(&self, e: StoreError) {
        if let Ok(mut q) = self.faults.lock() {
            q.push_back((Kind::Any, e));
        }
    }

    /// The next write transaction returns `e` and changes nothing; reads pass (design/06 §7.2
    /// V7: `commit_apply` fails while the service's reads succeed).
    pub fn fail_next_write(&self, e: StoreError) {
        if let Ok(mut q) = self.faults.lock() {
            q.push_back((Kind::Write, e));
        }
    }

    /// Records `applies` as `agent`'s legacy wideners, as the schema-13 backfill writes them.
    pub fn set_legacy_wideners(&self, agent: AgentId, applies: Vec<ApplyId>) {
        if let Ok(mut s) = self.state.lock() {
            s.legacy_wideners.insert(agent, applies);
        }
    }

    /// Clears the person of local account `principal`, as a version-12 row holds it (SPA-636's
    /// upgrade case, `conformance::local_accounts::legacy_vote_voided`).
    pub fn forget_local_person(&self, principal: PrincipalId) {
        if let Ok(mut s) = self.state.lock()
            && let Some(a) = s.local_accounts.get_mut(&principal)
        {
            a.person = None;
        }
    }

    /// Consumes the first queued fault that applies to a transaction of `kind`.
    fn fault(&self, kind: Kind) -> Result<(), StoreError> {
        let mut q = self.faults.lock().map_err(|_| StoreError::Io)?;
        let hit = q.iter().position(|(k, _)| *k == Kind::Any || *k == kind);
        match hit.and_then(|i| q.remove(i)) {
            Some((_, e)) => Err(e),
            None => Ok(()),
        }
    }

    /// A read transaction.
    pub(crate) fn read<T>(
        &self,
        f: impl FnOnce(&State) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.fault(Kind::Read)?;
        let state = self.state.lock().map_err(|_| StoreError::Io)?;
        f(&state)
    }

    /// A write transaction: `f` runs on a copy that replaces the state only on `Ok`.
    pub(crate) fn write<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.fault(Kind::Write)?;
        self.write_unfaulted(f)
    }

    /// [`Self::write`] without consuming a queued fault.
    pub(crate) fn write_unfaulted<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut state = self.state.lock().map_err(|_| StoreError::Io)?;
        let mut next = state.clone();
        let out = f(&mut next)?;
        *state = next;
        Ok(out)
    }
}

/// One label row (`labels`).
#[derive(Clone, Debug)]
pub(crate) struct LabelRow {
    pub org: OrgId,
    pub kind: EntityKind,
    pub entity: String,
    pub label: Label,
}

/// One `tool_secrets` row.
#[derive(Clone, Debug)]
pub(crate) struct SecretRow {
    pub meta: SecretMeta,
    pub sealed: SealedBlob,
}

/// One `stream` row of `ledger.db`.
#[derive(Clone, Debug)]
pub(crate) struct StreamRow {
    pub org: OrgId,
    pub first_seq: Seq,
    pub head: Option<(Seq, fort_core::ledger::Hash32, TimestampMs)>,
    pub created: TimestampMs,
}

/// `ledger.db`.
#[derive(Clone, Debug, Default)]
pub(crate) struct LedgerTables {
    pub meta: Option<LedgerMeta>,
    pub streams: BTreeMap<StreamId, StreamRow>,
    pub entries: BTreeMap<(StreamId, Seq), (SealedEntry, Option<SourceRef>)>,
    pub source_refs: BTreeSet<SourceRef>,
    pub ocsf_seen: BTreeMap<String, TimestampMs>,
    pub checkpoints: BTreeMap<(StreamId, Seq), Checkpoint>,
    pub keys: Vec<LedgerKey>,
    /// `LedgerRepo::free_bytes`, when a test set it.
    pub free_bytes: Option<u64>,
}

/// Every table. `Clone` is the transaction copy.
#[derive(Clone, Debug, Default)]
pub(crate) struct State {
    pub seq: u128,
    pub meta: BTreeMap<&'static str, String>,
    pub labels: Vec<LabelRow>,
    pub outbox: BTreeMap<OutboxId, OutboxItem>,
    pub projects: BTreeMap<ProjectId, Project>,
    pub bundles: BTreeMap<BundleHash, StoredBundle>,
    pub applies: BTreeMap<ApplyId, ApplyRecord>,
    /// `agent_legacy_wideners` (SPA-636): only the upgrade's backfill writes it, so a test sets it
    /// with [`FakeStore::set_legacy_wideners`]; a widening change of the agent clears it.
    pub legacy_wideners: BTreeMap<AgentId, Vec<ApplyId>>,
    pub active: BTreeMap<OrgId, ActiveBundle>,
    pub agents: BTreeMap<AgentId, AgentRecord>,
    pub sandboxes: BTreeMap<SandboxId, SandboxRecord>,
    pub ops: BTreeMap<OpId, RuntimeOp>,
    pub stop_contexts: BTreeMap<OpId, fort_store::types::StopContextV1>,
    pub stop_unnamed: BTreeMap<OpId, fort_store::types::StopContextV2>,
    pub stop_legacy: BTreeMap<OpId, fort_store::types::LegacyStopObservationV1>,
    pub stop_settlements: BTreeMap<OpId, fort_store::types::StopSettlementV1>,
    pub tool_servers: BTreeMap<ToolServerId, ToolServerRecord>,
    pub secrets: BTreeMap<(ProjectId, SecretName), SecretRow>,
    pub api_requests: BTreeMap<OpId, fort_store::types::ApiRequest>,
    pub providers: BTreeMap<ProviderId, ProviderRow>,
    pub approvals: BTreeMap<ApprovalId, Approval>,
    /// In push order, which is the recording order `ApprovalRepo::get` returns (`seq`, M23d).
    pub decisions: Vec<ApprovalDecisionRecord>,
    /// The `policy_apply_id` each decision's transaction verified, by `step_up_ref` (R116): the
    /// `approval_decisions.policy_apply_id` column, kept beside the frozen record.
    decision_applies: BTreeMap<String, Option<ApplyId>>,
    pub grants: BTreeMap<GrantId, Grant>,
    pub challenges: BTreeMap<ChallengeId, StepUpChallenge>,
    pub apply_step_ups: BTreeMap<ChallengeId, fort_store::types::ApplyStepUp>,
    pub stops: BTreeMap<StopId, (OrgId, StopRecord)>,
    pub principals: BTreeMap<PrincipalId, Principal>,
    pub local_accounts: BTreeMap<PrincipalId, fort_store::types::LocalAccount>,
    pub local_setup_tickets:
        BTreeMap<fort_store::types::SetupTicketHash, fort_store::types::LocalSetupTicket>,
    pub tokens: BTreeMap<TokenId, StoredToken>,
    pub roles: BTreeMap<(OrgId, String), Role>,
    pub bindings: BTreeMap<BindingId, Binding>,
    pub slack: BTreeMap<(SlackTeamId, SlackUserId), PrincipalId>,
    pub ledger: LedgerTables,
    /// `ledger_checkpoint_heads`: (org, stream) to the head's seq, hash and save time.
    pub checkpoint_heads:
        BTreeMap<(OrgId, StreamId), (Seq, fort_core::ledger::Hash32, TimestampMs)>,
}

impl State {
    /// A fresh ULID from the store's counter: strictly increasing within the store.
    pub fn next_ulid(&mut self) -> Ulid {
        self.seq += 1;
        Ulid::from_parts(FAKE_ID_MS, self.seq)
    }

    /// Writes the drafts to `ledger_outbox` in order (LED-017). `created_at` is each draft's
    /// own time: the fake has no clock of its own.
    pub fn outbox(&mut self, drafts: impl IntoIterator<Item = LedgerDraft>) {
        for draft in drafts {
            let id = OutboxId::from_ulid(self.next_ulid());
            let created_at = draft.ts();
            self.outbox.insert(
                id,
                OutboxItem {
                    id,
                    draft,
                    created_at,
                },
            );
        }
    }

    /// The live project of `org` named `name`.
    pub fn live_project(&self, org: &OrgId, name: &str) -> Option<&Project> {
        self.projects
            .values()
            .find(|p| &p.org_id == org && p.name.as_str() == name && p.deleted_at.is_none())
    }

    /// True when `p` is project `fort-probe`.
    pub fn is_probe_project(&self, p: &ProjectId) -> bool {
        self.projects
            .get(p)
            .is_some_and(|p| p.name.as_str() == PROBE_PROJECT)
    }
}

/// A page of `rows`, which are sorted by their keys; a key orders the list it belongs to.
pub(crate) fn paged<T>(rows: Vec<(String, T)>, page: &Page) -> Result<PageOf<T>, StoreError> {
    let limit = usize::try_from(page.effective_limit()).unwrap_or(usize::MAX);
    paged_by(rows, page.after.as_ref(), limit)
}

/// [`paged`] with an explicit limit (ledger queries allow larger pages).
pub(crate) fn paged_by<T>(
    rows: Vec<(String, T)>,
    after: Option<&PageToken>,
    limit: usize,
) -> Result<PageOf<T>, StoreError> {
    let after = after.map(decode_token).transpose()?;
    let mut rest = rows
        .into_iter()
        .filter(|(k, _)| after.as_deref().is_none_or(|a| k.as_str() > a))
        .peekable();
    let mut items = Vec::new();
    let mut last = None;
    while items.len() < limit {
        let Some((k, v)) = rest.next() else { break };
        items.push(v);
        last = Some(k);
    }
    let next = match (rest.peek(), last) {
        (Some(_), Some(k)) => Some(PageToken::from_wire(format!("{TOKEN_PREFIX}{k}"))),
        _ => None,
    };
    Ok(PageOf { items, next })
}

const TOKEN_PREFIX: &str = "fake1:";

fn decode_token(t: &PageToken) -> Result<String, StoreError> {
    t.as_str()
        .strip_prefix(TOKEN_PREFIX)
        .map(str::to_owned)
        .ok_or(StoreError::Constraint("page_token"))
}

/// A key that sorts like `ts` ascending (fixed width, offset from `i64::MIN`).
pub(crate) fn ts_key(ts: TimestampMs) -> String {
    let offset = i128::from(ts.as_millis()) - i128::from(i64::MIN);
    format!("{offset:020}")
}

/// A key that sorts like `ts` descending.
pub(crate) fn ts_key_desc(ts: TimestampMs) -> String {
    let offset = i128::from(i64::MAX) - i128::from(ts.as_millis());
    format!("{offset:020}")
}

/// A key that sorts a ULID-backed id descending.
pub(crate) fn ulid_key_desc(u: Ulid) -> String {
    format!("{:032x}", u128::MAX - u128::from(u))
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
