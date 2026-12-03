//! The gate's decision record (design/04 §2.2–§2.3, R59; LED-005, LED-006, POL-010): what one
//! evaluation learned, kept in a [`Draft`] while the pipeline runs, and built into one
//! `tool_call_decided` or `mcp_decided` entry when it ends. A grant consume whose store write
//! outlives the decision is recorded late, from its actual outcome (design/02 §6.3).

use std::collections::BTreeSet;
use std::time::Duration;

use fort_core::gate::{EgressRequest, GateDecision, HttpMethod, Scheme, Target};
use fort_core::ledger::payload::{
    CallOmitted, EntryBody, LedgerCall, McpDecision, McpItem, McpItemKind, McpTransport, True,
};
use fort_core::ledger::{
    Actor, DecisionLayer, DecisionRecord, DecisionVerdict, Hash32, LedgerError, LedgerRecord,
    StreamRef,
};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::reason::codes;
use fort_core::{
    AgentId, ApprovalId, BundleHash, DecisionId, EngineId, Generation, GrantId, ReasonCode,
    SandboxId,
};
use fort_warden_approvals::{BookError, ConsumeOutcome};
use fort_warden_inspect::McpRevision;
use tokio::task::JoinHandle;

use crate::state::{Gate, Snapshot};

/// A grant consume running in its own task, and the item each consumed grant belongs to.
pub(crate) struct Consume {
    /// `ApprovalBook::consume_all`, spawned so it outlives a cut decision.
    pub(crate) task: JoinHandle<Result<ConsumeOutcome, BookError>>,
    /// `(item index, grant)` in item order.
    pub(crate) items: Vec<(usize, GrantId)>,
}

/// What one `tools/call` item records.
pub(crate) struct CallDraft {
    pub(crate) tool: String,
    pub(crate) canonical: CanonicalCall,
    pub(crate) call_hash: Hash32,
    pub(crate) grant_hash: GrantHash,
}

/// One item as the pipeline learned it.
pub(crate) struct ItemDraft {
    kind: McpItemKind,
    method: Option<String>,
    call: Option<CallDraft>,
    /// The verdict before grants and a deny's code, and the rules; set by step 6.
    pub(crate) verdict: Option<(DecisionVerdict, Option<ReasonCode>)>,
    pub(crate) rule_ids: Vec<String>,
    approval: Option<ApprovalId>,
    grant: Option<GrantId>,
}

impl ItemDraft {
    /// An item of `kind`, before any verdict.
    pub(crate) fn new(kind: McpItemKind, method: Option<&str>, call: Option<CallDraft>) -> Self {
        Self {
            kind,
            method: method.map(str::to_owned),
            call,
            verdict: None,
            rule_ids: Vec::new(),
            approval: None,
            grant: None,
        }
    }
}

/// Everything a decision record needs, filled in as the pipeline learns it. A deny or a deadline
/// cut keeps what was learned before it.
pub(crate) struct Draft {
    pub(crate) did: DecisionId,
    request_id: String,
    pub(crate) sandbox_id: SandboxId,
    deployment_bundle_hash: BundleHash,
    http_method: String,
    server: ServerRef,
    /// What step 3 parsed: how the request came, its revision, whether a batch, its items.
    pub(crate) transport: McpTransport,
    pub(crate) revision: Option<McpRevision>,
    pub(crate) batch: bool,
    pub(crate) items: Vec<ItemDraft>,
    /// The agent generation step 1 resolved.
    pub(crate) who: Option<(AgentId, Generation)>,
    /// The bundle snapshot step 1 took.
    pub(crate) snapshot: Option<Snapshot>,
    /// A consume not settled yet (design/02 §6.3).
    pub(crate) consume: Option<Consume>,
}

impl Draft {
    /// What the request itself says, before step 1.
    pub(crate) fn new(did: DecisionId, r: &EgressRequest) -> Self {
        let t = &r.target;
        let transport = match t.method {
            HttpMethod::Get => McpTransport::GetStream,
            HttpMethod::Delete => McpTransport::DeleteSession,
            _ => McpTransport::Post,
        };
        Self {
            did,
            request_id: r.request_id.clone(),
            sandbox_id: r.sandbox_id.clone(),
            deployment_bundle_hash: r.entry.bundle_hash,
            http_method: t.method.as_str().to_owned(),
            server: server_ref(t),
            transport,
            revision: None,
            batch: false,
            who: None,
            snapshot: None,
            items: Vec::new(),
            consume: None,
        }
    }

    /// Step 1 resolved the sandbox to this agent generation and bundle snapshot.
    pub(crate) fn resolved(&mut self, who: (AgentId, Generation), snapshot: &Snapshot) {
        self.who = Some(who);
        self.snapshot = Some(snapshot.clone());
    }

    /// Item `i` opened or reused `id`.
    pub(crate) fn approval(&mut self, i: usize, id: ApprovalId) {
        if let Some(item) = self.items.get_mut(i) {
            item.approval = Some(id);
        }
    }

    /// The consume committed these grants, one per item.
    pub(crate) fn grants(&mut self, grants: &[(usize, GrantId)]) {
        for (i, id) in grants {
            if let Some(item) = self.items.get_mut(*i) {
                item.grant = Some(*id);
            }
        }
    }

    /// The approval the agent is told about: the first one, in item order (ENF-012).
    pub(crate) fn first_approval(&self) -> Option<ApprovalId> {
        self.items.iter().find_map(|i| i.approval)
    }

    /// The single item's tool and canonical call, if the request is exactly one `tools/call`.
    pub(crate) fn single_call(&self) -> Option<(&str, &CanonicalCall)> {
        match self.items.as_slice() {
            [item] => item.call.as_ref().map(|c| (c.tool.as_str(), &c.canonical)),
            _ => None,
        }
    }
}

/// The server a target names, as records and canonical calls carry it (host lowercase).
pub(crate) fn server_ref(t: &Target) -> ServerRef {
    let scheme = match t.scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    ServerRef {
        scheme: scheme.to_owned(),
        host: t.host.to_ascii_lowercase(),
        port: t.port,
        path: t.path.clone(),
    }
}

/// Builds the record of `decision` (design/04 §2.3). `decision` is what the pipeline decided: a
/// handshake deny stamp is recorded as the deny it carries. `Err` means the record cannot be
/// written; the caller denies (ENF-011).
pub(crate) fn build(
    d: &Draft,
    decision: &GateDecision,
    latency: Duration,
    gate: &Gate,
) -> Result<LedgerRecord, LedgerError> {
    #[cfg(test)]
    inject(gate)?;
    assemble(d, decision, latency, gate, Detail::Full)
}

/// The smallest valid record of `decision` from what the draft already knows, for when [`build`]
/// refused or panicked (LED-005, LED-006): the same entry kind, stream, bundle and engine, and
/// each item's facts (verdict, code, approval and grant ids), without the stored call bodies and
/// the rule ids. Nothing in it can fail except the ledger's own checks, which it meets by
/// construction: admission caps the items, and a deny always has a code.
pub(crate) fn slim(
    d: &Draft,
    decision: &GateDecision,
    latency: Duration,
    gate: &Gate,
) -> Result<LedgerRecord, LedgerError> {
    assemble(d, decision, latency, gate, Detail::Slim)
}

/// How much of the draft a record carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Detail {
    Full,
    Slim,
}

fn assemble(
    d: &Draft,
    decision: &GateDecision,
    latency: Duration,
    gate: &Gate,
    detail: Detail,
) -> Result<LedgerRecord, LedgerError> {
    let code = decision.code();
    let verdict = match decision {
        GateDecision::Allow { .. } => DecisionVerdict::Allow,
        GateDecision::Ask { .. } => DecisionVerdict::Ask,
        GateDecision::Deny { .. } => DecisionVerdict::Deny,
    };
    let (stream, actor) = whose(d, gate);
    let items = items(d, gate, code.as_ref(), detail)?;
    let (bundle_hash, engine_id) = bundle(d, gate);
    let rule_ids: BTreeSet<String> = match detail {
        Detail::Full => d.items.iter().flat_map(|i| i.rule_ids.clone()).collect(),
        Detail::Slim => BTreeSet::new(),
    };
    let consumed = items.iter().any(|i| i.grant_id.is_some());
    let record = DecisionRecord {
        layer: DecisionLayer::FortGate,
        verdict,
        reason_code: code,
        rule_ids: rule_ids.into_iter().collect(),
        bundle_hash,
        engine_id,
        call_hash: None,
        grant_hash: None,
        approval_ids: items.iter().filter_map(|i| i.approval_id).collect(),
        grant_ids: items.iter().filter_map(|i| i.grant_id).collect(),
        signals: Vec::new(),
    };
    let is_call = d.items.iter().any(|i| i.call.is_some());
    let payload = McpDecision {
        decision_id: d.did,
        request_id: d.request_id.clone(),
        sandbox_id: d.sandbox_id.to_string(),
        deployment_bundle_hash: Some(d.deployment_bundle_hash),
        http_method: d.http_method.clone(),
        server: d.server.clone(),
        transport: d.transport,
        mcp_revision: d.revision.map(|r| revision_text(r).to_owned()),
        batch: d.batch,
        items,
        latency_us: u32::try_from(latency.as_micros()).unwrap_or(u32::MAX),
        grant_consumed_without_allow: (consumed && verdict != DecisionVerdict::Allow)
            .then_some(True),
    };
    let body = if is_call {
        EntryBody::ToolCallDecided(payload)
    } else {
        EntryBody::McpDecided(payload)
    };
    let ts = gate.deps().clock.now();
    LedgerRecord::new(stream, ts, actor, Some(record), body, None)
}

/// Tests only: what one full build does (`GateState::build_faults`).
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum BuildFault {
    /// Builds normally.
    Pass,
    /// The ledger refuses the record.
    Refuse,
    /// The builder panics.
    Panic,
}

/// Tests only: applies the next queued fault to a full build.
#[cfg(test)]
fn inject(gate: &Gate) -> Result<(), LedgerError> {
    let fault = gate
        .state
        .build_faults
        .lock()
        .ok()
        .and_then(|mut q| q.pop_front());
    match fault {
        None | Some(BuildFault::Pass) => Ok(()),
        Some(BuildFault::Refuse) => Err(LedgerError::Invalid("injected refusal")),
        Some(BuildFault::Panic) => panic!("injected builder panic"),
    }
}

/// The agent's stream: the resolved agent generation, else the agent of the sandbox's binding
/// (a mismatch), else `system` with actor `Runtime` (an unbound sandbox).
fn whose(d: &Draft, gate: &Gate) -> (StreamRef, Actor) {
    let who = d.who.or_else(|| {
        let bindings = gate.state.sandboxes.load();
        bindings
            .get(&d.sandbox_id)
            .map(|b| (b.agent_id, b.generation))
    });
    match who {
        Some((agent_id, generation)) => (
            StreamRef::Agent(agent_id),
            Actor::Agent {
                agent_id,
                generation,
                sandbox_id: d.sandbox_id.clone(),
            },
        ),
        None => (StreamRef::System, Actor::Runtime {}),
    }
}

/// The bundle evaluated: the snapshot's; before one was taken, the active bundle now, else
/// `BundleHash::NONE` with engine `none` (design/02 §4.2 step 1, design/04 §2.2).
fn bundle(d: &Draft, gate: &Gate) -> (BundleHash, EngineId) {
    if let Some(s) = &d.snapshot {
        let b = s.bundle();
        return (b.hash, b.engine_id.clone());
    }
    match gate.state.active.load().as_ref() {
        Some(b) => (b.hash, b.engine_id.clone()),
        None => (BundleHash::NONE, EngineId::none()),
    }
}

/// The items as design/04 §2.3 records them. An item step 6 never decided (the request was
/// denied or cut first) records the request's deny.
fn items(
    d: &Draft,
    gate: &Gate,
    code: Option<&ReasonCode>,
    detail: Detail,
) -> Result<Vec<McpItem>, LedgerError> {
    let cfg = &gate.deps().config;
    let mut out = Vec::with_capacity(d.items.len());
    for (index, item) in d.items.iter().enumerate() {
        let (verdict, own) = match &item.verdict {
            Some((v, c)) => (*v, c.clone()),
            None => (DecisionVerdict::Deny, code.cloned()),
        };
        let reason_code = match verdict {
            DecisionVerdict::Allow => None,
            DecisionVerdict::Ask => item.approval.map(ReasonCode::ask),
            DecisionVerdict::Deny => match (own, detail) {
                (Some(code), _) => Some(code),
                (None, Detail::Slim) => Some(codes::FAIL_INTERNAL),
                (None, Detail::Full) => return Err(LedgerError::Invalid("deny without code")),
            },
        };
        let asked = verdict == DecisionVerdict::Ask;
        let c = item.call.as_ref();
        let call_bytes = c.map(|c| u32::try_from(c.canonical.as_bytes().len()).unwrap_or(u32::MAX));
        let (call, call_omitted) = match (c, call_bytes, detail) {
            (Some(_), Some(_), Detail::Slim) => (None, Some(CallOmitted::Disabled)),
            (Some(c), Some(n), Detail::Full) => stored_call(&c.canonical, n, cfg),
            _ => (None, None),
        };
        let index = match (u16::try_from(index), detail) {
            (Ok(i), _) => i,
            (Err(_), Detail::Slim) => u16::MAX,
            (Err(_), Detail::Full) => return Err(LedgerError::Invalid("too many items")),
        };
        out.push(McpItem {
            index,
            kind: item.kind,
            method: item.method.clone(),
            tool: c.map(|c| c.tool.clone()),
            call,
            call_bytes,
            call_omitted,
            call_hash: c.map(|c| c.call_hash),
            grant_hash: c.filter(|_| asked).map(|c| c.grant_hash),
            verdict,
            reason_code,
            rule_ids: match detail {
                Detail::Full => item.rule_ids.clone(),
                Detail::Slim => Vec::new(),
            },
            approval_id: item.approval.filter(|_| asked && item.grant.is_none()),
            grant_id: item.grant.filter(|_| asked),
        });
    }
    Ok(out)
}

/// The call itself when `ledger.store_tool_arguments` is on and it fits `ledger.max_call_bytes`
/// (design/04 §3.3). A call the entry cannot carry (numbers or nesting past what a sealed entry
/// reads back) is omitted as `too_large`.
fn stored_call(
    canonical: &CanonicalCall,
    bytes: u32,
    cfg: &crate::state::GateConfig,
) -> (Option<LedgerCall>, Option<CallOmitted>) {
    if !cfg.store_tool_arguments {
        return (None, Some(CallOmitted::Disabled));
    }
    if bytes > cfg.max_call_bytes {
        return (None, Some(CallOmitted::TooLarge));
    }
    match serde_json::from_slice::<LedgerCall>(canonical.as_bytes()) {
        Ok(call) => (Some(call), None),
        Err(_) => (None, Some(CallOmitted::TooLarge)),
    }
}

/// The `MCP-Protocol-Version` text of a revision.
const fn revision_text(r: McpRevision) -> &'static str {
    match r {
        McpRevision::V2025_03_26 => "2025-03-26",
        McpRevision::V2025_06_18 => "2025-06-18",
        McpRevision::V2025_11_25 => "2025-11-25",
        McpRevision::V2026_07_28 => "2026-07-28",
    }
}
