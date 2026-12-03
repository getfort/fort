//! `GetStats`' counters (design/06 §2.3): agents, projects, tool servers, pending approvals,
//! the ledger, and `gate_decisions_since_boot` counted by per-stream sequence cursors.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;

use fort_core::TimestampMs;
use fort_core::approval::ApprovalState;
use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AgentQuery, ApprovalFilter, EntryQuery, MAX_ENTRY_PAGE, MAX_PAGE_LIMIT, Page, PageOf,
    PageToken, ProjectQuery, StreamHead, ToolServerQuery,
};

use super::state::Services;
use super::system_window::{Tally, Window};

/// The entry kinds that are gate decisions.
const DECIDED: [EntryKind; 2] = [EntryKind::ToolCallDecided, EntryKind::McpDecided];

/// Per-stream sequence cursors from the boot heads; seq only, never timestamps, so a clock
/// jump cannot hide or recount a decision.
#[derive(Debug, Default)]
pub(crate) struct StatsCursor {
    /// The baseline is taken (at boot, or by the first `GetStats` if the boot read failed).
    based: bool,
    /// The last seq of each stream already counted (or present at boot).
    seen: HashMap<StreamId, u64>,
    /// Gate decisions counted since boot.
    total: u64,
    /// The last 24 hours of approvals and decisions.
    window: Window,
    /// Entries and streams at the last head read that succeeded.
    size: (u64, u32),
}

/// Entries (the sum of the head seqs) and streams in `heads`.
fn size(heads: &[StreamHead]) -> (u64, u32) {
    let entries = heads
        .iter()
        .map(|h| h.seq.map_or(0, Seq::get))
        .fold(0u64, u64::saturating_add);
    (entries, count(heads.len()))
}

impl StatsCursor {
    /// The cursors at every stream head.
    async fn take_baseline(&mut self, ledger: &dyn LedgerRepo) -> Result<(), StoreError> {
        let heads = ledger.heads().await?;
        self.size = size(&heads);
        self.seen = heads
            .into_iter()
            .map(|h| (h.stream_id, h.seq.map_or(0, Seq::get)))
            .collect();
        self.based = true;
        Ok(())
    }

    /// Counts the decisions appended since the last call and returns the running total. Each
    /// stream is read from its cursor up to the head `streams()` reported, so an entry
    /// appended during the scan is counted by the next call, never twice. If the ledger cannot
    /// be read the total counted so far is returned (a lower bound, logged), and the next
    /// successful call catches up: `total` and each stream's cursor move together.
    pub(crate) async fn advance(&mut self, ledger: &dyn LedgerRepo) -> u64 {
        if let Err(e) = self.read_new(ledger).await {
            tracing::warn!(error = %e, "gate decisions since boot not brought up to date");
        }
        self.total
    }

    async fn read_new(&mut self, ledger: &dyn LedgerRepo) -> Result<(), StoreError> {
        if !self.based {
            self.take_baseline(ledger).await?;
        }
        for stream in ledger.streams().await? {
            let head = stream.head.seq.map_or(0, Seq::get);
            // A stream absent from the baseline started after boot: count it from the start.
            let from = self.seen.get(&stream.stream_id).copied().unwrap_or(0);
            if head <= from {
                continue;
            }
            let found = count_decisions(ledger, &stream.stream_id, from, head).await?;
            self.total = self.total.saturating_add(found);
            self.seen.insert(stream.stream_id, head);
        }
        Ok(())
    }

    /// `ledger_entries` and `ledger_streams`. If the heads cannot be read the last ones read are
    /// returned (a lower bound, logged: seqs only grow), so a ledger failure never fails the call
    /// or hides what was read apart from the ledger, and the next successful call catches up.
    pub(crate) async fn ledger_size(&mut self, ledger: &dyn LedgerRepo) -> (u64, u32) {
        match ledger.heads().await {
            Ok(heads) => self.size = size(&heads),
            Err(e) => {
                tracing::warn!(error = %e, "ledger entry and stream counts not brought up to date");
            }
        }
        self.size
    }

    /// The 24-hour counters at `now`, `None` when they cannot be known.
    pub(crate) async fn window(
        &mut self,
        ledger: &dyn LedgerRepo,
        now: TimestampMs,
    ) -> Option<Tally> {
        self.window.refresh(ledger, now).await;
        self.window.sum(now)
    }
}

/// Decision entries of `stream` with `from < seq <= head`, paged.
async fn count_decisions(
    ledger: &dyn LedgerRepo,
    stream: &StreamId,
    from: u64,
    head: u64,
) -> Result<u64, StoreError> {
    let start = Seq::new(from.saturating_add(1)).map_err(|_| StoreError::Constraint("from_seq"))?;
    let mut q = EntryQuery {
        streams: Some(vec![stream.clone()]),
        kinds: DECIDED.to_vec(),
        from_seq: Some(start),
        limit: MAX_ENTRY_PAGE,
        ..EntryQuery::default()
    };
    let mut n = 0u64;
    loop {
        let page = ledger.query(&q).await?;
        let counted = page
            .entries
            .iter()
            .filter(|e| e.core.seq.get() <= head)
            .count();
        n = n.saturating_add(u64::try_from(counted).unwrap_or(u64::MAX));
        match page.next {
            Some(next) => q.after = Some(next),
            None => return Ok(n),
        }
    }
}

/// Takes the boot baseline from `LedgerRepo::heads()`. If the read fails, the first
/// `GetStats` takes it instead: decisions in between are missed, never ones from before boot.
pub(crate) async fn baseline(services: &Arc<Services>) {
    let mut cursor = services.stats.lock().await;
    if let Err(e) = cursor.take_baseline(&*services.deps.ledger).await {
        tracing::warn!(error = %e, "stats baseline not taken at boot");
    }
    // The 24-hour window starts with a scan too; a failure leaves it unavailable until a call
    // scans again.
    let now = services.clock.now();
    cursor.window.refresh(&*services.deps.ledger, now).await;
}

/// The store counts `GetStats` reports.
pub(crate) struct Counts {
    pub(crate) agents_by_state: BTreeMap<&'static str, u32>,
    pub(crate) projects: u32,
    pub(crate) tool_servers: u32,
    pub(crate) approvals_pending: u32,
}

/// Every item of a paged read.
async fn all<T, F, Fut>(mut read: F) -> Result<Vec<T>, StoreError>
where
    F: FnMut(Page) -> Fut,
    Fut: Future<Output = Result<PageOf<T>, StoreError>>,
{
    let mut out = Vec::new();
    let mut after: Option<PageToken> = None;
    loop {
        let page = read(Page {
            limit: MAX_PAGE_LIMIT,
            after: after.take(),
        })
        .await?;
        out.extend(page.items);
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(out),
        }
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Reads every count from the store: live rows only, so the numbers match the lists.
pub(crate) async fn counts(services: &Services) -> Result<Counts, StoreError> {
    let d = &services.deps;
    let org = d.org.clone();
    let projects = all(|page| {
        d.projects.list(ProjectQuery {
            org: org.clone(),
            include_deleted: false,
            page,
        })
    })
    .await?;
    let agents = all(|page| {
        d.agents.list(AgentQuery {
            org: org.clone(),
            project: None,
            status: None,
            include_deleted: false,
            page,
        })
    })
    .await?;
    let mut agents_by_state = BTreeMap::new();
    for a in &agents {
        let n: &mut u32 = agents_by_state.entry(a.status.as_str()).or_default();
        *n = n.saturating_add(1);
    }
    let mut tool_servers = 0u32;
    for p in &projects {
        let rows = all(|page| {
            d.tool_servers.list(ToolServerQuery {
                org: org.clone(),
                project: Some(p.id),
                include_deleted: false,
                page,
            })
        })
        .await?;
        tool_servers = tool_servers.saturating_add(count(rows.len()));
    }
    let pending = ApprovalFilter {
        org: org.clone(),
        project: None,
        agent: None,
        state: Some(ApprovalState::Pending),
    };
    let approvals = all(|page| d.approvals.list(&pending, page)).await?;
    Ok(Counts {
        agents_by_state,
        projects: count(projects.len()),
        tool_servers,
        approvals_pending: count(approvals.len()),
    })
}
