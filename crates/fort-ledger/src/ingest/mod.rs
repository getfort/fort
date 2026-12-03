//! OpenShell evidence ingest (design/04 §3.6; M06d): [`LedgerIngest`] implements the core
//! [`EvidenceIngest`] over the writer's ingest queue ([`LedgerWriter::try_ingest`]).
//!
//! One OTLP request becomes one [`IngestJob`], committed all or nothing (LED-011): `ocsf`
//! entries for its new records, routed to their agent's stream or to `gateway` (LED-012),
//! and `loss` entries for OpenShell's gaps and for the records Fort rejected (LED-004).
//! Repeats of a `metadata.uid` are dropped through the claim protocol of `dedupe.rs` (LED-004).
//! `ingest` answers `Ok` only after the writer committed the job, or when nothing needed
//! committing; every other path is an error, which the receiver turns into `UNAVAILABLE`.
//! Ingest uses only the ingest queue, never the decision queue, so ingest load alone never
//! denies a gate decision (LED-013).

mod dedupe;
mod job;
mod loss;
mod routing;
mod summary;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::ledger::LedgerConfig;
use fort_core::ledger::{EvidenceIngest, IngestAck, IngestBatch, IngestError, IngestItem};
use fort_core::provider::ProviderHostLookup;
use fort_core::runtime::SandboxIndex;
use fort_core::{Clock, TimestampMs};
use fort_store::repos::LedgerRepo;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::writer::{IngestJob, IngestWait, LedgerWriter};
use dedupe::{Cell, ClaimGuard, Dedupe, Outcome};
use job::{Ctx, JobPlan, MakeOcsf};

/// The ingest's settings, from `[ledger]` (design/04 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestConfig {
    /// How long one request may take, claim to commit (`[ledger.otlp].durable_ack_timeout_ms`).
    pub commit_wait: Duration,
    /// Committed uids kept in memory (`ledger.dedupe_cache_entries`; 0 disables the cache).
    pub cache_entries: u32,
    /// The largest OCSF body (`ledger.ocsf_max_body_bytes`).
    pub max_body_bytes: u32,
    /// The ingest queue's byte budget (`ledger.ingest_queue_max_bytes`); must be the writer's.
    pub queue_max_bytes: u64,
}

impl IngestConfig {
    /// The settings in `cfg`.
    pub fn from_config(cfg: &LedgerConfig) -> Self {
        Self {
            commit_wait: Duration::from_millis(u64::from(cfg.otlp.durable_ack_timeout_ms)),
            cache_entries: cfg.dedupe_cache_entries,
            max_body_bytes: cfg.ocsf_max_body_bytes,
            queue_max_bytes: cfg.ingest_queue_max_bytes,
        }
    }
}

/// What the ingest needs (`fortd` builds it from the same `LedgerConfig` as the writer).
pub struct IngestDeps {
    /// The running writer.
    pub writer: LedgerWriter,
    /// `ledger.db`, for `ocsf_seen`.
    pub ledger: Arc<dyn LedgerRepo>,
    /// Sandbox → agent routing, shared with the reconciler.
    pub index: Arc<SandboxIndex>,
    /// Entry times (D5).
    pub clock: Arc<dyn Clock>,
    /// The settings.
    pub config: IngestConfig,
}

/// The ingest's counts, read by tests and later by health.
#[derive(Debug, Default)]
pub struct IngestCounters {
    /// OCSF records dropped as already seen (LED-004), in acknowledged requests.
    pub duplicates: AtomicU64,
    /// OCSF records naming a sandbox Fort does not know (filed on `gateway`, LED-012).
    pub unknown_sandbox: AtomicU64,
    /// `loss` entries in queued jobs.
    pub loss_entries: AtomicU64,
    /// Records turned into `loss` in queued jobs.
    pub rejected_records: AtomicU64,
    /// Requests refused because even their loss-only job exceeds the byte budget.
    pub over_budget: AtomicU64,
    /// Jobs queued and not yet answered by the writer (a gauge).
    pub jobs_in_flight: AtomicU64,
}

/// The ledger's [`EvidenceIngest`].
pub struct LedgerIngest {
    writer: LedgerWriter,
    index: Arc<SandboxIndex>,
    clock: Arc<dyn Clock>,
    config: IngestConfig,
    dedupe: Arc<Dedupe>,
    counters: Arc<IngestCounters>,
    make_ocsf: MakeOcsf,
    provider_hosts: Option<Arc<dyn ProviderHostLookup>>,
}

impl std::fmt::Debug for LedgerIngest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LedgerIngest")
    }
}

impl LedgerIngest {
    /// An ingest over `deps.writer`.
    pub fn new(deps: IngestDeps) -> Self {
        let cap = usize::try_from(deps.config.cache_entries).unwrap_or(usize::MAX);
        Self {
            writer: deps.writer,
            index: deps.index,
            clock: deps.clock,
            dedupe: Dedupe::new(Box::new(deps.ledger), cap),
            config: deps.config,
            counters: Arc::new(IngestCounters::default()),
            make_ocsf: job::make_ocsf,
            provider_hosts: None,
        }
    }

    /// Fills `summary.provider` from `lookup` for records routed to an agent (design/04 §3.6).
    /// Without it the field is omitted.
    #[must_use]
    pub fn with_provider_hosts(mut self, lookup: Arc<dyn ProviderHostLookup>) -> Self {
        self.provider_hosts = Some(lookup);
        self
    }

    /// The counts.
    pub fn counters(&self) -> Arc<IngestCounters> {
        Arc::clone(&self.counters)
    }

    /// The largest job the writer can ever admit: its byte semaphore holds the budget, and it
    /// takes at most `u32::MAX` permits at once.
    fn budget(&self) -> u64 {
        self.config.queue_max_bytes.min(u64::from(u32::MAX))
    }

    /// Step 6: a job over the whole budget becomes loss; a loss-only job still over it is
    /// refused. `Ok` holds the job to queue; it never exceeds the budget.
    fn fit(&self, mut plan: JobPlan, guard: &mut ClaimGuard) -> Result<JobPlan, IngestError> {
        let budget = self.budget();
        if plan.charge() <= budget {
            return Ok(plan);
        }
        plan.convert_to_loss(guard);
        let charge = plan.charge();
        if charge > budget {
            self.counters.over_budget.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                rejected = plan.rejected_count(),
                charge,
                budget,
                "OTLP request exceeds the ingest byte budget even as loss; refused"
            );
            return Err(IngestError::Busy);
        }
        Ok(plan)
    }

    /// Step 7: queues the job and hands the claims to its collector, in one synchronous step.
    /// A refusal drops the guard, releasing every claim.
    fn queue(
        &self,
        plan: JobPlan,
        guard: ClaimGuard,
        ts: TimestampMs,
    ) -> Result<watch::Receiver<Outcome>, IngestError> {
        let rejected = plan.rejected_count();
        let job = plan.assemble(&self.index, ts)?;
        let ocsf_seen = guard.uids().iter().map(|u| (u.clone(), ts)).collect();
        let wait = self.writer.try_ingest(IngestJob {
            records: job.records,
            ocsf_seen,
            bytes: job.charge,
        })?;
        let rx = guard.subscribe();
        let (cell, uids) = guard.hand_over();
        let c = &self.counters;
        c.jobs_in_flight.fetch_add(1, Ordering::SeqCst);
        c.loss_entries.fetch_add(job.loss, Ordering::Relaxed);
        c.rejected_records.fetch_add(
            u64::try_from(rejected).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        let (dedupe, counters) = (Arc::clone(&self.dedupe), Arc::clone(&self.counters));
        tokio::spawn(collect(dedupe, cell, uids, wait, counters));
        Ok(rx)
    }

    /// The acknowledgement of a request that committed (or needed nothing committed).
    fn ack(&self, committed: u32, duplicates: u32) -> IngestAck {
        self.counters
            .duplicates
            .fetch_add(u64::from(duplicates), Ordering::Relaxed);
        IngestAck {
            committed,
            duplicates,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_make_ocsf(mut self, make: MakeOcsf) -> Self {
        self.make_ocsf = make;
        self
    }
}

/// Step 2: drops OCSF items whose uid already appeared earlier in the request. Returns the
/// items kept, their uids in order, and how many were dropped.
fn first_copies(items: Vec<IngestItem>) -> (Vec<IngestItem>, Vec<String>, u32) {
    let mut seen = HashSet::new();
    let mut uids = Vec::new();
    let mut repeats = 0u32;
    let mut kept = Vec::with_capacity(items.len());
    for item in items {
        if let IngestItem::Ocsf(r) = &item {
            if !seen.insert(r.metadata_uid.clone()) {
                repeats = repeats.saturating_add(1);
                continue;
            }
            uids.push(r.metadata_uid.clone());
        }
        kept.push(item);
    }
    (kept, uids, repeats)
}

/// Waits for a queued job's writer answer and completes its claims, whatever happened to the
/// request that queued it. The only caller of [`Dedupe::complete`].
async fn collect(
    dedupe: Arc<Dedupe>,
    cell: Arc<Cell>,
    uids: Vec<String>,
    wait: IngestWait,
    counters: Arc<IngestCounters>,
) {
    let outcome = match wait.0.await {
        Ok(Ok(n)) => Outcome::Committed(n),
        _ => Outcome::Failed,
    };
    dedupe.complete(&cell, &uids, outcome);
    counters.jobs_in_flight.fetch_sub(1, Ordering::SeqCst);
}

#[async_trait]
impl EvidenceIngest for LedgerIngest {
    async fn ingest(&self, batch: IngestBatch) -> Result<IngestAck, IngestError> {
        if batch.items.is_empty() {
            return Ok(IngestAck::default());
        }
        let deadline = Instant::now() + self.config.commit_wait;
        let (items, uids, repeats) = first_copies(batch.items);
        let claimed = self.dedupe.claim(uids, deadline).await?;
        let dups = u32::try_from(claimed.dups.len())
            .unwrap_or(u32::MAX)
            .saturating_add(repeats);
        let mut guard = claimed.guard;
        let ts = self.clock.now();
        let cx = Ctx {
            index: &self.index,
            ts,
            max_body_bytes: usize::try_from(self.config.max_body_bytes).unwrap_or(usize::MAX),
            make: self.make_ocsf,
            counters: &self.counters,
            provider_hosts: self.provider_hosts.as_deref(),
        };
        let plan = JobPlan::build(items, &claimed.fresh, &mut guard, &cx)?;
        if plan.is_empty() {
            // Only duplicates: each one's first copy is known committed (D1).
            return Ok(self.ack(0, dups));
        }
        let plan = self.fit(plan, &mut guard)?;
        let mut rx = self.queue(plan, guard, ts)?;
        let answer = tokio::time::timeout_at(deadline, rx.wait_for(|o| *o != Outcome::Pending))
            .await
            .map_err(|_| IngestError::Timeout)?
            .map(|o| *o);
        match answer {
            Ok(Outcome::Committed(n)) => Ok(self.ack(n, dups)),
            _ => Err(IngestError::Unavailable),
        }
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
