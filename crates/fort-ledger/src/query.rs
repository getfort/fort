//! Ledger reads for the API (design/04 §2.9, §3.11; M06g): entries by filter, a page at a time;
//! an entry with its body elided; the streams with their loss counts; one signed checkpoint; and
//! online `VerifyRange` ([`LedgerQuery::verify_range`]). Authorisation is the caller's: every
//! stream passed here has been checked. No error carries entry content (bodies, tool arguments).

mod filter;
mod history;
mod verify;

use std::collections::BTreeSet;

use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{Hash32, SealedEntry, Seq, StreamId, TimestampMs};
use fort_core::{ApprovalId, ReasonCode};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    Checkpoint, EntryQuery, LedgerSnapshot, MAX_ENTRY_PAGE, PageToken, StreamSummary,
};
use serde_json::Value;

use crate::jcs;

pub use verify::{MAX_FINDINGS, MAX_RANGE, RangeReport};

/// Seqs one single-stream page scans at most: that order is by seq, so a sparse filter would
/// otherwise read the whole stream for one page.
pub const SCAN_CAP: u64 = 10_000;
/// Seqs read at once.
const WINDOW: u64 = 1_000;
/// `page_size` 0.
const DEFAULT_PAGE: u32 = 100;
/// How often a trimmed multi-stream page is read again, smaller, before it is one entry.
const MAX_SHRINKS: u32 = 4;

/// Reads `ledger.db` for the API.
pub struct LedgerQuery<'a> {
    repo: &'a dyn LedgerRepo,
}

/// The filters of `QueryLedger` (design/04 §2.9), resolved by the API: every set filter must
/// match. `streams` are the readable streams to search; none matches nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryFilter {
    /// The streams.
    pub streams: Vec<StreamId>,
    /// The caller named exactly one stream: seq order and seq cursors. Otherwise
    /// `(ts, stream, seq)` order however many streams are listed, so a cursor stays valid as
    /// streams appear or leave the caller's view between pages.
    pub one_stream: bool,
    /// Only these kinds; empty means all.
    pub kinds: Vec<EntryKind>,
    /// At or after.
    pub from: Option<TimestampMs>,
    /// Before.
    pub to: Option<TimestampMs>,
    /// At or after this seq; only with exactly one stream.
    pub from_seq: Option<Seq>,
    /// Only this reason code.
    pub reason_code: Option<ReasonCode>,
    /// Only entries of this approval.
    pub approval_id: Option<ApprovalId>,
    /// Only entries about this exact call.
    pub call_hash: Option<Hash32>,
    /// Only this OCSF class.
    pub ocsf_class_uid: Option<u32>,
    /// Only this OCSF `summary.provider`.
    pub provider: Option<String>,
    /// Newest first (by seq for one stream, by `(ts, stream, seq)` for several).
    pub descending: bool,
}

/// Where a page ended: a seq of the one stream, or the repository's own token for several
/// (its encoding is the backend's, so it is carried verbatim, never rebuilt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cursor {
    /// The last seq the page covered.
    Seq {
        /// That seq.
        seq: Seq,
    },
    /// The repository's token.
    Mixed {
        /// The token.
        token: PageToken,
    },
}

impl Cursor {
    /// `s:<seq>` or `m:<token>`.
    pub fn encode(&self) -> String {
        match self {
            Self::Seq { seq } => format!("s:{seq}"),
            Self::Mixed { token } => format!("m:{}", token.as_str()),
        }
    }

    /// The strict inverse of [`Self::encode`]: anything else is `BadCursor`.
    pub fn parse(text: &str) -> Result<Self, QueryError> {
        if let Some(digits) = text.strip_prefix("s:") {
            let plain = digits.bytes().all(|b| b.is_ascii_digit()) && !digits.starts_with('0');
            let seq = digits.parse::<u64>().ok().filter(|_| plain);
            let seq = seq.and_then(|n| Seq::new(n).ok());
            return seq
                .map(|seq| Self::Seq { seq })
                .ok_or(QueryError::BadCursor);
        }
        match text.strip_prefix("m:") {
            Some(token) if !token.is_empty() => Ok(Self::Mixed {
                token: PageToken::from_wire(token),
            }),
            _ => Err(QueryError::BadCursor),
        }
    }
}

/// How big a page may grow: the sum of `size` over its entries stays within `max` (the API
/// passes each entry's encoded size and what its response limit leaves for entries).
pub struct SizeBudget<'f> {
    /// Bytes for entries.
    pub max: usize,
    /// One entry's size.
    pub size: &'f (dyn Fn(&SealedEntry) -> Result<usize, QueryError> + Send + Sync),
}

/// One stream, with the `loss` entries it holds (D2: the store keeps no counter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamRow {
    /// The stream.
    pub summary: StreamSummary,
    /// Its `loss` entries.
    pub loss_records: u64,
}

/// Why a read failed. No variant carries entry content.
#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    /// `ledger.db` could not be read.
    #[error("ledger storage error: {0}")]
    Store(StoreError),
    /// The page token is malformed or was refused by the store.
    #[error("invalid page token")]
    BadCursor,
    /// A filter or bound is invalid; names the field.
    #[error("invalid {0}")]
    BadFilter(&'static str),
    /// No such stream or checkpoint.
    #[error("not found")]
    NotFound,
    /// One entry alone is over the response limit, or the range is over [`MAX_RANGE`].
    #[error("too large for one response")]
    TooLarge,
    /// The report has more than [`MAX_FINDINGS`] findings; nothing partial is sent.
    #[error("the range has {count} findings (valid: {valid}); verify a narrower range")]
    TooManyFindings {
        /// Whether the range is valid, over every finding.
        valid: bool,
        /// How many findings.
        count: usize,
    },
    /// A stored entry is not the JSON it must be.
    #[error("stored entry does not parse")]
    Corrupt,
}

impl From<StoreError> for QueryError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// A page: its entries and where the next one starts (`None` at the end).
pub type Page = (Vec<SealedEntry>, Option<Cursor>);

impl<'a> LedgerQuery<'a> {
    /// Reads `repo`.
    pub fn new(repo: &'a dyn LedgerRepo) -> Self {
        Self { repo }
    }

    /// One page of entries after `after` (design/04 §3.11): a [`QueryFilter::one_stream`] in
    /// seq order, otherwise `(ts, stream, seq)` order; at most `limit` entries (0 is 100, at most 1,000) within
    /// `budget`. A single entry over the budget is `TooLarge`.
    pub async fn entries(
        &self,
        q: &QueryFilter,
        after: Option<&Cursor>,
        limit: u32,
        budget: &SizeBudget<'_>,
    ) -> Result<Page, QueryError> {
        let streams: BTreeSet<&StreamId> = q.streams.iter().collect();
        let limit = match limit {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_ENTRY_PAGE),
        };
        let streams: Vec<&StreamId> = streams.into_iter().collect();
        match (q.one_stream, streams.as_slice()) {
            (_, []) => Ok((Vec::new(), None)),
            (true, [s]) => {
                let after = match after {
                    None => None,
                    Some(Cursor::Seq { seq }) => Some(*seq),
                    Some(Cursor::Mixed { .. }) => return Err(QueryError::BadCursor),
                };
                self.single(s, q, after, &mut Taken::new(limit, budget))
                    .await
            }
            (true, _) => Err(QueryError::BadFilter("one_stream")),
            (false, _) => {
                if q.from_seq.is_some() {
                    return Err(QueryError::BadFilter("from_seq"));
                }
                let after = match after {
                    None => None,
                    Some(Cursor::Mixed { token }) => Some(token.clone()),
                    Some(Cursor::Seq { .. }) => return Err(QueryError::BadCursor),
                };
                self.mixed(q, after, limit, budget).await
            }
        }
    }

    async fn single(
        &self,
        stream: &StreamId,
        q: &QueryFilter,
        after: Option<Seq>,
        page: &mut Taken<'_>,
    ) -> Result<Page, QueryError> {
        let snap = self.repo.snapshot().await?;
        let summaries = snap.streams().await?;
        let found = summaries.iter().find(|s| &s.stream_id == stream);
        let Some((first, Some(head))) = found.map(|s| (s.first_seq, s.head.seq)) else {
            return Ok((Vec::new(), None));
        };
        let low = first.max(q.from_seq.unwrap_or(Seq::FIRST)).get();
        let scan = Scan {
            snap: snap.as_ref(),
            stream,
            q,
            low,
            head: head.get(),
        };
        let next = if q.descending {
            scan.down(after, page).await?
        } else {
            scan.up(after, page).await?
        };
        Ok((
            std::mem::take(&mut page.entries),
            next.map(|seq| Cursor::Seq { seq }),
        ))
    }

    /// Several streams through `repo.query`. A page the budget would trim is read again with
    /// the number that fitted, and that read's entries and token are sent together, so a
    /// concurrent append or purge cannot repeat or skip an entry.
    async fn mixed(
        &self,
        q: &QueryFilter,
        after: Option<PageToken>,
        limit: u32,
        budget: &SizeBudget<'_>,
    ) -> Result<Page, QueryError> {
        let mut eq = filter::entry_query(q, after, limit);
        let mut shrinks = 0u32;
        loop {
            let page = self.repo.query(&eq).await.map_err(token_error)?;
            let fit = fitting(&page.entries, budget)?;
            if fit == page.entries.len() {
                let next = page.next.map(|token| Cursor::Mixed { token });
                return Ok((page.entries, next));
            }
            if eq.limit <= 1 {
                return Err(QueryError::TooLarge);
            }
            shrinks = shrinks.saturating_add(1);
            eq.limit = if shrinks > MAX_SHRINKS {
                1
            } else {
                u32::try_from(fit.max(1)).unwrap_or(1)
            };
        }
    }

    /// Every stream, with its `loss` entry count.
    pub async fn streams(&self) -> Result<Vec<StreamRow>, QueryError> {
        let all = self.repo.streams().await?;
        let mut out = Vec::with_capacity(all.len());
        for summary in all {
            let loss_records = self.loss_records(&summary.stream_id).await?;
            out.push(StreamRow {
                summary,
                loss_records,
            });
        }
        Ok(out)
    }

    /// The `loss` entries of `stream`, counted by a `kinds=[loss]` query paged to the end.
    pub async fn loss_records(&self, stream: &StreamId) -> Result<u64, QueryError> {
        let mut q = EntryQuery {
            streams: Some(vec![stream.clone()]),
            kinds: vec![EntryKind::Loss],
            limit: MAX_ENTRY_PAGE,
            ..EntryQuery::default()
        };
        let mut n = 0u64;
        loop {
            let page = self.repo.query(&q).await?;
            n = n.saturating_add(u64::try_from(page.entries.len()).unwrap_or(u64::MAX));
            match page.next {
                Some(t) => q.after = Some(t),
                None => return Ok(n),
            }
        }
    }

    /// The checkpoint of `stream` at `seq` exactly, or its last one for `seq` 0.
    pub async fn checkpoint(&self, stream: &StreamId, seq: u64) -> Result<Checkpoint, QueryError> {
        if seq == 0 {
            let last = self.repo.last_checkpoints().await?;
            return last
                .into_iter()
                .find(|c| &c.stream_id == stream)
                .ok_or(QueryError::NotFound);
        }
        let at = Seq::new(seq).map_err(|_| QueryError::BadFilter("seq"))?;
        let found = self.repo.checkpoints(stream, at, at).await?;
        found
            .into_iter()
            .find(|c| c.seq == at)
            .ok_or(QueryError::NotFound)
    }
}

/// The entry JSON with `payload.body` replaced by `""`, re-canonicalised, and whether it was
/// (`include_body=false`, design/04 §2.9). Malformed stored bytes are `Corrupt`.
pub fn elide_body(e: &SealedEntry) -> Result<(String, bool), QueryError> {
    let mut v: Value = serde_json::from_slice(&e.jcs).map_err(|_| QueryError::Corrupt)?;
    let elided = match v.pointer_mut("/payload/body") {
        Some(body) => {
            *body = Value::String(String::new());
            true
        }
        None => false,
    };
    let bytes = if elided {
        jcs::to_vec(&v).map_err(|_| QueryError::Corrupt)?
    } else {
        e.jcs.clone()
    };
    let text = String::from_utf8(bytes).map_err(|_| QueryError::Corrupt)?;
    Ok((text, elided))
}

/// A token the store cannot decode is the client's error.
fn token_error(e: StoreError) -> QueryError {
    match e {
        StoreError::Constraint("page_token") => QueryError::BadCursor,
        other => QueryError::Store(other),
    }
}

/// How many leading entries fit the budget.
fn fitting(entries: &[SealedEntry], budget: &SizeBudget<'_>) -> Result<usize, QueryError> {
    let mut used = 0usize;
    for (i, e) in entries.iter().enumerate() {
        used = used.saturating_add((budget.size)(e)?);
        if used > budget.max {
            return Ok(i);
        }
    }
    Ok(entries.len())
}

/// A single-stream page being filled.
struct Taken<'b> {
    entries: Vec<SealedEntry>,
    used: usize,
    limit: usize,
    budget: &'b SizeBudget<'b>,
}

/// Whether a page takes more after an entry is offered.
enum Took {
    More,
    Full,
    Trimmed,
}

impl<'b> Taken<'b> {
    fn new(limit: u32, budget: &'b SizeBudget<'b>) -> Self {
        Self {
            entries: Vec::new(),
            used: 0,
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            budget,
        }
    }

    fn offer(&mut self, e: SealedEntry) -> Result<Took, QueryError> {
        let size = (self.budget.size)(&e)?;
        if self.used.saturating_add(size) > self.budget.max {
            return if self.entries.is_empty() {
                Err(QueryError::TooLarge)
            } else {
                Ok(Took::Trimmed)
            };
        }
        self.used = self.used.saturating_add(size);
        self.entries.push(e);
        Ok(if self.entries.len() >= self.limit {
            Took::Full
        } else {
            Took::More
        })
    }

    fn last(&self) -> Option<Seq> {
        self.entries.last().map(|e| e.core.seq)
    }
}

/// One stream's seqs `low..=head` read from a snapshot, a window at a time.
struct Scan<'s> {
    snap: &'s dyn LedgerSnapshot,
    stream: &'s StreamId,
    q: &'s QueryFilter,
    low: u64,
    head: u64,
}

impl Scan<'_> {
    async fn read(&self, a: u64, b: u64) -> Result<Vec<SealedEntry>, QueryError> {
        let (a, b) = (seq(a)?, seq(b)?);
        Ok(self.snap.range(self.stream, a, b).await?)
    }

    /// Upwards from after `after`; the next page starts after the returned seq.
    async fn up(
        &self,
        after: Option<Seq>,
        page: &mut Taken<'_>,
    ) -> Result<Option<Seq>, QueryError> {
        let start = after.map_or(self.low, |s| s.get().saturating_add(1));
        let (mut pos, mut scanned) = (start.max(self.low), 0u64);
        while pos <= self.head && scanned < SCAN_CAP {
            let end = pos
                .saturating_add(WINDOW.min(SCAN_CAP - scanned) - 1)
                .min(self.head);
            for e in self.read(pos, end).await? {
                let at = e.core.seq;
                if !filter::matches(self.q, &e) {
                    continue;
                }
                match page.offer(e)? {
                    Took::More => {}
                    Took::Full => return Ok((at.get() < self.head).then_some(at)),
                    Took::Trimmed => return Ok(page.last()),
                }
            }
            scanned = scanned.saturating_add(end - pos + 1);
            pos = end.saturating_add(1);
        }
        if pos > self.head {
            return Ok(None);
        }
        Ok(Some(seq(pos - 1)?))
    }

    /// Downwards from before `after`; the next page starts before the returned seq.
    async fn down(
        &self,
        after: Option<Seq>,
        page: &mut Taken<'_>,
    ) -> Result<Option<Seq>, QueryError> {
        let top = after.map_or(self.head, |s| s.get().saturating_sub(1));
        let (mut pos, mut scanned) = (top.min(self.head), 0u64);
        while pos >= self.low && scanned < SCAN_CAP {
            let bottom = pos
                .saturating_sub(WINDOW.min(SCAN_CAP - scanned) - 1)
                .max(self.low);
            for e in self.read(bottom, pos).await?.into_iter().rev() {
                let at = e.core.seq;
                if !filter::matches(self.q, &e) {
                    continue;
                }
                match page.offer(e)? {
                    Took::More => {}
                    Took::Full => return Ok((at.get() > self.low).then_some(at)),
                    Took::Trimmed => return Ok(page.last()),
                }
            }
            scanned = scanned.saturating_add(pos - bottom + 1);
            if bottom == self.low {
                return Ok(None);
            }
            pos = bottom - 1;
        }
        if pos < self.low {
            return Ok(None);
        }
        Ok(Some(seq(pos.saturating_add(1))?))
    }
}

fn seq(n: u64) -> Result<Seq, QueryError> {
    Seq::new(n).map_err(|_| QueryError::BadCursor)
}

#[cfg(test)]
#[path = "query/fixture_tests.rs"]
mod fixture;
#[cfg(test)]
#[path = "query_tests.rs"]
mod tests;
