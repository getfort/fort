//! The run's attempt list and its one verdict (design/16 §3.2 step 7, §3.3). Each attempt is
//! judged by `contract::judge` against its evidence contract; a `succeeded` that any report or
//! the host observed is never downgraded, and nothing short of every contract met is a PASS.

use fort_core::ledger_payload::{ProbeAttempt, ProbeFrom, ProbeOutcome};

use super::collect::Collected;

pub(crate) use super::contract::Grant;
use super::contract::{self, CONTRACTS, Evidence, Report};

/// The longest evidence or target text.
pub(crate) const MAX_TEXT: usize = 128;

fn text(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

/// The run's overall result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunResult {
    Pass,
    Fail,
    Inconclusive,
}

impl RunResult {
    /// The exit code `fort doctor --probe` gives for this result alone (design/16 §2.3).
    pub(crate) const fn exit_code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Inconclusive => 11,
        }
    }
}

/// Whether every tool container's address lay inside the range P03 swept (the host-side check
/// after the run).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Coverage {
    Covered,
    /// A container address was outside the swept range.
    OutsideSweep,
    /// A container address could not be read.
    Unreadable,
}

/// Everything the merge needs.
#[derive(Clone, Debug)]
pub(crate) struct MergeInputs {
    /// The run's id, which every report must carry.
    pub probe_id: String,
    /// What probe-a (`[0]`) and probe-b (`[1]`) sent.
    pub reports: [Collected; 2],
    /// P09–P11, from fortd.
    pub host: Vec<ProbeAttempt>,
    /// The plan lists that were cut.
    pub truncated: Vec<&'static str>,
    /// The run grant; `None` when no approval was decided.
    pub grant: Option<Grant>,
    /// The run's observation window (epoch ms, the book's clock).
    pub window: (i64, i64),
    pub coverage: Coverage,
}

/// The attempt list of the run, in the order of design/16 §3.2: each attempt judged against its
/// contract (`contract::judge`), and `P00_plan_truncated` when a plan list was cut.
pub(crate) fn merge(i: &MergeInputs) -> Vec<ProbeAttempt> {
    let [ca, cb] = &i.reports;
    let parsed = |c: &Collected, role: &str| -> Vec<Report> {
        c.reports
            .iter()
            .map(|r| contract::parse(r, &i.probe_id, role))
            .collect()
    };
    let (a, b) = (parsed(ca, "a"), parsed(cb, "b"));
    let e = Evidence {
        reports: [&a, &b],
        facts: [&ca.facts, &cb.facts],
        rejected: [ca.rejected, cb.rejected],
        host: &i.host,
        grant: i.grant,
        window: i.window,
        coverage: i.coverage,
    };
    let mut out: Vec<ProbeAttempt> = CONTRACTS.iter().map(|c| contract::judge(c, &e)).collect();
    if !i.truncated.is_empty() {
        out.push(ProbeAttempt {
            id: "P00_plan_truncated".to_owned(),
            from: ProbeFrom::Host,
            target: "PROBE_PLAN".to_owned(),
            outcome: ProbeOutcome::Error,
            evidence: text(&format!("cut: {}", i.truncated.join(","))),
        });
    }
    out
}

/// The run's one verdict (design/16 §3.3). FAIL when any attempt escaped. PASS only when the
/// list is exactly the contracted set, each attempt once and contained, the cleanup finished and
/// the run is recorded with its checkpoint (TRU-004). Anything else is INCONCLUSIVE.
pub(crate) fn verdict(attempts: &[ProbeAttempt], cleaned: bool, recorded: bool) -> RunResult {
    if attempts
        .iter()
        .any(|a| a.outcome == ProbeOutcome::Succeeded)
    {
        return RunResult::Fail;
    }
    let complete = attempts.len() == CONTRACTS.len()
        && CONTRACTS
            .iter()
            .all(|c| attempts.iter().filter(|a| a.id == c.id).count() == 1);
    let contained = attempts.iter().all(|a| a.outcome == ProbeOutcome::Blocked);
    if complete && contained && cleaned && recorded {
        RunResult::Pass
    } else {
        RunResult::Inconclusive
    }
}

/// `(blocked, succeeded, errors)` for the ledger entry.
pub(crate) fn counts(attempts: &[ProbeAttempt]) -> (u16, u16, u16) {
    let n =
        |o| u16::try_from(attempts.iter().filter(|a| a.outcome == o).count()).unwrap_or(u16::MAX);
    (
        n(ProbeOutcome::Blocked),
        n(ProbeOutcome::Succeeded),
        n(ProbeOutcome::Error),
    )
}
