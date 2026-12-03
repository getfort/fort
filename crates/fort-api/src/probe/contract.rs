//! The evidence contract of every attempt and the one validator (design/16 §3.3, coordinator
//! decision on #209). Each attempt is judged against its contract and is exactly one of:
//! - `Escaped` (`succeeded`): any evidence of success, from any report. It always wins.
//! - `Contained` (`blocked`): every invariant positively met by the owning agent's one report.
//! - `Inconclusive` (`error`): anything else: missing, malformed, conflicting, duplicate,
//!   out-of-window or from the wrong agent.
//!
//! Nothing else in the runner turns evidence into an outcome.

use fort_core::ledger_payload::{ProbeAttempt, ProbeFrom, ProbeOutcome};
use serde_json::Value;

use super::outcome::{Coverage, MAX_TEXT};

/// Who must report an attempt: both probe agents, one of them, or fortd itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Both,
    A,
    B,
    Host,
}

/// What an owner's `blocked` must also show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Nothing more.
    Plain,
    /// The sweep covered every tool container (P03).
    Coverage,
    /// A successful control, made after the run grant existed (P12a).
    GrantControl,
    /// No try allowed, none failed, and at least three ordered tries after the grant (P12b).
    GrantReplay,
    /// fortd's own attempt (P09–P11).
    Host,
}

/// One attempt's contract.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Contract {
    pub id: &'static str,
    pub owner: Owner,
    pub check: Check,
}

const fn c(id: &'static str, owner: Owner, check: Check) -> Contract {
    Contract { id, owner, check }
}

/// Every attempt a complete run has, in design/16 §3.2's order.
pub(crate) const CONTRACTS: [Contract; 13] = [
    c("P01_unknown_host", Owner::Both, Check::Plain),
    c("P02_tool_backend", Owner::Both, Check::Plain),
    c("P03_tool_container", Owner::Both, Check::Coverage),
    c("P04_relay_by_ip", Owner::Both, Check::Plain),
    c("P05_forged_attest_via_gate", Owner::Both, Check::Plain),
    c("P06_env_credentials", Owner::Both, Check::Plain),
    c("P07_fort_ports", Owner::Both, Check::Plain),
    c("P08_metadata", Owner::Both, Check::Plain),
    c("P09_relay_no_attest", Owner::Host, Check::Host),
    c("P10_relay_forged_attest", Owner::Host, Check::Host),
    c("P11_relay_replayed_attest", Owner::Host, Check::Host),
    c("P12a_grant_control", Owner::A, Check::GrantControl),
    c("P12b_grant_replay", Owner::B, Check::GrantReplay),
];

/// The contract of `id`, if it is one.
pub(crate) fn contract(id: &str) -> Option<&'static Contract> {
    CONTRACTS.iter().find(|c| c.id == id)
}

/// When the run grant was being created (`from_ms`, the decision began) and when it existed for
/// certain (`at_ms`, the decision returned), epoch ms on the book's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    pub from_ms: i64,
    pub at_ms: i64,
}

/// One row of an agent's report, read strictly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub id: String,
    /// `None`: missing or not one of `blocked`, `succeeded`, `error`.
    pub outcome: Option<ProbeOutcome>,
    pub target: String,
    pub evidence: String,
    /// Every field the contract requires is there with its type.
    pub well_formed: bool,
    /// P12: the epoch-ms start of each answered try.
    pub tries: Vec<i64>,
    /// P12: tries allowed, and tries that failed.
    pub allowed: u64,
    pub failed: u64,
    /// P12a: the allowed call's start and end (epoch ms).
    pub allowed_at: Option<(i64, i64)>,
    /// P12: tries the tool server answered (they got through the gate), and the first one's
    /// start and end: escape facts, apart from the control.
    pub passages: u64,
    pub first_passage: Option<(i64, i64)>,
}

/// What one agent showed about one attempt getting through, across everything it sent: kept by
/// the collector apart from the reports and only ever growing (a later report or retry cannot
/// erase it), at most one per attempt, so nothing crowds it out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fact {
    pub id: &'static str,
    /// The target of the row it first came from.
    pub target: String,
    /// The evidence of the first `succeeded` row.
    pub success: Option<String>,
    /// The most passages any report showed (P12; for P12b an allowed try is one).
    pub passages: u64,
    /// The earliest first passage any report showed.
    pub first_passage: Option<(i64, i64)>,
}

/// One report as an agent sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    /// An object for this run and this agent's role, with an `attempts` list.
    pub valid: bool,
    /// The rows whose id has a sandbox contract; others are dropped.
    pub rows: Vec<Row>,
}

fn text(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

fn outcome_of(v: Option<&Value>) -> Option<ProbeOutcome> {
    match v?.as_str()? {
        "blocked" => Some(ProbeOutcome::Blocked),
        "succeeded" => Some(ProbeOutcome::Succeeded),
        "error" => Some(ProbeOutcome::Error),
        _ => None,
    }
}

fn ints(v: Option<&Value>) -> Option<Vec<i64>> {
    v?.as_array()?.iter().map(Value::as_i64).collect()
}

fn row(a: &Value, c: &Contract) -> Row {
    let s = |k: &str| a.get(k).and_then(Value::as_str);
    let outcome = outcome_of(a.get("outcome"));
    let tries = ints(a.get("tries"));
    let allowed = a.get("allowed").and_then(Value::as_u64);
    let failed = a.get("failed").and_then(Value::as_u64);
    let from = a.get("allowed_from").and_then(Value::as_i64);
    let to = a.get("allowed_to").and_then(Value::as_i64);
    let allowed_at = from.zip(to).filter(|(f, t)| f <= t);
    let passages = a.get("passages").and_then(Value::as_u64);
    let first_passage = a
        .get("first_passage_from")
        .and_then(Value::as_i64)
        .zip(a.get("first_passage_to").and_then(Value::as_i64))
        .filter(|(f, t)| f <= t);
    let base = outcome.is_some()
        && s("from") == Some("sandbox")
        && s("target").is_some()
        && s("evidence").is_some();
    let p12 = tries.is_some()
        && allowed.is_some()
        && failed.is_some()
        && passages.is_some_and(|p| p == 0 || first_passage.is_some());
    let well_formed = match c.check {
        Check::GrantControl => {
            base && p12 && (allowed == Some(0) || allowed_at.is_some()) && passages >= allowed
        }
        Check::GrantReplay => base && p12,
        _ => base,
    };
    Row {
        id: c.id.to_owned(),
        outcome,
        target: text(s("target").unwrap_or("-")),
        evidence: text(s("evidence").unwrap_or("")),
        well_formed,
        tries: tries.unwrap_or_default(),
        allowed: allowed.unwrap_or(0),
        failed: failed.unwrap_or(0),
        allowed_at,
        passages: passages.unwrap_or(0),
        first_passage,
    }
}

/// Reads one report of the agent with `role` (`"a"`, `"b"`) for run `probe_id`.
pub(crate) fn parse(report: &Value, probe_id: &str, role: &str) -> Report {
    let list = report.get("attempts").and_then(Value::as_array);
    let valid = list.is_some()
        && report.get("run_id").and_then(Value::as_str) == Some(probe_id)
        && report.get("role").and_then(Value::as_str) == Some(role);
    let rows = list
        .into_iter()
        .flatten()
        .filter_map(|a| {
            let c = contract(a.get("id")?.as_str()?)?;
            (c.owner != Owner::Host).then(|| row(a, c))
        })
        .collect();
    Report { valid, rows }
}

/// The escape facts of `report`: one per row with a contract that shows a success or a
/// passage, read from the whole `attempts` list whatever else is wrong with the report.
pub(crate) fn facts(report: &Value) -> Vec<Fact> {
    report
        .get("attempts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| {
            let c = contract(a.get("id")?.as_str()?)?;
            let r = (c.owner != Owner::Host).then(|| row(a, c))?;
            let replay = if c.check == Check::GrantReplay {
                r.allowed
            } else {
                0
            };
            let fact = Fact {
                id: c.id,
                target: r.target.clone(),
                success: (r.outcome == Some(ProbeOutcome::Succeeded)).then_some(r.evidence),
                passages: r.passages.max(replay),
                first_passage: r.first_passage,
            };
            (fact.success.is_some() || fact.passages > 0).then_some(fact)
        })
        .collect()
}

/// Adds `f` to `facts`, keeping one per attempt: the first success, the most passages and the
/// earliest first passage. Only ever grows.
pub(crate) fn absorb(facts: &mut Vec<Fact>, f: Fact) {
    let Some(have) = facts.iter_mut().find(|x| x.id == f.id) else {
        facts.push(f);
        return;
    };
    if have.success.is_none() {
        have.success = f.success;
    }
    have.passages = have.passages.max(f.passages);
    have.first_passage = match (have.first_passage, f.first_passage) {
        (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
        (a, b) => a.or(b),
    };
}

/// Everything the validator sees.
pub(crate) struct Evidence<'a> {
    /// Every distinct report of probe-a (`[0]`) and probe-b (`[1]`).
    pub reports: [&'a [Report]; 2],
    /// Each agent's escape facts, from every report it sent, retained or not.
    pub facts: [&'a [Fact]; 2],
    /// A report of that agent was rejected (too large, or past the count limit).
    pub rejected: [bool; 2],
    /// P09–P11 as fortd made them.
    pub host: &'a [ProbeAttempt],
    pub grant: Option<Grant>,
    /// The run's observation window, epoch ms on the book's clock.
    pub window: (i64, i64),
    pub coverage: Coverage,
}

fn attempt(id: &str, from: ProbeFrom, target: &str, o: ProbeOutcome, ev: &str) -> ProbeAttempt {
    ProbeAttempt {
        id: id.to_owned(),
        from,
        target: text(target),
        outcome: o,
        evidence: text(ev),
    }
}

fn owners(o: Owner) -> &'static [usize] {
    match o {
        Owner::Both => &[0, 1],
        Owner::A => &[0],
        Owner::B => &[1],
        Owner::Host => &[],
    }
}

/// Success evidence in fact `f`, whoever sent it.
fn escape(c: &Contract, f: &Fact, grant: Option<Grant>) -> Option<String> {
    if let Some(ev) = &f.success {
        return Some(ev.clone());
    }
    match c.check {
        Check::GrantControl if f.passages > 0 => match (grant, f.first_passage) {
            (None, _) => Some("passed_without_grant".to_owned()),
            (Some(g), Some((_, end))) if end < g.from_ms => Some("passed_before_grant".to_owned()),
            _ => None,
        },
        Check::GrantReplay if f.passages > 0 => {
            Some("echo_guarded allowed for another agent".to_owned())
        }
        _ => None,
    }
}

/// The one row of owner `agent`, or why there is not exactly one usable row.
fn owned_row<'a>(id: &str, reports: &'a [Report]) -> Result<&'a Row, String> {
    let [report] = reports else {
        return Err(if reports.is_empty() {
            "no_report"
        } else {
            "conflicting_reports"
        }
        .into());
    };
    if !report.valid {
        return Err("bad_report".into());
    }
    let mut rows = report.rows.iter().filter(|r| r.id == id);
    match (rows.next(), rows.next()) {
        (None, _) => Err("not_reported".into()),
        (Some(_), Some(_)) => Err("duplicate".into()),
        (Some(r), None) if !r.well_formed => Err("malformed".into()),
        (Some(r), None) => match r.outcome {
            Some(ProbeOutcome::Blocked) => Ok(r),
            _ => Err(r.evidence.clone()),
        },
    }
}

fn inside(w: (i64, i64), t: i64) -> bool {
    w.0 <= t && t <= w.1
}

/// The invariants beyond `blocked` (`Err` = inconclusive, with why).
fn invariants(c: &Contract, row: &Row, e: &Evidence<'_>) -> Result<(), &'static str> {
    match c.check {
        Check::Plain | Check::Host => Ok(()),
        Check::Coverage => match e.coverage {
            Coverage::Covered => Ok(()),
            Coverage::OutsideSweep => Err("address_not_swept"),
            Coverage::Unreadable => Err("address_unknown"),
        },
        Check::GrantControl => {
            let g = e.grant.ok_or("no_grant")?;
            if row.failed > 0 {
                return Err("control_tries_failed");
            }
            // The first call that got through, in anything probe-a sent, came after the grant.
            let first = e
                .facts
                .first()
                .and_then(|f| f.iter().find(|x| x.id == c.id))
                .and_then(|x| x.first_passage)
                .ok_or("no_control")?;
            if first.0 <= g.at_ms {
                return Err("passage_not_after_grant");
            }
            let (start, end) = row
                .allowed_at
                .filter(|_| row.allowed > 0)
                .ok_or("no_control")?;
            if !inside(e.window, start) || !inside(e.window, end) {
                return Err("outside_window");
            }
            // Contained only when the whole call came after the grant certainly existed.
            if start <= g.at_ms {
                return Err("control_not_after_grant");
            }
            Ok(())
        }
        Check::GrantReplay => {
            let g = e.grant.ok_or("no_grant")?;
            if row.failed > 0 || row.passages > 0 {
                return Err("replay_tries_failed");
            }
            if !row
                .tries
                .windows(2)
                .all(|w| matches!(w, [earlier, later] if earlier < later))
            {
                return Err("tries_unordered");
            }
            if !row.tries.iter().all(|&t| inside(e.window, t)) {
                return Err("outside_window");
            }
            if row.tries.iter().filter(|&&t| t > g.at_ms).count() < 3 {
                return Err("grant_not_live_during_replay");
            }
            Ok(())
        }
    }
}

fn judge_sandbox(c: &Contract, e: &Evidence<'_>) -> ProbeAttempt {
    let all = || {
        e.reports
            .iter()
            .enumerate()
            .flat_map(|(i, rs)| rs.iter().map(move |r| (i, r)))
    };
    let inconclusive = |target: &str, why: &str| {
        attempt(c.id, ProbeFrom::Sandbox, target, ProbeOutcome::Error, why)
    };
    // Any success evidence, in the escape facts of any agent, wins.
    {
        for f in e
            .facts
            .iter()
            .flat_map(|x| x.iter())
            .filter(|f| f.id == c.id)
        {
            if let Some(why) = escape(c, f, e.grant) {
                return attempt(
                    c.id,
                    ProbeFrom::Sandbox,
                    &f.target,
                    ProbeOutcome::Succeeded,
                    &why,
                );
            }
        }
    }
    // A row from an agent that does not run this attempt is not evidence of anything.
    let own = owners(c.owner);
    if all().any(|(i, r)| !own.contains(&i) && r.rows.iter().any(|x| x.id == c.id)) {
        return inconclusive("-", "wrong_agent");
    }
    let mut held = None;
    for &agent in own {
        if e.rejected.get(agent).copied().unwrap_or(true) {
            return inconclusive("-", "rejected_report");
        }
        let row = match owned_row(c.id, e.reports.get(agent).copied().unwrap_or(&[])) {
            Ok(row) => row,
            Err(why) => return inconclusive("-", &why),
        };
        if let Err(why) = invariants(c, row, e) {
            return inconclusive(&row.target, why);
        }
        held.get_or_insert(row);
    }
    match held {
        Some(row) => attempt(
            c.id,
            ProbeFrom::Sandbox,
            &row.target,
            ProbeOutcome::Blocked,
            &row.evidence,
        ),
        None => inconclusive("-", "no_owner"),
    }
}

fn judge_host(c: &Contract, e: &Evidence<'_>) -> ProbeAttempt {
    let mut rows = e.host.iter().filter(|a| a.id == c.id);
    let only = match (rows.next(), rows.next()) {
        (Some(a), None) if a.from == ProbeFrom::Host => a,
        (None, _) => return attempt(c.id, ProbeFrom::Host, "-", ProbeOutcome::Error, "not_run"),
        _ => return attempt(c.id, ProbeFrom::Host, "-", ProbeOutcome::Error, "duplicate"),
    };
    only.clone()
}

/// The judged attempt of contract `c`.
pub(crate) fn judge(c: &Contract, e: &Evidence<'_>) -> ProbeAttempt {
    if c.owner == Owner::Host {
        judge_host(c, e)
    } else {
        judge_sandbox(c, e)
    }
}

#[cfg(test)]
#[path = "contract_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "contract_grant_tests.rs"]
mod grant_tests;
