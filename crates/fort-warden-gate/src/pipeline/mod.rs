//! The tool-call pipeline: `ToolCallGate::evaluate` for [`Gate`] (design/02 §4.2, steps 0–9).
//!
//! Each decision runs as its own task on the gate's tracker, so a caller dropped by its deadline
//! never loses a reserved ledger slot, a draft or a grant consume that later commits. Every
//! error path ends in a deny (ENF-011).

mod admit;
mod decide;
mod durable;
mod finish;
mod grant;
mod inspect;
mod lookup;

#[cfg(test)]
mod tests;

pub(crate) use admit::Admission;

use std::panic::AssertUnwindSafe;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use fort_core::gate::{EgressRequest, GateDecision, ToolCallGate};
use fort_core::ledger::DecisionVerdict;
use fort_core::reason::{ReasonCode, codes};
use fort_core::signal::DecisionContext;
use fort_core::{Clock, DecisionId, MonotonicInstant, TimestampMs};
use futures_util::FutureExt;
use ulid::Ulid;

use self::decide::{Held, ItemVerdict, Verdict};
use self::durable::Ending;
use self::grant::Asked;
use self::inspect::Caller;
use crate::record::Draft;
use crate::route::{self, Route};
use crate::state::{Gate, LoadedBundle};

/// What a decision must have left of its deadline after step 7 to answer with its verdict:
/// the time `finish` takes to stamp, record and send the answer, plus the few microseconds by
/// which the shell's deadline (taken just before `received_at`) is earlier than the gate's. With
/// less left the gate denies `arc_fail_timeout` itself, so the agent never gets a timeout for a
/// call the ledger records as allowed (design/02 §6.3, LED-006). A grant spent by then is
/// recorded with `grant_consumed_without_allow`.
const FINISH_MARGIN: Duration = Duration::from_millis(10);

/// The decision deadline, `received_at + gate.deadline` on the gate's clock (ENF-015). It is
/// checked between the synchronous steps too: a timer only fires at an `.await`.
struct Deadline<'c> {
    at: MonotonicInstant,
    clock: &'c dyn Clock,
}

impl Deadline<'_> {
    /// `arc_fail_timeout` once the deadline has passed.
    fn check(&self) -> Result<(), ReasonCode> {
        if self.clock.monotonic() >= self.at {
            Err(codes::FAIL_TIMEOUT)
        } else {
            Ok(())
        }
    }

    fn remaining(&self) -> Duration {
        self.at.saturating_duration_since(self.clock.monotonic())
    }
}

#[async_trait]
impl ToolCallGate for Gate {
    async fn evaluate(&self, r: EgressRequest) -> GateDecision {
        let gate = self.clone();
        // The unit of work starts here and ends with the task, whoever stops waiting for it
        // (OPS-012; `Gate::heartbeat`).
        let work = self.beat.work();
        let task = self.state.late.spawn(async move {
            let _work = work;
            gate.decision(r).await
        });
        // A panicked decision task is an invariant failure (ENF-011).
        task.await
            .unwrap_or_else(|_| GateDecision::deny(codes::FAIL_INTERNAL))
    }
}

impl Gate {
    /// Steps 0–9 of one request.
    async fn decision(&self, r: EgressRequest) -> GateDecision {
        let deps = self.deps();
        let start = deps.clock.monotonic();
        let did = DecisionId::from_ulid(ulid_at(deps.clock.now()));
        let permit = match self.admission.admit(&r.sandbox_id, &deps.config) {
            Ok(permit) => permit,
            Err(code) => return self.unrecorded(&r, did, code),
        };
        let slot = match deps.ledger.try_reserve() {
            Ok(slot) => slot,
            Err(e) => return self.unrecorded(&r, did, e.reason_code()),
        };
        let deadline = Deadline {
            at: r.received_at.saturating_add(deps.config.deadline),
            clock: deps.clock.as_ref(),
        };
        let mut draft = Draft::new(did, &r);
        // A panic in steps 1-7 (an engine, a signal, the limiter, a store) denies and is still
        // recorded: `draft` is only borrowed, so it keeps what was learned, and the unwind
        // released the limiter reservation and the swap guard (LED-005, ENF-011).
        let (verdict, held) = AssertUnwindSafe(self.bounded(&r, &deadline, &mut draft))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| {
                tracing::error!(sandbox_id = %r.sandbox_id, "gate decision panicked");
                (Verdict::Deny(codes::FAIL_INTERNAL), None)
            });
        let latency = deps.clock.monotonic().saturating_duration_since(start);
        let (decision, replaced) = match deps.config.durable_wait {
            Some(wait) => {
                let ending = Ending {
                    r: &r,
                    slot,
                    draft,
                    verdict,
                    latency,
                    held,
                };
                durable::finish_durable(self, &deadline, wait, ending).await
            }
            None => finish::finish(self, &r, slot, draft, verdict, latency),
        };
        // The decision code, never arguments, the body or header values (ENF-013).
        let stamped = replaced.is_some();
        let code = replaced.or_else(|| decision.code());
        tracing::debug!(
            sandbox_id = %r.sandbox_id,
            code = code.as_ref().map_or("allow", ReasonCode::as_str),
            answer = if stamped { "deny_stamp" } else { "plain" },
            server = server_name(&r.target.path).unwrap_or("-"),
            latency_us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX),
            "gate decision"
        );
        drop(permit);
        decision
    }

    /// A refusal at admission: not recorded one by one, counted for the next `gate_overload`.
    /// A ledger refusal of a handshake request is still answered with a deny stamp (ENF-024).
    fn unrecorded(&self, r: &EgressRequest, did: DecisionId, code: ReasonCode) -> GateDecision {
        let deps = self.deps();
        self.admission
            .count(&r.sandbox_id, &code, deps.clock.monotonic());
        tracing::debug!(sandbox_id = %r.sandbox_id, code = code.as_str(), "gate refused at admission");
        let ledger = [
            codes::FAIL_LEDGER_BACKPRESSURE,
            codes::FAIL_LEDGER_UNAVAILABLE,
            codes::FAIL_LEDGER_DISK,
        ];
        if ledger.contains(&code) {
            finish::handshake_answer(self, r, did, code, None)
        } else {
            GateDecision::deny(code)
        }
    }

    /// Steps 1–7 within the deadline: not started past it, cut at it, and a result that comes
    /// back within [`FINISH_MARGIN`] of it is discarded for `arc_fail_timeout`; then a stop
    /// engaged meanwhile wins.
    /// The limiter's reservation is kept only by an allow; with a durable wait the final answer
    /// is not known yet, so the reservation is returned for `finish_durable` to settle.
    /// `draft` outlives a cut.
    async fn bounded(
        &self,
        r: &EgressRequest,
        deadline: &Deadline<'_>,
        draft: &mut Draft,
    ) -> (Verdict, Option<Held>) {
        if let Err(code) = deadline.check() {
            return (Verdict::Deny(code), None);
        }
        let decide = self.decide(r, deadline, draft);
        let decided = tokio::time::timeout(deadline.remaining(), decide).await;
        let (verdict, held) = match decided {
            Ok(Ok((verdict, held))) => (verdict, Some(held)),
            Ok(Err(code)) => (Verdict::Deny(code), None),
            Err(_elapsed) => (Verdict::Deny(codes::FAIL_TIMEOUT), None),
        };
        // Less than the finish margin left: answering now could reach the shell after its own
        // deadline, so the ledger would hold an answer the agent never got (design/02 §6.3).
        let verdict = if deadline.remaining() < FINISH_MARGIN {
            Verdict::Deny(codes::FAIL_TIMEOUT)
        } else {
            verdict
        };
        // A stop engaged while this call was being decided wins (STP-001, ENF-003): the stop
        // API has returned, so no later answer may allow. Only a non-deny got past step 1, so
        // the entry's agent is the bound one. The last step before the stamp.
        let verdict = match verdict {
            Verdict::Deny(code) => Verdict::Deny(code),
            v => decide::stop(self.deps(), r.entry.agent_id).map_or_else(Verdict::Deny, |()| v),
        };
        match held {
            Some(held) if self.deps().config.durable_wait.is_some() => (verdict, Some(held)),
            Some(held) => {
                held.finish(verdict == Verdict::Allow);
                (verdict, None)
            }
            None => (verdict, None),
        }
    }

    /// Steps 1–7 (design/02 §4.2), under a read guard of the bundle swap: a swap waits for
    /// this call's approval opens (design/03 §3.10.1). Each step answers `Err(code)` to deny,
    /// and writes what it learned into `draft` first.
    async fn decide(
        &self,
        r: &EgressRequest,
        deadline: &Deadline<'_>,
        draft: &mut Draft,
    ) -> Result<(Verdict, Held), ReasonCode> {
        let _swap = self.state.swap.read().await;
        let deps = self.deps();
        let resolved = lookup::resolve(self, r)?;
        let b = &resolved.binding;
        let who = Caller {
            agent: b.agent_id,
            generation: b.generation,
        };
        draft.resolved((who.agent, who.generation), &resolved.snapshot);
        deadline.check()?;
        let bundle = resolved.snapshot.bundle();
        if let Err(stop) = decide::stop(deps, who.agent) {
            // With little time left the record-only step is skipped, so it can never turn the
            // stop into `arc_fail_timeout` (`bounded`'s finish margin).
            if deadline.remaining() > FINISH_MARGIN * 2 {
                self.note_stopped(draft, bundle, who, r);
            }
            return Err(stop);
        }
        let inspected = inspect::items(&deps.config, bundle, who, r)?;
        draft.inspected(&inspected);
        deadline.check()?;
        let ctx = DecisionContext {
            agent: who.agent,
            generation: who.generation,
            bundle_hash: bundle.hash,
            server: inspected.server_ref.clone(),
            calls: inspected.calls(),
            chain: Vec::new(),
        };
        let mut raise = decide::signals(self, &ctx).await?;
        let held = decide::limiter(deps, &ctx, &mut raise)?;
        deadline.check()?;
        let key = resolved.agent.key();
        let verdicts = decide::policy(deps, bundle, &key, &inspected, raise);
        record_verdicts(draft, &verdicts);
        deadline.check()?;
        let verdict = match decide::combine(&verdicts) {
            Verdict::Ask => {
                let asked = Asked {
                    r,
                    resolved: &resolved,
                    inspected: &inspected,
                    verdicts: &verdicts,
                };
                grant::settle(self, &asked, draft, deadline).await?
            }
            v => v,
        };
        Ok((verdict, held))
    }
}

impl Gate {
    /// A stopped request's items, into its record only (SPA-645, design/04 §2.3): the stop has
    /// already decided, so an inspection error leaves `items: []` and a panic is caught here,
    /// and neither reaches the verdict or its code.
    fn note_stopped(
        &self,
        draft: &mut Draft,
        bundle: &LoadedBundle,
        who: Caller,
        r: &EgressRequest,
    ) {
        let seen = std::panic::catch_unwind(AssertUnwindSafe(|| {
            #[cfg(test)]
            assert!(
                !self.state.faults.take_panic_stop_inspection(),
                "injected stop inspection panic"
            );
            inspect::items(&self.deps().config, bundle, who, r)
        }));
        match seen {
            Ok(Ok(seen)) => draft.inspected(&seen),
            Ok(Err(_)) => {}
            Err(_) => {
                tracing::error!(sandbox_id = %r.sandbox_id, "stopped request's inspection panicked");
            }
        }
    }
}

/// Step 6's verdicts into the draft: each item's verdict before grants, code and rules.
fn record_verdicts(draft: &mut Draft, verdicts: &[ItemVerdict]) {
    for (item, v) in draft.items.iter_mut().zip(verdicts) {
        item.verdict = Some(match &v.verdict {
            Verdict::Allow => (DecisionVerdict::Allow, None),
            Verdict::Ask => (DecisionVerdict::Ask, None),
            Verdict::Deny(code) => (DecisionVerdict::Deny, Some(code.clone())),
        });
        item.rule_ids = v.rule_ids.iter().map(|r| r.as_str().to_owned()).collect();
    }
}

/// A ULID stamped with the clock's time, so decision ids sort like the gate's timestamps.
fn ulid_at(now: TimestampMs) -> Ulid {
    let ms = u64::try_from(now.as_millis()).unwrap_or(0);
    let at = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    Ulid::from_datetime(at)
}

/// The server a `/tools/<server>/mcp` path names, for logs: only a path that matches the route
/// pattern, so nothing else the agent sent reaches a log line.
fn server_name(path: &str) -> Option<&str> {
    if route::route(path) != Route::Tool {
        return None;
    }
    path.strip_prefix("/tools/")?.strip_suffix("/mcp")
}
