//! The stop unit and the `stop_applied` and `stop_released` outbox drafts (design/04 §2.3,
//! STP-009): the actor who acted, the channel and the reason, on the agent's stream for one
//! agent and on `system` for all (R57).

use fort_core::approval::{StopReason, StopRecord, StopScope, StopTarget, StopVia};
use fort_core::ledger::payload::{
    EntryBody, StopApplied, StopReleased, StopScopeName, StopTargetText,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, Via};
use fort_core::{ActorRef, OrgId, StopId, TimestampMs};
use fort_store::types::StopUnit;

use crate::book::new_ulid;

const BREAK_GLASS: &str = "break-glass:";

/// The ledger actor for `by` reaching Fort through `via`; `None` when the ledger cannot name it:
/// a plugin (stops are principal, break-glass or system kinds), or a principal on the signal
/// channel (signal stops are `system`'s, R54). A release names no channel: a principal releases
/// through the API (the CLI calls it), break-glass through the admin socket.
pub(super) fn actor(by: &ActorRef, via: Option<StopVia>) -> Option<Actor> {
    if by.is_system() {
        return Some(Actor::System {});
    }
    if let Some(principal_id) = by.principal_id() {
        let via = match via {
            None | Some(StopVia::Api) => Via::Api,
            Some(StopVia::Cli) => Via::Cli,
            Some(StopVia::Mcp) => Via::Mcp,
            Some(StopVia::Slack) => Via::Slack,
            Some(StopVia::AdminSocket) => Via::AdminSocket,
            Some(StopVia::Signal) => return None,
        };
        return Some(Actor::Principal {
            principal_id,
            via,
            display: None,
        });
    }
    let uid = by.as_str().strip_prefix(BREAK_GLASS)?.parse().ok()?;
    Some(Actor::BreakGlass { uid })
}

/// The scope name, target text and stream of a stop on `scope`.
fn place(scope: StopScope) -> (StopScopeName, StopTargetText, StreamRef) {
    match scope {
        StopScope::Agent(a) => (
            StopScopeName::Agent,
            StopTargetText::Agent(a),
            StreamRef::Agent(a),
        ),
        StopScope::All => (StopScopeName::All, StopTargetText::All, StreamRef::System),
    }
}

/// `stop_applied` for `stop`, written in the engage's transaction.
pub(super) fn applied(stop: &StopRecord, actor: Actor) -> Option<LedgerDraft> {
    let (scope, target, stream) = place(stop.scope);
    let body = EntryBody::StopApplied(StopApplied {
        stop_id: stop.id,
        scope,
        target,
        via: stop.via,
        reason: stop.reason.clone(),
    });
    LedgerDraft::new(stream.id(), stop.stopped_at, actor, None, body).ok()
}

/// `stop_released` for stop `id` on `target`, written in the release's transaction.
pub(super) fn released(
    id: StopId,
    target: StopTarget,
    actor: Actor,
    reason: Option<&StopReason>,
    at: TimestampMs,
) -> Option<LedgerDraft> {
    let (scope, target, stream) = place(target.into());
    let body = EntryBody::StopReleased(StopReleased {
        stop_id: id,
        scope,
        target,
        via: None,
        reason: reason.cloned(),
    });
    LedgerDraft::new(stream.id(), at, actor, None, body).ok()
}

/// The unit that writes a new stop on `t` at `now`, with its `stop_applied` entry. A brake is
/// never refused for its record: when the entry cannot be built at `now` (a clock outside the
/// ledger's years), the outbox is empty and the stop still takes effect; [`restamp`] builds the
/// entry before the stop is written.
pub(super) fn stop_unit(
    t: StopTarget,
    by: &ActorRef,
    via: StopVia,
    reason: Option<&StopReason>,
    now: TimestampMs,
) -> StopUnit {
    let stop = StopRecord {
        id: StopId::from_ulid(new_ulid(now)),
        scope: t.into(),
        stopped_by: by.clone(),
        via,
        reason: reason.cloned(),
        stopped_at: now,
        released_by: None,
        released_at: None,
    };
    let outbox: Vec<_> = entry(&stop).into_iter().collect();
    if outbox.is_empty() {
        tracing::error!(stop = %stop.id, "stop in effect; its ledger entry cannot be built yet (clock?)");
    }
    StopUnit {
        stop,
        org_id: OrgId::default(),
        outbox,
    }
}

/// `unit` stamped at `now` with its entry built; `None` while the entry still cannot be built.
pub(super) fn restamp(unit: &StopUnit, now: TimestampMs) -> Option<StopUnit> {
    let mut unit = unit.clone();
    unit.stop.stopped_at = now;
    unit.outbox = vec![entry(&unit.stop)?];
    Some(unit)
}

/// `stop`'s `stop_applied` entry. An actor the ledger cannot name (a wiring bug) is recorded as
/// fortd itself; the stop row keeps `stopped_by` as given.
fn entry(stop: &StopRecord) -> Option<LedgerDraft> {
    let who = actor(&stop.stopped_by, Some(stop.via)).unwrap_or_else(|| {
        tracing::error!(
            via = stop.via.as_str(),
            "stop by an actor the ledger cannot name: recorded as system"
        );
        Actor::System {}
    });
    applied(stop, who)
}
