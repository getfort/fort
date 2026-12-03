//! The system-stream edges the producer queues, in one place: which kinds gate admission, the
//! fixed tag of a failed observation, and the bounds that keep every record sealable.
//!
//! Every record is built and checked with `LedgerRecord::new` when it is queued, so only
//! sealable records enter the ordered queue; an oversize body is cut to a bounded fallback that
//! keeps its kind and stream, never dropped (the evidence of what happened is shortened, not lost).

use fort_core::TimestampMs;
use fort_core::ledger::payload::{EntryBody, RuntimeConnected, RuntimeNotGoverned};
use fort_core::ledger::{Actor, LedgerRecord, StreamRef};
use fort_core::runtime::{RuntimeError, RuntimeInfo};

/// The longest gateway version, extension name or missing-registration name kept (bytes).
const TEXT_MAX: usize = 128;
/// The most extension names or missing registrations kept.
const LIST_MAX: usize = 64;
/// The most free text a queued edge may carry (bytes); more is cut to its fallback.
const BODY_MAX: usize = 16 * 1024;

/// Which queued edges a Stop waits for: its own cause's detection, never an unrelated edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EdgeKind {
    /// `global_policy_detected` and `global_policy_cleared`.
    Global,
    /// `runtime_not_governed`.
    Governance,
}

/// Whether a queued edge holds admission until it is durable. The three restriction edges do;
/// connected, disconnected and the reporting kinds are evidence only.
pub(super) fn gating(body: &EntryBody) -> bool {
    matches!(
        body,
        EntryBody::RuntimeNotGoverned(_)
            | EntryBody::GlobalPolicyDetected(_)
            | EntryBody::GlobalPolicyCleared(_)
    )
}

/// Whether `body` is an edge of `kind`.
pub(super) fn is_kind(body: &EntryBody, kind: EdgeKind) -> bool {
    match kind {
        EdgeKind::Global => matches!(
            body,
            EntryBody::GlobalPolicyDetected(_) | EntryBody::GlobalPolicyCleared(_)
        ),
        EdgeKind::Governance => matches!(body, EntryBody::RuntimeNotGoverned(_)),
    }
}

/// The fixed tag of a failed observation: one arm per variant and no wildcard, never a reason,
/// detail or message string (they may carry secrets).
pub(super) fn tag(e: &RuntimeError) -> &'static str {
    match e {
        RuntimeError::Unavailable { .. } => "unavailable",
        RuntimeError::Rejected { .. } => "rejected",
        RuntimeError::Denied { .. } => "denied",
        RuntimeError::NotFound => "not_found",
        RuntimeError::AlreadyExists => "already_exists",
        RuntimeError::Conflict => "conflict",
        RuntimeError::Timeout => "timeout",
        RuntimeError::NotGoverned { .. } => "not_governed",
        RuntimeError::Protocol { .. } => "protocol",
        RuntimeError::NotImplemented { .. } => "not_implemented",
    }
}

fn cut(s: &str) -> String {
    let mut end = s.len().min(TEXT_MAX);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn bounded<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    names.take(LIST_MAX).map(cut).collect()
}

/// `runtime_connected` from the gateway's own answer, bounded.
pub(super) fn connected(info: &RuntimeInfo) -> EntryBody {
    EntryBody::RuntimeConnected(RuntimeConnected {
        gateway_version: cut(&info.version),
        extensions: bounded(info.extensions.iter().map(|e| e.name.as_str())),
    })
}

/// `runtime_not_governed` from the gateway's own answer, bounded.
pub(super) fn not_governed(missing: &[String]) -> EntryBody {
    EntryBody::RuntimeNotGoverned(RuntimeNotGoverned {
        missing: bounded(missing.iter().map(String::as_str)),
    })
}

fn sealable(body: &EntryBody) -> bool {
    LedgerRecord::new(
        StreamRef::System,
        TimestampMs::from_millis(1_700_000_000_000),
        Actor::System {},
        None,
        body.clone(),
        None,
    )
    .is_ok()
        && text_len(body) <= BODY_MAX
}

/// The bytes of free text in an edge's body (the only part that can grow).
fn text_len(body: &EntryBody) -> usize {
    match body {
        EntryBody::RuntimeConnected(c) => {
            c.gateway_version.len() + c.extensions.iter().map(String::len).sum::<usize>()
        }
        EntryBody::RuntimeNotGoverned(n) => n.missing.iter().map(String::len).sum(),
        _ => 0,
    }
}

/// `body` if it can be sealed, else its bounded fallback of the same kind; `None` only when even
/// that cannot be sealed (the caller holds admission: fail closed).
pub(super) fn sealed(body: EntryBody) -> Option<EntryBody> {
    if sealable(&body) {
        return Some(body);
    }
    let fallback = match &body {
        EntryBody::RuntimeConnected(_) => EntryBody::RuntimeConnected(RuntimeConnected {
            gateway_version: String::new(),
            extensions: Vec::new(),
        }),
        EntryBody::RuntimeNotGoverned(_) => EntryBody::RuntimeNotGoverned(RuntimeNotGoverned {
            missing: Vec::new(),
        }),
        _ => return None,
    };
    sealable(&fallback).then_some(fallback)
}
