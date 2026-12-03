//! What drifted: pure detection from the planner's snapshot.

use fort_core::ledger::payload::DriftKind;
use fort_core::runtime::{OpId, SandboxPhase};
use fort_store::types::{AgentStatus, OpKind};

use super::{DRIFT_STOPPED, OP_ID};
use crate::exec::ledger_events;
use crate::exec::permit;
use crate::model::{DesiredAgent, ObservedAgent, PROBE_PROJECT, is_probe_sandbox};

/// At most this many characters of an expected or observed value (design/04 §2.3).
const VALUE_MAX: usize = 256;

/// One detected drift: the kind, what was expected and what was observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Detection {
    pub(crate) kind: DriftKind,
    pub(crate) expected: String,
    pub(crate) observed: String,
}

fn cut(s: &str) -> String {
    s.chars().take(VALUE_MAX).collect()
}

fn d(kind: DriftKind, expected: impl Into<String>, observed: impl Into<String>) -> Detection {
    Detection {
        kind,
        expected: cut(&expected.into()),
        observed: cut(&observed.into()),
    }
}

/// Every drift of one agent with a live sandbox. Pure; probe agents and probe sandboxes have
/// none (§3.5.1). The global-policy and stop-switch drifts are the enforcer's. `attributed`: the latest revision's `fort.io/op-id` is this agent's own
/// `UpdatePolicy` op in the journal (read by [`check`]).
pub(crate) fn detect(d_: &DesiredAgent, o: &ObservedAgent, attributed: bool) -> Vec<Detection> {
    let mut out = Vec::new();
    let probe = o
        .runtime
        .as_ref()
        .is_some_and(|rt| is_probe_sandbox(&rt.labels));
    if o.sandbox.is_none() || d_.record.agent.project_name.as_str() == PROBE_PROJECT || probe {
        return out;
    }
    let Some(rt) = o.runtime.as_ref() else {
        return out;
    };
    // Policy and spec drift on a settled sandbox, and during a policy update, whose own
    // revision `policy` attributes (gate 3 round 6): a create, restart or stop in progress is
    // the planner's.
    let watched = match d_.record.status {
        AgentStatus::Running | AgentStatus::Updating => true,
        AgentStatus::Failed => sbx_kept(&d_.record.status_reason),
        _ => false,
    };
    if watched {
        out.extend(policy(d_, o, attributed));
        out.extend(spec(d_, rt));
    } else if matches!(
        d_.record.status,
        AgentStatus::Stopped | AgentStatus::Restarting | AgentStatus::Creating
    ) {
        // A stopped or restarting sandbox's policy too: its Start must not bring it up under
        // another's (gate 3 rounds 9 and 10). A creating one's too: a crash before its first
        // record leaves it running, so another's revision is drift (gate 3 round 12). Spec drift
        // too, recorded before the planner's recreate acts on it (the coordinator's sweep #8).
        out.extend(policy(d_, o, attributed));
        out.extend(spec(d_, rt));
    }
    let running = matches!(rt.phase, SandboxPhase::Ready | SandboxPhase::Starting);
    let held = d_.record.status == AgentStatus::Failed && d_.record.status_reason == DRIFT_STOPPED;
    // The enforcer records the stop switch's and a global policy's own detections: only the
    // drift hold's sandbox seen running is recorded here.
    if running && held {
        out.push(d(DriftKind::StopViolation, "stopped", phase(rt.phase)));
    }
    out
}

/// A `failed` agent whose sandbox stays: the last-known-good one, or the drift hold's.
fn sbx_kept(reason: &str) -> bool {
    matches!(
        reason,
        "policy_update_failed" | "deploy_failed" | DRIFT_STOPPED
    )
}

/// `policy_changed`: a revision other than the recorded one that our in-flight update did not
/// make; `policy_unattributed`: the recorded revision's op is not the row's last op (revision 1:
/// the sandbox's create annotation, M0 L-G1).
fn policy(d_: &DesiredAgent, o: &ObservedAgent, attributed: bool) -> Option<Detection> {
    let (Some(sbx), Some(rt), Some(p)) =
        (o.sandbox.as_ref(), o.runtime.as_ref(), o.policy.as_ref())
    else {
        return None;
    };
    let (recorded, latest) = (sbx.policy_version, u64::from(p.latest.version));
    // An adoption owing its record: the sweep records the runtime's revision, then attribution
    // decides (the coordinator's sweep #7).
    if sbx.adopted && recorded == 0 {
        return None;
    }
    let op = p.provenance.get(OP_ID).and_then(|v| v.parse::<OpId>().ok());
    let in_flight = o
        .open_op
        .as_ref()
        .is_some_and(|x| x.kind == OpKind::UpdatePolicy && Some(x.id) == op);
    let updating = d_.record.status == AgentStatus::Updating;
    let creating = d_.record.status == AgentStatus::Creating;
    // While creating with nothing recorded, revision 1 is the create's own (M0 L-G1), as the
    // planner's row 6 takes it; any later one is another's.
    let first = creating
        && recorded == 0
        && latest == 1
        && (sbx.policy_hash.is_empty() || p.latest.policy_hash == sbx.policy_hash);
    // While updating, a newer revision is the update's only if its `fort.io/op-id` is this
    // agent's own `UpdatePolicy` op, open or not (gate 3 round 7); any other is drift.
    let ours = in_flight || first || (updating && attributed);
    let newer = latest > recorded && !ours;
    let rehashed = latest == recorded && p.latest.policy_hash != sbx.policy_hash;
    if newer || rehashed {
        let expected = format!("{recorded}:{}", sbx.policy_hash);
        let observed = format!("{latest}:{}", p.latest.policy_hash);
        return Some(d(DriftKind::PolicyChanged, expected, observed));
    }
    // A creating agent's recorded revision is attributed too: adoption records the runtime's
    // revision and keeps the create op, so recording one proves nothing (gate 3 round 17).
    if latest != recorded || updating {
        return None;
    }
    let by = permit::recorded_by(rt, p);
    (by != Some(sbx.last_op_id)).then(|| {
        let seen = by.map_or_else(|| "none".to_owned(), |b| b.to_string());
        d(
            DriftKind::PolicyUnattributed,
            sbx.last_op_id.to_string(),
            seen,
        )
    })
}

/// `image_changed` and `providers_changed`, compared as the planner's row 13 compares them.
fn spec(d_: &DesiredAgent, rt: &fort_core::runtime::SandboxObservation) -> Vec<Detection> {
    let mut out = Vec::new();
    let Some(intent) = d_.intent.as_ref() else {
        return out;
    };
    let want = intent.image.digest().to_string();
    let image_drift = !rt.image.is_empty()
        && rt
            .image
            .rsplit_once("@sha256:")
            .is_none_or(|(_, seen)| !seen.eq_ignore_ascii_case(&want));
    if image_drift {
        out.push(d(DriftKind::ImageChanged, want, rt.image.clone()));
    }
    let mut seen: Vec<&str> = rt.providers.iter().map(String::as_str).collect();
    seen.sort_unstable();
    let wanted: Vec<&str> = intent
        .providers
        .iter()
        .map(fort_core::policy_ir::ProviderName::as_str)
        .collect();
    if seen != wanted {
        out.push(d(
            DriftKind::ProvidersChanged,
            wanted.join(","),
            seen.join(","),
        ));
    }
    out
}

fn phase(p: SandboxPhase) -> &'static str {
    ledger_events::phase_text(p)
}
