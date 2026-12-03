//! Strict canonical v1 storage envelopes. Decode failures never become legacy rows.
use std::str::FromStr;

use fort_core::Generation;
use fort_core::ledger::Hash32;
use fort_core::runtime::SandboxRef;
use serde_json::{Map, Value, json};

use crate::StoreError;
use crate::types::NonWorkerStopPurpose;
use crate::types::{
    OpOutcome, RestrictionStopCause, StopContextV1, StopContextV2, StopEvidenceIdentity,
    StopNotIssued, StopOrigin, StopOwner, StopSettlementBasis, StopSettlementV1,
    StopTargetIdentity, TimestampMs, UnnamedStopTarget, WorkerStopPurpose,
};

type Res<T> = Result<T, StoreError>;

pub(super) fn map(value: Value) -> Res<Map<String, Value>> {
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(StoreError::Corrupt),
    }
}
pub(super) fn take(m: &mut Map<String, Value>, key: &str) -> Res<Value> {
    m.remove(key).ok_or(StoreError::Corrupt)
}
pub(super) fn text(value: Value) -> Res<String> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(StoreError::Corrupt),
    }
}
pub(super) fn parsed<T: FromStr>(value: Value) -> Res<T> {
    text(value)?.parse().map_err(|_| StoreError::Corrupt)
}
pub(super) fn optional<T: FromStr>(value: Value) -> Res<Option<T>> {
    if value.is_null() {
        Ok(None)
    } else {
        parsed(value).map(Some)
    }
}
pub(super) fn uint(value: &Value) -> Res<u64> {
    value.as_u64().ok_or(StoreError::Corrupt)
}
fn epoch(value: Value) -> Res<u64> {
    let raw = text(value)?;
    let n: u64 = raw.parse().map_err(|_| StoreError::Corrupt)?;
    if n.to_string() != raw {
        return Err(StoreError::Corrupt);
    }
    Ok(n)
}
fn boolean(value: &Value) -> Res<bool> {
    value.as_bool().ok_or(StoreError::Corrupt)
}
pub(super) fn done(m: &Map<String, Value>) -> Res<()> {
    if m.is_empty() {
        Ok(())
    } else {
        Err(StoreError::Corrupt)
    }
}
pub(super) fn read(raw: &str) -> Res<Map<String, Value>> {
    let (version, m) = read_versioned(raw, &[1])?;
    debug_assert_eq!(version, 1);
    Ok(m)
}

/// The envelope with the version it carries, which must be one of `allowed`. Only the Stop
/// context decoder allows more than version one.
pub(super) fn read_versioned(raw: &str, allowed: &[u64]) -> Res<(u64, Map<String, Value>)> {
    let value: Value = serde_json::from_str(raw).map_err(|_| StoreError::Corrupt)?;
    // Reject duplicate keys and noncanonical replacements as well as unknown fields.
    if serde_jcs::to_string(&value).map_err(|_| StoreError::Corrupt)? != raw {
        return Err(StoreError::Corrupt);
    }
    let mut m = map(value)?;
    let version = uint(&take(&mut m, "version")?)?;
    if !allowed.contains(&version) {
        return Err(StoreError::Corrupt);
    }
    Ok((version, m))
}
pub(super) fn write(value: &Value) -> Res<String> {
    serde_jcs::to_string(value).map_err(|_| StoreError::Corrupt)
}

fn owner_value(owner: &StopOwner) -> Value {
    match owner {
        StopOwner::Restriction {
            episode,
            observation,
            cause,
        } => {
            let cause = match cause {
                RestrictionStopCause::Switch { stop } => json!({"kind":"switch","stop":stop}),
                RestrictionStopCause::GlobalPolicy => json!({"kind":"global_policy"}),
                RestrictionStopCause::GovernanceLoss => json!({"kind":"governance_loss"}),
            };
            json!({"kind":"restriction","episode":episode.to_string(),"observation":observation.to_string(),"cause":cause})
        }
        StopOwner::Worker {
            purpose,
            predecessor,
        } => {
            let purpose = match purpose {
                WorkerStopPurpose::PlannerStop => "planner_stop",
                WorkerStopPurpose::StopBeforeStart => "stop_before_start",
                WorkerStopPurpose::Removal => "removal",
                WorkerStopPurpose::BindCleanup => "bind_cleanup",
                WorkerStopPurpose::ConfirmStopped => "confirm_stopped",
                WorkerStopPurpose::DriftHold => "drift_hold",
                WorkerStopPurpose::RuntimeUpgrade => "runtime_upgrade",
            };
            json!({"kind":"worker","purpose":purpose,"predecessor":predecessor})
        }
        StopOwner::NonWorker {
            purpose,
            predecessor,
        } => {
            let (purpose, run) = match purpose {
                NonWorkerStopPurpose::OrphanQuarantine => ("orphan_quarantine", None),
                NonWorkerStopPurpose::ProbeAbsentRun { run } => ("probe_absent_run", Some(run)),
            };
            json!({"kind":"non_worker","purpose":purpose,"run":run,"predecessor":predecessor})
        }
    }
}

pub(super) fn encode_context(c: &StopContextV1) -> Res<String> {
    if c.target.sandbox.id.is_none() || (c.target.agent_row && c.evidence.is_none()) {
        return Err(StoreError::Constraint("stop_context"));
    }
    let owner = owner_value(&c.owner);
    let evidence = c
        .evidence
        .as_ref()
        .map(|e| json!({"bundle_hash":e.bundle_hash,"intent_hash":e.intent_hash}));
    write(
        &json!({"version":1,"lifetime":c.lifetime,"owner":owner,"evidence":evidence,
        "target":target_value(&c.target)}),
    )
}

/// A stored context of either version. Only this decoder accepts version two; the settlement
/// and legacy decoders keep reading version one only.
pub(super) enum Stored {
    Named(StopContextV1),
    Unnamed(StopContextV2),
}

pub(super) fn decode_stored(raw: &str) -> Res<Stored> {
    let (version, m) = read_versioned(raw, &[1, 2])?;
    if version == 1 {
        context_from(m).map(Stored::Named)
    } else {
        context_v2_from(m).map(Stored::Unnamed)
    }
}

pub(super) fn encode_context_v2(c: &StopContextV2) -> Res<String> {
    let t = &c.target;
    if t.sandbox.id.is_none()
        || !matches!(
            c.owner,
            StopOwner::NonWorker {
                purpose: NonWorkerStopPurpose::OrphanQuarantine,
                ..
            }
        )
    {
        return Err(StoreError::Constraint("stop_context"));
    }
    let owner = owner_value(&c.owner);
    write(&json!({"version":2,"lifetime":c.lifetime,"owner":owner,
        "target":{"id":t.sandbox.id,"workspace":t.sandbox.workspace,"name":t.sandbox.name,
                  "labels_digest":Hash32::from_bytes(t.labels_digest),"probe":t.probe}}))
}

fn context_v2_from(mut m: Map<String, Value>) -> Res<StopContextV2> {
    let lifetime = parsed(take(&mut m, "lifetime")?)?;
    let owner = decode_owner(take(&mut m, "owner")?)?;
    let mut t = map(take(&mut m, "target")?)?;
    let id = parsed(take(&mut t, "id")?)?;
    let workspace = parsed(take(&mut t, "workspace")?)?;
    let name = parsed(take(&mut t, "name")?)?;
    let digest: Hash32 = parsed(take(&mut t, "labels_digest")?)?;
    let probe = optional(take(&mut t, "probe")?)?;
    done(&t)?;
    done(&m)?;
    if !matches!(
        owner,
        StopOwner::NonWorker {
            purpose: NonWorkerStopPurpose::OrphanQuarantine,
            ..
        }
    ) {
        return Err(StoreError::Corrupt);
    }
    Ok(StopContextV2 {
        lifetime,
        target: UnnamedStopTarget {
            sandbox: SandboxRef {
                workspace,
                name,
                id: Some(id),
            },
            labels_digest: *digest.as_bytes(),
            probe,
        },
        owner,
    })
}

#[cfg(test)]
pub(super) fn decode_context(raw: &str) -> Res<StopContextV1> {
    context_from(read(raw)?)
}

fn context_from(mut m: Map<String, Value>) -> Res<StopContextV1> {
    let lifetime = parsed(take(&mut m, "lifetime")?)?;
    let target = decode_target(take(&mut m, "target")?)?;
    let owner = decode_owner(take(&mut m, "owner")?)?;
    let evidence = match take(&mut m, "evidence")? {
        Value::Null => None,
        v => {
            let mut e = map(v)?;
            let evidence = StopEvidenceIdentity {
                bundle_hash: parsed(take(&mut e, "bundle_hash")?)?,
                intent_hash: parsed(take(&mut e, "intent_hash")?)?,
            };
            done(&e)?;
            Some(evidence)
        }
    };
    done(&m)?;
    if target.agent_row && evidence.is_none() {
        return Err(StoreError::Corrupt);
    }
    Ok(StopContextV1 {
        lifetime,
        target,
        owner,
        evidence,
    })
}

pub(super) fn target_value(t: &StopTargetIdentity) -> Value {
    let origin = match &t.origin {
        StopOrigin::Mapped => json!({"kind":"mapped"}),
        StopOrigin::Discovered => json!({"kind":"discovered"}),
        StopOrigin::Creating { create_op } => json!({"kind":"creating","create_op":create_op}),
    };
    json!({"agent":t.agent,"generation":t.generation,"workspace":t.sandbox.workspace,
        "name":t.sandbox.name,"id":t.sandbox.id,"origin":origin,"probe":t.probe,"agent_row":t.agent_row})
}
pub(super) fn decode_target(value: Value) -> Res<StopTargetIdentity> {
    let mut t = map(value)?;
    let agent = parsed(take(&mut t, "agent")?)?;
    let generation =
        Generation::new(uint(&take(&mut t, "generation")?)?).map_err(|_| StoreError::Corrupt)?;
    let workspace = parsed(take(&mut t, "workspace")?)?;
    let name = parsed(take(&mut t, "name")?)?;
    let id = parsed(take(&mut t, "id")?)?;
    let probe = optional(take(&mut t, "probe")?)?;
    let agent_row = boolean(&take(&mut t, "agent_row")?)?;
    let mut o = map(take(&mut t, "origin")?)?;
    let origin = match text(take(&mut o, "kind")?)?.as_str() {
        "mapped" => StopOrigin::Mapped,
        "discovered" => StopOrigin::Discovered,
        "creating" => StopOrigin::Creating {
            create_op: parsed(take(&mut o, "create_op")?)?,
        },
        _ => return Err(StoreError::Corrupt),
    };
    done(&o)?;
    done(&t)?;
    Ok(StopTargetIdentity {
        agent,
        generation,
        sandbox: SandboxRef {
            workspace,
            name,
            id: Some(id),
        },
        origin,
        probe,
        agent_row,
    })
}

fn decode_owner(value: Value) -> Res<StopOwner> {
    let mut m = map(value)?;
    let owner = match text(take(&mut m, "kind")?)?.as_str() {
        "restriction" => {
            let episode = epoch(take(&mut m, "episode")?)?;
            let observation = epoch(take(&mut m, "observation")?)?;
            let mut c = map(take(&mut m, "cause")?)?;
            let cause = match text(take(&mut c, "kind")?)?.as_str() {
                "switch" => RestrictionStopCause::Switch {
                    stop: optional(take(&mut c, "stop")?)?,
                },
                "global_policy" => RestrictionStopCause::GlobalPolicy,
                "governance_loss" => RestrictionStopCause::GovernanceLoss,
                _ => return Err(StoreError::Corrupt),
            };
            done(&c)?;
            StopOwner::Restriction {
                episode,
                observation,
                cause,
            }
        }
        "worker" => {
            let purpose = match text(take(&mut m, "purpose")?)?.as_str() {
                "planner_stop" => WorkerStopPurpose::PlannerStop,
                "stop_before_start" => WorkerStopPurpose::StopBeforeStart,
                "removal" => WorkerStopPurpose::Removal,
                "bind_cleanup" => WorkerStopPurpose::BindCleanup,
                "confirm_stopped" => WorkerStopPurpose::ConfirmStopped,
                "drift_hold" => WorkerStopPurpose::DriftHold,
                "runtime_upgrade" => WorkerStopPurpose::RuntimeUpgrade,
                _ => return Err(StoreError::Corrupt),
            };
            StopOwner::Worker {
                purpose,
                predecessor: optional(take(&mut m, "predecessor")?)?,
            }
        }
        "non_worker" => {
            let purpose = match text(take(&mut m, "purpose")?)?.as_str() {
                "orphan_quarantine" => {
                    // The run is present and null: a stray value would be a different purpose.
                    if !take(&mut m, "run")?.is_null() {
                        return Err(StoreError::Corrupt);
                    }
                    NonWorkerStopPurpose::OrphanQuarantine
                }
                "probe_absent_run" => NonWorkerStopPurpose::ProbeAbsentRun {
                    run: parsed(take(&mut m, "run")?)?,
                },
                _ => return Err(StoreError::Corrupt),
            };
            StopOwner::NonWorker {
                purpose,
                predecessor: optional(take(&mut m, "predecessor")?)?,
            }
        }
        _ => return Err(StoreError::Corrupt),
    };
    done(&m)?;
    Ok(owner)
}

fn outcome(o: &OpOutcome) -> Value {
    match o {
        OpOutcome::Succeeded => json!({"kind":"succeeded"}),
        OpOutcome::Failed(code) => json!({"kind":"failed","code":code}),
        OpOutcome::Abandoned => json!({"kind":"abandoned"}),
    }
}
fn decode_outcome(value: Value) -> Res<OpOutcome> {
    let mut m = map(value)?;
    let result = match text(take(&mut m, "kind")?)?.as_str() {
        "succeeded" => OpOutcome::Succeeded,
        "abandoned" => OpOutcome::Abandoned,
        "failed" => {
            let code = text(take(&mut m, "code")?)?;
            if code.is_empty()
                || code.len() > 64
                || !code
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
            {
                return Err(StoreError::Corrupt);
            }
            OpOutcome::Failed(code)
        }
        _ => return Err(StoreError::Corrupt),
    };
    done(&m)?;
    Ok(result)
}

pub(super) fn encode_settlement(s: &StopSettlementV1) -> Res<String> {
    let basis = match &s.basis {
        StopSettlementBasis::RpcReturned => json!({"kind":"rpc_returned"}),
        StopSettlementBasis::ObservedStopped { at } => {
            json!({"kind":"observed_stopped","at":at.as_millis()})
        }
        StopSettlementBasis::ObservedAbsent { at } => {
            json!({"kind":"observed_absent","at":at.as_millis()})
        }
        StopSettlementBasis::CallInterrupted => json!({"kind":"call_interrupted"}),
        StopSettlementBasis::NotIssued { reason } => {
            json!({"kind":"not_issued","reason": match reason {
                StopNotIssued::ObsoletePurpose => "obsolete_purpose", StopNotIssued::IdentityMismatch => "identity_mismatch",
            }})
        }
    };
    let raw = write(
        &json!({"version":1,"outcome":outcome(&s.outcome),"basis":basis,
        "returned":s.returned.as_ref().map(outcome),"return_pending":s.return_pending}),
    )?;
    if decode_settlement(&raw)? != *s {
        return Err(StoreError::Constraint("stop_settlement"));
    }
    Ok(raw)
}

pub(super) fn decode_settlement(raw: &str) -> Res<StopSettlementV1> {
    let mut m = read(raw)?;
    let outcome = decode_outcome(take(&mut m, "outcome")?)?;
    let returned = match take(&mut m, "returned")? {
        Value::Null => None,
        v => Some(decode_outcome(v)?),
    };
    let return_pending = boolean(&take(&mut m, "return_pending")?)?;
    let basis = decode_basis(take(&mut m, "basis")?)?;
    done(&m)?;
    if returned
        .as_ref()
        .is_some_and(|r| *r == OpOutcome::Abandoned)
        || (returned.is_some() && return_pending)
    {
        return Err(StoreError::Corrupt);
    }
    let valid = match basis {
        StopSettlementBasis::RpcReturned => returned.as_ref() == Some(&outcome) && !return_pending,
        StopSettlementBasis::ObservedStopped { .. }
        | StopSettlementBasis::ObservedAbsent { .. } => outcome == OpOutcome::Succeeded,
        StopSettlementBasis::CallInterrupted => {
            outcome == OpOutcome::Failed("answer_lost".to_owned())
                && returned.is_none()
                && !return_pending
        }
        StopSettlementBasis::NotIssued { .. } => {
            outcome == OpOutcome::Abandoned && returned.is_none() && !return_pending
        }
    };
    if !valid {
        return Err(StoreError::Corrupt);
    }
    Ok(StopSettlementV1 {
        outcome,
        basis,
        returned,
        return_pending,
    })
}

fn decode_basis(value: Value) -> Res<StopSettlementBasis> {
    let mut b = map(value)?;
    let kind = text(take(&mut b, "kind")?)?;
    let basis = match kind.as_str() {
        "rpc_returned" => StopSettlementBasis::RpcReturned,
        "call_interrupted" => StopSettlementBasis::CallInterrupted,
        "observed_stopped" | "observed_absent" => {
            let stopped = kind == "observed_stopped";
            let at =
                TimestampMs::from_millis(take(&mut b, "at")?.as_i64().ok_or(StoreError::Corrupt)?);
            if stopped {
                StopSettlementBasis::ObservedStopped { at }
            } else {
                StopSettlementBasis::ObservedAbsent { at }
            }
        }
        "not_issued" => StopSettlementBasis::NotIssued {
            reason: match text(take(&mut b, "reason")?)?.as_str() {
                "obsolete_purpose" => StopNotIssued::ObsoletePurpose,
                "identity_mismatch" => StopNotIssued::IdentityMismatch,
                _ => return Err(StoreError::Corrupt),
            },
        },
        _ => return Err(StoreError::Corrupt),
    };
    done(&b)?;
    Ok(basis)
}
