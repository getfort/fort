//! The confirmation snapshot of an apply step-up (AUTH-019, design/03 §3.18): what the human is
//! asked to confirm, built from the server's own diff and never from the request. It is JCS
//! bytes of at most 64 KiB; one that would be larger is refused, never truncated (POL-017:
//! widenings are never truncated). `widening_digest` is the sha256 of exactly these bytes, and
//! the binding hashes it.

use fort_core::identity::{AuthzTarget, Permission};
use fort_core::policy_ir::{IrHash, PolicyIr};
use fort_proto::v1::{ApplyStepUpSummary, ApplyStepUpWidening};
use fort_warden_policy::DiffReport;
use fort_warden_policy::diff::ChangeClass;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::authz::scope_text;

/// The most bytes a snapshot may have.
pub(crate) const MAX_SNAPSHOT: usize = 64 * 1024;

/// The snapshot would be larger than [`MAX_SNAPSHOT`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooLarge;

/// One snapshot: the stored bytes, their digest, and the summary the response shows.
#[derive(Debug)]
pub(crate) struct Snapshot {
    /// JCS bytes: `{base_ir_hash, new_ir_hash, requirements, widenings}`.
    pub(crate) json: String,
    /// sha256 of `json`.
    pub(crate) digest: [u8; 32],
    /// The same facts for the response.
    pub(crate) widenings: Vec<ApplyStepUpWidening>,
    /// `permission@scope` pairs, sorted.
    pub(crate) requirements: Vec<String>,
}

/// The widening entries of `report`, in the report's own order (widenings first, then project,
/// agent, code, rule, message), so the same diff always gives the same bytes.
fn widenings(report: &DiffReport) -> Vec<ApplyStepUpWidening> {
    report
        .changes
        .iter()
        .filter(|c| c.class == ChangeClass::Widening)
        .map(|c| {
            let agent = c.agent.as_ref().map(ToString::to_string);
            let subject = match (agent, c.rule.as_ref()) {
                (Some(a), Some(r)) => format!("{a}#{r}"),
                (Some(a), None) => a,
                (None, _) => String::new(),
            };
            ApplyStepUpWidening {
                d_code: c.code.to_string(),
                scope: c
                    .project
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                subject,
                detail: c.message.clone(),
            }
        })
        .collect()
}

/// `permission@scope`, one per requirement, sorted and unique.
fn requirement_texts(reqs: &[(Permission, AuthzTarget, String)]) -> Vec<String> {
    let mut out: Vec<String> = reqs
        .iter()
        .map(|(p, t, _)| format!("{}@{}", p.as_str(), scope_text(*t)))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The snapshot of `report` and `reqs` for an apply from `base` to `new`.
pub(crate) fn build(
    report: &DiffReport,
    reqs: &[(Permission, AuthzTarget, String)],
    base: Option<IrHash>,
    new: IrHash,
) -> Result<Snapshot, TooLarge> {
    let widenings = widenings(report);
    let requirements = requirement_texts(reqs);
    let list: Vec<_> = widenings
        .iter()
        .map(|w| {
            json!({"d_code": w.d_code, "scope": w.scope, "subject": w.subject, "detail": w.detail})
        })
        .collect();
    let value = json!({
        "base_ir_hash": base.map(|h| h.to_string()).unwrap_or_default(),
        "new_ir_hash": new.to_string(),
        "requirements": requirements,
        "widenings": list,
    });
    let bytes = serde_jcs::to_vec(&value).map_err(|_| TooLarge)?;
    if bytes.len() > MAX_SNAPSHOT {
        return Err(TooLarge);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(Snapshot {
        json: String::from_utf8(bytes).map_err(|_| TooLarge)?,
        digest,
        widenings,
        requirements,
    })
}

/// The snapshot of an apply of `candidate` over `active` (`None` for the first apply): the one
/// function both `BeginApplyStepUp` and `ApplyBundle` build the binding's digest with, so the two
/// sides cannot drift (a first apply's base is `None`, not the empty IR's hash).
pub(crate) fn for_apply(
    report: &DiffReport,
    reqs: &[(Permission, AuthzTarget, String)],
    active: Option<&PolicyIr>,
    candidate: &PolicyIr,
) -> Result<Snapshot, TooLarge> {
    build(report, reqs, active.map(|ir| ir.ir_hash), candidate.ir_hash)
}

impl Snapshot {
    /// The summary the response shows, with the hashes of the bundles it is for.
    pub(crate) fn summary(
        &self,
        bundle: &str,
        base: &str,
        base_ir: &str,
        new_ir: &str,
    ) -> ApplyStepUpSummary {
        ApplyStepUpSummary {
            bundle_hash: bundle.to_owned(),
            base_bundle_hash: base.to_owned(),
            base_ir_hash: base_ir.to_owned(),
            new_ir_hash: new_ir.to_owned(),
            widenings: self.widenings.clone(),
            requirements: self.requirements.clone(),
        }
    }
}
