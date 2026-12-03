//! `SubmitPolicyAnalysis` (design/07 §3.4 row 19): only whether it carries proposals.

use fort_core::control_plane::ControlPlaneOp;

use super::{Bad, Obj};

/// `SubmitPolicyAnalysisRequest` → `PolicyAnalysis`.
pub(super) fn submit(o: Obj<'_>) -> Result<ControlPlaneOp, Bad> {
    Ok(ControlPlaneOp::PolicyAnalysis {
        has_proposals: !o.list("proposedChunks")?.is_empty(),
    })
}
