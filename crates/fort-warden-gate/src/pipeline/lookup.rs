//! Sandbox identity check and bundle snapshot: probe slot or active bundle (design/02 §4.2 step 1;
//! ENF-001, ENF-023, R58, R60, R74).

use fort_core::gate::{EgressRequest, EntryKind};
use fort_core::reason::{ReasonCode, codes};

use crate::state::{Gate, Resolved};

/// Step 1: `Gate::resolve` (binding, mismatch, first-request bind, probe slot or active bundle),
/// then the agent must be in the chosen bundle (an agent the active bundle removed, whose sandbox
/// the reconciler has not deleted yet, ENF-023) and the entry must govern MCP. The entry's
/// `bundle_hash` is identity only: rules always come from the snapshot (POL-006).
pub(super) fn resolve(gate: &Gate, r: &EgressRequest) -> Result<Resolved, ReasonCode> {
    let resolved = gate.resolve(&r.sandbox_id, &r.entry)?;
    if !resolved
        .snapshot
        .bundle()
        .agents
        .contains(&resolved.binding.agent_id)
    {
        return Err(codes::DENY_SANDBOX_UNKNOWN);
    }
    if r.entry.kind != EntryKind::Mcp {
        return Err(codes::DENY_ENTRY_CONFIG);
    }
    Ok(resolved)
}
