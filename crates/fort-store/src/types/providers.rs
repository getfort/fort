//! The `providers` row as the API reads it, and the inputs of `ProviderRepo`'s writes that carry
//! more than the core record (M10c, owner decision E1 (a) on #168).

use fort_core::ledger::SystemRecord;
use fort_core::provider::{ProviderId, ProviderParams, ProviderRecord, ProviderStatus};
use fort_core::runtime::OpId;
use fort_core::{ActorRef, TimestampMs};

use super::{NewRuntimeOp, OpOutcome, RequestKey};

/// One `providers` row: the core record plus who made and rotated it and the OpenShell request
/// id of its latest write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderRow {
    /// The record the compiler and the catalogue use.
    pub record: ProviderRecord,
    /// `openshell_request_id`: the op of the latest gateway write.
    pub op: OpId,
    /// Created.
    pub created_at: TimestampMs,
    /// By.
    pub created_by: ActorRef,
    /// Last rotated, if ever.
    pub rotated_at: Option<TimestampMs>,
    /// By.
    pub rotated_by: Option<ActorRef>,
}

/// `ProviderRepo::register`: who registers the row, its first op, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderMeta {
    /// The op of the provider's create.
    pub op: OpId,
    /// Who registers it.
    pub created_by: ActorRef,
    /// Now.
    pub at: TimestampMs,
}

/// `ProviderRepo::begin_rotation`: in one transaction, the rotation's new non-secret parameters,
/// its op as the row's `openshell_request_id`, and the op issued in `runtime_ops`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeginRotation {
    /// The provider.
    pub id: ProviderId,
    /// Its parameters after the rotation (only the refresh identity may differ).
    pub params: ProviderParams,
    /// The op, issued here.
    pub op: NewRuntimeOp,
}

/// `ProviderRepo::settle`: a provider write's last transaction. The row change, the op's end,
/// the ledger row and the completion of the write's own pending `api_requests` record all commit
/// together, or nothing does (M10c C1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settle {
    /// The provider.
    pub id: ProviderId,
    /// What the row becomes.
    pub to: Settled,
    /// The op this write ends, and how (an op that is not `issued` is `Conflict`, an unknown one
    /// `NotFound`).
    pub op: Option<(OpId, OpOutcome)>,
    /// ✉ when `Some`.
    pub rec: Option<SystemRecord>,
    /// The write's request record, completed with its result.
    pub request: Option<RequestDone>,
    /// Now.
    pub at: TimestampMs,
}

/// What [`Settle`] makes of the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settled {
    /// The status (and its recovery) only.
    Status(ProviderStatus),
    /// `rotated_*` = now and `by`; the status `ready`, its recovery cleared.
    Rotated {
        /// Who rotated it.
        by: ActorRef,
    },
    /// The row is deleted.
    Deleted,
}

/// A pending request record completed with its result, under `ApiRequestRepo::finish`'s rules:
/// no live record of the id inserts one, our own is updated, another's is
/// `Constraint("api_requests")`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestDone {
    /// The record.
    pub key: RequestKey,
    /// The response, as JSON (never a secret).
    pub result_json: String,
    /// Records committed before this have expired.
    pub since: TimestampMs,
}
