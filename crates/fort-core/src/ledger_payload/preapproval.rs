//! `bundle_preapproved` and the `authorised_by` evidence of `bundle_applied` (design/04 §2.3,
//! design/03 §3.18; AUTH-019): who confirmed which bundle on which active bundle, and how.

use crate::actor::ActorRef;
use crate::ids::{BundleHash, PrincipalId};
use crate::ledger_payload::approvals::StepUpRecordMethod;
use crate::ledger_payload::{literal_enum, payload};
use crate::time::TimestampMs;

literal_enum! {
    /// What authorised an apply that widens: a human's own step-up, or a pre-approval.
    AuthorisedKind {
        StepUp => "step_up",
        Preapproval => "preapproval",
    }
}

payload! {
    /// How a widening apply was authorised (the evidence `approval_decided.step_up` records, so
    /// the ledger keeps no reference to a store row that may be purged).
    AuthorisedBy {
        kind: AuthorisedKind,
        /// The human who confirmed.
        principal: PrincipalId,
        method: StepUpRecordMethod,
        idp_iss?: String,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "crate::ledger::ts::option")]
        auth_time: Option<TimestampMs>,
        step_up_ref: String,
    }
}

payload! {
    /// One widening of the confirmed diff, as the confirmation snapshot lists it.
    WideningEntry {
        d_code: String,
        scope: String,
        subject: String,
        detail: String,
    }
}

payload! {
    /// `bundle_preapproved` (actor Principal or break-glass; `system` stream): a human approved
    /// this bundle on this active bundle for a service account to apply once.
    BundlePreapproved {
        bundle_hash: BundleHash,
        base_hash?: BundleHash,
        /// The human who confirmed.
        by: PrincipalId,
        /// The caller who began it: a principal id or `break-glass:<uid>`.
        challenger: ActorRef,
        method: StepUpRecordMethod,
        idp_iss?: String,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "crate::ledger::ts::option")]
        auth_time: Option<TimestampMs>,
        step_up_ref: String,
        #[serde(with = "crate::ledger::ts")]
        valid_until: TimestampMs,
        widenings: Vec<WideningEntry>,
    }
}
