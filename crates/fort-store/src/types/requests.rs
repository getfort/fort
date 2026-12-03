//! API request records (`api_requests`, design/15): a write RPC's `request_id`, bound to its
//! payload by a keyed fingerprint, with the result it returned. Shared by every write RPC that
//! must answer a retry after a restart (API-007).

use fort_core::runtime::OpId;

use super::TimestampMs;

/// What a write records with itself: its `request_id`, its RPC and its payload's fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestKey {
    /// The client's id.
    pub request_id: OpId,
    /// The RPC, e.g. `fort.v1.ToolService/PutToolSecret`.
    pub method: &'static str,
    /// A keyed MAC of the payload; never the payload or a plain hash of it.
    pub fingerprint: [u8; 32],
    /// The key the fingerprint was made with (for tool secrets, the KEK id).
    pub key_id: String,
}

/// One `api_requests` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRequest {
    /// The client's id.
    pub request_id: OpId,
    /// The RPC.
    pub method: String,
    /// The payload's fingerprint.
    pub fingerprint: [u8; 32],
    /// The key it was made with.
    pub key_id: String,
    /// The result the first call returned, as JSON (metadata only).
    pub result_json: String,
    /// When the write committed.
    pub created_at: TimestampMs,
}

/// The `result_json` of a reserved row whose write has not finished yet (owner decision 1 on
/// #166): it fits migration 0004's columns, so a pending row needs no schema change.
pub const PENDING: &str = r#"{"state":"pending"}"#;

impl ApiRequest {
    /// Whether the row is a reservation still waiting for its result.
    pub fn is_pending(&self) -> bool {
        self.result_json == PENDING
    }
}

/// `ApiRequestRepo::reserve`'s outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reserve {
    /// The id is now ours, pending.
    Reserved,
    /// An unexpired row of the id already exists; it was left untouched.
    Existing(ApiRequest),
}
