//! `ApiError` from the ledger's read, write and export errors (moved out of `error.rs` for the
//! 500-line rule, M10c).

use fort_core::ledger::LedgerError;
use fort_ledger::export::ExportError;
use fort_ledger::query::QueryError;
use fort_proto::v1::FieldViolation;

use super::ApiError;

/// Ledger reads (M06g). A page token the store refuses is the client's; a stored entry that does
/// not parse, or a store failure, fails the call (ENF-011). No message carries entry content.
impl From<QueryError> for ApiError {
    fn from(e: QueryError) -> Self {
        match e {
            QueryError::Store(e) => e.into(),
            QueryError::BadCursor => Self::PageTokenInvalid,
            QueryError::BadFilter(field) => Self::invalid(field, "is out of range"),
            QueryError::NotFound => Self::NotFound,
            QueryError::TooLarge | QueryError::TooManyFindings { .. } => Self::TooLarge,
            QueryError::Corrupt => Self::Internal,
        }
    }
}

/// The writer's refusals: unavailable or late is `LEDGER_UNAVAILABLE` (retryable).
impl From<LedgerError> for ApiError {
    fn from(e: LedgerError) -> Self {
        match e {
            LedgerError::Unavailable(_) | LedgerError::Timeout => Self::LedgerUnavailable,
            LedgerError::Storage => Self::Internal,
            LedgerError::Invalid(reason) => Self::invalid("request", reason),
        }
    }
}

/// An export that failed recorded nothing; the stream id is the only value echoed.
impl From<ExportError> for ApiError {
    fn from(e: ExportError) -> Self {
        match e {
            ExportError::Ledger(e) => e.into(),
            ExportError::Storage | ExportError::Io(_) => Self::Internal,
            ExportError::NothingToExport => Self::NotFound,
            ExportError::UnknownStream(s) => Self::Validation(vec![FieldViolation {
                field: "stream_ids".to_owned(),
                description: format!("stream {s} has no entries"),
            }]),
        }
    }
}
