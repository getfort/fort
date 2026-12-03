//! RFC 8785 (JCS), the one byte form the ledger hashes, stores and exports (design/04 §2.1,
//! LED-009).

use fort_core::ledger::LedgerError;
use serde::Serialize;
use serde_json::Value;

/// The largest integer magnitude a ledger JSON number may carry: JCS writes numbers as doubles,
/// which hold every integer up to `2^53 - 1` exactly (design/04 §2.1).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The canonical bytes of `value`.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, LedgerError> {
    serde_jcs::to_vec(value).map_err(|_| LedgerError::Invalid("value has no canonical form"))
}

/// True only for UTF-8 JSON that is its own RFC 8785 form, with every number's magnitude at
/// most `2^53 - 1` (floats are allowed: a recorded call's `arguments` may carry them). Whitespace, unsorted or duplicate keys and other spellings of the same
/// value fail. This checks the byte form only; an entry's schema is `EntryCore::from_jcs`'s.
pub fn is_canonical(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .filter(safe_numbers)
        .and_then(|v| serde_jcs::to_vec(&v).ok())
        .is_some_and(|canonical| canonical == bytes)
}

fn safe_numbers(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_f64().is_some_and(|f| f.abs() <= MAX_SAFE_INTEGER),
        Value::Array(items) => items.iter().all(safe_numbers),
        Value::Object(members) => members.values().all(safe_numbers),
        Value::Null | Value::Bool(_) | Value::String(_) => true,
    }
}
