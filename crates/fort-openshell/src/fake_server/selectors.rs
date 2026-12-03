//! Label selectors as the gateway accepts them (M0 L-B3): comma-joined `key=value` equality
//! terms only, the last duplicate key wins; bare keys, `!=` and `in (…)` are
//! `INVALID_ARGUMENT`.

use std::collections::BTreeMap;

use tonic::Status;

/// Parses a selector; empty selects everything.
pub(crate) fn parse(selector: &str) -> Result<BTreeMap<String, String>, Status> {
    let mut terms = BTreeMap::new();
    for term in selector.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let Some((key, value)) = term.split_once('=') else {
            return Err(Status::invalid_argument(format!(
                "invalid label selector: expected 'key=value', got '{term}'"
            )));
        };
        let key_ok = !key.is_empty()
            && key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c));
        if !key_ok {
            return Err(Status::invalid_argument(format!(
                "label key name segment contains invalid characters (must be alphanumeric, \
                 '-', '_', or '.'): '{key}'"
            )));
        }
        terms.insert(key.to_owned(), value.to_owned());
    }
    Ok(terms)
}

/// Whether `labels` has every term.
pub(crate) fn matches(labels: &BTreeMap<String, String>, terms: &BTreeMap<String, String>) -> bool {
    terms.iter().all(|(k, v)| labels.get(k) == Some(v))
}
