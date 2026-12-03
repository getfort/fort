//! The `ocsf` entry's summary (design/04 §3.6 "Summary extraction"): a few fields read from the
//! body by JSON pointer. A missing or wrongly typed value is left out; strings are cut to 512
//! characters.

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::OcsfSummary;
use fort_core::provider::ProviderHostLookup;
use serde_json::Value;

/// The longest summary string, in characters.
const MAX_CHARS: usize = 512;
/// `status_detail`'s prefix on a middleware deny (extension-points §7).
const DENIED: &str = "middleware_denied:";
/// The longest reason code after `arc_`.
const MAX_CODE: usize = 59;

/// The §3.6 summary of an OCSF body. `provider` is not read from the body: the caller fills it
/// with [`fill_provider`] (SPA-398).
pub(crate) fn summarize(body: &Value) -> OcsfSummary {
    let status = body.pointer("/status_detail").and_then(Value::as_str);
    OcsfSummary {
        status_detail: status.map(cut),
        action: text_or_id(body, "/action", "/action_id"),
        disposition: text_or_id(body, "/disposition", "/disposition_id"),
        firewall_rule_type: text(body, "/firewall_rule/type"),
        dst_host: text(body, "/dst_endpoint/hostname")
            .or_else(|| text(body, "/dst_endpoint/domain"))
            .or_else(|| text(body, "/dst_endpoint/ip")),
        dst_port: body
            .pointer("/dst_endpoint/port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok()),
        http_method: text(body, "/http_request/http_method"),
        url_path: text(body, "/http_request/url/path"),
        finding_title: text(body, "/finding_info/title"),
        reason_code_ref: status.and_then(reason_code_ref).map(str::to_owned),
        provider: None,
    }
}

/// Sets `summary.provider` for a record routed to an agent stream that has a `dst_host` the
/// lookup attributes to one of that agent's providers (design/04 §3.6); otherwise leaves it as it
/// is (omitted).
pub(crate) fn fill_provider(
    summary: &mut OcsfSummary,
    stream: &StreamRef,
    lookup: Option<&dyn ProviderHostLookup>,
) {
    if let (StreamRef::Agent(agent), Some(host), Some(lookup)) =
        (stream, summary.dst_host.as_deref(), lookup)
    {
        summary.provider = lookup
            .provider_for(*agent, host)
            .map(|p| p.as_str().to_owned());
    }
}

/// The string at `ptr`, cut.
fn text(body: &Value, ptr: &str) -> Option<String> {
    body.pointer(ptr).and_then(Value::as_str).map(cut)
}

/// The string at `ptr`, else the integer at `id_ptr` as decimal text.
fn text_or_id(body: &Value, ptr: &str, id_ptr: &str) -> Option<String> {
    text(body, ptr).or_else(|| {
        let id = body.pointer(id_ptr)?;
        id.as_i64()
            .map(|n| n.to_string())
            .or_else(|| id.as_u64().map(|n| n.to_string()))
    })
}

/// At most [`MAX_CHARS`] characters, cut at a character boundary.
fn cut(s: &str) -> String {
    match s.char_indices().nth(MAX_CHARS) {
        Some((at, _)) => s.get(..at).unwrap_or(s).to_owned(),
        None => s.to_owned(),
    }
}

/// The gate's reason code in a middleware deny: `status_detail` must match
/// `^middleware_denied:[^:]*:(arc_[a-z0-9_]{1,59})$` exactly, and the capture is returned.
pub(crate) fn reason_code_ref(status: &str) -> Option<&str> {
    let rest = status.strip_prefix(DENIED)?;
    let (_entry, code) = rest.split_once(':')?;
    let tail = code.strip_prefix("arc_")?;
    let ok = (1..=MAX_CODE).contains(&tail.len())
        && tail
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    ok.then_some(code)
}

#[cfg(test)]
#[path = "summary_tests.rs"]
mod tests;
