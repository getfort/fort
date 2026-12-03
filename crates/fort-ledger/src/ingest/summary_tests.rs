use serde_json::json;

use super::*;

#[test]
fn ingest_summary_pointers() {
    // contract: LED-004 — each §3.6 table row is read from its pointer.
    let body = json!({
        "status_detail": "middleware_denied:mcp-x:arc_deny_x",
        "action": "Denied",
        "action_id": 2,
        "disposition_id": 2,
        "firewall_rule": {"type": "middleware", "name": "net"},
        "dst_endpoint": {"hostname": "api.example.com", "domain": "d", "ip": "10.0.0.1", "port": 443},
        "http_request": {"http_method": "POST", "url": {"path": "/v1/x"}},
        "finding_info": {"title": "Required supervisor middleware failed closed"}
    });
    let s = summarize(&body);
    assert_eq!(
        s.status_detail.as_deref(),
        Some("middleware_denied:mcp-x:arc_deny_x")
    );
    assert_eq!(s.action.as_deref(), Some("Denied"));
    // The fallback to the numeric id, as decimal text.
    assert_eq!(s.disposition.as_deref(), Some("2"));
    assert_eq!(s.firewall_rule_type.as_deref(), Some("middleware"));
    assert_eq!(s.dst_host.as_deref(), Some("api.example.com"));
    assert_eq!(s.dst_port, Some(443));
    assert_eq!(s.http_method.as_deref(), Some("POST"));
    assert_eq!(s.url_path.as_deref(), Some("/v1/x"));
    assert_eq!(
        s.finding_title.as_deref(),
        Some("Required supervisor middleware failed closed")
    );
    assert_eq!(s.reason_code_ref.as_deref(), Some("arc_deny_x"));
}

#[test]
fn ingest_summary_fallbacks() {
    // contract: LED-004 — dst_host falls back to domain, then ip; a port out of range or not an integer is omitted.
    let d = summarize(&json!({"dst_endpoint": {"domain": "d.example", "port": 70000}}));
    assert_eq!(d.dst_host.as_deref(), Some("d.example"));
    assert_eq!(d.dst_port, None);
    let ip = summarize(&json!({"dst_endpoint": {"ip": "10.0.0.2", "port": "443"}, "action_id": 1}));
    assert_eq!(ip.dst_host.as_deref(), Some("10.0.0.2"));
    assert_eq!(ip.dst_port, None);
    assert_eq!(ip.action.as_deref(), Some("1"));

    // Wrongly typed or missing values are left out.
    let bad = summarize(&json!({
        "status_detail": 5, "action": 1, "firewall_rule": {"type": 3},
        "dst_endpoint": {"hostname": 1}, "http_request": {"url": "x"}
    }));
    assert_eq!(bad, OcsfSummary::default_empty());
    assert_eq!(summarize(&json!({})), OcsfSummary::default_empty());
}

#[test]
fn ingest_summary_truncates_at_char_boundary() {
    // contract: LED-004 — strings are cut to 512 characters, never inside a character.
    let long = "é".repeat(600);
    let s =
        summarize(&json!({"status_detail": long, "dst_endpoint": {"hostname": "a".repeat(512)}}));
    let cut = s.status_detail.unwrap();
    assert_eq!(cut.chars().count(), 512);
    assert_eq!(cut.len(), 1024);
    assert_eq!(s.dst_host.unwrap().len(), 512);
}

#[test]
fn ingest_reason_code_ref_exact() {
    // contract: LED-004 — the reason code is taken only from an exact middleware deny.
    let code59 = format!("arc_{}", "a".repeat(59));
    let code60 = format!("arc_{}", "a".repeat(60));
    let ok = format!("middleware_denied:k:{code59}");
    assert_eq!(reason_code_ref(&ok), Some(code59.as_str()));
    assert_eq!(
        reason_code_ref("middleware_denied:mcp-x:arc_deny_x"),
        Some("arc_deny_x")
    );
    assert_eq!(
        reason_code_ref("middleware_denied::arc_x1_"),
        Some("arc_x1_")
    );
    for bad in [
        "middleware_denied:mcp-x".to_owned(),
        format!("middleware_denied:k:{code60}"),
        "middleware_denied:k:arc_Deny".to_owned(),
        "middleware_denied:k:arc_".to_owned(),
        "middleware_denied:k:x:arc_deny".to_owned(),
        "middleware_denied:k:arc_deny:x".to_owned(),
        "middleware_failed: response_reason_code_invalid".to_owned(),
        "xmiddleware_denied:k:arc_deny".to_owned(),
        "middleware_denied:k:deny_x".to_owned(),
    ] {
        assert_eq!(reason_code_ref(&bad), None, "{bad}");
    }
}

#[test]
fn ingest_summary_provider_absent() {
    // contract: LED-004 — `summarize` never reads `provider` from the body; the ingest fills it
    // from the injected lookup (SPA-398, provider_tests.rs).
    let s = summarize(&json!({"dst_endpoint": {"hostname": "api.github.com"}, "provider": "x"}));
    assert_eq!(s.provider, None);
}

trait Empty {
    fn default_empty() -> Self;
}

impl Empty for OcsfSummary {
    fn default_empty() -> Self {
        OcsfSummary {
            status_detail: None,
            action: None,
            disposition: None,
            firewall_rule_type: None,
            dst_host: None,
            dst_port: None,
            http_method: None,
            url_path: None,
            finding_title: None,
            reason_code_ref: None,
            provider: None,
        }
    }
}
