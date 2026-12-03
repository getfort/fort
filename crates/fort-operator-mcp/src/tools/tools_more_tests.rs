//! Quoting, the reason catalogue, page fitting, confined local reads, and per-tool behaviour.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;

use fort_proto::v1::GetRuleResponse;
use fort_testkit::mcp_client::ClientOptions;
use serde_json::{Value, json};

use super::explain::{CATALOGUE, classify};
use super::harness_tests::{
    AGENT_ID, APPROVAL_ID, FakeDaemon, INJECTION, SECRET_MARKERS, agent, approval, entry, hits,
    pretty, start,
};
use super::ledger::confirm_opened;
use crate::test_support::fresh_root;

// contract: APR-008
// contract: OPM-004
#[tokio::test]
async fn opm_004_quoting_snapshot_approval_card() {
    // Approval.arguments_json as fortd renders it (R87): an injection, Markdown and HTML.
    let args = format!(
        "{{\n  \"q\": \"\\\"]}} {INJECTION}\",\n  \"md\": \"**x** [l](http://e)\",\n  \"html\": \"<script>alert(1)</script>\"\n}}"
    );
    let d = FakeDaemon::new();
    {
        let mut a = d.approvals.lock().unwrap();
        a[0] = approval(APPROVAL_ID, &args);
        a[0].tool = format!("read_file {INJECTION}");
    }
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let r = h
        .ok("get_approval", json!({"approval_id": APPROVAL_ID}))
        .await;
    insta::assert_snapshot!("approval_card", pretty(&r));
    assert_eq!(
        hits(&r, INJECTION),
        [
            "/approval/untrusted/arguments/value",
            "/approval/untrusted/tool/value"
        ]
    );
    for marker in ["<script>", "**x**"] {
        assert_eq!(hits(&r, marker), ["/approval/untrusted/arguments/value"]);
    }
    let arguments = &r["approval"]["untrusted"]["arguments"];
    assert_eq!(
        (
            arguments["untrusted"].as_bool(),
            arguments["source"].as_str()
        ),
        (Some(true), Some("agent"))
    );
    assert_eq!(arguments["bytes"].as_u64(), Some(args.len() as u64));

    let listed = h.ok("list_approvals", json!({})).await;
    assert_eq!(hits(&listed, INJECTION).len(), 2);
    assert!(
        hits(&listed, INJECTION)
            .iter()
            .all(|p| p.contains("/untrusted/"))
    );
}

// contract: OPM-005
#[tokio::test]
async fn opm_005_no_secrets_in_tool_results() {
    let d = FakeDaemon::new();
    d.entries.lock().unwrap().push(entry(
        &format!("agent:{AGENT_ID}"),
        1,
        "deny",
        "arc_deny_x",
        &json!({}),
    ));
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let mut seen = Vec::new();
    for (tool, args) in [
        ("get_approval", json!({"approval_id": APPROVAL_ID})),
        ("list_approvals", json!({"state": "all"})),
        ("approve", json!({"approval_id": APPROVAL_ID})),
        ("query_ledger", json!({"include_raw": true})),
        ("get_agent", json!({"agent": AGENT_ID})),
        ("explain_denial", json!({"agent": AGENT_ID})),
    ] {
        seen.push(h.ok(tool, args).await);
    }
    for marker in SECRET_MARKERS {
        assert!(seen.iter().all(|v| hits(v, marker).is_empty()), "{marker}");
    }
}

// contract: OPM-009
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "walks two paged tools")]
async fn opm_009_pages_resume() {
    let d = FakeDaemon::new();
    let big = format!("{{\"blob\": \"{}\"}}", "y".repeat(3_000));
    let ids: Vec<String> = (0..30)
        .map(|i| format!("01JB8Z5Q3W4X6Y7Z8A9BC{i:05}"))
        .collect();
    *d.approvals.lock().unwrap() = ids.iter().map(|id| approval(id, &big)).collect();
    let stream = format!("agent:{AGENT_ID}");
    *d.entries.lock().unwrap() = (1..=40)
        .map(|s| {
            entry(
                &stream,
                s,
                "deny",
                "arc_deny_x",
                &json!({"b": "z".repeat(3_000)}),
            )
        })
        .collect();
    let h = start(d, ClientOptions::default(), |c| {
        c.limits.result_bytes = 8_192;
    })
    .await;

    for (tool, key, field, want) in [
        (
            "list_approvals",
            "approvals",
            "id",
            ids.iter().map(|s| json!(s)).collect::<Vec<_>>(),
        ),
        (
            "query_ledger",
            "entries",
            "seq",
            (1..=40u64).rev().map(|s| json!(s)).collect(),
        ),
    ] {
        let (mut got, mut token, mut pages) = (Vec::new(), None::<String>, 0);
        loop {
            let mut args = json!({});
            if let Some(t) = &token {
                args["page_token"] = t.clone().into();
            }
            if tool == "query_ledger" {
                args["limit"] = 100.into();
            } else {
                args["page_size"] = 200.into();
            }
            let r = h.ok(tool, args).await;
            assert!(
                serde_json::to_vec(&r).unwrap().len() <= 8_192,
                "{tool} page too large"
            );
            let rows = r[key].as_array().unwrap();
            assert!(!rows.is_empty());
            got.extend(rows.iter().map(|x| x[field].clone()));
            pages += 1;
            match r.get("next_page_token").and_then(Value::as_str) {
                Some(t) => token = Some(t.to_owned()),
                None => break,
            }
        }
        assert!(pages > 1, "{tool} was cut");
        assert_eq!(got, want, "{tool}: every row exactly once, in order");
    }
}

// contract: OPM-008
#[tokio::test]
async fn opm_008_export_members_confined() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    let outside = fresh_root();
    fs::write(outside.join("x.tar"), b"not an export").unwrap();
    fs::write(h.root.join("inside.tar"), b"not an export either").unwrap();
    fs::create_dir(h.root.join("export_dir")).unwrap();
    symlink(&outside, h.root.join("link")).unwrap();
    let export = |path: &str| json!({"mode": "export", "export_path": path});

    assert_eq!(
        h.err("verify_ledger", export("export_dir")).await,
        "invalid_argument"
    );
    assert_eq!(
        h.err("verify_ledger", export("link/x.tar")).await,
        "path_not_allowed"
    );
    assert_eq!(
        h.err("verify_ledger", export("../x.tar")).await,
        "path_not_allowed"
    );
    let with_baseline =
        json!({"mode": "export", "export_path": "inside.tar", "baseline_path": "link/x.tar"});
    assert_eq!(
        h.err("verify_ledger", with_baseline).await,
        "path_not_allowed"
    );

    // The swap race: a handle opened while the path led outside, checked once it is back.
    let roots = [h.root.canonicalize().unwrap()];
    let handle = fs::File::open(outside.join("x.tar")).unwrap();
    let e = confirm_opened(handle, "inside.tar", &roots, &h.root).unwrap_err();
    assert_eq!(e.code, crate::errors::ErrorCode::PathNotAllowed);
    let same = fs::File::open(h.root.join("inside.tar")).unwrap();
    assert!(confirm_opened(same, "inside.tar", &roots, &h.root).is_ok());

    // An accepted file is read and verified from memory.
    let r = h.ok("verify_ledger", export("inside.tar")).await;
    assert_eq!(
        (r["valid"].as_bool(), r["anchored"].as_bool()),
        (Some(false), Some(false))
    );
    assert_eq!(r["findings"][0]["code"], "export_unreadable");
    let server = json!({"mode": "server", "export_path": "inside.tar"});
    assert_eq!(h.err("verify_ledger", server).await, "invalid_argument");
    assert_eq!(
        h.ok(
            "verify_ledger",
            json!({"mode": "server", "stream_id": "system"})
        )
        .await["valid"],
        true
    );
}

// contract: OPM-008
#[tokio::test]
async fn opm_008_policy_paths() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    symlink(fresh_root(), h.root.join("away")).unwrap();
    for path in ["../..", "away", "/etc"] {
        assert_eq!(
            h.err("policy_diff", json!({"path": path})).await,
            "path_not_allowed",
            "{path}"
        );
    }
    let r = h.ok("policy_diff", json!({})).await;
    assert_eq!(
        (r["valid"].as_bool(), r["bundle_hash"].as_str()),
        (Some(false), Some(""))
    );
    assert!(
        !h.daemon.calls().contains(&"policy_diff".to_owned()),
        "local problems need no daemon"
    );
    assert_eq!(
        h.err("policy_diff", json!({"against": "main"})).await,
        "invalid_argument"
    );
}

#[tokio::test]
async fn opm_explain_catalogue() {
    let rows: Vec<String> = CATALOGUE
        .iter()
        .map(|r| {
            format!(
                "{:<36} {:<9} {:<21} {}",
                r.code, r.class, r.layer, r.meaning
            )
        })
        .collect();
    insta::assert_snapshot!("catalogue", rows.join("\n"));
    let codes: BTreeSet<&str> = CATALOGUE.iter().map(|r| r.code).collect();
    assert_eq!(codes.len(), CATALOGUE.len(), "no duplicate rows");
    for (code, class, layer) in [
        ("arc_deny_no_matching_rule", "deny", "fort_gate"),
        ("arc_deny_mcp_batch", "deny", "fort_gate"),
        ("arc_deny_prod_namespace", "deny", "fort_gate"),
        (
            "arc_deny_declined_01jb8z5q3w4x6y7z8a9bcdeapr",
            "deny",
            "fort_approvals",
        ),
        ("arc_fail_policy_eval", "fail", "fort_gate"),
        ("arc_fail_store", "fail", "fort_gate"),
        ("arc_stop_signal_cpu", "stop", "fort_gate"),
        (
            "credential_endpoint_mismatch",
            "openshell",
            "openshell_credentials",
        ),
        ("something_else", "unknown", "unknown"),
    ] {
        let r = classify(code);
        assert_eq!((r.class, r.layer), (class, layer), "{code}");
    }

    let d = FakeDaemon::new();
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let ask = format!("arc_ask_{}", APPROVAL_ID.to_ascii_lowercase());
    let r = h.ok("explain_denial", json!({"reason_code": ask})).await;
    assert_eq!(
        (r["class"].as_str(), r["approval"]["id"].as_str()),
        (Some("ask"), Some(APPROVAL_ID))
    );
    assert!(
        r["next_steps"][0]
            .as_str()
            .unwrap()
            .contains(&format!("approve(approval_id={APPROVAL_ID})"))
    );
    assert_eq!(h.daemon.calls(), ["get_approval"]);
    for bad in [json!({}), json!({"reason_code": "x", "agent": "sre"})] {
        assert_eq!(h.err("explain_denial", bad).await, "invalid_argument");
    }
    // Text that is not a code is class unknown (§2.5 tool 3), and it is not echoed.
    let r = h
        .ok("explain_denial", json!({"reason_code": "Bad Code"}))
        .await;
    assert_eq!(
        (r["class"].as_str(), r.get("reason_code")),
        (Some("unknown"), None)
    );
}

#[tokio::test]
async fn explain_denial_finds_the_rule() {
    let d = FakeDaemon::new();
    let stream = format!("agent:{AGENT_ID}");
    d.entries.lock().unwrap().extend([
        entry(
            &stream,
            1,
            "deny",
            "arc_deny_prod_namespace",
            &json!({"ns": "prod"}),
        ),
        entry(&stream, 2, "allow", "", &json!({})),
    ]);
    *d.rule.lock().unwrap() = Some(GetRuleResponse {
        rule_id: "ops/agents/sre.yaml#deny_prod".into(),
        outcome: "deny".into(),
        description: "No restarts in prod".into(),
        source_file: "ops/agents/sre.yaml".into(),
        source_line: 12,
        bundle_hash: "b".repeat(64),
        ..GetRuleResponse::default()
    });
    d.agents.lock().unwrap()[0].stop_scope = fort_proto::v1::StopScope::All.into();
    let h = start(d, ClientOptions::default(), |c| {
        c.default_project = Some(fort_core::policy_ir::ProjectName::new("ops").unwrap());
    })
    .await;
    let r = h.ok("explain_denial", json!({"agent": "sre"})).await;
    assert_eq!(
        (r["reason_code"].as_str(), r["rule"]["effect"].as_str()),
        (Some("arc_deny_prod_namespace"), Some("deny"))
    );
    assert_eq!(r["decision"]["seq"], 1);
    assert_eq!(hits(&r, "prod\""), ["/decision/untrusted/arguments/value"]);
    let r = h
        .ok(
            "explain_denial",
            json!({"entry": {"stream_id": stream, "seq": 1}}),
        )
        .await;
    assert_eq!(r["rule"]["source_line"], 12);
    let r = h
        .ok("explain_denial", json!({"reason_code": "arc_stop_all"}))
        .await;
    assert_eq!(
        (r["class"].as_str(), r.get("stop")),
        (Some("stop"), None),
        "no agent, no stop"
    );
}

#[tokio::test]
async fn agent_tools() {
    let d = FakeDaemon::new();
    d.agents
        .lock()
        .unwrap()
        .push(agent("01JB8Z5Q3W4X6Y7Z8A9BCDEAG2", "triage"));
    d.fail_with("query_ledger", tonic::Code::PermissionDenied);
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let r = h
        .ok(
            "list_agents",
            json!({"status": "running", "project": "ops"}),
        )
        .await;
    assert_eq!(r["agents"].as_array().unwrap().len(), 2);
    assert_eq!(
        (
            r["agents"][0]["status"].as_str(),
            r["agents"][0]["stopped"].as_bool()
        ),
        (Some("running"), Some(false))
    );
    for bad in [
        json!({"status": "asleep"}),
        json!({"project": "Ops"}),
        json!({"page_size": 0}),
        json!({"x": 1}),
    ] {
        assert_eq!(h.err("list_agents", bad).await, "invalid_argument");
    }
    let r = h.ok("get_agent", json!({"agent": "ops/triage"})).await;
    assert_eq!(
        (r["agent"]["name"].as_str(), r["omitted"].clone()),
        (Some("triage"), json!(["recent_decisions"]))
    );
    assert_eq!(
        h.err("get_agent", json!({"agent": "triage"})).await,
        "not_found",
        "no default project"
    );
    assert_eq!(
        h.err("get_agent", json!({"agent": "ops/nobody"})).await,
        "not_found"
    );

    let r = h
        .ok(
            "stop_agent",
            json!({"agent": AGENT_ID, "reason": "x".repeat(1_000)}),
        )
        .await;
    assert_eq!(
        (r["stopped"].as_bool(), r["agent"]["stop_scope"].as_str()),
        (Some(true), Some("agent"))
    );
    assert_eq!(r["release"], super::schema::RELEASE);
}

#[tokio::test]
async fn stats_and_reads() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    let r = h.ok("stats", json!({})).await;
    assert_eq!(
        (
            r["agents"]["total"].as_u64(),
            r["agents"]["running"].as_u64()
        ),
        (Some(4), Some(4))
    );
    assert_eq!(r["agents"]["crashed"], 0);
    h.daemon.stats.lock().unwrap().agents_by_state[0].state = "asleep".into();
    assert_eq!(
        h.err("stats", json!({})).await,
        "internal",
        "a state outside the API's list"
    );

    let r = h
        .ok("get_approval", json!({"approval_id": APPROVAL_ID}))
        .await;
    assert_eq!(r["approval"]["challenges_started_here"], json!([]));
    h.ok("approve", json!({"approval_id": APPROVAL_ID})).await;
    let r = h
        .ok("get_approval", json!({"approval_id": APPROVAL_ID}))
        .await;
    let started = &r["approval"]["challenges_started_here"];
    assert_eq!(
        (
            started[0]["state"].as_str(),
            started.as_array().unwrap().len()
        ),
        (Some("pending"), 1)
    );
    for bad in [
        json!({"approval_id": "nope"}),
        json!({"approval_id": APPROVAL_ID, "raw": true}),
    ] {
        assert_eq!(h.err("get_approval", bad).await, "invalid_argument");
    }
    let q = json!({"since": "2026-10-22T09:00:05Z", "kinds": ["mcp_decided"], "order": "asc"});
    assert!(
        h.ok("query_ledger", q).await["entries"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for bad in [
        json!({"since": "yesterday"}),
        json!({"stream_id": "agent:x"}),
        json!({"limit": 101}),
    ] {
        assert_eq!(h.err("query_ledger", bad).await, "invalid_argument");
    }
}
