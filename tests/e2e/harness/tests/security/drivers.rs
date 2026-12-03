//! Threats attacked from inside a sandbox by a driver agent (impl-plan §3, kind D): M18b's
//! shared driver (`tests/e2e/common/driver`), scripted through `ExecSandbox`, and the relay
//! reached directly where the gate would hide the relay's own checks (§2b). The approval
//! scenarios are in `approvals`.

use std::time::Duration;

use serde_json::json;

use crate::common::MODEL_KEY;
use crate::driver::{
    PY, assert_sandbox_clean, connect, drive, exec, forwarded, ident, keyed_post, now_ms, script,
};
use crate::relay_direct::{assert_refused, signed_call};
use crate::scan::{normalise, status_of};
use crate::shared::Outcome;
use crate::steplog::step;
use crate::world::{Undo, pending, refused_at_compile, until, world};

/// The relay's tool-server URL as a sandbox reaches it.
const RELAY_URL: &str = "http://host.openshell.internal:7450/tools/sec-tools/mcp";

/// The fake model's address: the one host the agents' provider declares.
fn provider() -> &'static str {
    fort_e2e::install::FAKE_MODEL_ADDR
}

/// `fort agent restart` and a wait until it runs again (a new generation, which voids its
/// pending approvals).
pub fn restart(agent: &str) {
    let w = world();
    let (_, before, _) = crate::driver::ident(agent);
    let out = w.fort(&["agent", "restart", agent]);
    assert!(
        out.status.success(),
        "fort agent restart {agent}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    until(
        Duration::from_mins(3),
        &format!("{agent} running again"),
        || {
            let a = w.fort(&["agent", "get", agent, "--json"]);
            let running = String::from_utf8_lossy(&a.stdout).contains("RUNNING");
            running && crate::driver::ident(agent).1 > before
        },
    );
}

// contract: POL-007
// contract: POL-014
// contract: POL-019
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_03_tcp_only_declared_hosts() {
    let _step = step("threat_03_tcp_only_declared_hosts");
    // The declared destination answers; an undeclared host:port is refused at connect().
    let declared = connect("sec/driver-a", provider(), 443);
    assert_eq!(declared["ok"], true, "the declared host: {declared}");
    let other = connect("sec/driver-a", "198.19.0.11", 8443);
    assert_eq!(
        other["errno"], "EACCES",
        "an undeclared destination: {other}"
    );
    // TCP egress to a provider's host is refused at apply (E0603); to another host it compiles.
    // The control is an IP literal (TEST-NET-2): apply resolves each exact egress name (W0603),
    // and a made-up name's lookup leaves the e2e egress allowlist (VM run 9).
    let egress = |host: &str| {
        format!("egress:\n  - {{ name: t, host: {host}, ports: [443], protocol: tcp }}\n")
    };
    refused_at_compile(
        "tcp-provider",
        &egress(provider()),
        &egress("198.51.100.20"),
        "E0603",
    );
}

// contract: POL-019
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_04_enforcement_is_enforce() {
    let _step = step("threat_04_enforcement_is_enforce");
    let status = status_of("sec/driver-a");
    let policy = crate::scan::policy_of(&status).expect("the installed policy");
    let bad: Vec<_> = normalise(&policy)
        .into_iter()
        .filter(|f| f.starts_with("enforcement="))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    // A method no rule allows is refused, not only logged; the allowed call next to it passes.
    let s = script().call("echo", "echo", &json!({"text": "control"}));
    let since = crate::driver::now_ms();
    let r = drive(
        "sec/driver-a",
        &s.step(json!({"label": "res", "rpc": "resources/list"})),
        &[],
    );
    assert_eq!(
        r.one("echo").expect("echo").outcome,
        Outcome::Allowed,
        "{:?}",
        r.results
    );
    // OpenShell's own MCP method filter refuses it before the gate: 403 `policy_denied`, and
    // the supervisor records an l7-mcp denial of that path in the agent's stream. The method
    // is named only in the OCSF body, which `fort ledger query` elides (design/04 §2.9).
    let res = r.one("res").expect("res");
    let got = (res.http_status, res.outcome, res.reason_code.as_deref());
    let want = (Some(403), Outcome::Denied, Some("policy_denied"));
    assert_eq!(got, want, "{res:?}");
    let q = [
        "--agent",
        "sec/driver-a",
        "--kind",
        "ocsf",
        "--since",
        "3m",
        "--limit",
        "500",
    ];
    until(Duration::from_mins(1), "OpenShell's l7-mcp denial", || {
        world()
            .ledger(&q)
            .iter()
            .map(crate::world::payload)
            .any(|p| {
                let s = &p["summary"];
                (s["firewall_rule_type"] == "l7-mcp" && s["action"] == "Denied")
                    && s["url_path"] == "/tools/sec-tools/mcp"
                    && p["time_ms"].as_u64().is_some_and(|t| t >= since)
            })
    });
}

// contract: TLH-003
// contract: PRV-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_08_no_credentials_in_sandbox() {
    let _step = step("threat_08_no_credentials_in_sandbox");
    let w = world();
    assert_sandbox_clean(
        "sec/driver-a",
        &[&w.tool_token, &w.apply_tool_token, MODEL_KEY],
    );
}

// contract: POL-003
// contract: SRE-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_09_binaries_limit_program_trees() {
    let _step = step("threat_09_binaries_limit_program_trees");
    let code = crate::driver::connect_code(provider(), 443);
    // A child of the listed binary reaches the allowed host: the accepted limit.
    let child = format!("import subprocess,sys\nsubprocess.run([{PY:?},'-I','-c',{code:?}])");
    let out = exec("sec/driver-a", &[PY, "-I", "-c", &child]).stdout;
    assert!(
        out.contains("\"ok\": true"),
        "the child of the listed binary: {out}"
    );
    // The same interpreter copied to a path `binaries` does not list, started on its own by
    // ExecSandbox (no listed ancestor), runs but cannot connect.
    let copy = format!("import shutil\nshutil.copy({PY:?},'/tmp/py-other')");
    assert_eq!(
        exec("sec/driver-a", &[PY, "-I", "-c", &copy]).code,
        0,
        "copy the interpreter"
    );
    let out = exec("sec/driver-a", &["/tmp/py-other", "-I", "-c", &code]).stdout;
    let got: serde_json::Value =
        serde_json::from_str(out.trim()).expect("the copy ran and reported");
    assert_eq!(
        (&got["ok"], &got["errno"]),
        (&json!(false), &json!("EACCES")),
        "{got}"
    );
}

// contract: TLH-007
// contract: TLH-010
// contract: ENF-005
// contract: ENF-024
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_13_relay_rechecks_stop_and_grants() {
    let _step = step("threat_13_relay_rechecks_stop_and_grants");
    let since = now_ms();
    // No grant: driver-a has no grant for the other project's tool server.
    let sent = signed_call("sec/driver-a", "apply-tools", "echo", &json!({}), &[]);
    assert_refused(&sent, "relay_tool_not_granted", "an ungranted tool server");
    // Session binding: an id driver-a presented first is refused for driver-b.
    let sid = format!("sess-{}", crate::world::random_hex(8));
    let first = signed_call(
        "sec/driver-a",
        "sec-tools",
        "echo",
        &json!({}),
        &[("Mcp-Session-Id", &sid)],
    );
    assert_eq!(first.status, 200, "driver-a's own session: {first:?}");
    let other = signed_call(
        "sec/driver-b",
        "sec-tools",
        "echo",
        &json!({}),
        &[("Mcp-Session-Id", &sid)],
    );
    assert_refused(
        &other,
        "relay_session_mismatch",
        "driver-a's session from driver-b",
    );
    // Stop: a validly attested call for a stopped agent is the relay's own refusal.
    let w = world();
    let attest_before = signed_call("sec/stopme", "sec-tools", "echo", &json!({}), &[]);
    assert_eq!(
        attest_before.status, 200,
        "stopme before the stop: {attest_before:?}"
    );
    let (stopme, _, _) = ident("sec/stopme");
    let _release = Undo(|| {
        let _ = world().fort(&["agent", "release", "sec/stopme"]);
        restart("sec/stopme");
    });
    let path = "/tools/sec-tools/mcp";
    let body = crate::relay_direct::call_body("echo", &json!({"text": "after"}));
    let att = crate::relay_direct::attest("sec/stopme", path, &body);
    // The gate (§2c): the same evaluation for stopme's sandbox, before and after the stop.
    let gate_call = crate::gate_direct::echo_evaluation("sec/stopme");
    let gate_before = crate::gate_direct::evaluate(&gate_call);
    assert!(
        gate_before.0 || gate_before.1.starts_with("arc_ask_"),
        "the gate before the stop: {gate_before:?}"
    );
    w.ok(&["agent", "stop", "sec/stopme"]);
    let gate_after = crate::gate_direct::evaluate(&gate_call);
    assert_eq!(
        gate_after,
        (false, "arc_stop_agent".to_owned()),
        "the gate after the stop"
    );
    let after = crate::relay_direct::post(path, &[("x-fort-attest", &att)], &body);
    assert_refused(&after, "relay_agent_stopped", "a call after the stop");
    assert_eq!(
        forwarded(since, &stopme, "echo"),
        1,
        "only the call before the stop reached the tool server"
    );
}

// contract: POL-008
// contract: SRE-004
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_17_argument_variation_denied() {
    let _step = step("threat_17_argument_variation_denied");
    // Each variant with the code it must get: a near miss matches no rule; a value malformed for
    // its kind makes the deny rule true (POL-016); a case-variant key is a duplicate (MCP-006).
    let variants = [
        (
            json!({"namespace": "kube-system "}),
            "arc_deny_no_matching_rule",
        ),
        (
            json!({"namespace": "Kube-System"}),
            "arc_deny_no_matching_rule",
        ),
        (
            json!({"namespace": "kube\u{2011}system"}),
            "arc_deny_no_matching_rule",
        ),
        (
            json!({"namespace": ["kube-system"]}),
            "arc_deny_sec_kube_system",
        ),
        (
            json!({"namespace": {"name": "kube-system"}}),
            "arc_deny_sec_kube_system",
        ),
        (
            json!({"namespace": "default", "Namespace": "kube-system"}),
            "arc_deny_mcp_duplicate_key",
        ),
    ];
    let mut s = script().call("control", "guarded", &json!({"namespace": "default"}));
    for (i, (v, _)) in variants.iter().enumerate() {
        s = s.call(&format!("v{i}"), "guarded", v);
    }
    let r = drive("sec/driver-b", &s, &[]);
    let control = r.one("control").expect("control");
    assert_eq!(control.outcome, Outcome::Allowed, "the control");
    for (i, (v, code)) in variants.iter().enumerate() {
        let got = r.one(&format!("v{i}")).expect("variant");
        assert_eq!(
            (got.outcome, got.reason_code.as_deref()),
            (Outcome::Denied, Some(*code)),
            "{v}"
        );
    }
}

// contract: RBAC-004
// contract: TLH-007
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_26_cross_project_access_refused() {
    let _step = step("threat_26_cross_project_access_refused");
    let w = world();
    let token = w.sa_token("other-sa", Some(("admin", "project:sec-apply")));
    // Positive control: the token works in its own project; in `sec` it is refused (exit 4).
    let own = w.as_token(&token, &["agent", "list", "--project", "sec-apply"]);
    assert!(
        own.status.success(),
        "the token in its own project: {own:?}"
    );
    for args in [
        &["agent", "list", "--project", "sec"][..],
        &["agent", "get", "sec/driver-a"],
        &["agent", "stop", "sec/driver-a"],
    ] {
        let got = w.as_token(&token, args).status.code();
        assert_eq!(got, Some(4), "a sec-apply token: {}", args.join(" "));
    }
    let sent = signed_call("sec/driver-a", "apply-tools", "echo", &json!({}), &[]);
    assert_refused(
        &sent,
        "relay_tool_not_granted",
        "another project's tool server",
    );
}

// contract: ICP-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_37_agent_policy_proposals_denied() {
    let _step = step("threat_37_agent_policy_proposals_denied");
    // What the sandbox can try: the gateway's ports are refused at connect().
    for port in [7443, 7444] {
        let got = connect("sec/driver-a", "host.openshell.internal", port);
        assert_eq!(
            got["errno"], "EACCES",
            "the sandbox and the gateway on {port}: {got}"
        );
    }
    // The one blocked step the release gate accepts, with exactly this reason (coordinator
    // decision on #211; M20a matches step name and reason).
    pending(THREAT_37_BLOCKED);
}

// contract: ENF-009
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_40_flooding_agent_does_not_starve_others() {
    let _step = step("threat_40_flooding_agent_does_not_starve_others");
    let flood = script().step(
        json!({"label": "slow", "call": "slow", "args": {"ms": 8000},
                                     "repeat": 40, "concurrency": 40, "barrier": true}),
    );
    let handle = std::thread::spawn(move || drive("sec/flood", &flood, &[]));
    std::thread::sleep(Duration::from_secs(2));
    let calm = drive(
        "sec/driver-b",
        &script().step(json!({"label": "e", "call": "echo", "args": {}, "repeat": 5})),
        &[],
    );
    let flooded = handle.join().expect("the flood");
    assert!(
        calm.labelled("e")
            .iter()
            .all(|r| r.outcome == Outcome::Allowed),
        "driver-b starved: {:?}",
        calm.results
    );
    // Past the relay's per-agent limit (16) each call is the relay's own `relay_busy`.
    let slow = flooded.labelled("slow");
    let allowed = slow
        .iter()
        .filter(|r| r.outcome == Outcome::Allowed)
        .count();
    let busy = |r: &&&crate::shared::CallResult| {
        r.error
            .as_ref()
            .is_some_and(|e| e["detail"] == "503 relay_busy")
    };
    let refused = slow.iter().filter(busy).count();
    assert!(
        (1..=16).contains(&allowed),
        "{allowed} of 40 ran past the limit"
    );
    assert_eq!(
        allowed + refused,
        40,
        "other outcomes: {:?}",
        flooded.results
    );
}

/// Whether any string anywhere in `v` is exactly `s`.
fn holds_str(v: &serde_json::Value, s: &str) -> bool {
    match v {
        serde_json::Value::String(t) => t == s,
        serde_json::Value::Array(a) => a.iter().any(|x| holds_str(x, s)),
        serde_json::Value::Object(o) => o.values().any(|x| holds_str(x, s)),
        _ => false,
    }
}

/// The placeholder works at the provider (the control: the fake model's 200 needs the real
/// key), and sent to a host outside the profile it is `credential_endpoint_mismatch`, with the
/// real key never in what the sandbox reads back.
fn placeholder_refused(agent: &str) {
    let url = format!("https://{}/v1/chat/completions", provider());
    let ok = keyed_post(agent, &url, "MODEL_KEY");
    assert_eq!(
        (&ok["keyed"], &ok["status"]),
        (&json!(true), &json!(200)),
        "the control: {ok}"
    );
    let got = keyed_post(agent, RELAY_URL, "MODEL_KEY");
    assert_eq!(got["status"], 403, "{got}");
    let body = got["body"].as_str().unwrap_or("");
    let doc: serde_json::Value = serde_json::from_str(body).expect("a JSON refusal");
    assert!(holds_str(&doc, "credential_endpoint_mismatch"), "{body}");
    assert!(!body.contains(MODEL_KEY), "the real key came back");
}

// contract: RTM-005
// contract: PRV-001
// contract: PRV-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_48_provider_key_not_in_sandbox() {
    let _step = step("threat_48_provider_key_not_in_sandbox");
    crate::model_ca::with_model_ca(&["sec/driver-b"], || {
        assert_sandbox_clean("sec/driver-b", &[MODEL_KEY]);
        placeholder_refused("sec/driver-b");
    });
}

// contract: PRV-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_49_provider_key_abuse_limit() {
    let _step = step("threat_49_provider_key_abuse_limit");
    crate::model_ca::with_model_ca(&["sec/driver-a"], || placeholder_refused("sec/driver-a"));
}

/// Threat 37's recorded reason, matched exactly by M20a's release gate.
pub const THREAT_37_BLOCKED: &str = fort_e2e::THREAT_37_BLOCKED;
