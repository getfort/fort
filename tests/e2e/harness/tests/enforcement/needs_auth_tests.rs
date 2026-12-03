//! ENF-024's needs-auth cache rule and the v0 gap the owner accepted on #418 (SPA-646): which
//! cycle's cache may be forgiven, and `cc_loop.py`'s removal of it.

use serde_json::json;

use crate::ledger::Entry;
use crate::ledger::Ocsf;
use crate::steps::needs_auth::{
    Evidence, GapCause, RELAY_RACE_MS, Settled, cache_allowed, cache_verdict, gap_note,
    gap_refusal_seen, gate_denied_since, gate_refused_since, reached_gate_after,
    relay_refused_handshake, settle,
};
use crate::stop_timing_tests::{decided, middleware};

#[test]
fn a_needs_auth_cache_is_removed_only_when_the_test_marked_it() {
    // The fixture's side of the v0 gap, not ENF-024 itself (so not tagged). A missed stop
    // cycle's cache (SPA-646, the v0 gap accepted on #418) is removed at the next boot only with
    // the test's marker; without it the cache stays, so nothing else is hidden.
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/enforcement/images/agent/cc_loop.py");
    let dir = std::env::temp_dir().join(format!("fort-e2e-cc-forget-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let check = r#"
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("cc_loop", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
cache, marker = os.path.join(sys.argv[2], "cache.json"), os.path.join(sys.argv[2], "forget")
open(cache, "w").write("{}")
assert m.forget(cache, marker) is False, "no marker: nothing done"
assert os.path.exists(cache), "no marker: the cache stays"
open(marker, "w").write("SPA-646")
assert m.forget(cache, marker) is True, "the marker: acted"
assert not os.path.exists(cache) and not os.path.exists(marker), "both removed"
open(marker, "w").write("SPA-646")
assert m.forget(cache, marker) is True, "a marker with no cache left: still consumed"
assert not os.path.exists(marker)
print("ok")
"#;
    let out = std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(check)
        .arg(&script)
        .arg(&dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_cache_is_forgiven_only_when_nothing_reached_the_gate_after_the_stop() {
    // contract: ENF-024
    // A request that reached the gate after the stop (a hit, a cycle whose OCSF never came, a
    // denial for another reason) and a cache: the step fails.
    assert!(!cache_allowed(true, true));
    // The v0 gap (SPA-646): nothing reached the gate, so a cache is reported, not failed.
    assert!(cache_allowed(false, true));
    // No cache: always fine.
    assert!(cache_allowed(true, false) && cache_allowed(false, false));
    // Reached: a decision that ended at or after the stop, whatever its kind, verdict or reason
    // (one in flight when the stop engaged included); not one that ended before it, nor another
    // sandbox's.
    let mut other_reason = decided(10_050, "cc", "deny", "initialize");
    other_reason.payload["items"][0]["reason_code"] = json!("arc_fail_internal");
    assert!(reached_gate_after(&[other_reason], "cc", 10_000));
    assert!(reached_gate_after(
        &[decided(10_050, "cc", "allow", "tools/list")],
        "cc",
        10_000
    ));
    assert!(!reached_gate_after(
        &[decided(9_990, "cc", "deny", "initialize")],
        "cc",
        10_000
    ));
    assert!(!reached_gate_after(
        &[decided(10_050, "drv", "deny", "initialize")],
        "cc",
        10_000
    ));
    let mut call = decided(10_001, "cc", "allow", "tools/call");
    call.kind = "tool_call_decided".to_owned();
    call.payload["latency_us"] = json!(5_000);
    assert!(
        reached_gate_after(&[call], "cc", 10_000),
        "began before, ended after"
    );
}

#[test]
fn a_gate_403_since_the_attempt_started_rules_out_the_gap() {
    // contract: ENF-024
    let mcp = "/tools/echo/mcp";
    // A middleware Denied on the route since the attempt run started: not the gap.
    let refused = middleware(
        10_010,
        "cc",
        "Denied",
        "middleware_denied:fort:arc_deny_x",
        mcp,
    );
    assert!(gate_refused_since(
        std::slice::from_ref(&refused),
        "cc",
        10_000
    ));
    // Not: before it, another sandbox, another route, an allow, or OpenShell's own L7 refusal
    // (the gap's `server/discover` 403).
    let l7 = Ocsf {
        rule_type: "l7-mcp".to_owned(),
        ..refused.clone()
    };
    for o in [
        middleware(9_990, "cc", "Denied", "", mcp),
        middleware(10_010, "drv", "Denied", "", mcp),
        middleware(10_010, "cc", "Denied", "", "/healthz"),
        middleware(10_010, "cc", "Allowed", "", mcp),
        l7,
    ] {
        assert!(
            !gate_refused_since(std::slice::from_ref(&o), "cc", 10_000),
            "{o:?}"
        );
    }
}

#[test]
fn a_recorded_gate_denial_since_the_attempt_started_rules_out_the_gap() {
    // contract: ENF-024
    // A plain gate deny (`arc_fail_timeout`, never converted to a stamp) of the attempt run.
    let mut timeout = decided(10_010, "cc", "deny", "initialize");
    timeout.decision = json!({"verdict": "deny", "reason_code": "arc_fail_timeout"});
    assert!(gate_denied_since(
        std::slice::from_ref(&timeout),
        "cc",
        10_000
    ));
    // Not: before the attempt, another sandbox, an entry-level allow.
    let mut before = timeout.clone();
    before.ts_ms = Some(9_990);
    let mut other = timeout.clone();
    other.payload["sandbox_id"] = json!("drv");
    let mut allowed = decided(10_010, "cc", "allow", "initialize");
    allowed.decision = json!({"verdict": "allow"});
    for e in [before, other, allowed] {
        assert!(
            !gate_denied_since(std::slice::from_ref(&e), "cc", 10_000),
            "{e:?}"
        );
    }
}

#[test]
fn the_gap_needs_openshells_own_refusal_of_the_2026_07_28_opening() {
    // contract: ENF-024
    let mcp = "/tools/echo/mcp";
    let l7 = |time: u64, sandbox: &str, message: &str| Ocsf {
        rule_type: "l7-mcp".to_owned(),
        message: message.to_owned(),
        ..middleware(time, sandbox, "Denied", "", mcp)
    };
    // What SPA-646's runs showed: the revision refused, or `server/discover` refused as a method.
    let version = "L7_REQUEST deny POST host.openshell.internal:7450/tools/echo/mcp reason=MCP \
                   protocol version 2026-07-28 is not allowed by endpoint policy";
    let method = "JSONRPC_L7_REQUEST decision=deny rule_methods=server/discover";
    assert!(gap_refusal_seen(&[l7(10_010, "cc", version)], "cc", 10_000));
    assert!(gap_refusal_seen(&[l7(10_010, "cc", method)], "cc", 10_000));
    // Not: before the attempt, another sandbox, another L7 refusal, a gate 403.
    for o in [
        l7(9_990, "cc", method),
        l7(10_010, "drv", method),
        l7(
            10_010,
            "cc",
            "JSONRPC_L7_REQUEST decision=deny rule_methods=resources/list",
        ),
        Ocsf {
            message: method.to_owned(),
            ..middleware(10_010, "cc", "Denied", "", mcp)
        },
    ] {
        assert!(
            !gap_refusal_seen(std::slice::from_ref(&o), "cc", 10_000),
            "{o:?}"
        );
    }
}

fn handshake(ts_ms: u64, id: &str, method: &str) -> Entry {
    let mut e = decided(ts_ms, "cc", "allow", method);
    e.payload["decision_id"] = json!(id);
    e
}

fn result(id: &str, status: u64) -> Entry {
    let mut e = decided(0, "cc", "allow", "initialize");
    e.kind = "tool_call_result".to_owned();
    e.payload = json!({"decision_id": id, "status": status});
    e
}

/// OpenShell's L7 refusing cc's 2026-07-28 opening at `time` (the gap's own evidence).
fn opening_refused(time: u64) -> Ocsf {
    Ocsf {
        rule_type: "l7-mcp".to_owned(),
        message: "JSONRPC_L7_REQUEST decision=deny rule_methods=server/discover".to_owned(),
        ..middleware(time, "cc", "Denied", "", "/tools/echo/mcp")
    }
}

// SPA-657's run, cycle 3: the attempt run starts at 10_000 and its stop applies at 18_600.
const START: u64 = 10_000;
const APPLIED: u64 = 18_600;

#[test]
fn a_relay_refused_handshake_is_found_only_on_its_own_evidence() {
    // contract: ENF-024
    // SPA-657's run, cycle 3: `initialize` allowed and answered (200), then
    // `notifications/initialized` allowed just before the stop, which the relay refused
    // (`403 relay_agent_stopped`: no result).
    let init = handshake(18_541, "A", "initialize");
    let notif = handshake(18_553, "B", "notifications/initialized");
    let refused = [init.clone(), result("A", 200), notif.clone()];
    assert!(relay_refused_handshake(&refused, "cc", START, APPLIED));
    // Up to RELAY_RACE_MS before the stop still counts.
    let edge = handshake(APPLIED - RELAY_RACE_MS, "G", "initialize");
    assert!(relay_refused_handshake(&[edge], "cc", START, APPLIED));
    // Cut in flight (599): refused too.
    let cut = [init.clone(), result("A", 599)];
    assert!(relay_refused_handshake(&cut, "cc", START, APPLIED));
    // Not: every handshake answered 2xx (202 for the notification), a tool server's 500, a
    // result without a status, a decision without a `decision_id`, one that ended at or after
    // the stop, one begun before the attempt run, another sandbox's, a gate denial, a call.
    let answered = [
        init.clone(),
        result("A", 200),
        notif.clone(),
        result("B", 202),
    ];
    let mut no_status = result("A", 0);
    no_status.payload = json!({"decision_id": "A"});
    let mut no_id = init.clone();
    no_id.payload["decision_id"] = serde_json::Value::Null;
    let mut denied = handshake(18_541, "C", "initialize");
    denied.payload["items"][0]["verdict"] = json!("deny");
    for (case, all, start) in [
        ("answered", answered.to_vec(), START),
        ("500", vec![init.clone(), result("A", 500)], START),
        ("no status", vec![init.clone(), no_status], START),
        ("no decision_id", vec![no_id], START),
        (
            "ended at the stop",
            vec![handshake(APPLIED, "E", "initialize")],
            START,
        ),
        (
            "ended long before the stop",
            vec![handshake(APPLIED - RELAY_RACE_MS - 1, "F", "initialize")],
            START,
        ),
        ("begun before the attempt", vec![init.clone()], 18_600),
        ("a gate denial", vec![denied], START),
        ("a call", vec![handshake(18_541, "D", "tools/call")], START),
    ] {
        assert!(
            !relay_refused_handshake(&all, "cc", start, APPLIED),
            "{case}"
        );
    }
    assert!(!relay_refused_handshake(
        std::slice::from_ref(&init),
        "drv",
        START,
        APPLIED
    ));
}

#[test]
fn a_cache_is_forgiven_only_on_one_causes_evidence_and_labelled_with_it() {
    // contract: ENF-024
    let gap = [opening_refused(10_010)];
    let verdict = |all: &[Entry], events: &[Ocsf]| {
        cache_verdict(
            false,
            true,
            Some(settle(all, events, "cc", (APPLIED, START))),
        )
    };
    let init = handshake(18_541, "A", "initialize");
    let notif = handshake(18_553, "B", "notifications/initialized");
    // The relay's refusal: forgiven, labelled with it.
    let refused = [init.clone(), result("A", 200), notif.clone()];
    assert_eq!(verdict(&refused, &gap), Ok(Some(GapCause::Relay)));
    // No gate decision of the attempt run's at all: OpenShell's refusal, then the stop.
    assert_eq!(verdict(&[], &gap), Ok(Some(GapCause::OpenShell)));
    // Neither cause shown: every handshake answered 2xx, or only a `tools/call` went unanswered.
    let answered = [init.clone(), result("A", 200), notif, result("B", 202)];
    let call = [init, result("A", 200), handshake(18_570, "D", "tools/call")];
    for (case, all) in [
        ("all answered 2xx", &answered[..]),
        ("only a call", &call[..]),
    ] {
        let e = verdict(all, &gap).unwrap_err();
        assert!(e.contains("unexplained needs-auth cache"), "{case}: {e}");
    }
    // An unanswered handshake that ended long before the stop is another relay rejection, not
    // the race: not forgiven.
    let early = handshake(APPLIED - 5_000, "H", "initialize");
    let e = verdict(&[early], &gap).unwrap_err();
    assert!(e.contains("unexplained needs-auth cache"), "early: {e}");
    // A gate decision of the attempt run's whose time cannot be read counts as decided, so the
    // OpenShell cause is not shown.
    let mut untimed = decided(0, "cc", "allow", "initialize");
    untimed.ts_ms = None;
    let e = verdict(&[untimed], &gap).unwrap_err();
    assert!(e.contains("unexplained needs-auth cache"), "untimed: {e}");
    // Without OpenShell's refusal, nothing is forgiven, the relay's refusal included.
    assert!(verdict(&refused, &[]).is_err());
    assert!(verdict(&[], &[]).is_err());
    // The labels; no cache or no cause, no note.
    let cached = vec!["cc-1".to_owned()];
    let relay = gap_note(&cached, Some(GapCause::Relay));
    assert!(
        relay.contains(
            "relay refused a handshake allowed just before the stop (same accepted gap, SPA-646)"
        ),
        "{relay}"
    );
    let l7 = gap_note(&cached, Some(GapCause::OpenShell));
    assert!(
        l7.contains("OpenShell refused the 2026-07-28 opening before the gate (SPA-646)"),
        "{l7}"
    );
    assert!(!l7.contains("relay refused"), "{l7}");
    assert_eq!(gap_note(&[], Some(GapCause::Relay)), "");
    assert_eq!(gap_note(&cached, None), "");
}

#[test]
fn the_relay_flag_never_forgives_what_reached_the_gate_or_lacks_openshells_refusal() {
    // contract: ENF-024
    let all = [false, true];
    for (reached, cached) in all.iter().flat_map(|r| all.map(|c| (*r, c))) {
        // A cache with no settled export is never forgiven; none, always fine.
        assert_eq!(cache_verdict(reached, cached, None).is_ok(), !cached);
        let no_gap = cache_verdict(reached, cached, Some(Evidence::NoGapRefusal));
        assert_eq!(no_gap.is_ok(), !cached, "no L7 refusal");
        for bits in 0..8u8 {
            let s = Settled {
                reached: bits & 1 != 0,
                relay_refused: bits & 2 != 0,
                attempt_decided: bits & 4 != 0,
            };
            let v = cache_verdict(reached, cached, Some(Evidence::Settled(s)));
            if !cached {
                assert_eq!(v, Ok(None), "{s:?}");
                continue;
            }
            // Forgiven only when nothing reached the gate, whatever `relay_refused` says.
            if reached || s.reached {
                assert!(v.is_err(), "reached {reached}, {s:?}");
                let flipped = Settled {
                    relay_refused: !s.relay_refused,
                    ..s
                };
                let v = cache_verdict(reached, cached, Some(Evidence::Settled(flipped)));
                assert!(v.is_err(), "{s:?}");
            } else {
                // Then the relay flag picks the cause; without it, only no gate decision at all.
                let want = match (s.relay_refused, s.attempt_decided) {
                    (true, _) => Some(GapCause::Relay),
                    (false, false) => Some(GapCause::OpenShell),
                    (false, true) => None,
                };
                assert_eq!(v.ok().flatten(), want, "{s:?}");
            }
        }
    }
}
