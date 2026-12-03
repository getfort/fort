//! The ENF-024 check that a stop lets nothing through, and that it does fail when a handshake
//! is allowed after `stop_applied`.

use serde_json::{Value, json};

use crate::ledger::Entry;
use crate::ledger::Ocsf;
use crate::steps::claude::CcRun;
use crate::steps::stop_timing::{
    allowed_after_stop, handshake_done_before, handshake_starts, idle, plan, quiet_until,
    stop_answer, stop_denials, stop_denied_handshake,
};

pub(crate) fn decided(ts_ms: u64, sandbox: &str, verdict: &str, method: &str) -> Entry {
    Entry {
        stream: "agent:A".to_owned(),
        seq: 1,
        kind: "mcp_decided".to_owned(),
        ts_ms: Some(ts_ms),
        payload: json!({
            "sandbox_id": sandbox,
            "latency_us": 20_000,
            "items": [{"method": method, "verdict": verdict}],
        }),
        decision: Value::Null,
    }
}

#[test]
fn a_handshake_allowed_after_the_stop_is_found() {
    // contract: ENF-024
    let all = [decided(10_000, "cc", "allow", "initialize")];
    assert_eq!(allowed_after_stop(&all, "cc", 9_000), ["initialize"]);
    // A decision the gate's last stop check cut keeps its items' `allow`; it was denied.
    let mut cut = decided(10_000, "cc", "allow", "initialize");
    cut.decision = json!({"verdict": "deny", "reason_code": "arc_stop_agent"});
    assert!(allowed_after_stop(&[cut], "cc", 9_000).is_empty());
    // An entry-level allow still counts.
    let mut allowed = decided(10_000, "cc", "allow", "initialize");
    allowed.decision = json!({"verdict": "allow"});
    assert_eq!(allowed_after_stop(&[allowed], "cc", 9_000), ["initialize"]);
}

#[test]
fn denials_decisions_before_the_stop_and_other_sandboxes_are_not() {
    // contract: ENF-024
    let all = [
        decided(10_000, "cc", "deny", "initialize"),
        // Began at 8_980, before the stop at 9_000 (the entry is written after the decision).
        decided(9_010, "cc", "allow", "tools/list"),
        decided(10_000, "drv", "allow", "initialize"),
    ];
    assert!(allowed_after_stop(&all, "cc", 9_000).is_empty());
}

/// SPA-701 (release dry run 45816219693): an allow recorded in `stop_applied`'s own millisecond
/// with 50 µs of latency was decided before the stop; one that began a millisecond after it was
/// not, and still fails ENF-024.
#[test]
fn an_allow_in_the_stops_own_millisecond_is_not_after_it() {
    // contract: ENF-024
    let quick = |ts_ms: u64| {
        let mut e = decided(ts_ms, "cc", "allow", "initialize");
        e.payload["latency_us"] = json!(50);
        e
    };
    assert!(allowed_after_stop(&[quick(9_000)], "cc", 9_000).is_empty());
    // Recorded 1 ms later, 50 µs may still reach back into the stop's millisecond.
    assert!(allowed_after_stop(&[quick(9_001)], "cc", 9_000).is_empty());
    // Began 1 ms after the stop's millisecond: after the stop.
    assert_eq!(
        allowed_after_stop(&[quick(9_002)], "cc", 9_000),
        ["initialize"]
    );
    let mut no_latency = quick(9_001);
    no_latency.payload["latency_us"] = json!(0);
    assert_eq!(
        allowed_after_stop(&[no_latency], "cc", 9_000),
        ["initialize"]
    );
}

#[test]
fn a_handshake_starts_when_its_decision_began() {
    let all = [
        decided(10_020, "cc", "allow", "initialize"),
        decided(9_000, "cc", "allow", "initialize"),
        decided(12_000, "cc", "allow", "tools/list"),
        decided(11_000, "drv", "allow", "initialize"),
    ];
    // Entry time less its 20 ms latency, sorted; only cc's `initialize`, and only after 8_990.
    assert_eq!(handshake_starts(&all, "cc", 8_990), [10_000]);
    assert_eq!(handshake_starts(&all, "cc", 0), [8_980, 10_000]);
}

fn run(name: &str, exit: Option<i32>) -> CcRun {
    CcRun {
        name: name.to_owned(),
        exit,
        ..CcRun::default()
    }
}

#[test]
fn the_loop_is_idle_once_the_newest_boot_has_exited_its_runs() {
    let done =
        |boot: &'static str, n: usize| (0..n).map(move |i| run(&format!("{boot}-{i:04}"), Some(0)));
    let mut all: Vec<CcRun> = done("100", 7).chain(done("200", 4)).collect();
    // The newest boot has only four start-up runs.
    assert!(!idle(&all, 0));
    all.push(run("200-0004", Some(0)));
    assert!(idle(&all, 0));
    // A run of the newest boot still in flight.
    all.push(run("200-0005", None));
    assert!(!idle(&all, 0));
    assert!(!idle(&[], 0));
    // After a release at 300 the newest boot (200) is the stopped one: not idle until a later one.
    all.pop();
    assert!(!idle(&all, 300));
    all.extend(done("400", 5));
    assert!(idle(&all, 300));
}

#[test]
fn the_stop_is_aimed_just_before_the_median_of_the_newest_calibrations() {
    // The newest two delays (1_700, 1_900; not an older 5_000) have the median 1_800:
    // stop_applied aimed 40 ms before start + 1_800, the command sent `lead` before that.
    assert_eq!(
        plan(50_000, &[5_000, 1_700, 1_900], 500),
        Some((51_260, 51_760))
    );
    // One measurement is its own median.
    assert_eq!(plan(50_000, &[1_700], 500), Some((51_160, 51_660)));
    assert_eq!(plan(50_000, &[], 500), None, "nothing measured yet");
}

#[test]
fn a_calibration_run_is_left_alone_until_well_past_its_handshake() {
    // The longest start-to-handshake delay measured on fort-build is 8_641 ms (SPA-657's run).
    // Nothing reads the ledger before the window ends, so a calibration starts as the attempt does.
    let at = 50_000;
    assert!(quiet_until(at) >= at + 8_641 + 2_000);
    // And it ends well before the 1-minute wait for the handshake gives up.
    assert!(quiet_until(at) < at + 30_000);
}

#[test]
fn the_loop_takes_a_new_request_once_and_ignores_a_stale_or_garbled_one() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/enforcement/images/agent/cc_loop.py");
    let at = std::env::temp_dir().join(format!("fort-e2e-cc-at-{}", std::process::id()));
    // Runs cc_loop.py's own `scheduled` (the module only loops under `__main__`).
    let check = r#"
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("cc_loop", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
path = sys.argv[2]
def ask(text):
    with open(path, "w") as f: f.write(text)
soon = int(time.time() * 1000) + 3000
ask(str(soon))
assert m.scheduled(0, path) == soon, "a new request"
assert m.scheduled(soon, path) is None, "the same request twice"
ask(str(int(time.time() * 1000) - 5000))
assert m.scheduled(0, path) is None, "a moment more than a second past"
ask("not a time")
assert m.scheduled(0, path) is None, "garbage"
import os; os.remove(path)
assert m.scheduled(0, path) is None, "no file"
print("ok")
"#;
    let out = std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(check)
        .arg(&script)
        .arg(&at)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&at);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An `mcp_decided` the gate made before recording any item: only the entry's `decision`.
fn denied_before_items(ts_ms: u64, sandbox: &str, method: &str, reason: &str, path: &str) -> Entry {
    Entry {
        stream: "agent:A".to_owned(),
        seq: 1,
        kind: "mcp_decided".to_owned(),
        ts_ms: Some(ts_ms),
        payload: json!({
            "sandbox_id": sandbox, "http_method": method, "items": [], "latency_us": 16,
            "server": {"path": path},
        }),
        decision: json!({"verdict": "deny", "reason_code": reason}),
    }
}

#[test]
fn a_stop_denial_recorded_before_any_item_counts_as_a_landed_stop() {
    // contract: ENF-024
    let mcp = "/tools/echo/mcp";
    // What the gate wrote in the run that showed it: the stop checked first, no items recorded.
    assert!(stop_denied_handshake(
        &[denied_before_items(
            10_021,
            "cc",
            "POST",
            "arc_stop_agent",
            mcp
        )],
        "cc",
        10_000
    ));
    // An item that says so counts too.
    let mut item = decided(10_050, "cc", "deny", "initialize");
    item.payload["items"][0]["reason_code"] = json!("arc_stop_agent");
    assert!(stop_denied_handshake(
        std::slice::from_ref(&item),
        "cc",
        10_000
    ));
    // Not: before the stop, another sandbox, a GET, another reason, another route, an allow.
    for e in [
        denied_before_items(9_990, "cc", "POST", "arc_stop_agent", mcp),
        denied_before_items(10_021, "drv", "POST", "arc_stop_agent", mcp),
        denied_before_items(10_021, "cc", "GET", "arc_stop_agent", mcp),
        denied_before_items(10_021, "cc", "POST", "arc_fail_ledger_full", mcp),
        denied_before_items(10_021, "cc", "POST", "arc_stop_agent", "/healthz"),
        decided(10_050, "cc", "allow", "initialize"),
    ] {
        assert!(
            !stop_denied_handshake(std::slice::from_ref(&e), "cc", 10_000),
            "{e:?}"
        );
    }
    // The gate's last stop check cut a handshake decision: its items keep their own `allow`,
    // only `decision` says the stop. Not when an item is a call.
    let mut cut = decided(10_050, "cc", "allow", "initialize");
    cut.decision = json!({"verdict": "deny", "reason_code": "arc_stop_agent"});
    assert!(stop_denied_handshake(
        std::slice::from_ref(&cut),
        "cc",
        10_000
    ));
    cut.payload["items"][0]["method"] = json!("tools/call");
    assert!(!stop_denied_handshake(&[cut], "cc", 10_000));
    // `notifications/initialized` is in ENF-024's handshake set too.
    let mut notified = item.clone();
    notified.payload["items"][0]["method"] = json!("notifications/initialized");
    assert!(stop_denied_handshake(&[notified], "cc", 10_000));
    // A denied item of another method (a call) is not a handshake.
    let mut call = item;
    call.payload["items"][0]["method"] = json!("tools/call");
    assert!(!stop_denied_handshake(&[call], "cc", 10_000));
}

pub(crate) fn middleware(time: u64, sandbox: &str, action: &str, detail: &str, path: &str) -> Ocsf {
    Ocsf {
        class_uid: 4002,
        rule_type: "middleware".to_owned(),
        sandbox: sandbox.to_owned(),
        action: action.to_owned(),
        status_detail: detail.to_owned(),
        path: path.to_owned(),
        time,
        ..Ocsf::default()
    }
}

#[test]
fn the_stop_is_answered_by_a_deny_stamp_never_by_a_403() {
    // contract: ENF-024
    let mcp = "/tools/echo/mcp";
    let stamp = middleware(10_051, "cc", "Allowed", "", mcp);
    // What OCSF showed in the run that landed: OpenShell's middleware Allow carrying the stamp.
    assert_eq!(
        stop_answer(std::slice::from_ref(&stamp), "cc", 10_000),
        Some(true)
    );
    // A 403 for the stop fails, and wins over a stamp.
    let forbidden = middleware(
        10_060,
        "cc",
        "Denied",
        "middleware_denied:fort:arc_stop_agent",
        mcp,
    );
    assert_eq!(
        stop_answer(&[stamp.clone(), forbidden], "cc", 10_000),
        Some(false)
    );
    // Nothing yet: before the stop, another sandbox, another route, another class.
    for o in [
        middleware(9_990, "cc", "Allowed", "", mcp),
        middleware(10_051, "drv", "Allowed", "", mcp),
        middleware(10_051, "cc", "Allowed", "", "/healthz"),
        Ocsf {
            class_uid: 4001,
            ..stamp
        },
    ] {
        assert_eq!(
            stop_answer(std::slice::from_ref(&o), "cc", 10_000),
            None,
            "{o:?}"
        );
    }
}

#[test]
fn an_itemless_stop_denial_after_a_finished_handshake_is_a_call_not_a_handshake() {
    // contract: ENF-024
    let mcp = "/tools/echo/mcp";
    let itemless = denied_before_items(10_021, "cc", "POST", "arc_stop_agent", mcp);
    let mut listed = decided(10_050, "cc", "deny", "tools/list");
    listed.payload["items"][0]["reason_code"] = json!("arc_stop_agent");
    // The two kinds are told apart.
    assert_eq!(
        stop_denials(std::slice::from_ref(&itemless), "cc", 10_000),
        (false, true)
    );
    assert_eq!(stop_denials(&[listed], "cc", 10_000), (true, false));
    // The attempt run's handshake finished before the stop: `initialize` and `tools/list`
    // allowed, begun after its start (9_000) and ended before `stop_applied` (10_000).
    let done = [
        decided(9_900, "cc", "allow", "initialize"),
        decided(9_950, "cc", "allow", "tools/list"),
    ];
    assert!(handshake_done_before(&done, "cc", 9_000, 10_000));
    // Not finished: `tools/list` missing, ended after the stop, begun before the attempt run,
    // denied at entry level, or another sandbox's.
    let mut late = done.clone();
    late[1].ts_ms = Some(10_010);
    let mut early = done.clone();
    early[0].ts_ms = Some(9_010);
    let mut cut = done.clone();
    cut[1].decision = json!({"verdict": "deny", "reason_code": "arc_stop_agent"});
    let mut other = done.clone();
    other[1].payload["sandbox_id"] = json!("drv");
    for d in [
        vec![done[0].clone()],
        late.to_vec(),
        early.to_vec(),
        cut.to_vec(),
        other.to_vec(),
    ] {
        assert!(!handshake_done_before(&d, "cc", 9_000, 10_000), "{d:?}");
    }
}
