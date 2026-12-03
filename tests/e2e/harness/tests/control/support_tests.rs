//! The shared support's pure parts: `systemctl show` parsing, the binary each step ran, the
//! hold's drop-in, the SRE render's text changes, the tamper operations, the foreign window's
//! `gateway.toml` transform over the rendered snapshot, and the image Dockerfiles kept identical
//! to their sources.

use std::collections::BTreeMap;
use std::path::Path;

use crate::steps::adopt::{UPDATE_CONFIG, allowlist_without, allowlist_without_create};
use crate::steps::evidence::{
    accepted_d15, delete_line, edit_byte, losses_are_supervisor_reports, swap_lines,
};
use crate::support::retry::is_try_again;
use crate::support::sre::{agent_yaml, localise};
use crate::support::{
    UNHASHABLE, binary, fortd_at_start, hold, parse_show, parse_timespan, since_filter,
};

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[test]
fn systemctl_show_is_read_as_a_map() {
    let m = parse_show("NRestarts=2\nInvocationID=ab12\nExecMainStatus=78\nResult=exit-code\n");
    assert_eq!(m.get("NRestarts").map(String::as_str), Some("2"));
    assert_eq!(m.get("ExecMainStatus").map(String::as_str), Some("78"));
    assert_eq!(m.len(), 4);
}

#[test]
fn each_step_names_the_binary_it_ran() {
    let synthetic = BTreeMap::from([("s7".to_owned(), 7u64), ("s1".to_owned(), 1u64)]);
    assert_eq!(binary("ship", &synthetic, "ship", "ship"), "shipped");
    assert_eq!(binary("ship", &synthetic, "ship", "s7"), "synthetic-7");
    assert_eq!(binary("ship", &synthetic, "s7", "ship"), "synthetic-7");
    assert_eq!(binary("ship", &synthetic, "s1", "s7"), "synthetic-7");
    assert_eq!(binary("ship", &synthetic, "ship", "other"), "unknown");
    assert_eq!(
        binary("ship", &synthetic, "", ""),
        "none",
        "no fortd is not the shipped one"
    );
    // SPA-714: only a step with no fortd at its start is `none`, whatever it ends with; a fortd
    // that was there but couldn't be hashed is not.
    assert_eq!(binary("ship", &synthetic, "", "ship"), "none");
    assert_eq!(binary("ship", &synthetic, "", "s7"), "none");
    assert_eq!(binary("ship", &synthetic, UNHASHABLE, "ship"), "unknown");
    assert_eq!(binary("", &synthetic, "", ""), "none", "an empty dist hash");
}

#[test]
fn a_fortd_that_is_not_there_is_the_only_empty_start() {
    let dir = std::env::temp_dir().join(format!("fort-e2e-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fortd = dir.join("fortd");
    assert_eq!(fortd_at_start(&fortd), "", "missing");
    std::fs::write(&fortd, b"bin").unwrap();
    let sha = fortd_at_start(&fortd);
    assert_eq!(sha.len(), 64, "{sha}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_hold_is_a_condition_that_never_holds() {
    assert!(hold::HOLD_TEXT.starts_with("[Unit]\n"));
    assert!(hold::HOLD_TEXT.contains("ConditionPathExists=/run/fort-e2e-never"));
}

#[test]
fn the_sre_render_swaps_images_and_the_model_address() {
    let text = "image: ghcr.io/spawningpool/fort-examples/sre-agent@sha256:0000000000000000000000000000000000000000000000000000000000000000\nenv:\n  ANTHROPIC_BASE_URL: http://172.29.0.10:8090   # fake-llm\n";
    let images = |n: &str| (n == "sre-agent").then(|| "fort-e2e/sre-agent@sha256:ab".to_owned());
    let out = localise(text, &images).unwrap();
    assert!(out.contains("image: fort-e2e/sre-agent@sha256:ab"));
    assert!(out.contains("  ANTHROPIC_BASE_URL: https://198.19.0.10\n"));
    let missing = |_: &str| None;
    assert!(localise(text, &missing).is_err());
    let template =
        std::fs::read_to_string(root().join("tests/e2e/control/fixtures/drv.yaml")).unwrap();
    let v2 = agent_yaml(&template, "drv", "img@sha256:cc", None, true);
    assert!(v2.contains("name: drv\n") && v2.contains("e2e-v2.invalid") && v2.contains("env: {}"));
    let stp = agent_yaml(&template, "drv-stp", "img", Some(r#"{"version":1}"#), false);
    assert!(
        stp.contains(r#"env: { DRIVER_SCRIPT_JSON: '{"version":1}' }"#)
            && stp.contains("egress: []")
    );
    assert!(!stp.contains("${"));
}

#[test]
fn every_tamper_changes_exactly_what_it_says() {
    let text = "{\"seq\":1}\n{\"seq\":2,\"payload\":{\"n\":5}}\n{\"seq\":3}\n";
    assert_eq!(delete_line(text, 1), "{\"seq\":1}\n{\"seq\":3}\n");
    assert_eq!(
        swap_lines(text, 0, 2),
        "{\"seq\":3}\n{\"seq\":2,\"payload\":{\"n\":5}}\n{\"seq\":1}\n"
    );
    let edited = edit_byte(text, 1);
    assert_ne!(edited, text);
    assert_eq!(edited.len(), text.len());
    assert!(
        serde_json::from_str::<serde_json::Value>(edited.lines().nth(1).unwrap()).is_ok(),
        "still JSON"
    );
    assert_eq!(edited.lines().next(), text.lines().next());
}

#[test]
fn the_foreign_window_drops_only_fort_create_sandbox() {
    let snap = std::fs::read_to_string(root().join("crates/fort-openshell/src/render/snapshots/fort_openshell__render__tests__gateway_toml.snap")).unwrap();
    let toml_text = snap.splitn(3, "---\n").nth(2).unwrap();
    let out = allowlist_without_create(toml_text).unwrap();
    let count = |t: &str, s: &str| t.matches(s).count();
    let create = "rpc = \"openshell.v1.OpenShell/CreateSandbox\"";
    assert_eq!(
        count(&out, create),
        count(toml_text, create) - 1,
        "exactly one CreateSandbox binding dropped"
    );
    assert_eq!(count(&out, "binding_policy           = \"allowlist\""), 1);
    assert_eq!(
        count(&out, "[[openshell.gateway.interceptors.bindings]]"),
        count(toml_text, "[[openshell.gateway.interceptors.bindings]]") - 1
    );
    assert!(out.contains("name                     = \"fort-audit\""));
    assert!(out.contains("provider_profile_sources"));
    assert!(
        allowlist_without_create(&out).is_err(),
        "a second pass finds nothing to change"
    );
}

#[test]
fn the_global_window_drops_only_fort_update_config() {
    // contract: ICP-002
    let snap = std::fs::read_to_string(root().join("crates/fort-openshell/src/render/snapshots/fort_openshell__render__tests__gateway_toml.snap")).unwrap();
    let toml_text = snap.splitn(3, "---\n").nth(2).unwrap();
    let out = allowlist_without(toml_text, UPDATE_CONFIG).unwrap();
    let count = |t: &str, s: &str| t.matches(s).count();
    assert_eq!(
        count(&out, UPDATE_CONFIG),
        count(toml_text, UPDATE_CONFIG) - 1,
        "exactly the `fort` UpdateConfig binding dropped (fort-audit's stays)"
    );
    assert!(count(&out, UPDATE_CONFIG) >= 1);
    assert_eq!(
        count(&out, "rpc = \"openshell.v1.OpenShell/CreateSandbox\""),
        count(toml_text, "rpc = \"openshell.v1.OpenShell/CreateSandbox\""),
        "no other binding touched"
    );
    assert_eq!(count(&out, "binding_policy           = \"allowlist\""), 1);
}

#[test]
fn the_image_dockerfiles_are_their_sources() {
    // M18a's hook: `context` is a one-line file naming the source directory (no symlinks), and
    // the Dockerfile beside it must stay byte for byte the source's own.
    let sources = [
        ("sre-agent", "examples/sre/agent"),
        ("ops-tools", "examples/sre/ops-tools"),
        ("driver", "tests/e2e/common/driver"),
    ];
    for suite in ["control", "ops"] {
        for (name, src) in sources {
            let image = root()
                .join("tests/e2e")
                .join(suite)
                .join("images")
                .join(name);
            let context = std::fs::read_to_string(image.join("context")).unwrap();
            assert_eq!(context.trim(), src, "{suite}/{name}");
            let ours = std::fs::read(image.join("Dockerfile")).unwrap();
            let theirs = std::fs::read(root().join(src).join("Dockerfile")).unwrap();
            assert_eq!(
                ours, theirs,
                "{suite}/{name}: the Dockerfile differs from {src}'s"
            );
        }
    }
}

#[test]
fn systemd_timespans_are_read_as_durations() {
    use std::time::Duration;
    assert_eq!(parse_timespan("30s"), Some(Duration::from_secs(30)));
    assert_eq!(parse_timespan("1min 30s"), Some(Duration::from_secs(90)));
    assert_eq!(parse_timespan("500ms"), Some(Duration::from_millis(500)));
    assert_eq!(parse_timespan("2h 5min"), Some(Duration::from_mins(125)));
    assert_eq!(parse_timespan("1.5s"), Some(Duration::from_millis(1500)));
    assert_eq!(parse_timespan("0"), Some(Duration::ZERO));
    assert_eq!(parse_timespan("infinity"), None);
    assert_eq!(parse_timespan("30 parsecs"), None);
    assert_eq!(parse_timespan(""), None);
}

#[test]
fn only_allows_decided_after_the_recorded_stop_count() {
    // contract: STP-002
    use crate::ledger::Entry;
    use crate::steps::stop::allowed_from;
    use serde_json::json;
    let call = |ts: Option<u64>, latency_us: u64, verdict: &str, sandbox: &str| Entry {
        stream: "agent:a".to_owned(),
        seq: 1,
        kind: "tool_call_decided".to_owned(),
        ts_ms: ts,
        decision: serde_json::Value::Null,
        payload: json!({"sandbox_id": sandbox, "latency_us": latency_us,
                        "items": [{"verdict": verdict}]}),
    };
    let stop = 10_000;
    let entries = vec![
        // Recorded just after the stop, but decided 300 ms earlier: a legitimate allow.
        call(Some(10_100), 400_000, "allow", "sbx"),
        call(Some(9_000), 0, "allow", "sbx"),
        call(Some(10_500), 0, "deny", "sbx"),
        call(Some(10_500), 0, "allow", "other"),
    ];
    assert_eq!(allowed_from(&entries, "sbx", stop), 0);
    let mut late = entries.clone();
    late.push(call(Some(10_200), 0, "ALLOW", "sbx"));
    late.push(call(None, 0, "allow", "sbx"));
    assert_eq!(allowed_from(&late, "sbx", stop), 2);
}

fn recorded_body() -> String {
    let path = root().join("spike/fixtures/ocsf/c4r-4002-middleware-allowed-none.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["body"].to_string()
}

#[test]
fn a_replayed_record_carries_the_kept_body_and_its_own_uid() {
    use fort_testkit::otlp::{AttrValue, BodySpec, RequestSpec};

    use crate::steps::replay::replay_record;
    let body = recorded_body();
    let uid = "13249545-727e-4b27-afa5-1567bf335127";
    let record = replay_record(&body, "sbx-1").unwrap();
    let spec = RequestSpec::from_fixture_json(&record);
    let resource = &spec.resources[0];
    assert!(resource.attrs.contains(&(
        "openshell.sandbox.id".to_owned(),
        AttrValue::Str("sbx-1".to_owned())
    )));
    let scope = &resource.scopes[0];
    assert_eq!(scope.name, "openshell.ocsf");
    let r = &scope.records[0];
    assert_eq!(
        r.body,
        BodySpec::Str(body.clone()),
        "the body is sent exactly as kept"
    );
    assert!(
        r.attrs
            .contains(&("ocsf.class_uid".to_owned(), AttrValue::Int(4002)))
    );
    assert!(r.attrs.contains(&(
        "openshell.sandbox.id".to_owned(),
        AttrValue::Str("sbx-1".to_owned())
    )));
    let uid_attr = r
        .attrs
        .iter()
        .find(|(k, _)| k == "ocsf.metadata.uid")
        .map(|(_, v)| v.clone());
    let body_uid = serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        uid_attr,
        Some(AttrValue::Str(body_uid.clone())),
        "the attribute equals the body's uid"
    );
    assert_ne!(body_uid, "", "{uid}");
    assert!(replay_record("not json", "sbx-1").is_err());
    assert!(
        replay_record("{\"class_uid\":4002}", "sbx-1").is_err(),
        "a body without metadata.uid is refused"
    );
}

#[test]
fn the_positive_control_changes_only_the_uid() {
    use crate::steps::replay::with_uid;
    let body = recorded_body();
    let fresh = with_uid(&body, "00000000-0000-0000-0000-000000000001").unwrap();
    let (a, b): (serde_json::Value, serde_json::Value) = (
        serde_json::from_str(&body).unwrap(),
        serde_json::from_str(&fresh).unwrap(),
    );
    assert_eq!(b["metadata"]["uid"], "00000000-0000-0000-0000-000000000001");
    let mut b2 = b.clone();
    b2["metadata"]["uid"] = a["metadata"]["uid"].clone();
    assert_eq!(a, b2, "nothing else changed");
}

#[test]
fn a_since_export_keeps_only_entries_at_or_after_the_moment() {
    let e = |seq: u64, ts: Option<u64>| crate::ledger::Entry {
        stream: "system".to_owned(),
        seq,
        kind: "daemon_start".to_owned(),
        ts_ms: ts,
        decision: serde_json::Value::Null,
        payload: serde_json::Value::Null,
    };
    // The exporter rounds down to a checkpoint: seq 1 predates the moment and is dropped.
    let kept = since_filter(
        vec![e(1, Some(999)), e(2, Some(1000)), e(3, Some(1001))],
        1000,
    )
    .unwrap();
    assert_eq!(kept.iter().map(|e| e.seq).collect::<Vec<_>>(), [2, 3]);
    // An entry without a readable time fails closed, whatever the caller checks.
    assert!(since_filter(vec![e(1, Some(1001)), e(2, None)], 1000).is_err());
}

#[test]
fn only_gateway_toml_and_deliberate_files_may_drift() {
    use crate::support::switch::{GATEWAY_TOML, unexpected_drift};
    let deliberate = std::collections::BTreeSet::from(["/etc/fort/fortd.toml".to_owned()]);
    let paths = [
        GATEWAY_TOML.to_owned(),
        "/etc/fort/fortd.toml".to_owned(),
        "/etc/systemd/system/fortd.service".to_owned(),
    ];
    assert_eq!(
        unexpected_drift(&paths, &deliberate),
        ["/etc/systemd/system/fortd.service"]
    );
    assert!(unexpected_drift(&paths[..2], &deliberate).is_empty());
    assert!(unexpected_drift(&[], &deliberate).is_empty());
}

#[test]
fn a_container_running_the_derived_image_is_named_by_reference_or_id() {
    use crate::support::switch::runs_image;
    let want = "localhost/fort-e2e/supervisor@sha256:aaaa";
    assert!(runs_image(want, want));
    assert!(runs_image("sha256:aaaa", want));
    // The base image, another digest, or an unpinned reference is not it.
    assert!(!runs_image("sha256:bbbb", want));
    assert!(!runs_image(
        "localhost/fort-e2e/supervisor@sha256:bbbb",
        want
    ));
    assert!(!runs_image("ghcr.io/x/supervisor:latest", want));
    assert!(!runs_image(
        "sha256:aaaa",
        "localhost/fort-e2e/supervisor:latest"
    ));
    assert!(!runs_image("", want));
}

#[test]
fn d15_after_accept_heads_allows_only_the_suites_own_crash_warnings() {
    // contract: SEC-007
    let own = "system verified (411 entries); verification warnings: unclean_shutdown, \
               unclean_shutdown, uncovered_tail run: fort ledger query --kind loss";
    assert!(accepted_d15("ok", "system verified", false).is_ok());
    assert!(accepted_d15("warn", own, false).is_ok());
    // Another warning, a rollback, a failure, or a warn that names nothing, is refused.
    let other = own.replace("uncovered_tail", "loss_recorded");
    assert!(accepted_d15("warn", &other, true).is_err());
    assert!(accepted_d15("warn", "ledger rollback suspected", true).is_err());
    assert!(accepted_d15("warn", "unsealed entries", true).is_err());
    assert!(accepted_d15("fail", own, true).is_err());
    // A loss is accepted only when the export shows nothing but supervisor-reported drops
    // (what a killed fortd leaves behind, run 30); any other clause is still refused.
    let with_loss = "system verified (398 entries); verification warnings: unclean_shutdown, \
                     uncovered_tail; loss recorded in the last 24 h run: fort ledger query --kind loss";
    assert!(accepted_d15("warn", with_loss, true).is_ok());
    assert!(accepted_d15("warn", with_loss, false).is_err());
    let unsealed = with_loss.replace(
        "loss recorded in the last 24 h",
        "2 stream(s) with entries > 120 s unsealed",
    );
    assert!(accepted_d15("warn", &unsealed, true).is_err());
}

#[test]
fn only_a_try_again_answer_is_retried() {
    assert!(is_try_again(
        "error: the gateway has not checked the provider profiles yet; try again"
    ));
    assert!(!is_try_again("error: permission denied"));
    assert!(!is_try_again(""));
}

#[test]
fn only_the_first_starts_install_json_baseline_is_pinned() {
    use crate::support::switch::is_first_start_baseline;
    let zeros = "0".repeat(64);
    let path = "/var/lib/fort/install.json";
    assert!(is_first_start_baseline(path, &zeros));
    // A real hash is a changed file; another path or a short or empty value is not the baseline.
    assert!(!is_first_start_baseline(path, &"a".repeat(64)));
    assert!(!is_first_start_baseline("/etc/fort/fortd.toml", &zeros));
    assert!(!is_first_start_baseline(path, "000"));
    assert!(!is_first_start_baseline(path, ""));
}

#[test]
fn only_supervisor_reported_drops_count_as_the_suites_own_losses() {
    // contract: SEC-007
    let loss = |cause: &str, source: &str| crate::ledger::Entry {
        stream: "agent:x".to_owned(),
        seq: 1,
        kind: "loss".to_owned(),
        ts_ms: None,
        decision: serde_json::Value::Null,
        payload: serde_json::json!({"cause": cause, "source": source, "dropped": 15}),
    };
    assert!(losses_are_supervisor_reports(&[]));
    assert!(losses_are_supervisor_reports(&[loss(
        "openshell_reported",
        "openshell_otlp"
    )]));
    assert!(!losses_are_supervisor_reports(&[
        loss("openshell_reported", "openshell_otlp"),
        loss("ingest_overflow", "openshell_otlp"),
    ]));
    assert!(!losses_are_supervisor_reports(&[loss(
        "openshell_reported",
        "fortd"
    )]));
}

#[test]
fn the_out_of_band_policy_host_has_a_fixed_answer_that_is_never_an_allow() {
    // contract: ARC-006
    // SPA-681: OpenShell's supervisor resolves `e2e-v2.invalid` when drv's v2 policy loads; the
    // stub answers it with an unused fake-range address instead of recording a violation.
    let template =
        std::fs::read_to_string(root().join("tests/e2e/control/fixtures/drv.yaml")).unwrap();
    let v2 = agent_yaml(&template, "drv", "img", None, true);
    assert!(v2.contains("host: e2e-v2.invalid,"), "{v2}");
    let text = std::fs::read_to_string(root().join("tests/e2e/control/fixed-answers.txt")).unwrap();
    let allow = std::fs::read_to_string(root().join("tests/e2e/common/allow.txt")).unwrap();
    let fixed = fort_e2e::fixed::Fixed::parse(&text, &fort_e2e::dns::Allow::parse(&allow)).unwrap();
    assert_eq!(fixed.len(), 1);
    let addr = fixed.get("e2e-v2.invalid").unwrap();
    assert!(
        fort_e2e::fixed::is_test_fake(addr) && !addr.is_loopback(),
        "{addr}"
    );
    // Nothing of the harness's own listens there: not the fake model server.
    assert_ne!(addr.to_string(), fort_e2e::install::FAKE_MODEL_ADDR);
}

#[test]
fn a_restored_ledger_is_caught_as_a_rollback_or_a_fork_on_a_restored_stream() {
    // contract: SEC-007
    use crate::steps::baseline::{caught, rolled_streams};
    let suspected = crate::ledger::Entry {
        kind: "ledger_rollback_suspected".to_owned(),
        payload: serde_json::json!({"streams": [
            {"stream_id": "system", "state_db_seq": 370, "ledger_db_seq": 300},
            {"stream_id": "agent:A", "state_db_seq": 5, "ledger_db_seq": 5}
        ]}),
        stream: "system".to_owned(),
        seq: 1,
        ts_ms: None,
        decision: serde_json::Value::Null,
    };
    let rolled = rolled_streams(&[suspected]);
    assert_eq!(
        rolled.iter().collect::<Vec<_>>(),
        ["system"],
        "only a stream behind its head"
    );
    let report = |code: &str, sev: &str, stream: &str| {
        serde_json::json!({"report": {"findings": [
            {"code": "unclean_shutdown", "severity": "warn", "streamId": "system"},
            {"code": code, "severity": sev, "streamId": stream}
        ]}})
    };
    // Run 45614718323 on arm: a fork at system seq 368.
    assert!(caught(&report("baseline_fork", "error", "system"), &rolled));
    assert!(caught(
        &report("baseline_rollback", "error", "system"),
        &rolled
    ));
    // Another code, a warning, or a stream that was not restored never counts.
    assert!(!caught(
        &report("signature_invalid", "error", "system"),
        &rolled
    ));
    assert!(!caught(&report("baseline_fork", "warn", "system"), &rolled));
    assert!(!caught(
        &report("baseline_fork", "error", "agent:A"),
        &rolled
    ));
    assert!(!caught(&serde_json::Value::Null, &rolled));
}
