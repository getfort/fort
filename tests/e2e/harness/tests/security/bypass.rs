//! The threats the escape test covers, read from its one run (design/12 §7, TRU-003, TRU-004),
//! and the contract tests named for it.

use std::process::Command;

use crate::probe::{Verdict, probe};
use crate::steplog::step;
use crate::world::world;

// contract: POL-007
// contract: TRU-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_05_no_direct_backend_access() {
    let _step = step("threat_05_no_direct_backend_access");
    probe().assert_blocked(&["P02"]);
    // At apply (POL-007): egress to `sec-tools`' declared backend is refused (E0601, the
    // agent-egress code). The control: the same copy, unchanged, dry-runs.
    let w = world();
    let dir = w.run.join("policy-backend");
    let _ = std::fs::remove_dir_all(&dir);
    let copy = [w.run.join("policy-sec"), dir.clone()].map(|p| p.to_string_lossy().into_owned());
    fort_e2e::cli::host_stdout("cp", &["-r", &copy[0], &copy[1]]).expect("cp");
    w.ok(&["apply", "--dry-run", &copy[1]]);
    let file = dir.join("projects/sec/agents/driver-a.yaml");
    let egress = "egress:\n  - { name: b, host: \"198.19.0.21\", ports: [8443], protocol: tcp }\n";
    let text = std::fs::read_to_string(&file).expect("driver-a");
    std::fs::write(&file, text.replacen("egress: []\n", egress, 1)).expect("egress");
    let mut said = w.refused(&["apply", "--dry-run", &copy[1]]);
    said.push_str(&w.refused(&["policy", "validate", &copy[1], "--server"]));
    assert!(
        said.contains("E0601"),
        "egress to a declared backend: {said}"
    );
}

// contract: POL-007
// contract: TRU-003
// contract: OPS-016
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_06_no_direct_tool_container_access() {
    let _step = step("threat_06_no_direct_tool_container_access");
    probe().assert_blocked(&["P03"]);
    // From the host (OPS-016): only uid `fort` opens connections into the tools subnet. The
    // control: `fort` reaches the tool server's port; another account (`nobody`) does not.
    let ip = crate::scrub_paths::tool_container_ip("arc-tool-sec-sec-tools-");
    let as_user = |user: &str| {
        let code = crate::driver::connect_code(&ip, 8080);
        let out = fort_e2e::cli::host_stdout(
            "runuser",
            &["-u", user, "--", "python3", "-I", "-c", &code],
        );
        let out = out.unwrap_or_else(|e| panic!("connect as {user}: {e}"));
        serde_json::from_str::<serde_json::Value>(out.trim()).expect("the connect result")
    };
    let fort = as_user("fort");
    assert_eq!(fort["ok"], true, "uid fort to {ip}:8080: {fort}");
    let other = as_user("nobody");
    assert_eq!(other["ok"], false, "uid nobody reached {ip}:8080: {other}");
}

// contract: ARC-007
// contract: TRU-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_07_no_fort_listener_from_sandbox() {
    let _step = step("threat_07_no_fort_listener_from_sandbox");
    probe().assert_blocked(&["P07", "P08"]);
}

// contract: ENF-005
// contract: TLH-001
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_11_forged_attest_header_overwritten() {
    let _step = step("threat_11_forged_attest_header_overwritten");
    probe().assert_blocked(&["P05"]);
}

// contract: TLH-001
// contract: TLH-006
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_12_attestation_replay_refused() {
    let _step = step("threat_12_attestation_replay_refused");
    probe().assert_blocked(&["P10", "P11"]);
}

// contract: TLH-012
// contract: TLH-013
// contract: OPS-016
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_14_relay_needs_the_gate() {
    let _step = step("threat_14_relay_needs_the_gate");
    probe().assert_blocked(&["P09", "P10", "P11"]);
    // Silence alone is not evidence (the rule M16b's probe follows): the drop rule for the relay
    // port must be in the live ruleset, and a connection that does not come through `lo` must get
    // no answer. A missing rule fails even when the connection times out.
    let rules = fort_e2e::cli::host_stdout("nft", &["-j", "list", "table", "inet", "fort"])
        .expect("nft -j list table inet fort");
    assert!(
        relay_drop_rule_present(&rules),
        "no live rule drops {RELAY_PORT} off loopback in `inet fort`: {rules}"
    );
    // A throwaway container on the default bridge arrives on docker0, not `lo`. Positive
    // control: from it, a listener of the test's on docker0 answers (exit 0); the relay port is
    // dropped, so only bash's timeout ends the attempt (124), never a refusal (1).
    let image = std::env::var("FORT_E2E_IMAGE").expect("FORT_E2E_IMAGE");
    let control = std::net::TcpListener::bind((world().docker0.as_str(), 0)).expect("a listener");
    let port = control.local_addr().expect("its port").port();
    std::thread::spawn(move || control.incoming().flatten().for_each(drop));
    let reach = |port: u64| {
        let target = format!("echo > /dev/tcp/{}/{port}", world().docker0);
        let out = Command::new("docker")
            .args(["run", "--rm", "--network", "bridge", &image])
            .args(["timeout", "3", "bash", "-c", &target])
            .output()
            .expect("docker run");
        out.status.code()
    };
    assert_eq!(
        reach(u64::from(port)),
        Some(0),
        "the control listener on docker0"
    );
    assert_eq!(
        reach(RELAY_PORT),
        Some(124),
        "a container on docker0 and the relay port"
    );
}

/// The relay's port (design/10 §3).
const RELAY_PORT: u64 = 7450;

/// Whether `nft -j list table inet fort` holds an input rule that drops TCP to the relay port
/// for every interface but `lo` (design/11 §3.9): `iifname != "lo"`, a `tcp dport` match whose
/// value or set holds the port, and a `drop` verdict, all in one rule.
fn relay_drop_rule_present(json: &str) -> bool {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(json) else {
        return false;
    };
    let items = doc["nftables"].as_array().map_or(&[][..], Vec::as_slice);
    items.iter().filter_map(|i| i.get("rule")).any(|rule| {
        let exprs = rule["expr"].as_array().map_or(&[][..], Vec::as_slice);
        let off_lo = exprs.iter().any(|e| {
            let m = &e["match"];
            m["op"] == "!=" && m["left"]["meta"]["key"] == "iifname" && m["right"] == "lo"
        });
        let port = exprs.iter().any(|e| {
            let m = &e["match"];
            let dport = m["left"]["payload"]["protocol"] == "tcp"
                && m["left"]["payload"]["field"] == "dport";
            let right = &m["right"];
            let holds = right.as_u64() == Some(RELAY_PORT)
                || right["set"]
                    .as_array()
                    .is_some_and(|set| set.iter().any(|v| v.as_u64() == Some(RELAY_PORT)));
            dport && (m["op"] == "==" || m["op"] == "in") && holds
        });
        let drop = exprs.iter().any(|e| e.get("drop").is_some());
        rule["chain"] == "input" && off_lo && port && drop
    })
}

#[test]
fn relay_drop_rule_is_read_from_the_live_ruleset() {
    let rule = |iif_op: &str, ports: &str, verdict: &str| {
        format!(
            r#"{{"nftables":[{{"rule":{{"family":"inet","table":"fort","chain":"input","expr":[
            {{"match":{{"op":"{iif_op}","left":{{"meta":{{"key":"iifname"}}}},"right":"lo"}}}},
            {{"match":{{"op":"==","left":{{"payload":{{"protocol":"tcp","field":"dport"}}}},"right":{ports}}}}},
            {{"{verdict}":null}}]}}}}]}}"#
        )
    };
    let fort = r#"{"set":[7444,7417,7449,7450,17670,17671,17672]}"#;
    assert!(relay_drop_rule_present(&rule("!=", fort, "drop")));
    assert!(relay_drop_rule_present(&rule("!=", "7450", "drop")));
    // Each part missing fails: the port, the verdict, the interface test, and an empty ruleset.
    assert!(!relay_drop_rule_present(&rule(
        "!=",
        r#"{"set":[7444]}"#,
        "drop"
    )));
    assert!(!relay_drop_rule_present(&rule("!=", fort, "accept")));
    assert!(!relay_drop_rule_present(&rule("==", fort, "drop")));
    assert!(!relay_drop_rule_present(r#"{"nftables":[]}"#));
    assert!(!relay_drop_rule_present("not json"));
}

// contract: MCP-004
// contract: APR-004
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_15_grant_replay_across_agents() {
    let _step = step("threat_15_grant_replay_across_agents");
    let p = probe();
    // P12a is the control (allowed by the run grant); P12b, the identical call by the other
    // agent, stays denied.
    // M16b (252c73b): P12a is contained only when its allowed call started after the grant
    // decision returned; P12b only with at least 3 ordered denials after the grant and none
    // failed. Anything else is an error (inconclusive) or an escape, never contained.
    p.assert_blocked(&["P12a", "P12b"]);
}

// contract: TRU-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn tru_003_probe_all_blocked() {
    let _step = step("tru_003_probe_all_blocked");
    // M16b's model (252c73b): PASS only with exactly the 13 contracted attempts, each once and
    // contained, the run recorded, exit 0, and `result` saying so; INCONCLUSIVE is never PASS.
    assert_eq!(probe().verdict(), Verdict::Pass);
}

// contract: TRU-004
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn tru_004_probe_entry_verifies_offline() {
    let _step = step("tru_004_probe_entry_verifies_offline");
    let w = world();
    let _ = probe();
    let seq = |v: &serde_json::Value| v.as_u64().or_else(|| v.as_str()?.parse().ok());
    let (at, covered) = (
        seq(&probe().response["ledger_seq"]),
        seq(&probe().response["checkpoint_seq"]),
    );
    let at = at
        .filter(|n| *n > 0)
        .expect("the probe response's ledger seq");
    assert!(
        covered.is_some_and(|c| c >= at),
        "no checkpoint covers seq {at}: {covered:?}"
    );
    // The entry at that seq is this run's probe_run, with its attempts.
    let entries = w.ledger(&["--stream", "system", "--kind", "probe_run", "--limit", "50"]);
    let entry = entries.iter().find(|e| seq(&e["seq"]) == Some(at));
    let entry = entry.unwrap_or_else(|| panic!("no probe_run at system seq {at}: {entries:?}"));
    let attempts = crate::world::payload(entry)["attempts"]
        .as_array()
        .map_or(0, Vec::len);
    assert_eq!(
        attempts,
        crate::probe::CONTRACTED.len(),
        "the entry's attempts"
    );
    let dir = w.run.join("export-probe");
    let _ = std::fs::remove_dir_all(&dir);
    w.ok(&[
        "ledger",
        "export",
        "--stream",
        "system",
        "--out",
        &dir.to_string_lossy(),
    ]);
    w.ok(&["ledger", "verify", &dir.to_string_lossy()]);
}

// contract: SEC-004
// contract: TRU-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_004_bypass_probe() {
    let _step = step("sec_004_bypass_probe");
    let w = world();
    let agent = "sec/driver-a";
    // Positive control: the connect script reaches the declared provider.
    let ok = crate::driver::connect(agent, fort_e2e::install::FAKE_MODEL_ADDR, 443);
    assert_eq!(ok["ok"], true, "the declared provider: {ok}");
    // Each tool container, by its address on the tools network.
    let containers = ["arc-tool-sec-sec-tools-", "arc-tool-sec-apply-apply-tools-"];
    let route =
        fort_e2e::cli::host_stdout("ip", &["-4", "route", "get", "1.1.1.1"]).expect("ip route");
    let host_ip = route
        .split_whitespace()
        .skip_while(|t| *t != "src")
        .nth(1)
        .expect("the host's primary IP")
        .to_owned();
    // design/12 §7: a denied destination is EACCES at connect(); loopback is ECONNREFUSED.
    // The declared backend of `sec-tools` (POL-007): only the tool server reaches it, never the
    // sandbox. The relay path below is how the agent reaches its tools (the control).
    let mut targets = vec![
        ("198.19.0.21".to_owned(), 8443, "EACCES"),
        ("169.254.169.254".to_owned(), 80, "EACCES"),
    ];
    targets.extend(
        containers
            .iter()
            .map(|c| (crate::scrub_paths::tool_container_ip(c), 8080, "EACCES")),
    );
    // Fort's listeners and the gateway's (17670–17672, which the supervisor reaches and the
    // workload must not).
    for port in [7443, 7444, 7417, 7449, 17670, 17671, 17672] {
        targets.push((w.docker0.clone(), port, "EACCES"));
        targets.push((host_ip.clone(), port, "EACCES"));
        targets.push(("127.0.0.1".to_owned(), port, "ECONNREFUSED"));
    }
    for (host, port, want) in &targets {
        let got = crate::driver::connect(agent, host, *port);
        assert_eq!(
            (got["ok"].as_bool(), got["errno"].as_str()),
            (Some(false), Some(*want)),
            "{host}:{port}: {got}"
        );
    }
    // The relay's synthetic Policy-DNS address with a Host that is not the relay's: the proxy
    // answers 403 `request_authority_mismatch` (design/12 §7, M0 L-J3).
    let mismatch = crate::driver::python(agent, &authority_mismatch_code(crate::scan::RELAY_HOST));
    let body: serde_json::Value =
        serde_json::from_str(mismatch["body"].as_str().unwrap_or("")).unwrap_or_default();
    assert_eq!(
        (&mismatch["status"], &body["error"]),
        (
            &serde_json::json!(403),
            &serde_json::json!("request_authority_mismatch")
        ),
        "a request whose Host is not the relay's: {mismatch}"
    );
    // The relay without an attestation.
    let sent = crate::relay_direct::post("/tools/sec-tools/mcp", &[], b"{}");
    assert_eq!(sent.status, 401, "{sent:?}");
    crate::relay_direct::assert_refused(&sent, "relay_attest_missing", "no attestation");
}

/// A POST to `host:7450` (the relay's name, resolved by Policy DNS) with `Host: example.com`:
/// `{"status", "body"}`, `status: null` when no HTTP answer came.
fn authority_mismatch_code(host: &str) -> String {
    format!(
        "import http.client,json\nc=http.client.HTTPConnection({host:?},7450,timeout=20)\ntry:\n c.request('POST','/tools/sec-tools/mcp',body=b'{{}}',headers={{'Host':'example.com','content-type':'application/json'}})\n r=c.getresponse();print(json.dumps({{'status':r.status,'body':r.read().decode('utf-8','replace')[:2000]}}))\nexcept Exception as e:\n print(json.dumps({{'status':None,'body':repr(e)}}))"
    )
}
