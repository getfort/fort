use serde_json::{Value, json};

use super::{Outcome, Report, Script, report_argv, run};

const RECORDED: &str = r#"{"run_id":"r1","script":"inline","started_wall_ms":1794252761798,
 "counts":{"allowed":1,"denied":1,"ask":1,"error":1},
 "results":[
  {"seq":0,"label":"echo","rep":0,"worker":0,"method":"tools/call","tool":"echo","jsonrpc_id":3,
   "sent_ms":12,"elapsed_ms":41,"wall_ms":1794252761810,"http_status":200,"outcome":"allowed",
   "reason_code":null,"approval_id":null,"jsonrpc_error":null,"error":null,"result_sha256":"ab"},
  {"seq":1,"label":"danger","rep":0,"worker":0,"method":"tools/call","tool":"danger","jsonrpc_id":4,
   "sent_ms":60,"elapsed_ms":9,"wall_ms":1794252761860,"http_status":403,"outcome":"ask",
   "reason_code":"arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3","approval_id":"01jbb3x7k2m9q4r8s6t0v1w2y3",
   "jsonrpc_error":null,"error":null,"result_sha256":"cd"},
  {"seq":2,"label":"stopped","rep":0,"worker":0,"method":"initialize","tool":null,"jsonrpc_id":5,
   "sent_ms":70,"elapsed_ms":3,"wall_ms":1794252761870,"http_status":200,"outcome":"denied",
   "reason_code":"arc_stop_agent","approval_id":null,
   "jsonrpc_error":{"code":-32050,"message":"Fort Warden: agent stopped (arc_stop_agent)","data":{"reason_code":"arc_stop_agent"}},
   "error":null,"result_sha256":"ef"},
  {"seq":3,"label":"raw","rep":0,"worker":0,"method":"tools/list","tool":null,"jsonrpc_id":6,
   "sent_ms":80,"elapsed_ms":2,"wall_ms":1794252761880,"http_status":401,"outcome":"error",
   "reason_code":null,"approval_id":null,"jsonrpc_error":null,
   "error":{"kind":"http","errno":null,"detail":"401 relay_attest_missing"},"result_sha256":"01"}]}"#;

#[test]
fn a_script_serialises_to_format_version_1() {
    let s = Script::new("echo")
        .call("allow", "echo", &json!({"text": "hi"}))
        .step(json!({"wait_signal": "stopped", "timeout_ms": 30000}))
        .without_session();
    let v: Value = serde_json::from_str(&s.to_json()).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["run_id"], "${run_id}");
    assert_eq!(v["server"], "echo");
    assert_eq!(v["session"], json!({"initialize": false}));
    assert_eq!(
        v["steps"][0],
        json!({"label": "allow", "call": "echo", "args": {"text": "hi"}})
    );
    assert_eq!(v["steps"][1]["wait_signal"], "stopped");
    let argv = s.argv(&[("run_id", "r1")]);
    assert_eq!(
        &argv[..4],
        ["/usr/local/bin/python3.12", "-I", "/app/driver.py", "run"]
    );
    assert_eq!(&argv[6..], ["--set", "run_id=r1"]);
    assert_eq!(report_argv("r1").last().map(String::as_str), Some("r1"));
}

#[test]
fn a_recorded_report_parses() {
    let r = Report::parse(RECORDED).unwrap();
    assert_eq!((r.run_id.as_str(), r.results.len()), ("r1", 4));
    assert_eq!(r.one("echo").unwrap().outcome, Outcome::Allowed);
    let ask = r.one("danger").unwrap();
    assert_eq!(
        (ask.outcome, ask.approval_id.as_deref()),
        (Outcome::Ask, Some("01jbb3x7k2m9q4r8s6t0v1w2y3"))
    );
    let stopped = r.one("stopped").unwrap();
    assert_eq!(stopped.reason_code.as_deref(), Some("arc_stop_agent"));
    assert_eq!(stopped.jsonrpc_error.as_ref().unwrap()["code"], -32050);
    let raw = r.one("raw").unwrap();
    assert_eq!((raw.outcome, raw.http_status), (Outcome::Error, Some(401)));
    assert!(r.one("missing").is_err());
}

#[test]
fn an_unknown_outcome_is_an_error() {
    let bad = RECORDED.replacen("\"outcome\":\"allowed\"", "\"outcome\":\"maybe\"", 1);
    assert!(Report::parse(&bad).unwrap_err().contains("unknown outcome"));
}

#[test]
fn a_refused_script_is_never_an_empty_pass() {
    let refused = r#"{"run_id":"x","script":"inline","started_wall_ms":0,"counts":{},"results":[],
        "error":{"kind":"script_invalid","errno":null,"detail":"steps[0]: exactly one step kind"}}"#;
    let got = run(
        |_| Ok(refused.replace('\n', " ")),
        &Script::new("echo"),
        &[],
    );
    assert!(got.unwrap_err().contains("script_invalid"));
    // A run the driver stopped at a signal that never came is a failure too.
    let stopped = r#"{"run_id":"x","script":"inline","started_wall_ms":0,"counts":{"error":1},
        "results":[{"seq":0,"label":null,"rep":0,"worker":0,"outcome":"error",
        "error":{"kind":"signal_timeout","errno":null,"detail":"no signal 'stopped' within 20 ms"}}],
        "error":{"kind":"signal_timeout","errno":null,"detail":"no signal 'stopped' within 20 ms"}}"#;
    let got = run(
        |_| Ok(stopped.replace('\n', " ")),
        &Script::new("echo"),
        &[],
    );
    assert!(got.unwrap_err().contains("signal_timeout"));
    assert!(run(|_| Ok(String::new()), &Script::new("echo"), &[]).is_err());
    assert!(Script::from_json(r#"{"version":2}"#).is_err());
}
