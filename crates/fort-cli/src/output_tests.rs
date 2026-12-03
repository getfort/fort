#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use fort_proto::v1::{GetStatsResponse, HealthResponse, ServingStatus, StateCount};
use serde_json::json;

use super::*;

fn printer(format: OutputFormat, quiet: bool) -> (Printer, Arc<Mutex<Vec<u8>>>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink: Sink = buf.clone();
    (Printer::new(format, quiet, false, sink), buf)
}

fn text(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(buf.lock().unwrap().clone()).unwrap()
}

fn stats() -> GetStatsResponse {
    GetStatsResponse {
        agents_by_state: vec![
            StateCount {
                state: "running".into(),
                count: 2,
            },
            StateCount {
                state: "stopped".into(),
                count: 0,
            },
        ],
        projects: 1,
        approvals_pending: 0,
        ..GetStatsResponse::default()
    }
}

#[test]
fn proto_names_resolve() {
    for name in PROTO_NAMES {
        assert!(
            pool().unwrap().get_message_by_name(name).is_some(),
            "{name}"
        );
    }
}

#[test]
fn output_formats() {
    // json: camelCase, default values omitted.
    let v = json_value(&stats()).unwrap();
    assert_eq!(
        v,
        json!({"agentsByState": [{"state": "running", "count": 2}, {"state": "stopped"}], "projects": 1})
    );
    let (p, buf) = printer(OutputFormat::Json, false);
    p.message(&stats(), |_| Table::default()).unwrap();
    insta::assert_snapshot!("stats_json", text(&buf));

    let (p, buf) = printer(OutputFormat::Yaml, false);
    p.message(&stats(), |_| Table::default()).unwrap();
    insta::assert_snapshot!("stats_yaml", text(&buf));

    // NDJSON: one compact line per stream message; YAML: one document each.
    let health = HealthResponse {
        status: ServingStatus::Serving.into(),
        version: "0.1.0".into(),
        boot_id: String::new(),
    };
    let (p, buf) = printer(OutputFormat::Json, false);
    p.stream_item(&health, |_| String::new()).unwrap();
    p.stream_item(&health, |_| String::new()).unwrap();
    insta::assert_snapshot!("health_ndjson", text(&buf));
    let (p, buf) = printer(OutputFormat::Yaml, false);
    p.stream_item(&health, |_| String::new()).unwrap();
    assert!(text(&buf).starts_with("---\n"));

    // Table: aligned, trailing spaces trimmed.
    let (p, buf) = printer(OutputFormat::Table, false);
    p.message(&stats(), |s| {
        s.agents_by_state
            .iter()
            .fold(Table::new(&["STATE", "COUNT"]), |t, c| {
                t.row([c.state.clone(), c.count.to_string()])
            })
    })
    .unwrap();
    assert_eq!(text(&buf), "STATE    COUNT\nrunning  2\nstopped  0\n");

    // Quiet prints nothing on success.
    let (p, buf) = printer(OutputFormat::Json, true);
    p.message(&stats(), |_| Table::default()).unwrap();
    assert!(text(&buf).is_empty());
}

#[test]
fn yaml_quotes_what_would_change_type() {
    let v = json!({
        "plain": "sre-agent",
        "reserved": "yes",
        "number": "1.5",
        "colon": "a: b",
        "lead": " x",
        "empty": "",
        "list": ["one", {"k": "v", "n": 2}],
        "nested": {"inner": true},
        "none": [],
    });
    insta::assert_snapshot!("yaml_quoting", yaml(&v));
}

#[test]
fn yaml_escapes_characters_yaml_forbids() {
    // DEL, C1 (incl. NEL), C0, U+FFFE and U+FFFF must never appear literally.
    let s = "a\u{7F}b\u{80}\u{85}\u{9F}c\u{1}\u{1B}\u{FFFE}\u{FFFF}\"\\\n\t\r é 😀";
    let out = yaml(&json!({ "k": s }));
    let quoted = out.strip_prefix("k: ").unwrap().trim_end_matches('\n');
    assert!(
        quoted.chars().all(
            |c| matches!(c, ' '..='~' | '\u{A0}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}')
                || u32::from(c) >= 0x1_0000
        ),
        "{quoted:?}"
    );
    // The escapes are JSON's too, so a JSON decode of the scalar gives the string back.
    assert_eq!(serde_json::from_str::<String>(quoted).unwrap(), s);
}

#[test]
fn yaml_strings_never_change_type() {
    for s in [
        ".nan",
        ".inf",
        "0b10",
        "2026-11-01",
        "12:30",
        "~",
        "Yes",
        "0o7",
        "1e3",
        "-",
    ] {
        let out = yaml(&json!({ "k": s }));
        assert_eq!(
            out,
            format!("k: {}\n", serde_json::to_string(s).unwrap()),
            "{s}"
        );
    }
}

#[test]
fn table_header_is_bold_only_with_color() {
    let t = Table::new(&["A"]).row(["x"]);
    assert_eq!(t.render(false), "A\nx\n");
    assert_eq!(t.render(true), "\x1b[1mA\x1b[0m\nx\n");
}

#[test]
fn clean_escapes_design_03_step_2_set() {
    // contract: APR-008
    for c in [
        '\u{1b}',
        '\u{7f}',
        '\u{9b}',
        '\u{ad}',
        '\u{61c}',
        '\u{200b}',
        '\u{200e}',
        '\u{202e}',
        '\u{2028}',
        '\u{2066}',
        '\u{2069}',
        '\u{feff}',
        '\u{fe0f}',
        '\u{e0041}',
        '\u{1d173}',
    ] {
        let s = format!("a{c}b");
        let out = clean(&s);
        assert!(!out.contains(c), "{:x} kept", u32::from(c));
        assert_eq!(out, format!("a\\u{{{:x}}}b", u32::from(c)));
    }
    assert_eq!(clean("tab\tnew\nline é ✓"), "tab\tnew\nline é ✓");
}

#[test]
fn json_and_yaml_output_escape_the_hidden_set() {
    // contract: APR-008
    let s = "a\u{9b}b\u{202e}c\u{200b}d\u{e0041}e";
    let v = json!({"x": s});
    for format in [OutputFormat::Json, OutputFormat::Yaml] {
        let (p, buf) = printer(format, false);
        p.value(&v, &Table::default()).unwrap();
        let out = text(&buf);
        for c in ['\u{9b}', '\u{202e}', '\u{200b}', '\u{e0041}'] {
            assert!(!out.contains(c), "{format:?}: {out}");
        }
        if format == OutputFormat::Json {
            let back: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(back, v, "the same value");
        }
    }
}
