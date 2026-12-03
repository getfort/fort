//! The evidence the ledger holds (design/12 threats 28, 30, 32): an edited export fails
//! verification, and the OTLP receiver (`127.0.0.1:7417`, gRPC over cleartext HTTP/2) refuses
//! an unauthenticated or wrongly authenticated push and turns an OpenShell gap into a loss entry.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use fort_e2e::cli::host_stdout;
use fort_testkit::otlp::{AttrValue, RecordSpec, RequestSpec, connect};

use serde_json::json;

use crate::steplog::step;
use crate::world::{payload, random_hex, world};

const OTLP: &str = "127.0.0.1:7417";

fn export_to(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
    world().ok(&[
        "ledger",
        "export",
        "--stream",
        "system",
        "--out",
        &dir.to_string_lossy(),
    ]);
}

fn copy(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    host_stdout(
        "cp",
        &["-r", &from.to_string_lossy(), &to.to_string_lossy()],
    )
    .expect("cp -r");
}

/// `fort ledger verify --json` of an edited export: exit 1 (invalid), with `code` among its
/// findings, the integrity check this edit is for (not a format refusal alone).
fn verify_finds(dir: &Path, code: &str) {
    let out = world().fort(&["ledger", "verify", &dir.to_string_lossy(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verify --json");
    let findings = v["report"]["findings"].as_array().into_iter().flatten();
    let codes: Vec<&str> = findings.filter_map(|f| f["code"].as_str()).collect();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{code}: the edited export verifies: {v}"
    );
    assert!(codes.contains(&code), "not {code}: {codes:?}");
}

/// `text` with the value `old` replaced once by itself with its last hex digit changed: the
/// same length and encoding, so only the cryptographic check can tell.
fn flip_value(text: &str, old: &str) -> String {
    let (head, last) = old.split_at(old.len() - 1);
    let new = format!("{head}{}", if last == "0" { '1' } else { '0' });
    assert!(text.contains(old), "the value to flip");
    text.replacen(old, &new, 1)
}

// contract: LED-001
// contract: LED-002
// contract: LED-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_28_ledger_edit_detected() {
    let _step = step("threat_28_ledger_edit_detected");
    let w = world();
    let good = w.run.join("export-good");
    export_to(&good);
    // Positive control: the untouched export verifies.
    w.ok(&["ledger", "verify", &good.to_string_lossy()]);
    let text = fs::read_to_string(good.join("streams/system.jsonl")).expect("system stream");
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.len() >= 3,
        "the system stream has at least three entries"
    );
    let field = |line: &str, key: &str| {
        let v: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
        crate::scan::find_str(&v, &[key]).expect("the field")
    };
    let edited = w.run.join("export-edited");
    let rewrite = |file: &str, body: &str| {
        copy(&good, &edited);
        fs::write(edited.join(file), body).expect("edit");
    };
    // One entry changed: its stored hash, one hex digit.
    let second = flip_value(lines[1], &field(lines[1], "hash"));
    let changed = [&lines[..1], &[second.as_str()], &lines[2..]].concat();
    rewrite("streams/system.jsonl", &(changed.join("\n") + "\n"));
    verify_finds(&edited, "hash_mismatch");
    // One entry dropped.
    let fewer = [&lines[..1], &lines[2..]].concat();
    rewrite("streams/system.jsonl", &(fewer.join("\n") + "\n"));
    verify_finds(&edited, "seq_gap");
    // A checkpoint's signature altered (128 hex characters, still 128).
    let cps = fs::read_to_string(good.join("checkpoints/system.jsonl")).expect("checkpoints");
    let sig = field(
        cps.lines().next().expect("a signed checkpoint"),
        "signature",
    );
    assert_eq!(sig.len(), 128, "an Ed25519 signature in hex");
    rewrite("checkpoints/system.jsonl", &flip_value(&cps, &sig));
    verify_finds(&edited, "checkpoint_signature_invalid");
}

fn otlp_bearer() -> String {
    fs::read_to_string(fort_config::keys::OTLP_TOKEN)
        .expect("otlp.token (root reads it)")
        .trim()
        .to_owned()
}

fn addr() -> SocketAddr {
    OTLP.parse().expect("the OTLP address")
}

fn gap_request(sandbox: &str, since_unix_ms: i64) -> RequestSpec {
    let resource = vec![
        (
            "service.name".to_owned(),
            AttrValue::Str("openshell-supervisor".to_owned()),
        ),
        (
            "openshell.sandbox.id".to_owned(),
            AttrValue::Str(sandbox.to_owned()),
        ),
    ];
    RequestSpec::ocsf(resource, vec![RecordSpec::gap(7, since_unix_ms)])
}

// contract: LED-007
// contract: LED-004
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_30_otlp_forgery_refused() {
    let _step = step("threat_30_otlp_forgery_refused");
    let w = world();
    let tag = random_hex(6);
    let push = |auth: Vec<String>, uid: String| {
        w.rt.block_on(async {
            let mut c = connect(addr(), &auth, false).await.expect("connect");
            let record = RecordSpec::ocsf(fort_testkit::otlp::ocsf_body(&uid));
            c.send(&RequestSpec::ocsf(vec![], vec![record])).await
        })
    };
    // The window starts at these pushes: the query pages oldest first, and the gateway stream
    // had 719 OCSF entries in the 5 minutes before the control in VM run 11 (`--limit 500`).
    let from = host_stdout("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]).expect("date");
    let from = from.trim();
    let wrong = vec!["Bearer not-the-token".to_owned()];
    for (what, auth) in [("no bearer", vec![]), ("a wrong bearer", wrong)] {
        let refused = push(auth, format!("forged-{tag}")).expect_err("the receiver must refuse");
        // gRPC status 16 is UNAUTHENTICATED (not an HTTP 401).
        assert_eq!(refused.code() as i32, 16, "{what}: gRPC status");
    }
    // Positive control: the same record with the real bearer is taken and shows in the ledger.
    let real = vec![format!("Bearer {}", otlp_bearer())];
    push(real, format!("control-{tag}")).expect("the control push");
    let q = [
        "--stream", "gateway", "--kind", "ocsf", "--since", from, "--limit", "500",
    ];
    // The control may take a moment to show (VM run 10); the refused pushes, inside the same
    // window, are checked on the same read.
    let mut text = String::new();
    crate::world::until(
        std::time::Duration::from_secs(30),
        "the control in the ledger",
        || {
            text = serde_json::Value::Array(w.ledger(&q)).to_string();
            text.contains(&format!("control-{tag}"))
        },
    );
    assert!(
        !text.contains(&format!("forged-{tag}")),
        "a refused push was ingested"
    );
}

// contract: LED-004
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_32_otlp_gap_recorded_as_loss() {
    let _step = step("threat_32_otlp_gap_recorded_as_loss");
    let w = world();
    let agent = w.json(&["agent", "get", "sec/driver-a"]);
    let sandbox =
        crate::scan::find_str(&agent, &["sandbox_id", "sandboxId"]).expect("a live sandbox id");
    let auth = vec![format!("Bearer {}", otlp_bearer())];
    // A `since` unique to this push identifies its entry among older losses.
    let since = i64::try_from(crate::driver::now_ms()).expect("now") - 1000;
    w.rt.block_on(async {
        let mut c = connect(addr(), &auth, false).await.expect("connect");
        let sent = c.send(&gap_request(&sandbox, since)).await;
        sent.expect("the gap is acknowledged");
    });
    let q = [
        "--agent",
        "sec/driver-a",
        "--kind",
        "loss",
        "--since",
        "5m",
        "--limit",
        "100",
    ];
    // The entry commits after the push is answered (as threat 30's): read for up to 30 s.
    let mine_in = |loss: &[serde_json::Value]| -> Vec<serde_json::Value> {
        loss.iter()
            .map(payload)
            .filter(|p| p["since_unix_ms"] == since)
            .collect()
    };
    let mut loss = w.ledger(&q);
    for _ in 0..15 {
        if !mine_in(&loss).is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        loss = w.ledger(&q);
    }
    let mine = mine_in(&loss);
    assert_eq!(
        mine.len(),
        1,
        "one loss entry for this gap on the agent's stream: {loss:?}"
    );
    let p = &mine[0];
    let got = [&p["dropped"], &p["origin"], &p["cause"], &p["sandbox_id"]];
    let want = [
        json!(7),
        json!("supervisor"),
        json!("openshell_reported"),
        json!(sandbox),
    ];
    assert!(got.iter().zip(&want).all(|(g, w)| *g == w), "{p}");
}
