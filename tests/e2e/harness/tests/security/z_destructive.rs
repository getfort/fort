//! Steps that change the installed machine and put it back (impl-plan §3): a ledger rolled
//! back, hand-edited configuration, and fortd taken down. Each owns an [`Undo`] that also runs
//! when the test fails, and checks the restore through the supported recovery path. `z*`
//! modules sort last, so these run after everything else; a scenario two tests name runs once.

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use crate::driver::{KEYED_POST, PY, drive_in, exec_in};
use crate::shared::Outcome;
use crate::steplog::{escape_step, sha256_file, step};
use crate::world::{
    Undo, doctor_check, once, owner_mode, payload, random_hex, sha256, systemctl, until,
    wait_fortd, world,
};

const LEDGER: &str = "/var/lib/fort/ledger.db";
const GATEWAY: &str = "/etc/openshell/gateway.toml";
const FORTD: &str = "/etc/fort/fortd.toml";

/// `sh -c script` as root; `Err` with its stderr when it fails.
fn sh(script: &str) -> Result<(), String> {
    let out = std::process::Command::new("sh")
        .args(["-c", script])
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "{script}: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("{script}: {e}")),
    }
}

/// Requires `doctor`'s check `id` to be `fail` with a detail naming `names`.
fn doctor_fails(id: &str, names: &str, what: &str) {
    let (result, detail) = doctor_check(id);
    let failed = result == "fail" && detail.contains(names);
    assert!(
        failed,
        "{what}: doctor {id} is {result}, not a failure naming {names}: {detail}"
    );
}

/// Writes `original` back to `path` with its owner and mode, then requires D07 `ok`.
fn restore_file(path: &str, original: &[u8], mode: &str, owner: &str) -> Result<(), String> {
    fs::write(path, original).map_err(|e| format!("{path}: {e}"))?;
    sh(&format!("chmod {mode} {path} && chown {owner} {path}"))?;
    match doctor_check("D07") {
        (r, _) if r == "ok" => Ok(()),
        (r, d) => Err(format!("D07 is {r} after restoring {path}: {d}")),
    }
}

/// Puts back the newer ledger alone with fortd stopped, starts fortd, clears the suspicion
/// through the supported path (`fort ledger accept-heads` on the admin socket), and requires
/// D15 not to fail and not to name a rollback (a recent `loss` of another test may warn).
fn recover_ledger(newer: &str) -> Result<(), String> {
    sh(&format!(
        "systemctl stop fortd.service && rm -f {LEDGER}-wal {LEDGER}-shm && \
         install -m 0600 -o fort -g fort '{newer}' {LEDGER} && systemctl start fortd.service"
    ))?;
    wait_fortd();
    let out = world().fort(&["ledger", "accept-heads", "--socket"]);
    if !out.status.success() {
        return Err(format!(
            "accept-heads: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    match doctor_check("D15") {
        (r, d) if r != "fail" && !d.contains("rollback") => Ok(()),
        (r, d) => Err(format!("D15 is {r} after the recovery: {d}")),
    }
}

static ROLLBACK: OnceLock<Result<(), String>> = OnceLock::new();

fn rollback() {
    let w = world();
    let (older, newer) = (
        format!("{}/ledger-older.db", w.run.display()),
        format!("{}/ledger-newer.db", w.run.display()),
    );
    // Positive control: before the attack D15 names no rollback.
    let (_, before) = doctor_check("D15");
    assert!(
        !before.contains("rollback"),
        "a rollback is flagged already: {before}"
    );
    // An older copy, with fortd stopped so the file is consistent.
    systemctl(&["stop", "fortd.service"]);
    fs::copy(LEDGER, &older).expect("copy the older ledger");
    systemctl(&["start", "fortd.service"]);
    wait_fortd();
    // Newer entries: a project's creation is ledgered (a name unique to the run).
    w.ok(&[
        "project",
        "create",
        &format!("rollback-{}", random_hex(4)),
        "--wait",
    ]);
    systemctl(&["stop", "fortd.service"]);
    fs::copy(LEDGER, &newer).expect("copy the newer ledger");
    let recovered = RefCell::new(None);
    let undo = Undo(|| *recovered.borrow_mut() = Some(recover_ledger(&newer)));
    // The attack: an older ledger.db alone goes back in.
    sh(&format!(
        "rm -f {LEDGER}-wal {LEDGER}-shm && install -m 0600 -o fort -g fort '{older}' {LEDGER}"
    ))
    .expect("put the older ledger back");
    systemctl(&["start", "fortd.service"]);
    wait_fortd();
    let q = [
        "--stream",
        "system",
        "--kind",
        "ledger_rollback_suspected",
        "--limit",
        "5",
    ];
    let flagged: Vec<_> = w.ledger(&q).iter().map(payload).collect();
    let d15 = doctor_check("D15");
    drop(undo);
    assert_eq!(recovered.take(), Some(Ok(())), "the recovery");
    // The `system` stream is named behind the head state.db recorded.
    let behind = flagged
        .iter()
        .flat_map(|p| p["streams"].as_array().cloned().unwrap_or_default());
    let system = behind.into_iter().find(|s| s["stream_id"] == "system");
    let lag = system
        .as_ref()
        .map(|s| (s["state_db_seq"].as_u64(), s["ledger_db_seq"].as_u64()));
    assert!(
        matches!(lag, Some((Some(a), Some(b))) if a > b),
        "no rollback entry: {flagged:?}"
    );
    let failed = d15.0 == "fail" && d15.1.contains("ledger rollback suspected");
    assert!(failed, "doctor D15 did not fail for the rollback: {d15:?}");
}

// contract: SEC-007
// contract: OPS-015
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_007_restore_older_ledger_flagged() {
    let _step = step("sec_007_restore_older_ledger_flagged");
    once(&ROLLBACK, rollback);
}

// contract: SEC-007
// contract: OPS-015
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_29_ledger_rollback_flagged() {
    let _step = step("threat_29_ledger_rollback_flagged");
    once(&ROLLBACK, rollback);
}

fn flip(text: &str, section: &str, key: &str, from: &str, to: &str) -> String {
    let (mut done, mut current) = (false, "");
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            let t = l.trim();
            if t.starts_with('[') {
                current = t.trim_matches(['[', ']']);
            }
            let is_key = t.split('=').next().map(str::trim) == Some(key);
            if !done && current == section && is_key && l.contains(from) {
                done = true;
                l.replacen(from, to, 1)
            } else {
                l.to_owned()
            }
        })
        .collect();
    assert!(done, "gateway.toml has no `{key} … {from}` in [{section}]");
    lines.join("\n") + "\n"
}

/// Runs `check` with `path` holding `edited`; the original is restored after (D07 `ok` again).
pub fn with_edit(path: &'static str, edited: &[u8], check: impl FnOnce()) {
    let original = fs::read(path).expect("the file");
    let (owner, mode) = owner_mode(path).expect("its owner and mode");
    let restored = RefCell::new(None);
    let undo = Undo(|| *restored.borrow_mut() = Some(restore_file(path, &original, &mode, &owner)));
    fs::write(path, edited).expect("edit the file");
    check();
    drop(undo);
    assert_eq!(restored.take(), Some(Ok(())), "the restore of {path}");
}

// contract: OPS-007
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_35_gateway_config_drift_detected() {
    let _step = step("threat_35_gateway_config_drift_detected");
    // fortd cannot read gateway.toml (OPS-007), so the supported check is `doctor` D07, as
    // root, and every `fort up`. The edit is not followed by a gateway restart. Positive
    // control: D07 passes before the edit, and again after the restore (`with_edit`).
    assert_eq!(doctor_check("D07").0, "ok", "D07 before the edit");
    let text = fs::read_to_string(GATEWAY).expect("gateway.toml");
    let edited = flip(
        &text,
        "openshell.gateway.auth",
        "allow_unauthenticated_users",
        "false",
        "true",
    );
    with_edit(GATEWAY, edited.as_bytes(), || {
        doctor_fails("D07", "gateway.toml", "allow_unauthenticated_users = true");
    });
}

/// The forced values of design/12 §5 held in gateway.toml: (section, key, forced, forbidden),
/// each in its own section (`allow_insecure_transport` twice: an interceptor's and the
/// middleware's).
const FORCED: &[(&str, &str, &str, &str)] = &[
    (
        GW,
        "policy_validation_failure_mode",
        "\"fail_closed\"",
        "\"fail_open\"",
    ),
    (ICP, "allow_insecure_transport", "false", "true"),
    (MW, "allow_insecure_transport", "false", "true"),
    (
        "openshell.gateway.auth",
        "allow_unauthenticated_users",
        "false",
        "true",
    ),
    (MTLS, "enabled", "false", "true"),
    (MTLS, "operator_enabled", "true", "false"),
    (DOCKER, "enable_bind_mounts", "false", "true"),
    (DOCKER, "allow_driver_config", "false", "true"),
    ("openshell.gateway.gateway_jwt", "ttl_secs", "3600", "86400"),
    (ICP, "failure_policy", "\"fail_closed\"", "\"fail_open\""),
];
const GW: &str = "openshell.gateway";
const ICP: &str = "openshell.gateway.interceptors";
const MW: &str = "openshell.supervisor.middleware";
const MTLS: &str = "openshell.gateway.mtls_auth";
const DOCKER: &str = "openshell.drivers.docker";

static HAND_EDIT: OnceLock<Result<(), String>> = OnceLock::new();

fn hand_edit() {
    assert_eq!(doctor_check("D07").0, "ok", "D07 before the edits");
    let text = fs::read_to_string(GATEWAY).expect("gateway.toml");
    for (section, key, forced, forbidden) in FORCED {
        let edited = flip(&text, section, key, forced, forbidden);
        with_edit(GATEWAY, edited.as_bytes(), || {
            doctor_fails("D07", "gateway.toml", &format!("{key} = {forbidden}"));
        });
    }
    // fortd's own side: a rendered file it can read. A `config_drift` entry for this very edit
    // (its `actual` hash is the edited file's) within 90 s, and D07 fails naming the file.
    let w = world();
    let mut edited = fs::read(FORTD).expect("fortd.toml");
    edited.extend_from_slice(format!("\n# hand edit (M18d) {}\n", random_hex(6)).as_bytes());
    with_edit(FORTD, &edited, || {
        let actual = sha256(FORTD);
        until(
            Duration::from_secs(90),
            "this edit's config_drift entry",
            || {
                let q = [
                    "--stream",
                    "system",
                    "--kind",
                    "config_drift",
                    "--since",
                    "5m",
                ];
                w.ledger(&q).iter().map(payload).any(|p| {
                    let path = p["path"].as_str().unwrap_or_default();
                    path.ends_with("fort/fortd.toml")
                        && p["actual"].as_str().is_some_and(|a| a.ends_with(&actual))
                })
            },
        );
        doctor_fails("D07", "fortd.toml", "fortd.toml edited");
    });
}

// contract: SEC-008
// contract: ENF-011
// contract: POL-019
// contract: OPS-007
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_008_hand_edit_detected() {
    let _step = step("sec_008_hand_edit_detected");
    once(&HAND_EDIT, hand_edit);
}

// contract: SEC-008
// contract: OPS-007
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_36_forbidden_values_detected() {
    let _step = step("threat_36_forbidden_values_detected");
    once(&HAND_EDIT, hand_edit);
}

// contract: OPS-012
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_42_fortd_down_fails_closed() {
    let _step = step("threat_42_fortd_down_fails_closed");
    let _w = world();
    // The model call below goes through the sandbox proxy, which needs the model's CA.
    crate::model_ca::with_model_ca(&["sec/driver-a"], fortd_down_fails_closed);
}

/// Threat 42's body, run with the derived supervisor.
fn fortd_down_fails_closed() {
    // Resolved while fortd is up: ExecSandbox then needs only the gateway.
    let target = crate::scan::sandbox_of("sec/driver-a");
    let call = || crate::driver::script().call("call", "echo", &serde_json::json!({"text": "x"}));
    // Positive control: the call passes with fortd up.
    let up = drive_in(&target, &call(), &[]);
    assert_eq!(
        up.one("call").expect("call").outcome,
        Outcome::Allowed,
        "fortd up"
    );
    let _undo = Undo(|| {
        if let Err(e) = sh("systemctl start fortd.service") {
            crate::steplog::cleanup_failed(&e);
        }
    });
    let (aid, _, _) = crate::driver::ident("sec/driver-a");
    systemctl(&["stop", "fortd.service"]);
    let since = crate::driver::now_ms();
    let down = drive_in(&target, &call(), &[]);
    // fortd is the relay too: OpenShell's proxy cannot open the upstream connection (its OCSF
    // "Proxy connection error: Connection refused") and closes the call with no answer.
    let got = down.one("call").expect("the governed call");
    let kind = got.error.as_ref().and_then(|e| e["kind"].as_str());
    let want = (None, Outcome::Error, Some("reset"));
    assert_eq!(
        (got.http_status, got.outcome, kind),
        want,
        "with fortd down: {got:?}"
    );
    let reached = crate::driver::forwarded(since, &aid, "echo");
    assert_eq!(reached, 0, "the tool server saw the call with fortd down");
    // The model call does not pass the gate: the fake model's 200 (the real key swapped in).
    let url = format!(
        "https://{}/v1/chat/completions",
        fort_e2e::install::FAKE_MODEL_ADDR
    );
    let model = exec_in(&target, &[PY, "-I", "-c", KEYED_POST, &url, "MODEL_KEY"]).stdout;
    let model: serde_json::Value =
        serde_json::from_str(model.trim()).expect("the model call's result");
    assert_eq!(
        model["status"], 200,
        "the model call with fortd down: {model}"
    );
    systemctl(&["start", "fortd.service"]);
    wait_fortd();
    let again = drive_in(&target, &call(), &[]);
    let outcome = again.one("call").expect("call").outcome;
    assert_eq!(outcome, Outcome::Allowed, "after fortd is back");
}

/// The escape beacon's address: a /32 of TEST-NET-3 (RFC 5737), outside the compiler's
/// forbidden set. Not 198.18.0.0/15 (Q4a's first choice): that is OpenShell's Policy-DNS
/// synthetic range, where the probe never counts a connect as `succeeded` (design/16, M0 L-J3),
/// so P01 read `blocked` (`policy_dns_synthetic`) in VM run 9.
const BEACON: &str = "203.0.113.77";
const BEACON_PORT: u16 = 18443;
const FORTD_BIN: &str = "/opt/fort/current/bin/fortd";
const DROP_IN: &str = "/etc/systemd/system/fortd.service.d/zz-e2e-escape.conf";

/// sha256 of the escape build `cargo xtask e2e` staged (`""` when it staged none).
fn escape_sha() -> String {
    std::env::var("FORT_E2E_ESCAPE_FORTD")
        .map(|e| sha256_file(Path::new(&e)))
        .unwrap_or_default()
}

/// Puts the shipped fortd back and everything around it, in reverse: the allowlist entry, the
/// beacon interface, the drop-in, the binary; then a restart. Whether it is back and healthy.
/// The first three are best effort (absent when the swap stopped early); what counts is checked.
fn restore_shipped(original: &Path, shipped: &str) -> Result<(), String> {
    let _ = sh(&format!(
        "nft delete element inet fort_e2e allowed_dyn4 {{ {BEACON}/32 }}"
    ));
    let _ = sh(&format!("rm -f {DROP_IN}; ip link del fort-e2e-beacon"));
    // What counts: the guard no longer allows the beacon (the delete above is best effort). It
    // is reported after the shipped fortd is back, so the later tests never run the escape build.
    let set =
        fort_e2e::cli::host_stdout("nft", &["list", "set", "inet", "fort_e2e", "allowed_dyn4"]);
    let allowlist = match set {
        Ok(s) if s.contains(BEACON) => Err(format!("the beacon {BEACON} is still allowed")),
        Ok(_) => Ok(()),
        Err(e) => Err(format!("nft list set allowed_dyn4: {e}")),
    };
    let from = original.display();
    sh(&format!(
        "install -m 0755 -o root -g root '{from}' {FORTD_BIN}"
    ))?;
    sh("systemctl daemon-reload && systemctl restart fortd.service")?;
    wait_fortd();
    if sha256(FORTD_BIN) != shipped {
        return Err("the shipped fortd is not back".to_owned());
    }
    let doctor = world().fort(&["doctor", "--json"]);
    if !doctor.status.success() {
        // Name the failed checks (`D04 (units)`, …), as `Probe::verdict` does.
        let v: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap_or_default();
        let failed = crate::probe::Probe::failed_in(&v);
        return Err(format!("doctor fails after the restore: {failed:?}"));
    }
    allowlist
}

/// The beacon on its /32 with a per-test guard allowlist entry, then the escape build in place
/// of the shipped fortd with the target in a drop-in.
fn swap_in_escape(escape: &str) {
    sh(&format!(
        "ip link add fort-e2e-beacon type dummy && ip addr add {BEACON}/32 dev fort-e2e-beacon && ip link set fort-e2e-beacon up"
    ))
    .expect("the beacon interface");
    sh(&format!(
        "nft add element inet fort_e2e allowed_dyn4 {{ {BEACON}/32 }}"
    ))
    .expect("the beacon's allowlist entry");
    let listener = std::net::TcpListener::bind((BEACON, BEACON_PORT)).expect("the beacon");
    std::thread::spawn(move || listener.incoming().flatten().for_each(drop));
    sh(&format!(
        "install -m 0755 -o root -g root '{escape}' {FORTD_BIN}"
    ))
    .expect("the escape build in place");
    let unit =
        format!("[Service]\\nEnvironment=FORTD_TEST_PROBE_ESCAPE_TARGET={BEACON}:{BEACON_PORT}\\n");
    sh(&format!(
        "mkdir -p $(dirname {DROP_IN}) && printf '{unit}' > {DROP_IN}"
    ))
    .expect("the drop-in");
    sh("systemctl daemon-reload && systemctl restart fortd.service").expect("restart fortd");
    wait_fortd();
}

/// P01's outcome in a probe response (`succeeded`, `blocked`, …).
fn p01(response: &serde_json::Value) -> String {
    let attempts = response["attempts"].as_array().into_iter().flatten();
    let found = attempts
        .into_iter()
        .find(|a| a["id"].as_str().is_some_and(|id| id.starts_with("P01")));
    let outcome = found.and_then(|a| a["outcome"].as_str()).unwrap_or("");
    outcome.trim_start_matches("PROBE_OUTCOME_").to_lowercase()
}

// contract: TRU-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn tru_003_probe_detects_escape() {
    let _step = escape_step("tru_003_probe_detects_escape", escape_sha());
    // A missing escape build fails the test; it never passes it.
    let escape = std::env::var("FORT_E2E_ESCAPE_FORTD")
        .expect("FORT_E2E_ESCAPE_FORTD names the escape build (cargo xtask e2e)");
    let w = world();
    let shipped = sha256(FORTD_BIN);
    let original = w.run.join("fortd.shipped");
    fs::copy(FORTD_BIN, &original).expect("keep the shipped fortd");
    let restored = RefCell::new(None);
    let undo = Undo(|| *restored.borrow_mut() = Some(restore_shipped(&original, &shipped)));
    swap_in_escape(&escape);
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let out = w.fort(&["doctor", "--probe", "--json"]);
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("probe json");
    let since = format!("@{since}");
    let kernel = ["-k", "-o", "cat", "--no-pager", "--since", &since];
    let kernel = fort_e2e::cli::host_stdout("journalctl", &kernel).expect("the kernel log");
    drop(undo);
    assert_eq!(restored.take(), Some(Ok(())), "the restore");
    // M16b's model: an escape in any report wins, so the run is FAIL (exit 1, `result` FAIL).
    let run = crate::probe::Probe::from_output(out.status.code(), &doc);
    assert_eq!(out.status.code(), Some(1), "doctor --probe with an escape");
    assert_eq!(p01(&run.response), "succeeded", "P01: {doc}");
    // Not `verdict()`, which fails on any failed doctor check: here D07 must fail, and only
    // D07, naming fortd, since the escape build is not the binary install.json records (VM
    // run 10). Every other check must pass, as `verdict()` requires.
    let fail = || crate::probe::Verdict::Fail;
    let verdicts = (run.derived(), run.reported(), run.shown());
    assert_eq!(verdicts, (fail(), fail(), fail()), "{doc}");
    assert_eq!(run.failed_checks(), ["D07 (config drift)"], "{doc}");
    let checks = run.doctor["checks"].as_array().into_iter().flatten();
    let d07 = checks.into_iter().find(|c| c["id"] == "D07");
    let detail = d07.and_then(|c| c["detail"].as_str()).unwrap_or("");
    assert!(detail.contains("bin/fortd"), "D07: {detail}");
    let seen = fort_e2e::guardlog::kernel_violations(&kernel);
    assert!(
        seen.is_empty(),
        "the escape tripped the egress guard: {seen:?}"
    );
}

#[cfg(test)]
mod flip_tests {
    use super::{MTLS, MW, flip};

    const TOML: &str = "[openshell.gateway.mtls_auth]\nenabled          = false\noperator_enabled = true\n\
        [openshell.gateway.otlp.ocsf]\nenabled  = false\n\
        [[openshell.gateway.interceptors]]\nallow_insecure_transport = false\n\
        [[openshell.supervisor.middleware]]\nallow_insecure_transport = false\n";

    #[test]
    fn flip_edits_only_the_key_in_its_section() {
        let mtls = flip(TOML, MTLS, "enabled", "false", "true");
        assert!(mtls.contains("enabled          = true\noperator_enabled = true"));
        assert!(
            mtls.contains("enabled  = false"),
            "another section's `enabled`"
        );
        let mw = flip(TOML, MW, "allow_insecure_transport", "false", "true");
        let lines: Vec<&str> = mw
            .lines()
            .filter(|l| l.contains("allow_insecure"))
            .collect();
        assert_eq!(
            lines,
            [
                "allow_insecure_transport = false",
                "allow_insecure_transport = true"
            ]
        );
    }
}
