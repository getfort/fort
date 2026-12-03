//! Evidence: OCSF from the supervisor in the agent's stream (LED-004), an export that verifies
//! offline and catches every tamper (LED-003, LED-014), and a rolled-back `ledger.db` detected
//! (SEC-007).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::ctx::Ctx;
use crate::driver::Outcome;
use crate::ledger::{self, of_kind};
use crate::support::hold::FortdHold;
use crate::support::{self, drive, script};
use crate::util::{Context as _, Res, ensure, random_hex, stdout};

/// The ledger's public key (fort-config `keys::LEDGER_PUB`).
const LEDGER_PUB: &str = "/var/lib/fort/keys/ledger.pub";

/// `led_e2e_otlp_from_supervisor`.
pub fn led_e2e_otlp_from_supervisor(ctx: &mut Ctx) -> Res<()> {
    // contract: LED-004
    let report = drive(ctx, "drv", &script(ctx, "allow_and_l7_deny")?, &[])?;
    ensure(
        report.one("list")?.outcome == Outcome::Allowed,
        "list_deployments was not allowed",
    )?;
    ensure(
        report.one("undeclared")?.outcome == Outcome::Denied,
        "delete_deployment was not denied",
    )?;
    let stream = format!("agent:{}", support::agent_id(ctx, "drv")?);
    let all = ledger::wait_for(
        ctx,
        "drv's OCSF allow and l7-mcp deny",
        Duration::from_secs(30),
        |all| {
            let mine: Vec<_> = all
                .iter()
                .filter(|e| e.stream == stream && e.kind == "ocsf")
                .cloned()
                .collect();
            let o = ledger::ocsf(&mine);
            o.iter()
                .any(|o| o.class_uid == 4002 && o.action == "Allowed")
                && o.iter()
                    .any(|o| o.rule_type == "l7-mcp" && o.action == "Denied")
        },
    )?;
    let records: Vec<&ledger::Entry> = all
        .iter()
        .filter(|e| e.stream == stream && e.kind == "ocsf")
        .collect();
    ensure(records.len() >= 2, "fewer than two OCSF records from drv")?;
    let mut uids: BTreeMap<String, usize> = BTreeMap::new();
    for e in &records {
        ensure(
            e.payload["routing"] == "record_attribute",
            format!("routed by {}", e.payload["routing"]),
        )?;
        *uids
            .entry(
                e.payload["metadata_uid"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
            .or_default() += 1;
    }
    let twice: Vec<_> = uids.iter().filter(|(_, n)| **n > 1).collect();
    ensure(
        twice.is_empty(),
        format!("OCSF records stored twice: {twice:?}"),
    )?;
    // The dedupe itself (LED-004's "Test: OTLP replay"): the same uid again stays one copy.
    let original = records.first().ctx("an OCSF record to replay")?;
    crate::steps::replay::replay_once(ctx, &stream, original)
}

fn joined<'a>(lines: impl Iterator<Item = &'a str>) -> String {
    lines.fold(String::new(), |mut out, l| {
        out.push_str(l);
        out.push('\n');
        out
    })
}

/// `text` without line `n` (0-based).
pub fn delete_line(text: &str, n: usize) -> String {
    joined(
        text.lines()
            .enumerate()
            .filter(|(i, _)| *i != n)
            .map(|(_, l)| l),
    )
}

/// `text` with lines `a` and `b` swapped.
pub fn swap_lines(text: &str, a: usize, b: usize) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    if a < lines.len() && b < lines.len() {
        lines.swap(a, b);
    }
    joined(lines.into_iter())
}

/// One alphanumeric byte changed (a digit or a letter, so the line stays JSON).
fn bumped(b: u8) -> u8 {
    match b {
        b'a' => b'b',
        b'0'..=b'9' => b'0' + (b - b'0' + 1) % 10,
        _ => b'a',
    }
}

/// `text` with one byte of line `n`'s `payload` changed.
pub fn edit_byte(text: &str, n: usize) -> String {
    let edit = |l: &str| {
        let at = l.find("\"payload\"").unwrap_or(0);
        let mut bytes = l.as_bytes().to_vec();
        let i = bytes
            .iter()
            .skip(at)
            .position(u8::is_ascii_alphanumeric)
            .map(|p| p + at);
        if let Some(b) = i.and_then(|i| bytes.get_mut(i)) {
            *b = bumped(*b);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let lines: Vec<String> = text
        .lines()
        .enumerate()
        .map(|(i, l)| if i == n { edit(l) } else { l.to_owned() })
        .collect();
    joined(lines.iter().map(String::as_str))
}

fn middle(t: &str) -> usize {
    t.lines().count() / 2
}

/// A tamper: its name, the change, and the finding it must give.
type Tamper = (&'static str, fn(&str) -> String, &'static str);

/// The three tampers.
const TAMPERS: [Tamper; 3] = [
    ("deleted", |t| delete_line(t, middle(t)), "seq_gap"),
    (
        "swapped",
        |t| swap_lines(t, middle(t), middle(t) + 1),
        "seq_out_of_order",
    ),
    ("edited", |t| edit_byte(t, middle(t)), "hash_mismatch"),
];

/// `fort ledger export --out <dir>` into `<suite>/exports/`; the directory.
fn export_to(ctx: &Ctx, name: &str) -> Res<PathBuf> {
    let out = ctx.artefact(&format!("exports/{name}-{}", random_hex(3)?))?;
    std::fs::create_dir_all(out.parent().ctx("exports")?).ctx("exports dir")?;
    ctx.fort_ok(&["ledger", "export", "--out", &out.to_string_lossy()])?;
    Ok(out)
}

/// `fort ledger verify` offline in the clean `verify` image, no network, only the `fort` binary,
/// the export and the key mounted: exit code and output.
fn verify_offline(ctx: &Ctx, export: &Path) -> Res<(i32, String)> {
    let image = ctx.images.get("verify").ctx("verify image")?;
    let readable = readable_copy(export)?;
    let mount = |src: &str, dst: &str| format!("{src}:{dst}:ro");
    let (fort, x) = (
        mount(&ctx.env.fort, "/fort"),
        mount(&readable.to_string_lossy(), "/x"),
    );
    let key = mount(LEDGER_PUB, "/ledger.pub");
    let args = [
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        &fort,
        "-v",
        &x,
        "-v",
        &key,
        image,
        "/fort",
        "ledger",
        "verify",
        "/x",
        "--key",
        "@/ledger.pub",
    ];
    let out = crate::util::run("docker", &args)?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.code().unwrap_or(-1), text))
}

/// The verifier runs as uid 65534, and `fort ledger export` writes root-only directories (0700)
/// and files (0600): it verifies a copy that uid owns and can read, never the export itself.
fn readable_copy(export: &Path) -> Res<PathBuf> {
    let copy = export.with_file_name(format!(
        "{}-readable",
        export.file_name().unwrap_or_default().to_string_lossy()
    ));
    let (from, to) = (export.to_string_lossy(), copy.to_string_lossy());
    let _ = std::fs::remove_dir_all(&copy);
    stdout("cp", &["-r", &from, &to])?;
    stdout("chmod", &["-R", "a+rX", &to])?;
    stdout("chown", &["-R", "65534:65534", &to])?;
    Ok(copy)
}

/// The manifest lists every stream's range, head and files, and each stream's checkpoints end
/// on a checkpoint at its head (LED-014).
fn check_manifest(export: &Path) -> Res<()> {
    let m: Value = serde_json::from_str(
        &std::fs::read_to_string(export.join("manifest.json")).ctx("manifest")?,
    )
    .ctx("manifest")?;
    let streams = m["streams"].as_array().cloned().unwrap_or_default();
    ensure(!streams.is_empty(), "the manifest lists no streams")?;
    for s in &streams {
        for key in ["from_seq", "to_seq", "head_hash"] {
            ensure(!s[key].is_null(), format!("{}: no {key}", s["stream_id"]))?;
        }
        for file in ["entries", "checkpoints"] {
            ensure(
                s[file]["sha256"].is_string(),
                format!("{}: no {file} digest", s["stream_id"]),
            )?;
        }
        let cps = std::fs::read_to_string(
            export.join(s["checkpoints"]["file"].as_str().unwrap_or_default()),
        )
        .ctx("checkpoints")?;
        let last: Value = cps
            .lines()
            .last()
            .map(serde_json::from_str)
            .transpose()
            .ctx("checkpoint line")?
            .ctx("a checkpoint")?;
        ensure(
            last["checkpoint"]["seq"] == s["to_seq"],
            format!("{}: the last checkpoint is not at the head", s["stream_id"]),
        )?;
    }
    Ok(())
}

/// A copy of `export` with its largest stream file changed by `tamper`.
fn tampered(export: &Path, name: &str, tamper: impl Fn(&str) -> String) -> Res<PathBuf> {
    let copy = export.with_file_name(format!(
        "{}-{name}",
        export.file_name().unwrap_or_default().to_string_lossy()
    ));
    stdout(
        "cp",
        &["-a", &export.to_string_lossy(), &copy.to_string_lossy()],
    )?;
    let biggest = std::fs::read_dir(copy.join("streams"))
        .ctx("streams")?
        .flatten()
        .max_by_key(|f| f.metadata().map_or(0, |m| m.len()))
        .ctx("a stream file")?
        .path();
    let text = std::fs::read_to_string(&biggest).ctx("stream file")?;
    ensure(
        text.lines().count() >= 4,
        "the largest stream is too short to tamper with",
    )?;
    std::fs::write(&biggest, tamper(&text)).ctx("tamper")?;
    Ok(copy)
}

fn approval_id(e: &ledger::Entry) -> String {
    e.payload["approval_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// `led_003_e2e_export_verify`.
pub fn led_003_e2e_export_verify(ctx: &mut Ctx) -> Res<()> {
    // contract: LED-003
    // contract: LED-014
    let report = drive(ctx, "drv", &script(ctx, "deny_ask")?, &[])?;
    let protected = report.one("protected")?;
    let code = protected.reason_code.clone().unwrap_or_default();
    ensure(
        protected.outcome == Outcome::Denied && code.contains("protected_namespace"),
        format!("protected: {protected:?}"),
    )?;
    let ask = report.one("ask")?;
    let approval = ask
        .approval_id
        .clone()
        .filter(|_| ask.outcome == Outcome::Ask)
        .ctx("an ask with its approval")?;
    let user = ctx.approver.clone();
    let argv: Vec<String> = [
        "sudo",
        "-u",
        &user,
        &ctx.env.fort,
        "approval",
        "approve",
        &approval,
    ]
    .map(str::to_owned)
    .to_vec();
    ctx.device_flow(&argv, &user)?;
    let same = |e: &&ledger::Entry| approval_id(e).eq_ignore_ascii_case(&approval);
    ledger::wait_for(
        ctx,
        "the approval's entries",
        Duration::from_secs(30),
        |all| {
            ["approval_opened", "approval_decided", "grant_created"]
                .iter()
                .all(|k| of_kind(all, k).iter().any(same))
        },
    )?;
    let retry = drive(ctx, "drv", &script(ctx, "retry")?, &[])?;
    ensure(
        retry.one("retry")?.outcome == Outcome::Allowed,
        "the identical retry was not allowed",
    )?;
    verify_and_tamper(ctx)
}

/// The export, its manifest, the offline verify, and every tampered copy caught.
fn verify_and_tamper(ctx: &Ctx) -> Res<()> {
    let export = export_to(ctx, "verify")?;
    check_manifest(&export)?;
    let (code, text) = verify_offline(ctx, &export)?;
    ensure(code == 0, format!("offline verify exited {code}: {text}"))?;
    for (name, tamper, want) in TAMPERS {
        let copy = tampered(&export, name, tamper)?;
        let (code, text) = verify_offline(ctx, &copy)?;
        ensure(
            code == 1 && text.contains(want),
            format!("{name} copy: exit {code}, want {want}: {text}"),
        )?;
    }
    Ok(())
}

/// `led_e2e_rollback` (last in the suite: it leaves `ledger.db` behind `state.db` on purpose).
pub fn led_e2e_rollback(ctx: &mut Ctx) -> Res<()> {
    // contract: SEC-007
    let (t0, kept) = (
        "/var/lib/fort/e2e-rollback-t0",
        "/var/lib/fort/e2e-rollback-kept",
    );
    let hold = FortdHold::begin()?;
    support::copy_db(support::sql::LEDGER_DB, t0)?;
    hold.end()?;
    ctx.wait_all_ready()?;
    drive(ctx, "drv", &script(ctx, "allow_and_l7_deny")?, &[])?;
    let a = export_to(ctx, "rollback-a")?;
    drive(ctx, "drv", &script(ctx, "allow_and_l7_deny")?, &[])?;
    let hold = FortdHold::begin()?;
    support::copy_db(support::sql::LEDGER_DB, kept)?;
    support::restore_db(support::sql::LEDGER_DB, t0)?;
    hold.end()?;
    rollback_detected(ctx, &a)
}

/// `fort doctor --json` fails and its D15 check is `fail` (SEC-007): the exit status and the text
/// "ledger" alone could come from another check.
fn d15_fails(ctx: &Ctx) -> Res<()> {
    let (passed, report) = support::doctor(ctx)?;
    let (level, detail) = support::check(&report, "D15")?;
    ensure(
        !passed && level == "fail",
        format!("D15 does not fail on the suspected rollback: {level} {detail}"),
    )
}

/// The rollback recorded, `fort doctor` failing on it, and the baseline verify catching it.
fn rollback_detected(ctx: &Ctx, a: &Path) -> Res<()> {
    let all = ledger::wait_for(
        ctx,
        "ledger_rollback_suspected",
        Duration::from_mins(1),
        |all| {
            of_kind(all, "ledger_rollback_suspected").iter().any(|e| {
                e.payload["streams"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|s| {
                        s["state_db_seq"].as_u64().unwrap_or(0)
                            > s["ledger_db_seq"].as_u64().unwrap_or(u64::MAX)
                    })
            })
        },
    )?;
    let restored = super::baseline::rolled_streams(&all);
    d15_fails(ctx)?;
    let b = export_to(ctx, "rollback-b")?;
    let verify = |x: &Path, base: &Path| {
        let key = format!("@{LEDGER_PUB}");
        ctx.fort(&[
            "ledger",
            "verify",
            &x.to_string_lossy(),
            "--key",
            &key,
            "--baseline",
            &base.to_string_lossy(),
        ])
    };
    let control = verify(a, a)?;
    ensure(control.status.success(), "A against itself does not verify")?;
    let rolled = verify(&b, a)?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&rolled.stdout),
        String::from_utf8_lossy(&rolled.stderr)
    );
    // `baseline_rollback` or `baseline_fork`, as an error on a restored stream (SPA-681).
    let report: Value = serde_json::from_slice(&rolled.stdout).unwrap_or(Value::Null);
    ensure(
        !rolled.status.success() && super::baseline::caught(&report, &restored),
        format!("B against A (restored streams {restored:?}): {text}"),
    )
}

/// `led_e2e_accept_heads` (SEC-007, FU SPA-474 / #289): the suspected rollback `led_e2e_rollback`
/// left makes D15 fail; `fort ledger accept-heads` accepts the ledger as it is (a signed
/// `ledger_heads_accepted` entry), and D15 then passes.
pub fn led_e2e_accept_heads(ctx: &mut Ctx) -> Res<()> {
    // contract: SEC-007
    d15_fails(ctx)?;
    // The command runs on the admin socket only (break-glass: the suite is root on the host).
    ctx.fort_ok(&["ledger", "accept-heads", "--socket"])?;
    ledger::wait_for(
        ctx,
        "ledger_heads_accepted",
        Duration::from_mins(1),
        |all| !of_kind(all, "ledger_heads_accepted").is_empty(),
    )?;
    let (_, report) = support::doctor(ctx)?;
    let (level, detail) = support::check(&report, "D15")?;
    let explained = losses_are_supervisor_reports(&ledger::export(ctx)?);
    accepted_d15(&level, &detail, explained).map_err(|e| format!("D15 after accept-heads: {e}"))
}

/// The verification warnings this suite's own crashes leave in a healthy ledger: each `kill -9`
/// of fortd is an `unclean_shutdown`, and the last entries are not sealed by a checkpoint yet.
const OWN_CRASH_WARNINGS: [&str; 2] = ["unclean_shutdown", "uncovered_tail"];

/// Whether every `loss` entry in the export was reported by an OpenShell supervisor's own drop
/// counter (`cause: openshell_reported`, `source: openshell_otlp`): what a supervisor records
/// when fortd, which the suite kills on purpose, is not there to take its events. A loss with
/// any other cause (fortd's own ingest or ledger failing) is not one the suite's crashes explain.
pub fn losses_are_supervisor_reports(entries: &[ledger::Entry]) -> bool {
    of_kind(entries, "loss").iter().all(|e| {
        e.payload["cause"] == "openshell_reported" && e.payload["source"] == "openshell_otlp"
    })
}

/// D15 once the rollback flag is cleared (SEC-007): `ok`, or `warn` only for what the suite's own
/// crashes cause: the verification warnings in [`OWN_CRASH_WARNINGS`], and `loss recorded in the
/// last 24 h` when `losses_explained` ([`losses_are_supervisor_reports`]). A `fail`, a rollback,
/// or any other warning (a `chain_break`, a clock regression, an unsealed stream) is an error. The
/// accepted rollback's own `fail` is what `d15_fails` checked before.
pub fn accepted_d15(level: &str, detail: &str, losses_explained: bool) -> Result<(), String> {
    const LOSS: &str = "loss recorded in the last 24 h";
    match level {
        "ok" => Ok(()),
        "warn" if !detail.contains("rollback") => {
            let said = detail.split(" run:").next().unwrap_or_default();
            let mut clauses = said.split("; ");
            if !clauses
                .next()
                .is_some_and(|c| c.starts_with("system verified"))
            {
                return Err(format!("warn {detail}"));
            }
            let mut named = false;
            for clause in clauses {
                if let Some(list) = clause.strip_prefix("verification warnings: ") {
                    named = true;
                    let others = list
                        .split(',')
                        .map(str::trim)
                        .any(|code| code.is_empty() || !OWN_CRASH_WARNINGS.contains(&code));
                    if others {
                        return Err(format!("warn {detail}"));
                    }
                } else if clause == LOSS && losses_explained {
                    named = true;
                } else {
                    return Err(format!("warn {detail}"));
                }
            }
            if named {
                Ok(())
            } else {
                Err(format!("warn without verification warnings: {detail}"))
            }
        }
        _ => Err(format!("{level} {detail}")),
    }
}
