//! `fort doctor --probe` (design/16 §2.3): the normal doctor checks, then `SystemService.RunProbe`,
//! the attempt table and the exit code. The server cuts the run at `probe.run_timeout_secs`
//! (900 s at most); a non-root CLI cannot read `fortd.toml`, so its own deadline is that
//! maximum plus 10 s (R76 as amended by R85).

use std::time::Duration;

use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{ProbeOutcome, ProbeResult, RunProbeRequest, RunProbeResponse};
use serde_json::{Value, json};
use tonic::Code;

use crate::cmd::login::{printer, settings};
use crate::ops::sys::{HostSys, Sys as _};
use crate::output::{Table, json_value};
use crate::{CliError, Ctx, GlobalArgs, exit};

/// The CLI's deadline for `RunProbe`: the 900 s validation maximum plus 10 s.
pub const CLIENT_DEADLINE: Duration = Duration::from_secs(910);

/// The probe was inconclusive: no attempt succeeded, but one errored or the run did not finish.
pub const EXIT_INCONCLUSIVE: u8 = 11;

/// Whether the response agrees with its own PASS: attempts listed, each once, each `blocked`,
/// and the run recorded with its checkpoint. The server decides the verdict (its contract
/// validator); this only refuses to show a PASS the response itself contradicts.
fn supports_pass(r: &RunProbeResponse) -> bool {
    let mut ids: Vec<&str> = r.attempts.iter().map(|a| a.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    !r.attempts.is_empty()
        && ids.len() == r.attempts.len()
        && r.attempts
            .iter()
            .all(|a| a.outcome == ProbeOutcome::Blocked as i32)
        && r.ledger_seq != 0
        && r.checkpoint_seq != 0
}

/// The result the CLI shows: the server's, except that a PASS the response contradicts is shown
/// as INCONCLUSIVE, and an unknown result is INCONCLUSIVE.
fn shown(r: &RunProbeResponse) -> ProbeResult {
    match ProbeResult::try_from(r.result) {
        Ok(ProbeResult::Pass) if supports_pass(r) => ProbeResult::Pass,
        Ok(ProbeResult::Fail) => ProbeResult::Fail,
        _ if r
            .attempts
            .iter()
            .any(|a| a.outcome == ProbeOutcome::Succeeded as i32) =>
        {
            ProbeResult::Fail
        }
        _ => ProbeResult::Inconclusive,
    }
}

/// The exit code of the whole command (design/16 §2.3): `1` when a doctor check failed or the
/// run is a FAIL (an escape is never hidden), `0` for a PASS, else `11`.
pub fn exit_code(doctor_exit: u8, r: &RunProbeResponse) -> u8 {
    match shown(r) {
        _ if doctor_exit != exit::OK => exit::ERROR,
        ProbeResult::Fail => exit::ERROR,
        ProbeResult::Pass => exit::OK,
        _ => EXIT_INCONCLUSIVE,
    }
}

fn outcome(o: i32) -> &'static str {
    match ProbeOutcome::try_from(o) {
        Ok(ProbeOutcome::Blocked) => "blocked",
        Ok(ProbeOutcome::Succeeded) => "SUCCEEDED",
        Ok(ProbeOutcome::Error) => "error",
        _ => "unknown",
    }
}

fn result_word(r: i32) -> &'static str {
    match ProbeResult::try_from(r) {
        Ok(ProbeResult::Pass) => "PASS",
        Ok(ProbeResult::Fail) => "FAIL",
        Ok(ProbeResult::Inconclusive) => "INCONCLUSIVE",
        _ => "UNKNOWN",
    }
}

/// The attempt table: one row per attempt, never a response body (evidence is a code).
pub fn table(r: &RunProbeResponse) -> Table {
    let mut t = Table::new(&["ID", "FROM", "TARGET", "OUTCOME", "EVIDENCE"]);
    for a in &r.attempts {
        t = t.row([
            a.id.as_str(),
            a.from.as_str(),
            a.target.as_str(),
            outcome(a.outcome),
            a.evidence.as_str(),
        ]);
    }
    t
}

/// The lines under the table: the result, how long it took and where it is recorded.
pub fn summary(r: &RunProbeResponse, code: u8) -> String {
    let n = |o: ProbeOutcome| r.attempts.iter().filter(|a| a.outcome == o as i32).count();
    let recorded = match (r.ledger_seq, r.checkpoint_seq) {
        (0, _) => format!(
            "NOT recorded: the ledger was unavailable (probe {})",
            r.probe_id
        ),
        (seq, 0) => format!(
            "ledger seq {seq}, NOT covered by a checkpoint: the checkpoint failed (probe {})",
            r.probe_id
        ),
        (seq, cp) => format!(
            "ledger seq {seq}, checkpoint seq {cp} (probe {})",
            r.probe_id
        ),
    };
    format!(
        "\nResult: {} ({} blocked, {} succeeded, {} error) in {} ms\nRecorded: {recorded}\nExit code: {code}\n",
        result_word(shown(r) as i32),
        n(ProbeOutcome::Blocked),
        n(ProbeOutcome::Succeeded),
        n(ProbeOutcome::Error),
        r.duration_ms,
    )
}

/// `RunProbe` over a signed-in context (or the admin socket).
async fn call(
    g: &GlobalArgs,
    ctx: &Ctx,
    keep_on_failure: bool,
    root: bool,
) -> Result<RunProbeResponse, CliError> {
    // The doctor's own choice of connection: as root, the admin socket, with no login.
    let mut conn = crate::ops::doctor::fortd::open_conn(g, ctx, root)
        .await
        .map_err(CliError::Connect)?;
    conn.set_timeout(CLIENT_DEADLINE);
    conn.unary(RunProbeRequest { keep_on_failure }, |ch, req| async move {
        SystemServiceClient::new(ch).run_probe(req).await
    })
    .await
}

/// Whether a failed probe call means the run did not finish or was not recorded: the server's
/// deadline, a ledger that could not record it, or the client's own local timeout.
fn did_not_finish(e: &CliError) -> bool {
    match e {
        CliError::Rpc { code, message } => {
            *code == Code::DeadlineExceeded
                || (*code == Code::Unavailable && message.contains("ledger unavailable"))
        }
        CliError::Connect(message) => message.contains("timed out"),
        _ => false,
    }
}

/// The error of a probe call that failed, with design/16 §2.3's precedence: a failed doctor
/// check is `1` whatever went wrong; a run that did not finish or was not recorded is `11`;
/// anything else keeps its own mapping (`3`, `4`, `7`).
pub fn call_failed(doctor_exit: u8, e: CliError) -> CliError {
    if doctor_exit != exit::OK {
        CliError::Exit {
            code: exit::ERROR,
            message: e.to_string(),
        }
    } else if did_not_finish(&e) {
        CliError::Exit {
            code: EXIT_INCONCLUSIVE,
            message: e.to_string(),
        }
    } else {
        e
    }
}

fn write(ctx: &Ctx, text: &str) {
    if let Ok(mut w) = ctx.out.lock() {
        let _ = std::io::Write::write_all(&mut *w, text.as_bytes());
    }
}

/// The probe's JSON: the server's response with the verdict the CLI shows and exits on beside its
/// `result`, so a PASS the response contradicts never reads PASS to a script.
pub fn probe_json(r: &RunProbeResponse) -> Result<Value, CliError> {
    let mut v = json_value(r)?;
    if let Some(o) = v.as_object_mut() {
        o.insert("shown_result".to_owned(), json!(shown(r).as_str_name()));
    }
    Ok(v)
}

/// The JSON output: the doctor's report and the probe's, `null` when the probe call failed (the
/// doctor's checks all ran, so their report is never lost).
pub fn json_output(doctor_json: &str, probe: Option<Value>) -> Result<Value, CliError> {
    let doctor: Value = serde_json::from_str(doctor_json)
        .map_err(|_| CliError::Internal("doctor report is not JSON"))?;
    Ok(json!({"doctor": doctor, "probe": probe.unwrap_or(Value::Null)}))
}

/// Runs the escape test after the doctor checks printed `doctor_text`/`doctor_json` and ended
/// with `doctor_exit`, prints the report and returns the command's result. The doctor part is
/// printed even if the probe call fails: first in table output, with `"probe": null` in JSON.
pub async fn run(
    g: &GlobalArgs,
    ctx: &Ctx,
    doctor_text: &str,
    doctor_json: &str,
    doctor_exit: u8,
    keep_on_failure: bool,
) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let tabular = s.format == crate::OutputFormat::Table;
    if tabular {
        write(ctx, doctor_text);
        write(ctx, "\nEscape test\n");
    }
    // As the doctor connected: root takes the admin socket, with no login.
    let root = HostSys.euid() == 0;
    let p = printer(&s, ctx);
    let resp = match call(g, ctx, keep_on_failure, root).await {
        Ok(resp) => resp,
        Err(e) => {
            if !tabular {
                p.value(&json_output(doctor_json, None)?, &Table::new(&[]))?;
            }
            return Err(call_failed(doctor_exit, e));
        }
    };
    let code = exit_code(doctor_exit, &resp);
    if tabular {
        p.value(&Value::Null, &table(&resp))?;
        write(ctx, &summary(&resp, code));
    } else {
        let out = json_output(doctor_json, Some(probe_json(&resp)?))?;
        p.value(&out, &Table::new(&[]))?;
    }
    match code {
        exit::OK => Ok(()),
        code => Err(CliError::Exit {
            code,
            message: String::new(),
        }),
    }
}
