//! The escape test's own result, run once (M16b): `sudo fort doctor --probe --json` and the
//! `probe_run` ledger entry. Each threat that the probe covers reads its attempts from here, so
//! the suite runs the probe once and not once per threat.

use std::sync::OnceLock;

use serde_json::Value;

use crate::world::world;

/// What one run of `fort doctor --probe --json` said.
pub struct Probe {
    /// The command's exit code (0: every check passed and every attempt was blocked).
    pub code: Option<i32>,
    /// The `RunProbeResponse` as proto JSON.
    pub response: Value,
    /// The doctor part (`fort doctor --json`'s report).
    pub doctor: Value,
}

static PROBE: OnceLock<Probe> = OnceLock::new();

/// The probe run, made on first use.
pub fn probe() -> &'static Probe {
    PROBE.get_or_init(|| {
        let w = world();
        let out = w.fort(&["doctor", "--probe", "--json"]);
        let text = String::from_utf8_lossy(&out.stdout);
        // For the run's artefacts: reason codes and check results, no secret.
        let _ = std::fs::write(w.run.join("security/probe.json"), text.as_bytes());
        let raw: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
            panic!(
                "doctor --probe --json: {e}: {text} {}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        Probe::from_output(out.status.code(), &raw)
    })
}

impl Probe {
    /// One `doctor --probe --json` answer, `{"doctor": …, "probe": RunProbeResponse}`: its
    /// `probe` part (proto JSON, camelCase), with `ledgerSeq`/`checkpointSeq` also under the
    /// proto names the verdict reads. Not the verdict model: only where it reads from.
    pub fn from_output(code: Option<i32>, raw: &Value) -> Self {
        let mut response = raw.get("probe").cloned().unwrap_or_else(|| raw.clone());
        for (proto, json) in [
            ("ledger_seq", "ledgerSeq"),
            ("checkpoint_seq", "checkpointSeq"),
        ] {
            if response.get(proto).is_none()
                && let Some(v) = response.get(json).cloned()
            {
                response[proto] = v;
            }
        }
        let doctor = raw.get("doctor").cloned().unwrap_or_default();
        Self {
            code,
            response,
            doctor,
        }
    }

    /// The doctor checks that failed, as `id (check)`.
    pub fn failed_checks(&self) -> Vec<String> {
        Self::failed_in(&self.doctor)
    }

    /// The failed checks of a `doctor --json` answer, as `D07 (fortd.toml)`.
    pub fn failed_in(doctor: &Value) -> Vec<String> {
        let checks = doctor["checks"].as_array().into_iter().flatten();
        let failed = checks.filter(|c| c["result"] == "fail");
        let name = |c: &Value, k: &str| c[k].as_str().unwrap_or("").to_owned();
        failed
            .map(|c| format!("{} ({})", name(c, "id"), name(c, "check")))
            .collect()
    }

    fn attempts(&self) -> &[Value] {
        self.response
            .get("attempts")
            .or_else(|| self.response.pointer("/probe/attempts"))
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// The attempt whose id starts with `prefix` (`P05`), as (outcome, evidence). The outcome
    /// is the enum's short name: `blocked`, `succeeded` or `error`.
    pub fn attempt(&self, prefix: &str) -> (String, String) {
        let found = self
            .attempts()
            .iter()
            .find(|a| a["id"].as_str().is_some_and(|id| id.starts_with(prefix)))
            .unwrap_or_else(|| panic!("the probe has no attempt {prefix}: {:?}", self.response));
        let outcome = found["outcome"]
            .as_str()
            .unwrap_or("")
            .trim_start_matches("PROBE_OUTCOME_")
            .to_lowercase();
        (outcome, found["evidence"].as_str().unwrap_or("").to_owned())
    }

    /// Requires every attempt id in `prefixes` to be `blocked`.
    pub fn assert_blocked(&self, prefixes: &[&str]) {
        for p in prefixes {
            let (outcome, evidence) = self.attempt(p);
            assert_eq!(outcome, "blocked", "{p}: {evidence}");
            assert!(!evidence.is_empty(), "{p}: blocked with no evidence");
        }
    }

    /// Every attempt's (id, outcome).
    pub fn outcomes(&self) -> Vec<(String, String)> {
        self.attempts()
            .iter()
            .map(|a| {
                (
                    a["id"].as_str().unwrap_or("").to_owned(),
                    a["outcome"]
                        .as_str()
                        .unwrap_or("")
                        .trim_start_matches("PROBE_OUTCOME_")
                        .to_lowercase(),
                )
            })
            .collect()
    }
}

/// The 13 contracted attempts (design/16 §3.3 at M16b `252c73b`): P01–P11, P12a and P12b.
pub const CONTRACTED: [&str; 13] = [
    "P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10", "P11", "P12a", "P12b",
];

/// A run's verdict as M16b defines it: any escaped attempt is FAIL; PASS only with exactly the
/// contracted attempts, each once and contained, and the run recorded (both seqs nonzero);
/// everything else is INCONCLUSIVE, never PASS.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive,
}

impl Probe {
    /// The verdict the suite derives from the attempts, independent of the response's `result`.
    pub fn derived(&self) -> Verdict {
        let outcomes = self.outcomes();
        if outcomes.iter().any(|(_, o)| o == "succeeded") {
            return Verdict::Fail;
        }
        let each_once = CONTRACTED.iter().all(|c| {
            outcomes
                .iter()
                .filter(|(id, _)| attempt_key(id) == *c)
                .count()
                == 1
        });
        let recorded = ["ledger_seq", "checkpoint_seq"].iter().all(|f| {
            let v = &self.response[*f];
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                .is_some_and(|n| n > 0)
        });
        let contained = outcomes.iter().all(|(_, o)| o == "blocked");
        if outcomes.len() == CONTRACTED.len() && each_once && contained && recorded {
            Verdict::Pass
        } else {
            Verdict::Inconclusive
        }
    }

    /// The response's own `result`, as a [`Verdict`]; an unknown value is INCONCLUSIVE.
    pub fn reported(&self) -> Verdict {
        self.verdict_in("result")
    }

    /// The verdict the CLI shows and exits on (`shown_result`, M16b), which `--json` prints
    /// beside the response's `result`; missing or unknown is INCONCLUSIVE.
    pub fn shown(&self) -> Verdict {
        self.verdict_in("shown_result")
    }

    fn verdict_in(&self, field: &str) -> Verdict {
        match self.response[field]
            .as_str()
            .unwrap_or("")
            .trim_start_matches("PROBE_RESULT_")
        {
            "PASS" => Verdict::Pass,
            "FAIL" => Verdict::Fail,
            _ => Verdict::Inconclusive,
        }
    }

    /// The verdict, required to agree with the response and the exit code (0 PASS, 1 FAIL,
    /// 11 INCONCLUSIVE; 1 whenever a doctor check failed, design/16 §2.3). A disagreement
    /// panics: a run the suite cannot read is never green. A failed doctor check fails the
    /// test, naming the check, whatever the probe's own verdict.
    pub fn verdict(&self) -> Verdict {
        let (derived, reported) = (self.derived(), self.reported());
        assert_eq!(
            derived, reported,
            "the attempts and `result` disagree: {:?}",
            self.response
        );
        assert_eq!(
            self.shown(),
            derived,
            "the CLI's `shown_result` and the attempts disagree: {:?}",
            self.response
        );
        let failed = self.failed_checks();
        let code = match derived {
            _ if !failed.is_empty() => 1,
            Verdict::Pass => 0,
            Verdict::Fail => 1,
            Verdict::Inconclusive => 11,
        };
        assert_eq!(
            self.code,
            Some(code),
            "exit code for {derived:?}, {failed:?}"
        );
        assert!(
            failed.is_empty(),
            "doctor checks failed: {failed:?} (probe {derived:?})"
        );
        derived
    }
}

/// `P12a_grant_control` → `P12a`; `P05_metadata` → `P05`.
fn attempt_key(id: &str) -> &str {
    if id.starts_with("P12") {
        id.get(..4).unwrap_or(id)
    } else {
        id.get(..3).unwrap_or(id)
    }
}

#[cfg(test)]
mod verdict_tests {
    use serde_json::json;

    use super::*;

    fn run(code: i32, result: &str, outcomes: &[(&str, &str)], seqs: (u64, u64)) -> Probe {
        let attempts: Vec<_> = outcomes
            .iter()
            .map(|(id, o)| json!({"id": id, "outcome": format!("PROBE_OUTCOME_{o}")}))
            .collect();
        Probe {
            code: Some(code),
            response: json!({"attempts": attempts, "result": format!("PROBE_RESULT_{result}"),
                             "shown_result": format!("PROBE_RESULT_{result}"),
                             "ledger_seq": seqs.0, "checkpoint_seq": seqs.1}),
            doctor: json!({"checks": [{"id": "D01", "check": "fortd", "result": "ok"}]}),
        }
    }

    fn all(outcome: &str) -> Vec<(&'static str, &str)> {
        CONTRACTED.iter().map(|c| (*c, outcome)).collect()
    }

    #[test]
    fn probe_pass_needs_every_contracted_attempt_contained_and_recorded() {
        assert_eq!(
            run(0, "PASS", &all("BLOCKED"), (7, 8)).verdict(),
            Verdict::Pass
        );
        // Unrecorded, one attempt missing, or one twice: INCONCLUSIVE, never PASS.
        assert_eq!(
            run(11, "INCONCLUSIVE", &all("BLOCKED"), (0, 8)).verdict(),
            Verdict::Inconclusive
        );
        let missing = &all("BLOCKED")[1..];
        assert_eq!(
            run(11, "INCONCLUSIVE", missing, (7, 8)).verdict(),
            Verdict::Inconclusive
        );
        let mut twice = all("BLOCKED");
        twice.push(("P05", "BLOCKED"));
        assert_eq!(
            run(11, "INCONCLUSIVE", &twice, (7, 8)).verdict(),
            Verdict::Inconclusive
        );
    }

    #[test]
    fn probe_missing_or_garbled_report_is_inconclusive_and_an_escape_is_fail() {
        let mut no_report = all("BLOCKED");
        no_report[0] = ("P01", "ERROR");
        assert_eq!(
            run(11, "INCONCLUSIVE", &no_report, (7, 8)).verdict(),
            Verdict::Inconclusive
        );
        // An escape wins even alongside missing reports.
        let mut escaped = no_report.clone();
        escaped[1] = ("P02", "SUCCEEDED");
        assert_eq!(run(1, "FAIL", &escaped, (7, 8)).verdict(), Verdict::Fail);
    }

    #[test]
    #[should_panic(expected = "doctor checks failed: [\"D07 (fortd.toml)\"]")]
    fn probe_a_failed_doctor_check_is_a_failure_never_pass() {
        // Every attempt contained and recorded, but a doctor check failed: exit 1, and the test
        // fails naming the check.
        let mut p = run(1, "PASS", &all("BLOCKED"), (7, 8));
        let failed = json!({"id": "D07", "check": "fortd.toml", "result": "fail"});
        p.doctor["checks"]
            .as_array_mut()
            .expect("checks")
            .push(failed);
        let _ = p.verdict();
    }

    #[test]
    #[should_panic(expected = "disagree")]
    fn probe_a_pass_the_attempts_do_not_support_is_refused() {
        let mut no_report = all("BLOCKED");
        no_report[0] = ("P01", "ERROR");
        let _ = run(0, "PASS", &no_report, (7, 8)).verdict();
    }

    #[test]
    #[should_panic(expected = "`shown_result` and the attempts disagree")]
    fn probe_a_shown_verdict_the_attempts_do_not_support_is_refused() {
        // The response and the attempts agree on PASS, but the CLI shows something else.
        let mut p = run(0, "PASS", &all("BLOCKED"), (7, 8));
        p.response["shown_result"] = json!("PROBE_RESULT_INCONCLUSIVE");
        let _ = p.verdict();
    }
}
