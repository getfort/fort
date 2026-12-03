//! `cargo xtask release e2e-result --run <dir> --dist <dist/arch> --exit-code <n> --out <file>`:
//! whether one e2e run on the tag counts as that suite's release gate. A green harness run on
//! other binaries, or on a rewritten manifest, never does.
//!
//! The run folder (M18a, M18b, M18c): `summary.json` (`suite`, `passed`, `complete`,
//! `unexpected_connections`, `unexpected_names`), `images.json` (`manifest_rewritten`,
//! `release_toml_sha256`, `synthetic_releases`), `<suite>/plan.json` (`steps`: every step the suite
//! will run, written before the first) and `<suite>/steps.jsonl`, one record per step: `name`,
//! `result` (`passed`, `failed`, `blocked: <reason>`), `binary` (`shipped` or `synthetic-<k>`),
//! and `fortd_sha256_start` and `fortd_sha256_end`.
//!
//! - The suite is one of the release suites, ran to its end (`complete: true`), and recorded every
//!   planned step exactly once and nothing else. Exit 0 with `passed: true`, or (outside
//!   `security`, whose harness accepts threat 37 itself and exits 0) exit 1 with an accepted
//!   blocked step, `finish_clean: true` and `blocked_only: true` (that step is libtest's only
//!   failure), are the only passing exits: a failed finish step (egress evidence, ledger export,
//!   teardown), a failed restore, a crash or a signal (>128) never passes.
//! - Every `shipped` step ran exactly `dist/<arch>/fortd` at its start and end.
//! - `synthetic_releases` is accepted only on `ops`, with synthetic binaries on exactly
//!   [`SYNTHETIC_STEPS`] (#212, from #216 `M18c 2a`).
//! - The security suite's escape-test daemon is the one other alternate binary: only for
//!   [`ESCAPE_STEP`], recorded as `binary: escape-test` with the cfg and its own sha256 (equal to
//!   the sha256 `cargo xtask e2e` recorded as it staged the build, read through
//!   `e2e::escape::staged_sha256`, and not the shipped one), the shipped `fortd` back in place at
//!   the step's start and end (#212, coordinator decision on the gate-2 P1 of f1720d4). A
//!   security run with no such record, or one that can't be read, is refused (#212,
//!   issuecomment-7077334892). The release code never names the staged binary itself (M18d's
//!   TRU-003 guard). Release artifacts that carry the cfg are refused elsewhere (`markers`,
//!   `verify`).
//! - One step may start with no fortd on the host, recorded as `binary: none`: [`NO_FORTD_STEP`]
//!   in `ops`, the tampered-tarball install (OPS-006), which needs a host with no Fort installed.
//!   It must start with no fortd (`fortd_sha256_start` empty) and end with exactly dist's: the
//!   refused `fort up` installs `fort` and `fortd` (S05) before it refuses the tarball (S06).
//!   Any other step recorded `none`, or that step with another start or end, is refused (SPA-714,
//!   coordinator decision on the PR).
//! - The security suite's threat 37 may be `blocked`, by its exact step name and exact reason
//!   ([`ICP_STEP`], [`ICP_BLOCKED`]; coordinator decision on #212 and #211): ICP-002's denial is
//!   covered by `fort-openshell`'s interceptor unit tests over a mock gateway, with no
//!   sandbox-reachable test path. Any other blocked security step, or that step with another
//!   reason, fails.
//! - A run may use one supervisor image other than the manifest's: the pinned one plus the fake
//!   model server's test CA in its trust bundle (SPA-612, #407). `cargo xtask e2e` checks the
//!   layers of what it built (the pinned base's layers plus exactly one, holding only the system
//!   CA bundle file) and writes `images.json` fields `supervisor_derived` (boolean) and
//!   `supervisor_image` (the supervisor that ran), always, and when true `supervisor_base`,
//!   `ca_layer` and `supervisor_proof {derived, image, base_layers, derived_layers, extra_layer,
//!   extra_layer_files}` (COORDINATOR DECISION,
//!   <https://github.com/spawningpool/fort/pull/407#issuecomment-7009718492>). The run is
//!   refused unless `supervisor_derived` is false, `supervisor_image` is the shipped
//!   `release.toml`'s supervisor pin and no local supervisor image is recorded, or it is true, in
//!   one of [`SUPERVISOR_SUITES`] (every release suite: control and ops start the fake model
//!   server too, since #216; coordinator decision #6 on #432), with `supervisor_base` exactly the supervisor image of
//!   the shipped `release.toml`, `supervisor_image` the proof's `image`, `ca_layer` true,
//!   `derived` a different `sha256:` digest, `image` pinned to it,
//!   `derived_layers` = `base_layers` + 1, `extra_layer` a digest, `extra_layer_files` exactly
//!   [`CA_BUNDLE`], no other `supervisor_proof` field, and `images.supervisor` that derived
//!   digest. A missing or unreadable record refuses (ENF-011). The gate records the derived
//!   digest.
//! - `blocked: [live]` fails unless [`ALLOWED_BLOCKED`] names that suite and step with a decision
//!   URL (#216 `M18c-6 2a`). `blocked: L-I9` is accepted only on [`VERTEX_STEP`], and holds Vertex
//!   back from the release (#213 `M18b-PRV008 a`). Any other result fails.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::exec::refuse;
use super::markers::ESCAPE_CFG;
use super::sums::sha256_hex;
use super::workflow::SUITES;
use crate::report::{Finding, Result, XtaskError};

pub use super::supervisor_proof::CA_BUNDLE;
use super::supervisor_proof::{is_digest, layer_proof_problems};

/// The only steps an `ops` run may run on synthetic releases.
pub const SYNTHETIC_STEPS: [&str; 2] = ["ops_009_backup_retention", "ops_004_newer_schema_refuses"];
/// The only step that may run the escape-test daemon, and only in the `security` suite.
pub const ESCAPE_STEP: &str = "tru_003_probe_detects_escape";
/// The security step that may be `blocked` with [`ICP_BLOCKED`] (threat 37, ICP-002).
pub const ICP_STEP: &str = "threat_37_agent_policy_proposals_denied";
/// The `result` that step records when it is blocked: `blocked: ` and M18d's `THREAT_37_BLOCKED`.
pub const ICP_BLOCKED: &str = "blocked: ICP-002 has no sandbox-reachable test path in this suite; the denial is covered by fort-openshell's interceptor unit tests over a mock gateway";
/// The only step that may start with no fortd installed (`binary: none`), and only in `ops`.
pub const NO_FORTD_STEP: &str = "ops_006_hash_mismatch";
/// The only step that may be `blocked: L-I9`.
pub const VERTEX_STEP: &str = "prv_008_sandbox_env_scan";
/// The recorded decisions for `blocked: [live]` steps, reviewed with the release-prep PR.
pub const ALLOWED_BLOCKED: &str = "release/allowed-blocked.toml";

/// One accepted suite run: what `assemble` reads from `<dist>/gates/<suite>-<arch>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    /// The suite.
    pub suite: String,
    /// `x86_64` or `aarch64`.
    pub arch: String,
    /// `prv_008_sandbox_env_scan` was `blocked: L-I9`: Vertex is held back.
    pub vertex_blocked: bool,
    /// The sha256 of the `release.toml` the run used.
    pub release_toml_sha256: String,
    /// The sha256 of the `fort` the run tested.
    pub fort_sha256: String,
    /// The sha256 of the `fortd` the run tested.
    pub fortd_sha256: String,
    /// The digest of the supervisor image the run used when it was the pinned one plus the test
    /// CA (never another image), else absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_derived: Option<String>,
}

#[derive(Deserialize)]
struct Step {
    name: String,
    result: String,
    binary: String,
    fortd_sha256_start: String,
    fortd_sha256_end: String,
    /// An `escape-test` record's cfg and the sha256 of the build it ran.
    #[serde(default)]
    cfg: Option<String>,
    #[serde(default)]
    escape_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allowed {
    #[serde(default)]
    allowed: Vec<AllowedEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowedEntry {
    suite: String,
    step: String,
    decision: String,
}

fn json(path: &Path) -> Result<Value> {
    serde_json::from_str(&crate::fsutil::read(path)?)
        .map_err(|e| refuse("e2e-result", format!("{}: {e}", path.display())))
}

fn file_sha(path: &Path) -> Result<String> {
    fs::read(path)
        .map(|b| sha256_hex(&b))
        .map_err(XtaskError::io(path))
}

/// The `(suite, step)` pairs whose `blocked: [live]` a recorded decision accepts.
pub fn allowed_blocked(root: &Path) -> Result<BTreeSet<(String, String)>> {
    let path = root.join(ALLOWED_BLOCKED);
    if !path.exists() {
        return Ok(BTreeSet::new());
    }
    let parsed: Allowed = toml::from_str(&crate::fsutil::read(&path)?)
        .map_err(|e| refuse("e2e-result", format!("{ALLOWED_BLOCKED}: {e}")))?;
    let mut out = BTreeSet::new();
    for entry in parsed.allowed {
        if !entry.decision.starts_with("https://github.com/") {
            return Err(refuse(
                "e2e-result",
                format!(
                    "{ALLOWED_BLOCKED}: {}/{} has no decision URL",
                    entry.suite, entry.step
                ),
            ));
        }
        out.insert((entry.suite, entry.step));
    }
    Ok(out)
}

fn at(file: &str, message: String) -> Finding {
    Finding::new("RELEASE", message).at(file.to_owned())
}

/// What `summary.json` and `images.json` say: the suite, whether it ran synthetic releases, and
/// `(passed, finish_clean, blocked_only)`.
type Flags = (bool, bool, bool);
fn record(run: &Path, sha: &str, out: &mut Vec<Finding>) -> Result<(String, bool, Flags)> {
    let summary_path = run.join("summary.json");
    if !summary_path.is_file() {
        // A killed run or a failed copy-back from the runner VM leaves no summary: never complete.
        return Err(refuse(
            "e2e-result",
            "summary.json is missing: the suite did not run to its end, or its run folder was not copied back".to_owned(),
        ));
    }
    let summary = json(&summary_path)?;
    let suite = summary
        .get("suite")
        .and_then(Value::as_str)
        .filter(|s| SUITES.contains(s))
        .ok_or_else(|| refuse("e2e-result", "summary.json names no release suite"))?
        .to_owned();
    if summary.get("complete").and_then(Value::as_bool) != Some(true) {
        out.push(at(
            "summary.json",
            "complete is not true: the suite did not run to its end".to_owned(),
        ));
    }
    let flag = |key: &str| summary.get(key).and_then(Value::as_bool) == Some(true);
    let passed = (flag("passed"), flag("finish_clean"), flag("blocked_only"));
    for key in ["unexpected_connections", "unexpected_names"] {
        if summary.get(key).and_then(Value::as_u64) != Some(0) {
            out.push(at("summary.json", format!("{key} is not 0")));
        }
    }
    let images = json(&run.join("images.json"))?;
    if images.get("manifest_rewritten").and_then(Value::as_bool) != Some(false) {
        let m = "manifest_rewritten is not false: the binaries came from a rewritten manifest";
        out.push(at("images.json", m.to_owned()));
    }
    if images.get("release_toml_sha256").and_then(Value::as_str) != Some(sha) {
        let m = "release_toml_sha256 is not the shipped release.toml's";
        out.push(at("images.json", m.to_owned()));
    }
    let synthetic = match images.get("synthetic_releases") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| refuse("e2e-result", "synthetic_releases is not a bool"))?,
    };
    Ok((suite, synthetic, passed))
}

/// Every step in `<suite>/plan.json` recorded exactly once, and no step it doesn't plan.
fn complete(run: &Path, suite: &str, steps: &[Step], out: &mut Vec<Finding>) -> Result<()> {
    let plan = json(&run.join(suite).join("plan.json"))?;
    let planned: Vec<&str> = plan
        .get("steps")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let unique: BTreeSet<&str> = planned.iter().copied().collect();
    if planned.is_empty() || unique.len() != planned.len() {
        out.push(at("plan.json", "plans no steps, or one twice".to_owned()));
    }
    let mut seen = BTreeSet::new();
    for step in steps {
        if !unique.contains(step.name.as_str()) || !seen.insert(step.name.as_str()) {
            out.push(at(
                "steps.jsonl",
                format!("{} is unplanned or recorded twice", step.name),
            ));
        }
    }
    for missing in unique.difference(&seen) {
        out.push(at(
            "steps.jsonl",
            format!("{missing} was planned but never recorded"),
        ));
    }
    Ok(())
}

fn steps(run: &Path, suite: &str) -> Result<Vec<Step>> {
    let path = run.join(suite).join("steps.jsonl");
    crate::fsutil::read(&path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l)
                .map_err(|e| refuse("e2e-result", format!("{}: {e}", path.display())))
        })
        .collect()
}

/// The sha256 of the shipped `dist/<arch>/fortd`, and the recorded sha256 of the run's escape
/// build if it staged one.
struct Bins<'a> {
    shipped: &'a str,
    escape: Option<&'a str>,
}

/// Why an `escape-test` record does not count, if it does not (the rule in the module docs).
fn escape_findings(step: &Step, suite: &str, bins: &Bins<'_>) -> Option<String> {
    let (shipped, staged) = (bins.shipped, bins.escape);
    if suite != "security" || step.name != ESCAPE_STEP {
        return Some(format!(
            "ran the escape test build; only {ESCAPE_STEP} in the security suite may"
        ));
    }
    if step.cfg.as_deref() != Some(ESCAPE_CFG) {
        return Some(format!(
            "an escape test build must name its cfg, `{ESCAPE_CFG}`"
        ));
    }
    let sha = step.escape_sha256.as_deref();
    if staged.is_none() || sha != staged || sha == Some(shipped) {
        return Some(
            "the escape build's sha256 is not the one recorded when the run staged it (or is the shipped fortd's)"
                .to_owned(),
        );
    }
    if step.fortd_sha256_start != shipped || step.fortd_sha256_end != shipped {
        return Some(
            "the shipped fortd was not put back in place around the escape build".to_owned(),
        );
    }
    None
}

/// Why a `none` record (no fortd at the step's start) does not count, if it does not.
fn no_fortd_findings(step: &Step, suite: &str, shipped: &str) -> Option<String> {
    if suite != "ops" || step.name != NO_FORTD_STEP {
        return Some(format!(
            "started with no fortd installed; only {NO_FORTD_STEP} in the ops suite may"
        ));
    }
    let ends_shipped = !shipped.is_empty() && step.fortd_sha256_end == shipped;
    (!step.fortd_sha256_start.is_empty() || !ends_shipped).then(|| {
        "a step recorded `none` must start with no fortd and end with exactly dist's".to_owned()
    })
}

/// What the steps allow: `(vertex_blocked, accepted_blocked)`, findings into `out`.
fn judge(
    steps: &[Step],
    suite: &str,
    synthetic: bool,
    bins: &Bins<'_>,
    allowed: &BTreeSet<(String, String)>,
    out: &mut Vec<Finding>,
) -> (bool, bool) {
    let shipped = bins.shipped;
    let (mut vertex, mut accepted) = (false, false);
    let mut synthetic_steps = BTreeSet::new();
    for step in steps {
        let here = |m: String| at(&format!("steps.jsonl:{}", step.name), m);
        if step.binary == "shipped" {
            if step.fortd_sha256_start != shipped || step.fortd_sha256_end != shipped {
                out.push(here("ran a fortd other than dist's".to_owned()));
            }
        } else if synthetic && suite == "ops" && step.binary.starts_with("synthetic-") {
            synthetic_steps.insert(step.name.as_str());
        } else if step.binary == "none" {
            out.extend(no_fortd_findings(step, suite, shipped).map(here));
        } else if step.binary == "escape-test" {
            out.extend(escape_findings(step, suite, bins).map(here));
        } else {
            out.push(here(format!(
                "ran `{}`, not the shipped binary",
                step.binary
            )));
        }
        let decided = allowed.contains(&(suite.to_owned(), step.name.clone()));
        match step.result.as_str() {
            "passed" => {}
            "blocked: L-I9" if suite == "enforcement" && step.name == VERTEX_STEP => {
                (vertex, accepted) = (true, true);
            }
            ICP_BLOCKED if suite == "security" && step.name == ICP_STEP => accepted = true,
            "blocked: [live]" if decided => accepted = true,
            other => out.push(here(format!("`{other}` does not pass the release gate"))),
        }
    }
    if synthetic && (suite != "ops" || synthetic_steps != BTreeSet::from(SYNTHETIC_STEPS)) {
        let m = format!(
            "synthetic_releases is accepted only on ops, on exactly {}",
            SYNTHETIC_STEPS.join(" and ")
        );
        out.push(at("images.json", m));
    }
    (vertex, accepted)
}

/// The suites whose fake model server needs the derived supervisor image: every release suite
/// (control and ops since #216; coordinator decision #6 on #432, SPA-681). This is not a weaker
/// check: control and ops have run on the derived supervisor since #216, and every image proof
/// (base equals the shipped pin, exactly one extra layer holding only the CA bundle) still
/// applies in all four suites. <https://github.com/getfort/fort/pull/432#issuecomment-7162256357>
pub const SUPERVISOR_SUITES: [&str; 4] = ["enforcement", "control", "ops", "security"];

/// The supervisor image the shipped `release.toml` in `dist` pins.
fn shipped_supervisor(dist: &Path) -> Result<Option<String>> {
    let toml = crate::fsutil::read(&dist.join("release.toml"))?;
    Ok(toml::from_str::<toml::Table>(&toml).ok().and_then(|t| {
        Some(
            t.get("openshell")?
                .get("images")?
                .get("supervisor")?
                .as_str()?
                .to_owned(),
        )
    }))
}

/// The supervisor image the run used, when it is not the manifest's: exactly the pinned one with
/// the test CA layer (see the module docs), else findings. The derived digest when accepted.
fn supervisor(
    run: &Path,
    dist: &Path,
    suite: &str,
    out: &mut Vec<Finding>,
) -> Result<Option<String>> {
    let images = json(&run.join("images.json"))?;
    let local = images.pointer("/images/supervisor").and_then(Value::as_str);
    let mut bad = |m: &str| out.push(at("images.json", format!("supervisor: {m}")));
    match images.get("supervisor_derived").and_then(Value::as_bool) {
        None => {
            bad("supervisor_derived is missing or not a boolean (a missing record refuses)");
            return Ok(None);
        }
        Some(false) => {
            if local.is_some() {
                bad("a local supervisor image is recorded but supervisor_derived is false");
            }
            let shipped = shipped_supervisor(dist)?;
            let recorded = images.get("supervisor_image").and_then(Value::as_str);
            // Two absent values never match: a release always pins its supervisor.
            if shipped.is_none() || recorded != shipped.as_deref() {
                bad("supervisor_image is not the shipped release.toml's supervisor pin");
            }
            return Ok(None);
        }
        Some(true) => {}
    }
    // Defence in depth: `suite` is already one of `SUITES` (the summary check above).
    if !SUPERVISOR_SUITES.contains(&suite) {
        bad("a derived supervisor is not accepted in this suite");
    }
    let shipped = shipped_supervisor(dist)?;
    let base = images.get("supervisor_base").and_then(Value::as_str);
    if images.get("ca_layer").and_then(Value::as_bool) != Some(true) {
        bad("ca_layer must be true: the layer check did not pass");
    }
    if base.is_none() || base.map(str::to_owned) != shipped {
        bad("supervisor_base is not the supervisor image of the shipped release.toml");
    }
    let proof = images
        .get("supervisor_proof")
        .cloned()
        .unwrap_or(Value::Null);
    for problem in layer_proof_problems(&proof) {
        bad(problem);
    }
    let field = |k: &str| proof.get(k).and_then(Value::as_str);
    let Some(derived) = field("derived").filter(|d| is_digest(d)) else {
        bad("supervisor_proof.derived is not a sha256 digest");
        return Ok(None);
    };
    if base.is_some_and(|b| b.ends_with(derived)) {
        bad("derived is the base image itself: no test CA layer was added");
    }
    if !field("image").is_some_and(|i| i.ends_with(&format!("@{derived}"))) {
        bad("supervisor_proof.image is not pinned to the derived digest");
    }
    if images.get("supervisor_image").and_then(Value::as_str) != field("image") {
        bad("supervisor_image is not the derived image (supervisor_proof.image)");
    }
    if local != Some(derived) {
        bad("images.supervisor is not the derived digest");
    }
    Ok(Some(derived.to_owned()))
}

/// Checks the run in `run` against `dist` (`dist/<arch>`); the gate when it counts.
pub fn check(
    root: &Path,
    run: &Path,
    dist: &Path,
    exit_code: i32,
) -> Result<(Vec<Finding>, Option<Gate>)> {
    let mut out = Vec::new();
    let release_sha = file_sha(&dist.join("release.toml"))?;
    let (suite, synthetic, (passed, finish_clean, blocked_only)) =
        record(run, &release_sha, &mut out)?;
    let steps = steps(run, &suite)?;
    complete(run, &suite, &steps, &mut out)?;
    let shipped = file_sha(&dist.join("fortd"))?;
    let allowed = allowed_blocked(root)?;
    // Absent is `None`; an unreadable or malformed record refuses (ENF-011).
    let escape = crate::e2e::escape::staged_sha256(run)?;
    if suite == "security" && escape.is_none() {
        let m = "the security run recorded no escape build sha256 (escape-build.sha256)";
        out.push(at("escape-build.sha256", m.to_owned()));
    }
    let derived = supervisor(run, dist, &suite, &mut out)?;
    let (vertex_blocked, accepted) = judge(
        &steps,
        &suite,
        synthetic,
        &Bins {
            shipped: &shipped,
            escape: escape.as_deref(),
        },
        &allowed,
        &mut out,
    );
    // `cargo xtask e2e` exits 1 for every failure, its finish step's too (see the module docs).
    let exit = match (exit_code, suite.as_str()) {
        (0, _) if passed => None,
        (1, "security") => Some("the security suite exited 1: it exits 0 with threat 37 accepted, so its exit 1 is a failure".to_owned()),
        (1, _) if accepted && finish_clean && blocked_only => None,
        (1, _) if accepted && !finish_clean => Some("the suite exited 1 and its finish step failed (finish_clean is not true): the exit is not the accepted blocked step's".to_owned()),
        (1, _) if accepted => Some("the suite exited 1, but the blocked step is not its only failure (blocked_only is not true): a failed restore or a crash".to_owned()),
        (0 | 1, _) => Some(format!(
            "the suite exited {exit_code} without passing or an accepted blocked step"
        )),
        (c, _) => Some(format!(
            "the suite exited {c}: a crash, a signal or an infrastructure failure never passes"
        )),
    };
    out.extend(exit.map(|m| at("summary.json", m)));
    let arch = dist.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let fort_sha256 = file_sha(&dist.join("fort"))?;
    let gate = out.is_empty().then(|| Gate {
        suite,
        arch: arch.to_owned(),
        vertex_blocked,
        release_toml_sha256: release_sha,
        fort_sha256,
        fortd_sha256: shipped,
        supervisor_derived: derived,
    });
    Ok((out, gate))
}
