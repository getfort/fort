//! Where a release's trust comes from (#212 gate 3, round 1). A release is signed and published
//! only:
//!
//! - from a `v<x.y.z>` tag (never a branch) whose commit is the checkout's `HEAD`, is on
//!   `origin/main`, and carries main's own `[signing] minisign_pubkey` ([`check`]); so a tag on an
//!   unmerged commit, or one that brings its own key, signs and publishes nothing;
//! - when the draft is exactly what a successful `release.yml` push run on that commit assembled
//!   and tested ([`tested`]): its `SHA256SUMS` byte for byte, and the `fort` and `fortd` its e2e
//!   gates recorded.
//!
//! The owner limits who may push `v*` and `probe-*` tags with a tag ruleset (RELEASING.md).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::e2e_result::Gate;
use super::exec::{self, Call, Runner, arg, refuse};
use super::manifest::{self, MANIFEST_RS};
use super::sums::SUMS;
use super::tags;
use crate::report::{Finding, Result, XtaskError};

/// The branch every release commit must be on, as the checkout knows it.
pub const MAIN: &str = "refs/remotes/origin/main";

/// The workflow whose successful push run on the tag's commit vouches for the draft.
pub const WORKFLOW: &str = "release.yml";

/// The artifact `assemble` uploads: the `SHA256SUMS` it wrote for the draft.
pub const SUMS_ARTIFACT: &str = "assembled-sums";

/// What a successful run's e2e gates tested, per architecture: `(fort sha256, fortd sha256)`.
pub type Tested = BTreeMap<String, (String, String)>;

fn found(step: &str, message: impl Into<String>) -> Finding {
    Finding::new("RELEASE", message).at(format!("release {step}"))
}

/// The commit `tag` names (a tag, never a branch); refuses unless the checkout's `HEAD` is that
/// commit. Compared directly, so another tag on the same commit (an earlier rc) never stands in.
pub fn at_tag(runner: &dyn Runner, root: &str, step: &str, tag: &str) -> Result<String> {
    let commit = |rev: String| {
        let call = Call::new("git", ["-C", root, "rev-parse", "--verify", "--quiet"]).args([rev]);
        exec::text(runner, &call).map(|t| t.trim().to_owned())
    };
    let tagged = commit(format!("refs/tags/{tag}^{{commit}}"))
        .map_err(|e| refuse(step, format!("there is no tag {tag}: {e}")))?;
    let head = commit("HEAD^{commit}".to_owned())
        .map_err(|e| refuse(step, format!("cannot read the checkout's HEAD: {e}")))?;
    if !tagged.is_empty() && tagged == head {
        Ok(tagged)
    } else {
        Err(refuse(
            step,
            format!("the checkout is at {head}, not {tag} ({tagged})"),
        ))
    }
}

/// Refuses unless the checkout has no uncommitted change: the trusted key and `EMBEDDED` are read
/// from its working tree.
pub fn clean(runner: &dyn Runner, root: &str, step: &str) -> Result<()> {
    let call = Call::new("git", ["-C", root, "status", "--porcelain"]);
    let status = exec::text(runner, &call)?;
    if status.trim().is_empty() {
        Ok(())
    } else {
        Err(refuse(
            step,
            format!(
                "the checkout has uncommitted changes:\n{}",
                status.trim_end()
            ),
        ))
    }
}

/// Whether `commit` is on main. `git merge-base --is-ancestor` exits 1, silently, when it is not;
/// any other failure (no `origin/main`, a bad commit) refuses.
fn on_main(runner: &dyn Runner, root: &str, step: &str, commit: &str) -> Result<bool> {
    let call = Call::new(
        "git",
        ["-C", root, "merge-base", "--is-ancestor", commit, MAIN],
    );
    let ran = runner.run(&call)?;
    if ran.ok {
        Ok(true)
    } else if ran.stderr.is_empty() {
        Ok(false)
    } else {
        Err(refuse(
            step,
            format!("cannot compare with {MAIN}: {}", ran.stderr),
        ))
    }
}

/// Main's `[signing] minisign_pubkey`, from `origin/main`'s `manifest.rs`.
fn main_key(runner: &dyn Runner, root: &str, step: &str) -> Result<Option<String>> {
    let call = Call::new("git", ["-C", root, "show"]).args([format!("{MAIN}:{MANIFEST_RS}")]);
    let src = exec::text(runner, &call)?;
    let text = manifest::extract_embedded(&src)
        .map_err(|e| refuse(step, format!("{MAIN}'s {MANIFEST_RS}: {e}")))?;
    Ok(manifest::pubkey(text))
}

/// The tag rule, the checkout at the tag, its commit on main, and main's signing key; returns the
/// commit with any findings. `publishing` also refuses an rc tag, which is never published.
pub fn check(
    runner: &dyn Runner,
    root: &Path,
    step: &str,
    tag: &str,
    publishing: bool,
) -> Result<(String, Vec<Finding>)> {
    let parsed = tags::parse_tag(tag).map_err(|e| refuse(step, e))?;
    if publishing && parsed.is_rc() {
        return Err(refuse(
            step,
            format!("{tag} is a dry run: rc tags are never published"),
        ));
    }
    let root_arg = arg(root)?;
    let commit = at_tag(runner, &root_arg, step, tag)?;
    let mut out = Vec::new();
    if !on_main(runner, &root_arg, step, &commit)? {
        out.push(found(
            step,
            format!(
                "{tag}'s commit {commit} is not on main ({MAIN}): a release is cut only from main"
            ),
        ));
    }
    let ours = manifest::pubkey(&manifest::embedded(root)?);
    let mains = main_key(runner, &root_arg, step)?;
    if ours.is_none() || ours != mains {
        out.push(found(
            step,
            format!("{tag}'s [signing] minisign_pubkey differs from main's: a release is signed only with main's key"),
        ));
    }
    Ok((commit, out))
}

#[derive(Deserialize)]
struct RunRow {
    #[serde(rename = "databaseId")]
    id: u64,
    #[serde(rename = "headSha")]
    head_sha: String,
    #[serde(rename = "headBranch")]
    head_branch: String,
}

/// The newest successful `release.yml` push run of `tag` on `commit`, if any: an rc tag and its
/// final release (or a probe tag) on the same commit each have runs of their own.
fn tested_run(runner: &dyn Runner, root: &str, tag: &str, commit: &str) -> Result<Option<u64>> {
    let call = Call::new(
        "gh",
        [
            "run",
            "list",
            "--workflow",
            WORKFLOW,
            "--event",
            "push",
            "--status",
            "success",
            "--limit",
            "50",
            "--json",
            "databaseId,headSha,headBranch",
            "--commit",
            commit,
        ],
    )
    .cwd(root);
    let rows: Vec<RunRow> = serde_json::from_str(&exec::text(runner, &call)?)
        .map_err(|e| refuse("trust", format!("`gh run list`: {e}")))?;
    Ok(rows
        .into_iter()
        .filter(|r| r.head_sha == commit && r.head_branch == tag)
        .map(|r| r.id)
        .max())
}

/// `dir`, empty: whatever an earlier attempt left there is removed first (a link is removed, never
/// followed).
pub fn fresh(dir: &Path) -> Result<()> {
    if fs::symlink_metadata(dir).is_ok() {
        fs::remove_dir_all(dir)
            .or_else(|_| fs::remove_file(dir))
            .map_err(XtaskError::io(dir))?;
    }
    fs::create_dir_all(dir).map_err(XtaskError::io(dir))
}

/// Every gate record under `dir` (`gh run download` puts each artifact in its own folder).
fn gate_files(dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(XtaskError::io(dir))?;
    for entry in entries {
        let path = entry.map_err(XtaskError::io(dir))?.path();
        if path.is_dir() {
            out.extend(gate_files(&path)?);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// What the gates recorded, per architecture; every gate of an architecture must agree.
fn tested_binaries(step: &str, dir: &Path) -> Result<(Vec<Finding>, Tested)> {
    let mut out = Vec::new();
    let mut tested = Tested::new();
    for file in gate_files(dir)? {
        let gate: Gate = serde_json::from_str(&crate::fsutil::read(&file)?)
            .map_err(|e| refuse(step, format!("{}: {e}", file.display())))?;
        let pair = (gate.fort_sha256, gate.fortd_sha256);
        if let Some(seen) = tested.get(&gate.arch).filter(|s| **s != pair) {
            out.push(found(
                step,
                format!(
                    "the run's {} gates tested different binaries ({} and {})",
                    gate.arch, seen.1, pair.1
                ),
            ));
        }
        tested.entry(gate.arch).or_insert(pair);
    }
    for arch in super::build::Arch::ALL {
        if !tested.contains_key(arch.name()) {
            out.push(found(
                step,
                format!("the run has no e2e gate record for {}", arch.name()),
            ));
        }
    }
    Ok((out, tested))
}

/// Refuses (findings) unless `dir`'s `SHA256SUMS` is byte for byte the one the newest successful
/// `release.yml` push run of `tag` on `commit` assembled; returns what that run's e2e gates
/// tested, for `verify` to check each archive's binaries against. `work` is a scratch folder.
pub fn tested(
    runner: &dyn Runner,
    root: &Path,
    step: &str,
    (tag, commit): (&str, &str),
    dir: &Path,
    work: &Path,
) -> Result<(Vec<Finding>, Tested)> {
    let root_arg = arg(root)?;
    let Some(id) = tested_run(runner, &root_arg, tag, commit)? else {
        let message = format!(
            "no successful {WORKFLOW} push run of {tag} on {commit}: the draft was never tested"
        );
        return Ok((vec![found(step, message)], Tested::new()));
    };
    let run_dir = work.join(format!("run-{id}"));
    fresh(&run_dir)?;
    let (sums_dir, gates_dir) = (run_dir.join("sums"), run_dir.join("gates"));
    for (what, to) in [("-n", &sums_dir), ("-p", &gates_dir)] {
        let name = if what == "-n" {
            SUMS_ARTIFACT
        } else {
            "gate-*"
        };
        let call = Call::new("gh", ["run", "download", &id.to_string(), what, name, "-D"])
            .args([arg(to)?])
            .cwd(&root_arg);
        exec::checked(runner, &call)?;
    }
    let assembled = fs::read(sums_dir.join(SUMS)).map_err(XtaskError::io(&sums_dir))?;
    let draft = fs::read(dir.join(SUMS)).map_err(XtaskError::io(dir))?;
    let (mut out, tested) = tested_binaries(step, &gates_dir)?;
    if assembled != draft {
        out.push(found(
            step,
            format!("the draft's {SUMS} differs from the one run {id} assembled: a draft asset was replaced"),
        ));
    }
    Ok((out, tested))
}
