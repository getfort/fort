//! `check-migrations`: applied migrations are immutable (ARC-011) and new ones are
//! additive only (ARC-013), both relative to a baseline ref (default `origin/main`): the
//! migrations as of the commit `HEAD` branched from (the merge base), so a branch that is behind
//! the baseline is not blamed for what the baseline gained since.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::cmd;
use crate::fsutil;
use crate::report::{Finding, Result, XtaskError};
use crate::rules::source::PRODUCT_DIRS;
use crate::rules::sql::{MIGRATIONS_DIR, SCHEMA_SETS};
use crate::sql::{additive, lex};

/// Findings plus notes for the operator (e.g. "no baseline").
#[derive(Debug, Default)]
pub struct MigrationReport {
    /// Rule violations.
    pub findings: Vec<Finding>,
    /// Informational lines.
    pub notes: Vec<String>,
}

/// Compares `root`'s migrations with `base`'s as of the merge base of `HEAD` and `base`. A
/// missing `base` ref means "no baseline" (the first PR): nothing is immutable yet and every
/// migration counts as added — unless `require_baseline` (CI, where the job fetches full
/// history), when it is an error so a broken fetch can never turn ARC-011 green. The same holds
/// for a missing merge base (a shallow checkout, SPA-470): an error in CI; elsewhere a note and
/// the tip of `base`, which is stricter, never laxer.
pub fn check_migrations(
    root: &Path,
    base: &str,
    require_baseline: bool,
) -> Result<MigrationReport> {
    let mut report = MigrationReport::default();
    cmd::stdout(cmd::git(root).args(["rev-parse", "--git-dir"]))?;
    let baseline = resolve_baseline(root, base, require_baseline, &mut report.notes)?;
    let changed = changed_files(root, &baseline)?;
    for (rel, why) in changed {
        report.findings.push(
            Finding::new(
                "ARC-011",
                format!(
                    "{why} relative to {base}; applied migrations are immutable (add a new one)"
                ),
            )
            .at(rel),
        );
    }
    report.findings.extend(sql_files(root)?);
    for path in fsutil::files(root, MIGRATIONS_DIR, &["sql"])? {
        let rel = fsutil::rel(root, &path);
        if baseline.contains_key(&rel) {
            continue;
        }
        let sql = lex::lex(&fsutil::read(&path)?, 1);
        let ledger = rel.starts_with(&format!("{MIGRATIONS_DIR}/ledger/"));
        for (line, code, message) in additive::lint(&sql, ledger) {
            report.findings.push(
                Finding::new("ARC-013", message)
                    .with_code(code)
                    .at(format!("{rel}:{line}")),
            );
        }
    }
    Ok(report)
}

/// The migrations of the baseline: those of the merge base of `HEAD` and `base` (see
/// [`check_migrations`] for the cases without one). Notes for the operator go to `notes`.
fn resolve_baseline(
    root: &Path,
    base: &str,
    require_baseline: bool,
    notes: &mut Vec<String>,
) -> Result<BTreeMap<String, String>> {
    if has_ref(root, base)? {
        match merge_base(root, base)? {
            Some(commit) => baseline_files(root, &commit),
            None if require_baseline => Err(XtaskError::Command {
                command: format!("git merge-base HEAD {base}"),
                detail: format!(
                    "no merge base of HEAD and `{base}`: the checkout is shallow or the histories are unrelated (CI must fetch full history, SPA-470)"
                ),
            }),
            None => {
                notes.push(format!(
                    "no merge base of HEAD and `{base}` (shallow history?): compared with the tip of `{base}`, which may name migrations this branch has not merged yet"
                ));
                baseline_files(root, base)
            }
        }
    } else if require_baseline {
        Err(XtaskError::Command {
            command: format!("git rev-parse {base}"),
            detail: format!(
                "baseline `{base}` not found (CI fetches it before `cargo xtask check`)"
            ),
        })
    } else {
        notes.push(format!(
            "no baseline: `{base}` not found, every migration is treated as new"
        ));
        Ok(BTreeMap::new())
    }
}

/// Every `.sql` file in product code is a migration of a checked set: only fort-store has
/// SQL (ARC-009), and its only SQL files sit directly in `migrations/state` or
/// `migrations/ledger` (ARC-011), where the migration, schema and portable checks read them.
/// The extension is compared in any case (`q.SQL`).
pub fn sql_files(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for dir in PRODUCT_DIRS {
        let sql = |p: &PathBuf| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("sql"));
        for path in fsutil::files(root, dir, &[])?.into_iter().filter(sql) {
            let rel = fsutil::rel(root, &path);
            let set = rel
                .strip_prefix(MIGRATIONS_DIR)
                .and_then(|r| r.strip_prefix('/'))
                .and_then(|r| r.split_once('/'))
                .filter(|(set, file)| {
                    !file.contains('/') && SCHEMA_SETS.iter().any(|s| s.dir == *set)
                });
            if set.is_some() {
                continue;
            }
            out.push(if rel.starts_with("crates/fort-store/") {
                Finding::new("ARC-011", format!("SQL files live only in {MIGRATIONS_DIR}/state and {MIGRATIONS_DIR}/ledger, the sets the migration checks read")).at(rel)
            } else {
                Finding::new("ARC-009", format!("crate {} contains SQL; only fort-store may", fsutil::crate_of(&rel))).at(rel)
            });
        }
    }
    Ok(out)
}

/// The commit `HEAD` and `base` branched from, or `None` when git knows no common ancestor: a
/// shallow checkout (CI fetched depth 1 before SPA-470) or unrelated histories.
fn merge_base(root: &Path, base: &str) -> Result<Option<String>> {
    let out = cmd::output(cmd::git(root).args(["merge-base", "HEAD", base]))?;
    let found = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok((out.status.success() && !found.is_empty()).then_some(found))
}

fn has_ref(root: &Path, base: &str) -> Result<bool> {
    let out = cmd::output(
        cmd::git(root)
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{base}^{{commit}}")),
    )?;
    Ok(out.status.success())
}

/// `path → blob id` of every file under the migrations directory at `base`.
fn baseline_files(root: &Path, base: &str) -> Result<BTreeMap<String, String>> {
    let listing =
        cmd::stdout(cmd::git(root).args(["ls-tree", "-r", "-z", base, "--", MIGRATIONS_DIR]))?;
    let mut out = BTreeMap::new();
    for entry in listing.split('\0').filter(|e| !e.is_empty()) {
        let parsed = entry.split_once('\t').and_then(|(meta, path)| {
            let oid = meta.split_whitespace().nth(2)?;
            Some((path.to_owned(), oid.to_owned()))
        });
        let (path, oid) = parsed.ok_or_else(|| XtaskError::Command {
            command: "git ls-tree".to_owned(),
            detail: format!("unexpected entry {entry:?}"),
        })?;
        out.insert(path, oid);
    }
    Ok(out)
}

/// Baseline files that were deleted or whose content changed.
fn changed_files(
    root: &Path,
    baseline: &BTreeMap<String, String>,
) -> Result<Vec<(String, &'static str)>> {
    let mut out = Vec::new();
    let mut present = Vec::new();
    for rel in baseline.keys() {
        if root.join(rel).is_file() {
            present.push(rel.clone());
        } else {
            out.push((rel.clone(), "deleted"));
        }
    }
    if present.is_empty() {
        return Ok(out);
    }
    let hashes = cmd::stdout(cmd::git(root).arg("hash-object").arg("--").args(&present))?;
    let hashes: Vec<&str> = hashes.lines().collect();
    if hashes.len() != present.len() {
        return Err(XtaskError::Command {
            command: "git hash-object".to_owned(),
            detail: format!("{} hashes for {} files", hashes.len(), present.len()),
        });
    }
    for (rel, hash) in present.into_iter().zip(hashes) {
        if baseline.get(&rel).map(String::as_str) != Some(hash) {
            out.push((rel, "changed"));
        }
    }
    Ok(out)
}
