//! `cargo xtask release sign <tag> [--key <path>]`: the owner's command (owner question 1, answer
//! a: an offline key on the owner's Mac). It signs only a draft that `verify --unsigned` accepted,
//! from a clean checkout at that tag (because `verify`'s trusted key comes from the checkout),
//! whose commit is on main with main's key, and whose draft is exactly what a successful
//! `release.yml` run on it assembled and tested ([`trust`]). It verifies the signed release before
//! uploading the signature. `minisign` prompts for the passphrase on the terminal; xtask never
//! reads or prints it.
//!
//! `cargo xtask release publish --tag <tag>` (the `publish` job) makes the same checks on the
//! signed draft, then publishes it.

use std::path::{Path, PathBuf};

use super::exec::{self, Call, Runner, arg, refuse};
use super::manifest;
use super::sums::{MINISIG, SUMS};
use super::trust;
use super::verify::{self, Opts};
use crate::report::{Finding, Result};

/// Where the owner keeps the release secret key (RELEASING.md); `--key` names another file.
fn default_key() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".config/fort-release/minisign.key"))
        .ok_or_else(|| refuse("sign", "HOME is not set; pass --key"))
}

/// `minisign -S -l` over `dir/SHA256SUMS`, trusted comment `fort <version> <commit>`, on the
/// terminal (it prompts for the passphrase).
fn minisign_call(runner: &dyn Runner, root: &str, dir: &Path, key: Option<&Path>) -> Result<Call> {
    let release = crate::fsutil::read(&dir.join("release.toml"))?;
    let version = manifest::read(&release)
        .map_err(|e| refuse("sign", e))?
        .fort_version;
    let rev = Call::new("git", ["-C", root, "rev-parse", "--short=12", "HEAD"]);
    let commit = exec::text(runner, &rev)?;
    let key = match key {
        Some(k) => k.to_path_buf(),
        None => default_key()?,
    };
    Ok(Call::new("minisign", ["-S", "-l", "-s"])
        .args([arg(&key)?, "-m".to_owned(), arg(&dir.join(SUMS))?])
        .args(["-t".to_owned(), format!("fort {version} {}", commit.trim())])
        .interactive())
}

/// Downloads, checks, signs, re-checks and uploads the draft release of `tag`; `work` is a scratch
/// folder.
pub fn sign(
    runner: &dyn Runner,
    root: &Path,
    tag: &str,
    key: Option<&Path>,
    work: &Path,
) -> Result<Vec<Finding>> {
    let (dir, tested) = match trusted_draft(runner, root, "sign", tag, false, work)? {
        Ok(ready) => ready,
        Err(found) => return Ok(found),
    };
    let unsigned = Opts {
        unsigned: true,
        tested: Some(tested.clone()),
        ..Opts::default()
    };
    let found = verify::verify(runner, root, &dir, &unsigned)?;
    if !found.is_empty() {
        return Ok(found);
    }
    let root_arg = arg(root)?;
    let minisign = minisign_call(runner, &root_arg, &dir, key)?;
    exec::checked(runner, &minisign)?;
    let signed = Opts {
        tested: Some(tested),
        ..Opts::default()
    };
    let found = verify::verify(runner, root, &dir, &signed)?;
    if !found.is_empty() {
        return Ok(found);
    }
    // `--clobber`: a re-run replaces an earlier upload with this freshly verified signature.
    let upload = Call::new("gh", ["release", "upload", tag, "--clobber"])
        .args([arg(&dir.join(MINISIG))?])
        .cwd(&root_arg);
    exec::checked(runner, &upload)?;
    Ok(Vec::new())
}

/// Verifies the signed draft of `tag` as `sign` does, then publishes it.
pub fn publish(runner: &dyn Runner, root: &Path, tag: &str, work: &Path) -> Result<Vec<Finding>> {
    let (dir, tested) = match trusted_draft(runner, root, "publish", tag, true, work)? {
        Ok(ready) => ready,
        Err(found) => return Ok(found),
    };
    let signed = Opts {
        tested: Some(tested),
        ..Opts::default()
    };
    let found = verify::verify(runner, root, &dir, &signed)?;
    if !found.is_empty() {
        return Ok(found);
    }
    let edit = Call::new("gh", ["release", "edit", tag, "--draft=false"]).cwd(&arg(root)?);
    exec::checked(runner, &edit)?;
    Ok(Vec::new())
}

/// The trust checks, then the draft downloaded into `work/<tag>` and matched against the release
/// run that tested it: the folder and what that run tested, or the findings.
fn trusted_draft(
    runner: &dyn Runner,
    root: &Path,
    step: &str,
    tag: &str,
    publishing: bool,
    work: &Path,
) -> Result<std::result::Result<(PathBuf, trust::Tested), Vec<Finding>>> {
    let (commit, found) = trust::check(runner, root, step, tag, publishing)?;
    if !found.is_empty() {
        return Ok(Err(found));
    }
    let root_arg = arg(root)?;
    trust::clean(runner, &root_arg, step)?;
    // A failed earlier attempt's download is cleared, so `sign` or `publish` re-runs as is: every
    // file it checks is downloaded afresh.
    let dir = work.join(tag);
    trust::fresh(&dir)?;
    let download = Call::new("gh", ["release", "download", tag, "-D"])
        .args([arg(&dir)?])
        .cwd(&root_arg);
    exec::checked(runner, &download)?;
    let (found, tested) = trust::tested(runner, root, step, (tag, &commit), &dir, work)?;
    if found.is_empty() {
        Ok(Ok((dir, tested)))
    } else {
        Ok(Err(found))
    }
}
