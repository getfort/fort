//! Repository file walking with stable, `/`-separated relative paths.

use std::fs;
use std::path::{Path, PathBuf};

use crate::report::{Result, XtaskError};
use crate::rules::source::{SKIP_DIRS, SKIP_PATHS};

/// Reads a UTF-8 file.
pub fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(XtaskError::io(path))
}

/// `path` relative to `root`, with `/` separators.
pub fn rel(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Every file under `root/dir` whose extension is in `extensions` (all files if empty),
/// sorted. Hidden directories and [`SKIP_DIRS`] are skipped at the repository root only: below it every
/// directory is entered, so a `src/target/` or `src/.hid/` folder is scanned like any other. The
/// exact repository paths in [`SKIP_PATHS`] are skipped too.
/// A symbolic link is an error (the rules would not see what it points at). A missing `dir`
/// yields no files.
pub fn files(root: &Path, dir: &str, extensions: &[&str]) -> Result<Vec<PathBuf>> {
    let start = if dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(dir)
    };
    let mut out = Vec::new();
    if start.is_dir() {
        walk(root, &start, dir.is_empty(), extensions, &mut out)?;
    } else if start.is_file() && has_extension(&start, extensions) {
        out.push(start);
    }
    out.sort();
    Ok(out)
}

fn walk(
    root: &Path,
    dir: &Path,
    top: bool,
    extensions: &[&str],
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = fs::read_dir(dir).map_err(XtaskError::io(dir))?;
    for entry in entries {
        let entry = entry.map_err(XtaskError::io(dir))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type().map_err(XtaskError::io(&path))?;
        let skipped = (top && (name.starts_with('.') || SKIP_DIRS.contains(&name.as_str())))
            || (kind.is_dir() && SKIP_PATHS.contains(&rel(root, &path).as_str()));
        if skipped {
            continue;
        }
        if kind.is_symlink() {
            return Err(XtaskError::Symlink(path));
        }
        if kind.is_dir() {
            walk(root, &path, false, extensions, out)?;
        } else if kind.is_file() && has_extension(&path, extensions) {
            out.push(path);
        }
    }
    Ok(())
}

fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    extensions.is_empty()
        || path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| extensions.contains(&e))
}

/// The crate a product path belongs to: `crates/<name>/…` or `bins/<name>/…`.
pub fn crate_of(rel_path: &str) -> &str {
    let mut parts = rel_path.split('/');
    match (parts.next(), parts.next()) {
        (Some("crates" | "bins"), Some(name)) => name,
        _ => rel_path,
    }
}
