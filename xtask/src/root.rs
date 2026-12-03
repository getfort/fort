//! Select the invoked source workspace, independently of where this binary was compiled.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use toml::{Table, Value};

use crate::report::{Result, XtaskError};

/// Resolve the current invocation using Cargo's runtime package directory, or cwd directly.
pub fn current() -> Result<PathBuf> {
    let cwd = std::env::current_dir().map_err(XtaskError::io(Path::new(".")))?;
    resolve(&cwd, std::env::var_os("CARGO_MANIFEST_DIR").as_deref())
}

/// Resolve an invocation without consulting embedded paths or changing process-global state.
/// A present Cargo package hint is authoritative; an invalid hint never falls back to cwd.
pub fn resolve(cwd: &Path, manifest_dir: Option<&OsStr>) -> Result<PathBuf> {
    let cwd = canonical(cwd)?;
    if let Some(hint) = manifest_dir {
        let hint = Path::new(hint);
        if !hint.is_absolute() {
            return Err(invalid(
                "CARGO_MANIFEST_DIR must be a nonempty absolute directory",
            ));
        }
        let package = canonical(hint)?;
        let root = package
            .parent()
            .ok_or_else(|| invalid("package has no workspace parent"))?;
        return validate(root, Some(&package));
    }
    for dir in cwd.ancestors() {
        let path = dir.join("Cargo.toml");
        if !path.try_exists().map_err(XtaskError::io(&path))? {
            continue;
        }
        if manifest(&path)?.contains_key("workspace") {
            return validate(dir, None);
        }
    }
    Err(invalid(format!(
        "no Fort workspace found from {}",
        cwd.display()
    )))
}

fn invalid(detail: impl Into<String>) -> XtaskError {
    XtaskError::Root(detail.into())
}

fn canonical(path: &Path) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|e| invalid(format!("{}: {e}", path.display())))
}

fn manifest(path: &Path) -> Result<Table> {
    crate::fsutil::read(path)?
        .parse()
        .map_err(|e: toml::de::Error| XtaskError::Toml {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })
}

fn listed(root: &Path, table: &Table, key: &str, package: &Path) -> Result<bool> {
    let Some(value) = table.get(key) else {
        return Ok(false);
    };
    let values = value
        .as_array()
        .ok_or_else(|| invalid(format!("workspace.{key} is not an array")))?;
    let mut found = false;
    for value in values {
        let path = value
            .as_str()
            .ok_or_else(|| invalid(format!("workspace.{key} contains a non-string")))?;
        // Other members may be Cargo globs. The selected xtask must be an explicit local
        // member; canonical comparison also handles `./xtask` and symlinked invocation.
        found |= root
            .join(path)
            .canonicalize()
            .is_ok_and(|path| path.as_path() == package);
    }
    Ok(found)
}

fn validate(root: &Path, selected_package: Option<&Path>) -> Result<PathBuf> {
    let doc = manifest(&root.join("Cargo.toml"))?;
    let workspace = doc
        .get("workspace")
        .and_then(Value::as_table)
        .ok_or_else(|| invalid("selected root has no workspace table"))?;
    if doc.contains_key("package") {
        return Err(invalid("Fort's root must be a virtual workspace"));
    }
    let package = canonical(&root.join("xtask"))?;
    if selected_package.is_some_and(|selected| selected != package.as_path()) {
        return Err(invalid(
            "Cargo's selected package is not the workspace's local xtask",
        ));
    }
    let pkg = manifest(&package.join("Cargo.toml"))?;
    if pkg.contains_key("workspace") {
        return Err(invalid("local xtask declares an independent workspace"));
    }
    let declaration = pkg
        .get("package")
        .and_then(Value::as_table)
        .ok_or_else(|| invalid("selected manifest has no package table"))?;
    if declaration.get("name").and_then(Value::as_str) != Some("xtask") {
        return Err(invalid("selected package is not named xtask"));
    }
    if let Some(owner) = declaration.get("workspace") {
        let owner = owner
            .as_str()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| invalid("package.workspace must be a nonempty path string"))?;
        if canonical(&package.join(owner))? != root {
            return Err(invalid("local xtask declares another workspace owner"));
        }
    }
    if !listed(root, workspace, "members", &package)?
        || listed(root, workspace, "exclude", &package)?
    {
        return Err(invalid(
            "workspace must include its local xtask member without excluding it",
        ));
    }
    if !root.join("crates").is_dir()
        || !root.join("bins").is_dir()
        || !root.join("docs/CONTRACTS.md").is_file()
    {
        return Err(invalid(
            "selected workspace is missing Fort source/contract paths",
        ));
    }
    Ok(root.to_path_buf())
}

#[cfg(test)]
#[path = "root_tests.rs"]
mod tests;
