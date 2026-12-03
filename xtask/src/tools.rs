//! The steps of `cargo xtask check` that run external tools: rustfmt, clippy with the
//! generated `disallowed-*` config (ARC-003, ARC-010), rustdoc (missing docs), cargo-deny,
//! and the `cargo public-api` denylist for the store (ARC-009/ARC-014).

use std::fs;
use std::path::{Path, PathBuf};

use toml::{Table, Value};

use crate::cmd;
use crate::report::{Finding, Result, XtaskError};
use crate::rules::INSPECT_CRATE;
use crate::rules::clippy::{
    Disallowed, INSPECT_DISALLOWED_METHODS, INSPECT_DISALLOWED_TYPES, WORKSPACE_DISALLOWED_METHODS,
    WORKSPACE_DISALLOWED_TYPES,
};
use crate::rules::sql::{
    PUBLIC_API_CRATES, PUBLIC_API_DENY_PATHS, PUBLIC_API_DENY_WORDS, PUBLIC_API_NIGHTLY,
};
use crate::source_rules::segments;

/// `cargo fmt --all --check`.
pub fn fmt(root: &Path) -> Result<bool> {
    cmd::status(
        cmd::cargo()
            .current_dir(root)
            .args(["fmt", "--all", "--check"]),
    )
}

/// `cargo deny --locked check`.
pub fn deny(root: &Path) -> Result<bool> {
    cmd::status(
        cmd::cargo()
            .current_dir(root)
            .args(["deny", "--locked", "check"]),
    )
}

/// `cargo doc` with every rustdoc warning (including `missing_docs`) denied.
pub fn docs(root: &Path) -> Result<bool> {
    let mut command = cmd::cargo();
    command
        .current_dir(root)
        .args(["doc", "--workspace", "--no-deps", "--locked"]);
    command.env("RUSTDOCFLAGS", "-D warnings");
    cmd::status(&mut command)
}

/// The workspace clippy config with extra `disallowed-*` entries merged in.
pub fn clippy_config(base: &str, methods: &[Disallowed], types: &[Disallowed]) -> Result<String> {
    let mut table: Table = base
        .parse()
        .map_err(|e: toml::de::Error| XtaskError::Toml {
            path: PathBuf::from("clippy.toml"),
            detail: e.to_string(),
        })?;
    for (key, entries) in [("disallowed-methods", methods), ("disallowed-types", types)] {
        let slot = table.entry(key).or_insert_with(|| Value::Array(Vec::new()));
        let Value::Array(list) = slot else {
            return Err(XtaskError::Toml {
                path: PathBuf::from("clippy.toml"),
                detail: format!("`{key}` is not an array"),
            });
        };
        for entry in entries {
            let mut item = Table::new();
            item.insert("path".to_owned(), Value::String(entry.path.to_owned()));
            item.insert("reason".to_owned(), Value::String(entry.reason.to_owned()));
            list.push(Value::Table(item));
        }
    }
    toml::to_string(&table).map_err(|e| XtaskError::Toml {
        path: PathBuf::from("clippy.toml"),
        detail: e.to_string(),
    })
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from)
}

/// Writes a generated config; returns its directory as an absolute path (clippy-driver runs
/// in each package's directory, so a relative `CLIPPY_CONF_DIR` would not resolve).
fn write_config(root: &Path, scope: &str, text: &str) -> Result<PathBuf> {
    let dir = target_dir(root).join("xtask").join("clippy").join(scope);
    fs::create_dir_all(&dir).map_err(XtaskError::io(&dir))?;
    let file = dir.join("clippy.toml");
    fs::write(&file, text).map_err(XtaskError::io(&file))?;
    fs::canonicalize(&dir).map_err(XtaskError::io(&dir))
}

/// Clippy with `-D warnings` over every target: the workspace with the ARC-010 rules, then
/// `fort-warden-inspect`'s library with the ARC-003 rules added, then its tests (which may
/// read golden vector files) with the workspace rules.
pub fn clippy(root: &Path) -> Result<bool> {
    let base = crate::fsutil::read(&root.join("clippy.toml"))?;
    let workspace = clippy_config(
        &base,
        WORKSPACE_DISALLOWED_METHODS,
        WORKSPACE_DISALLOWED_TYPES,
    )?;
    let methods = [WORKSPACE_DISALLOWED_METHODS, INSPECT_DISALLOWED_METHODS].concat();
    let types = [WORKSPACE_DISALLOWED_TYPES, INSPECT_DISALLOWED_TYPES].concat();
    let inspect = clippy_config(&base, &methods, &types)?;
    let workspace = write_config(root, "workspace", &workspace)?;
    let inspect = write_config(root, INSPECT_CRATE, &inspect)?;
    let runs = [
        (
            &workspace,
            vec!["--workspace", "--exclude", INSPECT_CRATE, "--all-targets"],
        ),
        (&inspect, vec!["-p", INSPECT_CRATE, "--lib", "--bins"]),
        (
            &workspace,
            vec!["-p", INSPECT_CRATE, "--tests", "--benches", "--examples"],
        ),
    ];
    let mut ok = true;
    for (conf, selection) in runs {
        ok &= clippy_run(root, conf, &selection)?;
    }
    Ok(ok)
}

/// One clippy run with `-D warnings` and the generated config in `conf`. The config reaches
/// clippy through `cargo --config env.CLIPPY_CONF_DIR…`, which outranks every
/// `.cargo/config.toml` `[env]` entry (ARC-010), and through the environment as well.
pub fn clippy_run(root: &Path, conf: &Path, selection: &[&str]) -> Result<bool> {
    let value = Value::String(conf.to_string_lossy().into_owned()).to_string();
    let mut command = cmd::cargo();
    // After `clippy`: cargo does not pass a global `--config` on to cargo-clippy.
    command.current_dir(root).args(["clippy", "--locked"]);
    for (key, val) in [
        ("value", value.as_str()),
        ("force", "true"),
        ("relative", "false"),
    ] {
        command
            .arg("--config")
            .arg(format!("env.CLIPPY_CONF_DIR.{key}={val}"));
    }
    command
        .args(selection)
        .args(["--", "-D", "warnings"])
        .env("CLIPPY_CONF_DIR", conf);
    cmd::status(&mut command)
}

/// `cargo public-api` for each store crate, then the denylist.
pub fn public_api(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for krate in PUBLIC_API_CRATES {
        let mut command = std::process::Command::new("rustup");
        command
            .current_dir(root)
            .args(["run", PUBLIC_API_NIGHTLY, "cargo", "public-api"]);
        command.args(["-p", krate, "-ss", "--color", "never"]);
        let listing = cmd::stdout(&mut command).map_err(|e| XtaskError::Command {
            command: format!("cargo public-api -p {krate}"),
            detail: format!(
                "{e}\nneeds `rustup toolchain install {PUBLIC_API_NIGHTLY} --profile minimal` and `cargo install --locked cargo-public-api@0.52.0`"
            ),
        })?;
        out.extend(public_api_findings(krate, &listing));
    }
    Ok(out)
}

/// `arc_014_no_driver_types`: lines of a `cargo public-api` listing that name a driver
/// path or a backend concept.
pub fn public_api_findings(krate: &str, listing: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for line in listing.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let path = PUBLIC_API_DENY_PATHS.iter().find(|p| line.contains(*p));
        let word = line
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .flat_map(segments)
            .find(|s| PUBLIC_API_DENY_WORDS.contains(&s.as_str()));
        let hit = path.map(|p| (*p).to_owned()).or(word);
        if let Some(hit) = hit {
            out.push(Finding::new(
                "ARC-009",
                format!("public API of {krate} names `{hit}` (no driver type or backend concept): {line}"),
            ));
        }
    }
    out
}
