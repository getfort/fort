//! The licence allowlist for the console's production npm packages (design/17 §2.5): the npm
//! equivalent of `deny.toml`, kept here (a Tier A path) for the same reason.

use serde_json::Value;

use crate::report::{Finding, XtaskError};

/// SPDX ids allowed for production packages; the same permissive set `deny.toml` allows.
pub const ALLOWED: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "BlueOak-1.0.0",
    "CC0-1.0",
    "Unlicense",
    "MPL-2.0",
];

/// Whether an SPDX expression is acceptable: one allowed id; an `OR` with at least one allowed
/// side; or an `AND` whose every side is allowed (`Apache-2.0 AND BSD-3-Clause`, as
/// `@bufbuild/protobuf` declares). Mixed `AND`/`OR`, `WITH`, unknown or empty expressions fail
/// (fail closed).
pub fn licence_allowed(expr: &str) -> bool {
    let inner = expr
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    let id = |s: &str| {
        let s = s.trim();
        ALLOWED.contains(&s)
    };
    let has_and = inner.contains(" AND ");
    let has_or = inner.contains(" OR ");
    if inner.is_empty() || inner.contains(" WITH ") || inner.contains('(') || (has_and && has_or) {
        return false;
    }
    if has_and {
        inner.split(" AND ").all(id)
    } else {
        inner.split(" OR ").any(id)
    }
}

/// Findings for `pnpm licenses list --prod --json` output: one per package whose licence is not
/// allowed. Output that can't be read is an error, never a pass.
pub fn check_licences(json: &str) -> Result<Vec<Finding>, XtaskError> {
    let bad = |detail: &str| XtaskError::Command {
        command: "pnpm licenses list --prod --json".to_owned(),
        detail: detail.to_owned(),
    };
    let value: Value = serde_json::from_str(json).map_err(|e| bad(&e.to_string()))?;
    let groups = value.as_object().ok_or_else(|| bad("not a JSON object"))?;
    if groups
        .values()
        .all(|v| v.as_array().is_none_or(Vec::is_empty))
    {
        // The console has runtime dependencies; a report listing none means pnpm saw nothing.
        return Err(bad("no packages listed"));
    }
    let mut findings = Vec::new();
    for (group, packages) in groups {
        for package in packages
            .as_array()
            .ok_or_else(|| bad("a licence group is not a list"))?
        {
            let name = package
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("a package has no name"))?;
            let licence = package
                .get("license")
                .and_then(Value::as_str)
                .unwrap_or(group);
            if licence_allowed(licence) {
                continue;
            }
            let versions: Vec<&str> = package
                .get("versions")
                .and_then(Value::as_array)
                .map(|v| v.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            findings.push(Finding::new(
                "CONSOLE",
                format!(
                    "{name}@{}: licence {licence} is not on the allowlist (xtask/src/console/licences.rs)",
                    versions.join(", ")
                ),
            ));
        }
    }
    findings.sort();
    Ok(findings)
}
