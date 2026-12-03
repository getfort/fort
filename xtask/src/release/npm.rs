//! The npm packages `fortd` ships inside the embedded console (design/17 §2.5), for the SBOM and
//! the notices: `pnpm licenses list --prod --json` in `console/`, the same report the console's
//! licence allowlist reads. Each package version becomes a [`Crate`] whose source is [`NPM`] and
//! whose folder is its installed copy, so the notices copy its own licence files. A report that
//! can't be read, or lists nothing, refuses the release.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::exec::{self, Call, Runner, arg, refuse};
use super::sbom::Crate;
use crate::report::Result;

/// The `source` of an npm package.
pub const NPM: &str = "npm";

/// The console's production npm packages, after `cargo xtask console build` installed them.
pub fn gather(runner: &dyn Runner, root: &Path) -> Result<Vec<Crate>> {
    let console = arg(&root.join("console"))?;
    let call = Call::new("pnpm", ["licenses", "list", "--prod", "--json"]).cwd(&console);
    parse(&exec::text(runner, &call)?)
}

/// The packages of a `pnpm licenses list --json` report, one per version.
pub fn parse(json: &str) -> Result<Vec<Crate>> {
    let bad = |detail: &str| refuse("npm", format!("pnpm licenses list: {detail}"));
    let value: Value = serde_json::from_str(json).map_err(|e| bad(&e.to_string()))?;
    let groups = value.as_object().ok_or_else(|| bad("not a JSON object"))?;
    let strings = |v: Option<&Value>| -> Vec<String> {
        v.and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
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
            let versions = strings(package.get("versions"));
            let paths = strings(package.get("paths"));
            if versions.is_empty() || versions.len() != paths.len() {
                return Err(bad(&format!(
                    "{name} has no version-and-folder pair for each version"
                )));
            }
            for (version, path) in versions.into_iter().zip(paths) {
                out.push(Crate {
                    name: name.to_owned(),
                    version,
                    source: Some(NPM.to_owned()),
                    license: Some(licence.to_owned()),
                    checksum: None,
                    dir: PathBuf::from(path),
                });
            }
        }
    }
    if out.is_empty() {
        return Err(bad("no packages listed"));
    }
    Ok(out)
}
