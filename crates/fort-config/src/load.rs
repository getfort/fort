//! Loading: defaults ← file ← `FORT_*` environment, then `${data_dir}`-style expansion,
//! strict deserialisation (unknown keys are errors) and validation.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;
use toml::{Table, Value};

use crate::check::Ctx;
use crate::cli::CliConfig;
use crate::error::{ConfigError, Violation};
use crate::{DaemonConfig, env};

/// The `FORT_*` variables a load sees (name → value).
pub type Env = BTreeMap<String, String>;

/// The four directories other paths may reference as `${name}` (design/06 §5).
const DIR_VARS: [&str; 4] = ["data_dir", "run_dir", "keys_dir", "tls_dir"];

/// The process's `FORT_*` variables. Variables whose name or value is not UTF-8 are skipped.
fn process_env() -> Env {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| k.starts_with("FORT_"))
        .collect()
}

/// Loads and validates `fortd.toml` from `path` with the process environment.
pub fn load(path: &Path) -> Result<DaemonConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    load_str(&text, &path.display().to_string(), &process_env())
}

/// Loads and validates `fortd.toml` text. `origin` names it in errors; `env` holds the
/// `FORT_*` variables (`FORT_DEV=1` enables the development relaxations of ENF-002).
pub fn load_str(text: &str, origin: &str, env: &Env) -> Result<DaemonConfig, ConfigError> {
    let (mut tree, blame) = merged::<DaemonConfig>(text, origin, env)?;
    let mut bad = expand_dirs(&mut tree);
    let cfg: DaemonConfig = deserialize(tree, &blame)?;
    let ctx = Ctx {
        dev: env.get("FORT_DEV").is_some_and(|v| v == "1"),
    };
    if let Err(ConfigError::Invalid(v)) = cfg.validate(ctx) {
        bad.extend(v);
    }
    if bad.is_empty() {
        Ok(cfg)
    } else {
        bad.sort();
        bad.dedup();
        Err(ConfigError::Invalid(bad))
    }
}

/// Loads the CLI's `config.toml` (design/05 §2.3); a missing file is the default config.
pub fn load_cli(path: &Path) -> Result<CliConfig, ConfigError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(source) => {
            return Err(ConfigError::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    load_cli_str(&text, &path.display().to_string(), &process_env())
}

/// Loads and validates CLI config text with `env` (`FORT_MCP_*` overrides).
pub fn load_cli_str(text: &str, origin: &str, env: &Env) -> Result<CliConfig, ConfigError> {
    let (tree, blame) = merged::<CliConfig>(text, origin, env)?;
    let cfg: CliConfig = deserialize(tree, &blame)?;
    cfg.validate()?;
    Ok(cfg)
}

fn parse_err(origin: &str, e: impl std::fmt::Display) -> ConfigError {
    ConfigError::Parse {
        origin: origin.to_owned(),
        message: e.to_string().trim_end().to_owned(),
    }
}

/// Defaults of `T`, with the file's tables merged over them and then the environment.
/// Returns the tree and the origin to blame for type errors: the file, plus the applied
/// overrides' names, since a bad override value only surfaces when the tree is deserialised.
fn merged<T>(text: &str, origin: &str, env: &Env) -> Result<(Table, String), ConfigError>
where
    T: Default + Serialize + schemars::JsonSchema,
{
    let file: Table = toml::from_str(text).map_err(|e| parse_err(origin, e))?;
    let mut tree = Table::try_from(T::default()).map_err(|e| parse_err("<defaults>", e))?;
    let sections: Vec<String> = tree.keys().cloned().collect();
    merge(&mut tree, file);
    let leaves = env::leaves(&schemars::schema_for!(T));
    let applied = env::apply(&mut tree, env, &leaves, &sections)?;
    let blame = if applied.is_empty() {
        origin.to_owned()
    } else {
        format!("{origin} or {}", applied.join(", "))
    };
    Ok((tree, blame))
}

fn deserialize<T: DeserializeOwned>(tree: Table, origin: &str) -> Result<T, ConfigError> {
    Value::Table(tree)
        .try_into()
        .map_err(|e| parse_err(origin, e))
}

/// Tables merge key by key; any other value replaces the default.
fn merge(base: &mut Table, over: Table) {
    for (k, v) in over {
        match (base.get_mut(&k), v) {
            (Some(Value::Table(b)), Value::Table(o)) => merge(b, o),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

/// Replaces `${data_dir}`, `${run_dir}`, `${keys_dir}`, `${tls_dir}` in every path outside
/// `[daemon]`, i.e. every string that starts with `${`; other strings are taken literally. The
/// four directories themselves may not use variables. Returns the violations; a string that
/// could not be expanded is left as it is (it then also fails the absolute-path check), so
/// validation still reports every other problem at once.
fn expand_dirs(tree: &mut Table) -> Vec<Violation> {
    let mut vars = BTreeMap::new();
    let mut bad = Vec::new();
    let daemon = tree.get("daemon").and_then(Value::as_table);
    for name in DIR_VARS {
        // A value that is not a string is left to deserialisation's type error.
        if let Some(s) = daemon.and_then(|d| d.get(name)).and_then(Value::as_str) {
            if s.contains("${") {
                bad.push(violation(
                    &format!("daemon.{name}"),
                    "must be a literal path (no ${…})",
                ));
            } else {
                vars.insert(name, s.to_owned());
            }
        }
    }
    for (k, v) in tree.iter_mut().filter(|(k, _)| k.as_str() != "daemon") {
        expand_value(v, k, &vars, &mut bad);
    }
    bad
}

fn violation(key: &str, reason: &str) -> Violation {
    Violation {
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

fn expand_value(v: &mut Value, key: &str, vars: &BTreeMap<&str, String>, bad: &mut Vec<Violation>) {
    match v {
        Value::String(s) if s.starts_with("${") => match expand(s, vars) {
            Some(x) => *s = x,
            // A directory variable that is set but broken was reported on its own.
            None if DIR_VARS.iter().any(|d| !vars.contains_key(d) && s.contains(&format!("${{{d}}}"))) => {}
            None => bad.push(violation(
                key,
                "unknown or unterminated ${…}; use ${data_dir}, ${run_dir}, ${keys_dir} or ${tls_dir}",
            )),
        },
        Value::Array(a) => a.iter_mut().for_each(|x| expand_value(x, key, vars, bad)),
        Value::Table(t) => {
            for (k, x) in t.iter_mut() {
                expand_value(x, &format!("{key}.{k}"), vars, bad);
            }
        }
        _ => {}
    }
}

fn expand(s: &str, vars: &BTreeMap<&str, String>) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        let (head, tail) = rest.split_at(i);
        out.push_str(head);
        let tail = tail.get(2..)?;
        let end = tail.find('}')?;
        out.push_str(vars.get(tail.get(..end)?)?);
        rest = tail.get(end + 1..)?;
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
#[path = "load_tests.rs"]
mod tests;
