//! `FORT_<SECTION>_<KEY>` overrides (design/06 §5). The variable for a key is its dotted path
//! with `.` replaced by `_`, upper-cased: `reconciler.workers` → `FORT_RECONCILER_WORKERS`,
//! `gate.jwt.required` → `FORT_GATE_JWT_REQUIRED`. Names are derived from the schema, so every
//! scalar or list key has exactly one variable (a test checks they never collide). Tables of
//! arbitrary keys (maps) and arrays of tables are file-only.

use std::collections::BTreeMap;

use schemars::Schema;
use serde_json::Value as Json;
use toml::Value;

use crate::error::ConfigError;

/// What an overridable key holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Str,
    Int,
    Float,
    Bool,
    List,
}

/// Documented `FORT_*` variables that share a section prefix but are not configuration:
/// a tool container's relay bearer (design/10 §3) and the A2A bearer (design/13).
const NOT_CONFIG: [&str; 2] = ["FORT_RELAY_TOKEN", "FORT_A2A_TOKEN"];

/// Every overridable key of a schema: variable name → (path, kind).
pub(crate) type Leaves = BTreeMap<String, (Vec<String>, Kind)>;

/// Collects the overridable keys of `schema` (a schemars root schema).
pub(crate) fn leaves(schema: &Schema) -> Leaves {
    leaf_list(schema)
        .into_iter()
        .map(|(path, kind)| (var_name(&path), (path, kind)))
        .collect()
}

/// Every overridable key of `schema`, in schema order.
pub(crate) fn leaf_list(schema: &Schema) -> Vec<(Vec<String>, Kind)> {
    let root = schema.as_value();
    let mut out = Vec::new();
    walk(root, root, &mut Vec::new(), &mut out);
    out
}

/// The variable for a dotted path.
pub(crate) fn var_name(path: &[String]) -> String {
    format!("FORT_{}", path.join("_").to_ascii_uppercase())
}

fn resolve<'a>(root: &'a Json, s: &'a Json) -> &'a Json {
    let target = s
        .get("$ref")
        .and_then(Json::as_str)
        .and_then(|r| r.strip_prefix("#/$defs/"))
        .and_then(|name| root.get("$defs").and_then(|d| d.get(name)));
    match target {
        Some(t) => resolve(root, t),
        None => non_null_branch(root, s),
    }
}

/// `Option<T>` of a struct is `anyOf: [T, null]`: use the `T` branch.
fn non_null_branch<'a>(root: &'a Json, s: &'a Json) -> &'a Json {
    let branches = s
        .get("anyOf")
        .or_else(|| s.get("oneOf"))
        .and_then(Json::as_array);
    let mut real = branches
        .into_iter()
        .flatten()
        .filter(|b| b.get("type").and_then(Json::as_str) != Some("null"));
    match (real.next(), real.next()) {
        (Some(only), None) => resolve(root, only),
        _ => s,
    }
}

/// The JSON types `s` admits; an enum with documented variants is a `oneOf` of string
/// constants, so branches count too.
fn types<'a>(root: &'a Json, s: &'a Json) -> Vec<&'a str> {
    match s.get("type") {
        Some(Json::String(t)) => vec![t.as_str()],
        Some(Json::Array(ts)) => ts.iter().filter_map(Json::as_str).collect(),
        _ => ["oneOf", "anyOf"]
            .iter()
            .filter_map(|k| s.get(*k).and_then(Json::as_array))
            .flatten()
            .flat_map(|b| types(root, resolve(root, b)))
            .filter(|t| *t != "null")
            .collect(),
    }
}

fn walk(root: &Json, s: &Json, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, Kind)>) {
    let s = resolve(root, s);
    if let Some(props) = s.get("properties").and_then(Json::as_object) {
        for (k, sub) in props {
            path.push(k.clone());
            walk(root, sub, path, out);
            path.pop();
        }
        return;
    }
    let ts = types(root, s);
    let kind = if ts.contains(&"array") {
        let item = s.get("items").map(|i| resolve(root, i));
        if item.is_some_and(|i| i.get("properties").is_some()) {
            return;
        }
        Kind::List
    } else if ts.contains(&"string") {
        Kind::Str
    } else if ts.contains(&"integer") {
        Kind::Int
    } else if ts.contains(&"number") {
        Kind::Float
    } else if ts.contains(&"boolean") {
        Kind::Bool
    } else {
        return;
    };
    out.push((path.clone(), kind));
}

fn convert(var: &str, raw: &str, kind: Kind) -> Result<Value, ConfigError> {
    let bad = |what: &str| ConfigError::Env {
        var: var.to_owned(),
        reason: format!("expected {what}"),
    };
    match kind {
        Kind::Str => Ok(Value::String(raw.to_owned())),
        Kind::Int => raw
            .parse()
            .map(Value::Integer)
            .map_err(|_| bad("an integer")),
        Kind::Float => raw.parse().map(Value::Float).map_err(|_| bad("a number")),
        Kind::Bool => match raw {
            "true" => Ok(Value::Boolean(true)),
            "false" => Ok(Value::Boolean(false)),
            _ => Err(bad("true or false")),
        },
        Kind::List => toml::from_str::<toml::Table>(&format!("v = {raw}"))
            .ok()
            .and_then(|mut t| t.remove("v"))
            .filter(Value::is_array)
            .ok_or_else(|| bad("a TOML array, e.g. [\"a\", \"b\"]")),
    }
}

fn set(tree: &mut toml::Table, path: &[String], v: Value) -> Result<(), String> {
    let Some((last, parents)) = path.split_last() else {
        return Err("empty key".into());
    };
    let mut t = tree;
    for p in parents {
        let entry = t
            .entry(p.clone())
            .or_insert_with(|| Value::Table(toml::Table::new()));
        t = entry
            .as_table_mut()
            .ok_or_else(|| format!("`{p}` is not a table"))?;
    }
    t.insert(last.clone(), v);
    Ok(())
}

/// Applies every `FORT_*` variable of `env` that names a key of `leaves` to `tree`, and
/// returns their names. A variable
/// that starts with a section's prefix (`FORT_GATE_…`) but names no key is an error, so a typo
/// never passes silently; other `FORT_*` variables (`FORT_DEV`, `FORT_TOKEN`) are not
/// configuration and are ignored.
pub(crate) fn apply(
    tree: &mut toml::Table,
    env: &BTreeMap<String, String>,
    leaves: &Leaves,
    sections: &[String],
) -> Result<Vec<String>, ConfigError> {
    let mut applied = Vec::new();
    for (var, raw) in env {
        if let Some((path, kind)) = leaves.get(var) {
            let v = convert(var, raw, *kind)?;
            set(tree, path, v).map_err(|reason| ConfigError::Env {
                var: var.clone(),
                reason,
            })?;
            applied.push(var.clone());
        } else if !NOT_CONFIG.contains(&var.as_str())
            && sections
                .iter()
                .any(|s| var.starts_with(&format!("FORT_{}_", s.to_ascii_uppercase())))
        {
            return Err(ConfigError::Env {
                var: var.clone(),
                reason: "names no configuration key (FORT_<SECTION>_<KEY>)".into(),
            });
        }
    }
    Ok(applied)
}

#[cfg(test)]
#[path = "env_tests.rs"]
mod tests;
