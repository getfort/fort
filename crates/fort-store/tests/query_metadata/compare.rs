//! The live half of `check-query-metadata` (SPA-484, ARC-010): each owned query is described on
//! a fresh database that has only its own migration set applied, and the complete description is
//! compared with the committed `.sqlx` file. No combined schema, no fallback to the other
//! database, no repair of the metadata.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr as _;

use serde_json::{Value, json};
use sqlx::migrate::Migrator;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, SqlSafeStr as _, SqliteConnection};

use super::inventory::{self, Bound, Db, sha256_hex};

/// The offline metadata directory, relative to the repository root.
pub const CACHE_DIR: &str = ".sqlx";

/// A fresh in-memory database with only `db`'s migrations, from the checkout at `root`.
pub async fn open(root: &Path, db: Db) -> Result<SqliteConnection, String> {
    let options = SqliteConnectOptions::from_str("sqlite::memory:").map_err(|e| e.to_string())?;
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .map_err(|e| format!("{}: {e}", db.dir()))?;
    let dir = root.join(format!("crates/fort-store/migrations/{}", db.dir()));
    let migrator = Migrator::new(dir)
        .await
        .map_err(|e| format!("{}: {e}", db.dir()))?;
    migrator
        .run(&mut conn)
        .await
        .map_err(|e| format!("{} migrations: {e}", db.dir()))?;
    Ok(conn)
}

/// The full description sqlx's macros would record for `sql`, as JSON.
pub async fn describe(conn: &mut SqliteConnection, sql: &str) -> Result<Value, String> {
    // Inventoried static SQL from the reviewed source, never input or a built statement.
    let described = conn
        .describe(AssertSqlSafe(sql.to_owned()).into_sql_str())
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_value(&described).map_err(|e| e.to_string())
}

/// The committed `.sqlx/query-<hash>.json` for `sql` matches `actual` exactly: file name, hash
/// field, query text, `SQLite` and the complete description.
pub fn check_cache(cache: &Path, hash: &str, sql: &str, actual: &Value) -> Vec<String> {
    let name = format!("query-{hash}.json");
    let text = match std::fs::read_to_string(cache.join(&name)) {
        Ok(t) => t,
        Err(e) => return vec![format!("{CACHE_DIR}/{name}: missing or unreadable ({e})")],
    };
    let Ok(Value::Object(file)) = serde_json::from_str::<Value>(&text) else {
        return vec![format!("{CACHE_DIR}/{name}: not a JSON object")];
    };
    let mut out = Vec::new();
    let keys: BTreeSet<&str> = file.keys().map(String::as_str).collect();
    if keys != BTreeSet::from(["db_name", "describe", "hash", "query"]) {
        out.push(format!("{CACHE_DIR}/{name}: unexpected keys {keys:?}"));
    }
    if file.get("db_name") != Some(&json!("SQLite")) {
        out.push(format!("{CACHE_DIR}/{name}: db_name is not SQLite"));
    }
    if file.get("hash") != Some(&json!(hash)) {
        out.push(format!(
            "{CACHE_DIR}/{name}: its hash field is not its file name's"
        ));
    }
    match file.get("query").and_then(Value::as_str) {
        Some(q) if q == sql && sha256_hex(q.as_bytes()) == hash => {}
        _ => out.push(format!(
            "{CACHE_DIR}/{name}: its query text is not the source's SQL"
        )),
    }
    let cached = file.get("describe").unwrap_or(&Value::Null);
    if cached != actual {
        out.push(format!(
            "{CACHE_DIR}/{name}: stale description ({})",
            differences(cached, actual).join(", ")
        ));
    }
    out
}

/// Which parts of two descriptions differ: `columns[i].field`, `parameters`, `nullable[i]`.
pub fn differences(cached: &Value, actual: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let empty = Vec::new();
    let list = |v: &Value, k: &str| v.get(k).and_then(Value::as_array).unwrap_or(&empty).clone();
    let (cc, ac) = (list(cached, "columns"), list(actual, "columns"));
    if cc.len() != ac.len() {
        out.push(format!("columns: {} cached, {} actual", cc.len(), ac.len()));
    }
    for (i, (c, a)) in cc.iter().zip(&ac).enumerate() {
        for field in ["name", "ordinal", "type_info", "origin"] {
            if c.get(field) != a.get(field) {
                out.push(format!("columns[{i}].{field}"));
            }
        }
    }
    if cached.get("parameters") != actual.get("parameters") {
        out.push("parameters".into());
    }
    let (cn, an) = (list(cached, "nullable"), list(actual, "nullable"));
    if cn.len() != an.len() {
        out.push("nullable: length".into());
    }
    out.extend(
        cn.iter()
            .zip(&an)
            .enumerate()
            .filter(|(_, (c, a))| c != a)
            .map(|(i, _)| format!("nullable[{i}]")),
    );
    if out.is_empty() {
        out.push("other fields".into());
    }
    out
}

/// The committed metadata is exactly the discovered set: no missing and no extra file.
pub fn cache_set(cache: &Path, discovered: &BTreeSet<String>) -> Vec<String> {
    let mut present = BTreeSet::new();
    let mut out = Vec::new();
    match std::fs::read_dir(cache) {
        Ok(entries) => {
            for entry in entries.filter_map(Result::ok) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(hash) = name
                    .strip_prefix("query-")
                    .and_then(|n| n.strip_suffix(".json"))
                {
                    present.insert(hash.to_owned());
                } else if name != "README.md" {
                    out.push(format!("{CACHE_DIR}/{name}: not query metadata"));
                }
            }
        }
        Err(e) => out.push(format!("{CACHE_DIR}: {e}")),
    }
    out.extend(
        discovered
            .difference(&present)
            .map(|h| format!("{CACHE_DIR}/query-{h}.json: missing for an inventoried query")),
    );
    out.extend(
        present
            .difference(discovered)
            .map(|h| format!("{CACHE_DIR}/query-{h}.json: no inventoried query has this hash")),
    );
    out
}

/// Whether the check may stop at the first problem, or keeps going to write candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The check: stale or unbound ownership fails before any database is opened.
    Check,
    /// `--bootstrap`, for a new or changed query: report a stale context and every unbound
    /// call, but still describe each bound call on its owner and write candidates. It never
    /// passes while anything is wrong.
    Bootstrap,
}

/// The whole check for the checkout at `root` and xtask's inventory `text`. Candidate files for
/// review go to `out`.
pub async fn check(root: &Path, text: &str, out: &Path, mode: Mode) -> Vec<String> {
    let calls = match inventory::parse_inventory(text) {
        Ok(c) if c.is_empty() => {
            return vec!["the inventory names no query; refusing an empty pass".into()];
        }
        Ok(c) => c,
        Err(e) => return vec![e],
    };
    let manifest = match inventory::load_manifest(root) {
        Ok(m) => m,
        Err(errors) => return errors,
    };
    let mut errors = Vec::new();
    match inventory::context_fingerprint(root, &calls) {
        Ok(fp) if fp == manifest.context => {}
        Ok(fp) => errors.push(format!(
            "the store source changed since the ownership records were reviewed (context {fp}, reviewed {}); review every owner in {} and update {}",
            manifest.context,
            inventory::MANIFEST_DIR,
            inventory::CONTEXT_FILE
        )),
        Err(e) => return vec![e],
    }
    if mode == Mode::Check && !errors.is_empty() {
        return errors;
    }
    let (bound, unbound) = inventory::bind(&calls, &manifest.records);
    errors.extend(unbound);
    if mode == Mode::Check && !errors.is_empty() {
        return errors;
    }
    errors.extend(live(root, &bound, out, mode).await);
    if mode == Mode::Bootstrap {
        // Bootstrap skips the exact cache set and may leave calls unbound: never a pass.
        errors.push("bootstrap only writes candidates and never passes; run the check".into());
    }
    errors
}

async fn live(root: &Path, bound: &[Bound], out: &Path, mode: Mode) -> Vec<String> {
    let mut by_hash: BTreeMap<String, (String, BTreeSet<Db>, Vec<String>)> = BTreeMap::new();
    for b in bound {
        let entry = by_hash
            .entry(b.call.hash())
            .or_insert_with(|| (b.call.sql.clone(), BTreeSet::new(), Vec::new()));
        entry.1.extend(b.owner.dbs());
        entry.2.push(b.call.at());
    }
    let mut errors = Vec::new();
    let mut conns = BTreeMap::new();
    for db in [Db::State, Db::Ledger] {
        match open(root, db).await {
            Ok(c) => {
                conns.insert(db, c);
            }
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return errors;
    }
    let cache = root.join(CACHE_DIR);
    for (hash, (sql, dbs, ats)) in &by_hash {
        let at = ats.join(", ");
        let mut seen: Option<Value> = None;
        for db in dbs {
            let Some(conn) = conns.get_mut(db) else {
                continue;
            };
            match describe(conn, sql).await {
                Err(e) => errors.push(format!("{at}: does not describe on {}: {e}", db.dir())),
                Ok(d) if seen.as_ref().is_some_and(|s| s != &d) => {
                    errors.push(format!(
                        "{at}: a shared query describes differently on state and ledger"
                    ));
                }
                Ok(d) => seen = Some(d),
            }
        }
        let Some(actual) = seen else { continue };
        let found = check_cache(&cache, hash, sql, &actual);
        if !found.is_empty() {
            let candidate = write_candidate(out, hash, sql, &actual);
            errors.extend(found.into_iter().map(|f| format!("{at}: {f}{candidate}")));
        }
    }
    // A bootstrap run may leave calls unbound, so only the check holds the exact set.
    if mode == Mode::Check {
        let discovered: BTreeSet<String> = by_hash.keys().cloned().collect();
        errors.extend(cache_set(&cache, &discovered));
    }
    errors
}

/// Writes the actual description as a candidate file for review; never into `.sqlx`.
fn write_candidate(out: &Path, hash: &str, sql: &str, actual: &Value) -> String {
    let file = json!({ "db_name": "SQLite", "query": sql, "describe": actual, "hash": hash });
    let path = out.join(format!("query-{hash}.json"));
    let written = std::fs::create_dir_all(out).and_then(|()| {
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&file).unwrap_or_default(),
        )
    });
    match written {
        Ok(()) => format!(" (candidate: {})", path.display()),
        Err(_) => String::new(),
    }
}
