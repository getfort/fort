//! D03: each database's applied schema against the binary's, the free space a pending
//! migration needs (R56) and the newest backup per database.

use std::path::Path;

use fort_store::sqlite::{Db, shipped_version};

use super::{FIX_STORE, LEDGER_DB, Part, STATE_DB, combine, free_bytes, gib};
use crate::ops::doctor::ids::D03;
use crate::ops::doctor::{Check, Level, Run};

/// The default `store.backups_dir` (design/11 §3.10), used when `fortd.toml` cannot be read.
const BACKUPS: &str = "/var/lib/fort/backups";
/// A pending migration needs 1.1 × the database's size plus this much free (R56).
const MIGRATION_SLACK: u64 = 64 << 20;

/// D03: applied schema against the binary's, pending migrations' free space (R56) and the
/// newest backup per database.
pub fn d03(r: &Run<'_>) -> Result<Check, String> {
    let v = r.ctx.versions;
    let mut parts = vec![];
    for (db, version) in [(Db::State, &v.state), (Db::Ledger, &v.ledger)] {
        parts.push(match &version.applied {
            Ok(applied) => schema_part(r, db, *applied, &version.path),
            Err(e) => Part::new(Level::Fail, e.clone(), FIX_STORE),
        });
    }
    parts.push(backups_part(r));
    Ok(combine(D03, &parts))
}

fn schema_part(r: &Run<'_>, db: Db, applied: i64, path: &Path) -> Part {
    let (name, shipped) = (db.name(), shipped_version(db));
    let line = format!("{name}.db {applied}/{shipped}");
    if applied > shipped {
        return Part::new(
            Level::Fail,
            format!("{line}: the database is newer than this binary"),
            "install the Fort release that wrote it",
        );
    }
    if applied == shipped {
        return Part::ok(line);
    }
    // A pending migration: fortd applies it at its next start, after a `VACUUM INTO` backup
    // under `store.backups_dir` (R56). Both that destination and the database's own
    // filesystem (the migration rewrites it in place) need 1.1 × its size + 64 MiB.
    let need = std::fs::metadata(path).map(|m| {
        let size = m.len();
        size.saturating_add(size / 10)
            .saturating_add(MIGRATION_SLACK)
    });
    let db_dir = std::path::Path::new(&version_abs(r, db))
        .parent()
        .map(|d| d.display().to_string());
    let backups = backups_dir(r);
    let mut dirs = vec![backups.clone()];
    dirs.extend(db_dir.filter(|d| *d != backups));
    let dirs_ref: Vec<&str> = dirs.iter().map(String::as_str).collect();
    let free = free_bytes(r, &dirs_ref);
    match (need, free) {
        (Ok(need), Ok(free)) if free.iter().all(|f| *f >= need) => Part::new(
            Level::Warn,
            format!("{line}: a migration is pending"),
            "restart fortd to apply it",
        ),
        (Ok(need), Ok(_)) => Part::new(
            Level::Fail,
            format!(
                "{line}: a migration is pending and needs {} free in {}",
                gib(need),
                dirs.join(" and ")
            ),
            "free disk space before restarting fortd",
        ),
        _ => Part::new(
            Level::Fail,
            format!("{line}: a migration is pending; free space cannot be checked"),
            FIX_STORE,
        ),
    }
}

/// `db`'s file as `fortd.toml` names it (absolute, on the host), or the default.
fn version_abs(r: &Run<'_>, db: Db) -> String {
    let default = match db {
        Db::State => STATE_DB,
        Db::Ledger => LEDGER_DB,
    };
    r.cfg.as_ref().map_or_else(
        |_| default.to_owned(),
        |c| {
            let p = match db {
                Db::State => &c.store.state_db,
                Db::Ledger => &c.store.ledger_db,
            };
            p.display().to_string()
        },
    )
}

/// `store.backups_dir` (absolute, on the host), or the default when `fortd.toml` cannot be read.
fn backups_dir(r: &Run<'_>) -> String {
    r.cfg.as_ref().map_or_else(
        |_| BACKUPS.to_owned(),
        |c| c.store.backups_dir.display().to_string(),
    )
}

/// The newest `<db>-<version>-<yyyymmddThhmmssZ>.db` per database.
fn backups_part(r: &Run<'_>) -> Part {
    let dir = r.ctx.layout.path(&backups_dir(r));
    let names: Vec<String> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(_) => {
            return Part::new(Level::Warn, "backups cannot be listed", FIX_STORE);
        }
    };
    let mut found = vec![];
    let mut missing = vec![];
    for db in [Db::State, Db::Ledger] {
        let newest = names
            .iter()
            .filter_map(|n| backup_stamp(n, db.name()).map(|ts| (ts, n)))
            .max();
        match newest {
            Some((_, n)) => found.push(n.clone()),
            None => missing.push(format!("{}.db", db.name())),
        }
    }
    let detail = if found.is_empty() {
        "backups: none".to_owned()
    } else {
        format!("backups: {}", found.join(", "))
    };
    if missing.is_empty() {
        Part::ok(detail)
    } else {
        Part::new(
            Level::Warn,
            format!("{detail} (none of {})", missing.join(", ")),
            "a backup is written before each migration; `fort backup` makes one now",
        )
    }
}

/// The timestamp of a backup of `db`, which sorts by time.
fn backup_stamp<'n>(name: &'n str, db: &str) -> Option<&'n str> {
    let rest = name
        .strip_prefix(db)?
        .strip_prefix('-')?
        .strip_suffix(".db")?;
    let (version, ts) = rest.split_once('-')?;
    let shaped = ts.len() == 16 && ts.as_bytes().get(8) == Some(&b'T') && ts.ends_with('Z');
    (version.parse::<i64>().is_ok() && shaped).then_some(ts)
}
