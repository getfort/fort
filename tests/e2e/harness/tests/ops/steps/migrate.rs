//! Schema migrations: an older-schema `state.db` backed up and migrated by the unmodified
//! shipped fortd (OPS-004), backup retention and a refused backup on the synthetic chain
//! (OPS-009), and a newer schema refused (OPS-018), with `recover_serving` handing M18a's finish
//! a serving shipped fortd.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::setup::{free_bytes, sha256_nonempty};
use crate::steps::disk::Fill;
use crate::steps::migrate_checks::{
    immutable_changed, key_expr, migrated_before_listeners, seeded_covered,
};
use crate::support::hold::FortdHold;
use crate::support::sql::{self, LEDGER_DB, STATE_DB};
use crate::support::{self, show_u64};
use crate::synth::{self, Synthetic};
use crate::util::{Context as _, Res, ensure, stdout};

const BACKUPS: &str = "/var/lib/fort/backups";
const PENDING: &str = "/var/lib/fort/up.pending";
const PRECHAIN: &str = "/var/lib/fort/e2e-prechain";
const LIVE_ASIDE: &str = "/var/lib/fort/state.live";

fn migrations(ctx: &Ctx, db: &str) -> Res<Vec<std::path::PathBuf>> {
    let dir = ctx.env.root.join("crates/fort-store/migrations").join(db);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .ctx("migrations")?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();
    Ok(files)
}

fn max_version(db: &str) -> Res<u64> {
    sql::scalar(db, "SELECT max(version) FROM _sqlx_migrations", &json!([]))?
        .parse()
        .ctx("version")
}

/// The backups of one database (`<db>-<schema>-<stamp>.db`).
pub fn backups(db: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(BACKUPS)
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| {
                    n.starts_with(&format!("{db}-"))
                        && Path::new(n)
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("db"))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The schema versions in backup names (`<db>-<version>-<stamp>.db`), sorted.
pub fn backup_versions(names: &[String], db: &str) -> Vec<u64> {
    let mut v: Vec<u64> = names
        .iter()
        .filter_map(|n| {
            n.strip_prefix(db)?
                .strip_prefix('-')?
                .split('-')
                .next()?
                .parse()
                .ok()
        })
        .collect();
    v.sort_unstable();
    v
}

/// The versions the newest five backups hold after the chain ends at `last_schema`.
pub fn newest_five(last_schema: u64) -> Vec<u64> {
    (last_schema.saturating_sub(5)..last_schema).collect()
}

/// The `older_state_db.py` fixture built from the repository's migrations up to the second
/// last; its report (`versions`, `seeded`).
fn build_older(ctx: &Ctx, out: &Path) -> Res<Value> {
    let fixtures = ctx.env.root.join("tests/e2e/fixtures/releases");
    let builder = fixtures
        .join("older_state_db.py")
        .to_string_lossy()
        .into_owned();
    let dir = ctx
        .env
        .root
        .join("crates/fort-store/migrations/state")
        .to_string_lossy()
        .into_owned();
    let rows = fixtures
        .join("state-rows.sql")
        .to_string_lossy()
        .into_owned();
    let o = out.to_string_lossy().into_owned();
    let text = stdout(
        "python3",
        &[
            "-I",
            &builder,
            "--migrations",
            &dir,
            "--rows",
            &rows,
            "--live",
            STATE_DB,
            "--out",
            &o,
        ],
    )?;
    serde_json::from_str(&text).ctx("builder report")
}

/// Every applied migration succeeded with the SHA-384 of its file.
fn checksums_match(ctx: &Ctx, db: &str) -> Res<()> {
    let rows = sql::query(
        db,
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version",
        &json!([]),
    )?;
    let files = migrations(ctx, "state")?;
    ensure(
        rows.len() == files.len(),
        format!("{} migrations applied, {} shipped", rows.len(), files.len()),
    )?;
    for (row, file) in rows.iter().zip(&files) {
        let digest = stdout(
            "openssl",
            &["dgst", "-sha384", "-r", &file.to_string_lossy()],
        )?;
        let want = digest.split_whitespace().next().unwrap_or_default();
        ensure(
            row["success"] == 1 && row["checksum"] == want,
            format!("migration {} is not the shipped file", row["version"]),
        )?;
    }
    Ok(())
}

/// The live `state.db` back from where the step set it aside, and the agents Ready again.
fn put_live_back(ctx: &Ctx) -> Res<()> {
    let hold = FortdHold::begin()?;
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{STATE_DB}{suffix}"));
        let f = format!("{LIVE_ASIDE}/state.db{suffix}");
        if Path::new(&f).exists() {
            stdout("mv", &[&f, "/var/lib/fort/"])?;
        }
    }
    hold.end()?;
    // Each hold stops and starts fortd, and the gateway with it, so the agents' sandboxes go
    // through three gateway restarts in seconds (run 13: still `restarting` after 2 minutes).
    ctx.wait_all_ready_for(Duration::from_mins(6))
}

/// `ops_004_migrate_from_n_minus_1`.
pub fn ops_004_migrate_from_n_minus_1(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-004
    let n = u64::try_from(migrations(ctx, "state")?.len()).unwrap_or(0);
    let older = ctx.artefact("older-state.db")?;
    let report = build_older(ctx, &older)?;
    let o = older.to_string_lossy().into_owned();
    ensure(max_version(&o)? == n - 1, "the fixture is not at n − 1")?;
    let hold = FortdHold::begin()?;
    std::fs::create_dir_all(LIVE_ASIDE).ctx("aside")?;
    for suffix in ["", "-wal", "-shm"] {
        let f = format!("{STATE_DB}{suffix}");
        if Path::new(&f).exists() {
            stdout("mv", &[&f, LIVE_ASIDE])?;
        }
    }
    stdout("cp", &[&o, STATE_DB])?;
    stdout("chown", &["fort:fort", STATE_DB])?;
    stdout("chmod", &["0600", STATE_DB])?;
    let since = crate::util::now_ms() / 1000;
    hold.end()?;
    // The live database goes back whatever the checks said, so a failing step does not leave the
    // fixture served and the teardown running against it; the first error is returned.
    let checked = migrated(ctx, n, &o, &report, since);
    let back = put_live_back(ctx);
    checked.and(back)
}

/// fortd backed up the older schema, migrated it, kept the rows, and did both before its first
/// listener.
fn migrated(ctx: &Ctx, n: u64, older: &str, report: &Value, since: u64) -> Res<()> {
    let backup = backups("state")
        .into_iter()
        .find(|b| b.starts_with(&format!("state-{}-", n - 1)))
        .ctx("the pre-migration backup")?;
    let path = format!("{BACKUPS}/{backup}");
    ensure(max_version(&path)? == n - 1, "the backup is not at n − 1")?;
    ensure(
        sql::scalar(&path, "PRAGMA integrity_check", &json!([]))? == "ok",
        "the backup fails integrity_check",
    )?;
    ensure(max_version(STATE_DB)? == n, "the live state.db is not at n")?;
    checksums_match(ctx, STATE_DB)?;
    seeded_covered(report)?;
    for (table, ids) in report["seeded"].as_object().into_iter().flatten() {
        let key = report["keys"][table]
            .as_str()
            .ctx("the seeded table's key")?;
        for id in ids.as_array().into_iter().flatten() {
            let q = format!("SELECT * FROM {table} WHERE {} = ?", key_expr(table, key));
            let (was, now) = (
                sql::query(older, &q, &json!([id]))?,
                sql::query(STATE_DB, &q, &json!([id]))?,
            );
            let (was, now) = (
                was.first().ctx("seeded row")?,
                now.first().ctx(&format!("{table} {id} is gone"))?,
            );
            let changed = immutable_changed(table, was, now);
            ensure(
                changed.is_empty(),
                format!("{table} {id}: immutable {changed:?} changed"),
            )?;
        }
    }
    let journal = stdout(
        "journalctl",
        &[
            "-u",
            "fortd",
            "--since",
            &format!("@{since}"),
            "-o",
            "cat",
            "--no-pager",
        ],
    )?;
    migrated_before_listeners(&journal, n - 1, n)?;
    let schema = &support::doctor(ctx)?.1["schema"]["state"];
    ensure(
        schema["applied"] == n && schema["supported"] == n,
        format!("D03 shows {schema}"),
    )?;
    Ok(())
}

fn exits_78() -> Res<()> {
    crate::util::wait_until(Duration::from_mins(1), "fortd exit 78", || {
        Ok((show_u64("fortd", "ExecMainStatus")? == 78 && !support::active("fortd")).then_some(()))
    })?;
    let before = show_u64("fortd", "NRestarts")?;
    std::thread::sleep(Duration::from_secs(10));
    ensure(
        show_u64("fortd", "NRestarts")? == before && !support::active("fortd"),
        "fortd was restarted after exit 78",
    )
}

/// The schema-N pair of databases saved before the chain, for `recover_serving`.
fn save_prechain() -> Res<()> {
    let hold = FortdHold::begin()?;
    support::copy_db(STATE_DB, PRECHAIN)?;
    support::copy_db(LEDGER_DB, PRECHAIN)?;
    hold.end()
}

/// Migration 7 applied to both databases, and exactly five backups of each kept.
fn retained(last: &Synthetic) -> Res<()> {
    ensure(
        max_version(STATE_DB)? == last.state_schema,
        "migration 7 is not applied",
    )?;
    ensure(
        max_version(LEDGER_DB)? == last.ledger_schema,
        "the ledger's synthetic migration is not applied",
    )?;
    // Each release's start backs up the version it migrates from, so the newest five are the
    // five versions just below the final one; anything else kept means a recent one was lost.
    for (db, last_schema) in [("state", last.state_schema), ("ledger", last.ledger_schema)] {
        let (kept, want) = (backup_versions(&backups(db), db), newest_five(last_schema));
        ensure(
            kept == want,
            format!("{db} backups at versions {kept:?}, want the newest five {want:?}"),
        )?;
    }
    Ok(())
}

/// `ops_009_backup_retention` (synthetic 1–7).
pub fn ops_009_backup_retention(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-009
    save_prechain()?;
    let chain: Vec<Synthetic> = synth::chain(ctx)?;
    let (last, rest) = chain.split_last().ctx("a synthetic chain")?;
    for release in rest {
        let (code, out) = synth::reinstall(ctx, release)?;
        ensure(
            code == 0,
            format!(
                "synthetic-{} fort up exited {code}: {}",
                release.k,
                out.lines().last().unwrap_or_default()
            ),
        )?;
    }
    refused_then_retried(ctx, last)?;
    retained(last)
}

/// With too little room for the backup, synthetic-`last`'s fortd refuses with 78 and nothing
/// is migrated; then the retry, with the room back, migrates with its backup.
fn refused_then_retried(ctx: &mut Ctx, last: &Synthetic) -> Res<()> {
    let before = max_version(STATE_DB)?;
    let size = std::fs::metadata(STATE_DB).ctx("state.db")?.len();
    let mut fill = Fill::new()?;
    fill.until_free_below(size + size / 10 + (64 << 20))?;
    let (code, _) = synth::reinstall(ctx, last)?;
    ensure(code != 0, "fort up succeeded with no room for the backup")?;
    exits_78()?;
    ensure(
        !backups("state")
            .iter()
            .any(|b| b.starts_with(&format!("state-{before}-"))),
        "a backup was written with no room",
    )?;
    ensure(
        max_version(STATE_DB)? == before,
        "a migration ran without its backup",
    )?;
    ensure(
        Path::new(PENDING).exists(),
        "the failed fort up left no up.pending",
    )?;
    fill.free();
    let _ = free_bytes("/var/lib/fort")?;
    let (code, out) = synth::reinstall(ctx, last)?;
    ensure(
        code == 0,
        format!(
            "the retry exited {code}: {}",
            out.lines().last().unwrap_or_default()
        ),
    )?;
    ensure(!Path::new(PENDING).exists(), "the retry left up.pending")?;
    ensure(
        backups("state")
            .iter()
            .any(|b| b.starts_with(&format!("state-{before}-"))),
        "the retry wrote no backup",
    )?;
    Ok(())
}

/// Brings the shipped fortd back to serving after the chain: the saved schema-N pair goes
/// back, and a completed shipped `fort up` clears `up.pending` the supported way. That `fort up`
/// puts `gateway.toml` back, and `up_with` applies the derived-supervisor switch again when it
/// is on, so the doctor is read through `doctor_healthy`.
pub fn recover_serving(ctx: &mut Ctx) -> Res<()> {
    ensure(
        Path::new(PRECHAIN).join("state.db").exists(),
        "no pre-chain copy",
    )?;
    let hold = FortdHold::begin()?;
    support::restore_db(STATE_DB, PRECHAIN)?;
    support::restore_db(LEDGER_DB, PRECHAIN)?;
    // The installed fortd may still be a synthetic one, which would migrate the restored
    // schema-N databases forward again the moment it starts. Put the shipped fortd back first,
    // while fortd is still held.
    put_back_shipped_fortd(&ctx.env.release_dir.join("fortd"))?;
    hold.end()?;
    let (code, out) = crate::setup::up(ctx, &[])?;
    ensure(
        code == 0,
        format!(
            "the shipped fort up exited {code}: {}",
            out.lines().last().unwrap_or_default()
        ),
    )?;
    ensure(
        support::active("fortd") && !Path::new(PENDING).exists(),
        "fortd is not serving or up.pending is left",
    )?;
    crate::setup::doctor_healthy(ctx).map_err(|e| format!("after the recovery: {e}"))?;
    let x = ctx.artefact(&format!(
        "exports/recovered-{}",
        crate::util::random_hex(3)?
    ))?;
    std::fs::create_dir_all(x.parent().ctx("exports")?).ctx("exports dir")?;
    ctx.fort_ok(&["ledger", "export", "--out", &x.to_string_lossy()])
        .map(drop)
}

/// Replaces the installed fortd (`/opt/fort/current/bin/fortd`, through its release link) with
/// the shipped one: written beside it, then renamed over it, and its sha256 checked.
fn put_back_shipped_fortd(shipped: &Path) -> Res<()> {
    let live = std::fs::canonicalize(support::LIVE_FORTD).ctx("the installed fortd")?;
    let next = live.with_extension("e2e-shipped");
    std::fs::copy(shipped, &next).ctx("copy the shipped fortd")?;
    std::fs::rename(&next, &live).ctx("put the shipped fortd back")?;
    let (want, got) = (sha256_nonempty(shipped)?, sha256_nonempty(&live)?);
    ensure(
        want == got,
        format!("the installed fortd is {got}, not the shipped {want}"),
    )
}

/// `ops_004_newer_schema_refuses` (OPS-018): the shipped binaries over step 7's databases.
pub fn ops_004_newer_schema_refuses(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-018
    // The refused `fort up` leaves fortd down, so `up_with` does not switch again here; the
    // recovery's successful `fort up` does.
    let (code, _) = crate::setup::up(ctx, &[])?;
    let refused = (|| {
        ensure(code != 0, "the shipped fort up accepted a newer schema")?;
        exits_78()?;
        let (level, detail) = support::check(&support::doctor(ctx)?.1, "D03")?;
        ensure(
            level == "fail" && detail.to_ascii_lowercase().contains("newer"),
            format!("D03: {level} {detail}"),
        )?;
        let pending = std::fs::read_to_string(PENDING).ctx("up.pending")?;
        ensure(
            pending.contains("restart_fortd"),
            "up.pending does not name restart_fortd",
        )
    })();
    let recovered = recover_serving(ctx);
    refused.and(recovered)
}
