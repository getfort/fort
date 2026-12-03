//! Checks that read `state.db` and `ledger.db` through fort-store's read-only opener (owner
//! decision Q5): D12, D14, D16, and D03 and D17 (in `schema` and `identity`).

mod identity;
mod schema;

use std::path::PathBuf;
use std::sync::Arc;

use fort_core::approval::StopScope;
use fort_core::toolhost::ToolServerState;
use fort_proto::v1::{Order, QueryLedgerRequest, ToolServerState as ApiState};
use fort_store::repos::{CheckpointHeadRepo, IdentityRepo, MetaRepo, StopRepo, ToolServerRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::Desired;

use super::ids::{D12, D14, D16};
use super::{Check, FORTD_TOML, Id, Level, Run};
use crate::ops::keys::Layout;
use crate::ops::sys::{Cmd, bin, must};

pub use identity::d17;
pub use schema::d03;

/// The repositories doctor reads, over the databases opened read-only: both, or `state.db` alone
/// when `ledger.db` cannot be opened (then `meta` cannot answer for the ledger).
pub struct DoctorStore {
    /// Schema versions.
    pub meta: Arc<dyn MetaRepo>,
    /// Active stops (D16).
    pub stops: Arc<dyn StopRepo>,
    /// Tool-server states (D12).
    pub tool_servers: Arc<dyn ToolServerRepo>,
    /// Admin holders (D17); `None` until the SQLite identity repository exists (M07e).
    pub identity: Option<Arc<dyn IdentityRepo>>,
    /// The ledger rollback flag (D15, SEC-007).
    pub heads: Arc<dyn CheckpointHeadRepo>,
    /// `state.db`.
    pub state_path: PathBuf,
    /// `ledger.db`.
    pub ledger_path: PathBuf,
}

/// One database's applied migration, read on its own (M15d Q8), and its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbVersion {
    /// The highest applied migration, or why it cannot be read.
    pub applied: Result<i64, String>,
    /// The database file under the layout root.
    pub path: PathBuf,
}

/// Both databases' applied versions; one that cannot be read never hides the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Versions {
    /// `state.db`.
    pub state: DbVersion,
    /// `ledger.db`.
    pub ledger: DbVersion,
}

impl Versions {
    /// Both versions through `store`'s `MetaRepo` (a store over fakes); with no store, both
    /// are its error.
    pub async fn of(store: Result<&DoctorStore, String>) -> Self {
        let paths = store.as_ref().map_or_else(
            |_| (PathBuf::from(STATE_DB), PathBuf::from(LEDGER_DB)),
            |s| (s.state_path.clone(), s.ledger_path.clone()),
        );
        let read = match store {
            Ok(s) => s
                .meta
                .schema_versions()
                .await
                .map(|v| (v.state, v.ledger))
                .map_err(|e| format!("schema versions cannot be read: {e}")),
            Err(e) => Err(e),
        };
        Self {
            state: DbVersion {
                applied: read.clone().map(|v| v.0),
                path: paths.0,
            },
            ledger: DbVersion {
                applied: read.map(|v| v.1),
                path: paths.1,
            },
        }
    }
}

/// What [`open`] found: the repositories (an error only when `state.db` cannot be opened) and
/// each version on its own.
pub struct Opened {
    /// The repositories, or why they cannot be read.
    pub store: Result<DoctorStore, String>,
    /// Each database's applied version.
    pub versions: Versions,
}

/// Opens both databases read-only, at the paths `fortd.toml` names (the defaults when it
/// cannot be read). Nothing is created or migrated. Each version is read from its own
/// database, so one that cannot be opened does not hide the other's.
pub async fn open(layout: &Layout) -> Opened {
    let (state_abs, ledger_abs) = match fort_config::load(&layout.path(FORTD_TOML)) {
        Ok(cfg) => (
            cfg.store.state_db.display().to_string(),
            cfg.store.ledger_db.display().to_string(),
        ),
        Err(_) => (STATE_DB.to_owned(), LEDGER_DB.to_owned()),
    };
    let (state_path, ledger_path) = (layout.path(&state_abs), layout.path(&ledger_abs));
    let open = |db: Db, path: PathBuf| async move {
        let opened = SqliteDb::open_read_only(db, &path, &SqliteOptions::default())
            .await
            .map(Arc::new)
            .map_err(|e| format!("{}.db cannot be opened read-only: {e}", db.name()));
        let applied = match &opened {
            Ok(d) => d
                .applied_version()
                .await
                .map_err(|e| format!("{}.db version cannot be read: {e}", db.name())),
            Err(e) => Err(e.clone()),
        };
        (opened, DbVersion { applied, path })
    };
    let (state, state_version) = open(Db::State, state_path.clone()).await;
    let (ledger, ledger_version) = open(Db::Ledger, ledger_path.clone()).await;
    let versions = Versions {
        state: state_version,
        ledger: ledger_version,
    };
    // The state repositories need only `state.db`: they are built whenever it opens, over both
    // databases when both open and over `state.db` alone (read-only) when `ledger.db` does not.
    let store = state.and_then(|s| {
        let store = match ledger {
            Ok(l) => SqliteStore::new(s, l),
            Err(_) => SqliteStore::state_only(s),
        };
        let store = Arc::new(store.map_err(|e| e.to_string())?);
        Ok(DoctorStore {
            meta: store.clone(),
            stops: store.clone(),
            tool_servers: store.clone(),
            heads: store.clone(),
            // Its identity methods answer NotImplemented until M07e, which D17 reports as a fail.
            identity: Some(store),
            state_path,
            ledger_path,
        })
    });
    Opened { store, versions }
}

/// The default `store.state_db`.
pub(super) const STATE_DB: &str = "/var/lib/fort/state.db";
/// The default `store.ledger_db`.
pub(super) const LEDGER_DB: &str = "/var/lib/fort/ledger.db";

/// `ledger.min_free_bytes` and `disk.warn_free_bytes` when `fortd.toml` cannot be read.
const DEFAULT_MIN_FREE: u64 = 1 << 30;
const DEFAULT_WARN_FREE: u64 = 5 << 30;
/// The fix when the store cannot be read.
pub(super) const FIX_STORE: &str = "run as root or as a member of group fort";

/// One finding of a check made of several parts.
pub(super) struct Part {
    level: Level,
    detail: String,
    fix: String,
}

impl Part {
    pub(super) fn ok(detail: impl Into<String>) -> Self {
        Self::new(Level::Ok, detail, "")
    }

    pub(super) fn new(level: Level, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            level,
            detail: detail.into(),
            fix: fix.into(),
        }
    }
}

fn rank(l: Level) -> u8 {
    match l {
        Level::Fail => 3,
        Level::Warn => 2,
        Level::Ok | Level::Info | Level::Skip => 1,
    }
}

/// The worst part's level, every part's detail and the fixes of the parts that need one.
pub(super) fn combine(id: Id, parts: &[Part]) -> Check {
    let worst = parts.iter().map(|p| p.level).max_by_key(|l| rank(*l));
    let detail = parts.iter().map(|p| p.detail.as_str()).collect::<Vec<_>>();
    let fix = parts
        .iter()
        .filter(|p| rank(p.level) > 1 && !p.fix.is_empty())
        .map(|p| p.fix.as_str())
        .collect::<Vec<_>>();
    let (detail, fix) = (detail.join("; "), fix.join("; "));
    match worst {
        Some(Level::Fail) => id.fail(detail, fix),
        Some(Level::Warn) => id.warn(detail, fix),
        _ => id.ok(detail),
    }
}

/// Free bytes on each of `paths` (`df -B1 --output=avail`, as prereq/facts reads it).
pub(super) fn free_bytes(r: &Run<'_>, paths: &[&str]) -> Result<Vec<u64>, String> {
    let mut args = vec!["-B1", "--output=avail"];
    args.extend_from_slice(paths);
    let out = must(r.ctx.sys, &Cmd::read(bin::DF, &args)).map_err(|e| e.to_string())?;
    let free: Vec<u64> = out
        .stdout
        .lines()
        .skip(1)
        .map(|l| {
            l.trim()
                .parse()
                .map_err(|_| "unreadable df output".to_owned())
        })
        .collect::<Result<_, _>>()?;
    if free.len() == paths.len() {
        Ok(free)
    } else {
        Err("unreadable df output".to_owned())
    }
}

/// The directory holding the database at absolute `path`.
fn parent(path: &str) -> Result<String, String> {
    std::path::Path::new(path)
        .parent()
        .map(|d| d.display().to_string())
        .filter(|d| d.starts_with('/'))
        .ok_or_else(|| format!("{path} has no directory"))
}

/// Docker's data root (`DockerRootDir` from `docker info`, as M15b1's prerequisites read it);
/// unknown is an error, never a guess.
fn docker_root(r: &Run<'_>) -> Result<String, String> {
    let out = must(r.ctx.sys, &Cmd::docker(&["info", "--format", "{{json .}}"]))
        .map_err(|e| format!("Docker's root directory is unknown: {e}"))?;
    serde_json::from_str::<serde_json::Value>(&out.stdout)
        .ok()
        .and_then(|v| v.get("DockerRootDir")?.as_str().map(str::to_owned))
        .filter(|root| root.starts_with('/'))
        .ok_or_else(|| "Docker's root directory is unknown".to_owned())
}

pub(super) fn gib(b: u64) -> String {
    // Display only; f64 is exact enough for a one-decimal GiB figure.
    #[allow(clippy::cast_precision_loss, reason = "display rounding")]
    let g = b as f64 / f64::from(1u32 << 30);
    format!("{g:.1} GiB")
}

/// D12: every desired tool server `Healthy`, from the store's internal state; through the API
/// when the store cannot be read (which folds `Unhealthy` and `CrashLoop` into `FAILED`).
pub fn d12(r: &Run<'_>) -> Result<Check, String> {
    let store_err = match r.store() {
        Ok(store) => match r.block_on(store.tool_servers.desired_all()) {
            Ok(rows) => {
                let parts: Vec<Part> = rows
                    .iter()
                    .filter(|t| t.desired == Desired::Present)
                    .map(|t| server_part(t.name.as_str(), t.state, t.last_error))
                    .collect();
                return Ok(servers(&parts));
            }
            Err(e) => format!("tool servers cannot be read: {e}"),
        },
        Err(e) => e,
    };
    let api = r.api().map_err(|e| format!("{store_err}; {e}"))?;
    let rows = r
        .block_on(api.tool_servers())
        .map_err(|e| format!("{store_err}; fortd: {e}"))?;
    let parts: Vec<Part> = rows
        .iter()
        .map(|t| match ApiState::try_from(t.state) {
            Ok(ApiState::Ready) => Part::ok(format!("{} ready", t.name)),
            Ok(ApiState::Failed) => Part::new(
                Level::Fail,
                format!("{} failed", t.name),
                "run as root for the exact state",
            ),
            _ => Part::new(
                Level::Warn,
                format!("{} not ready", t.name),
                format!("see fort tool get {}", t.name),
            ),
        })
        .collect();
    Ok(servers(&parts))
}

fn servers(parts: &[Part]) -> Check {
    if parts.is_empty() {
        D12.ok("no tool servers")
    } else {
        combine(D12, parts)
    }
}

fn server_part(
    name: &str,
    state: ToolServerState,
    last_error: Option<fort_core::toolhost::ToolHostErrorKind>,
) -> Part {
    let why = last_error
        .and_then(|k| serde_json::to_value(k).ok())
        .and_then(|v| v.as_str().map(|s| format!(" ({s})")))
        .unwrap_or_default();
    let logs = format!("see fort tool logs {name}");
    match state {
        ToolServerState::Healthy => Part::ok(format!("{name} healthy")),
        ToolServerState::Unhealthy => {
            Part::new(Level::Warn, format!("{name} unhealthy{why}"), logs)
        }
        ToolServerState::CrashLoop => {
            Part::new(Level::Fail, format!("{name} crash loop{why}"), logs)
        }
        ToolServerState::Failed => Part::new(Level::Fail, format!("{name} failed{why}"), logs),
        ToolServerState::UpdateFailed => Part::new(
            Level::Warn,
            format!("{name} update failed{why}; the previous revision serves"),
            logs,
        ),
        ToolServerState::Pulling | ToolServerState::Starting => {
            Part::new(Level::Warn, format!("{name} starting"), logs)
        }
        ToolServerState::Stopping | ToolServerState::Stopped => {
            Part::new(Level::Warn, format!("{name} stopped"), logs)
        }
    }
}

/// D14 (OPS-017): free space on `/var/lib` and Docker's root against `ledger.min_free_bytes`
/// and `disk.warn_free_bytes`, and how long the ledger's lifetime growth leaves (Q4 (a)).
pub fn d14(r: &Run<'_>) -> Result<Check, String> {
    let (min, warn) = r
        .cfg
        .as_ref()
        .map_or((DEFAULT_MIN_FREE, DEFAULT_WARN_FREE), |c| {
            (c.ledger.min_free_bytes, c.disk.warn_free_bytes)
        });
    // The filesystems the databases and Docker live on; the ledger's gives the growth line.
    let (state_db, ledger_db) = r.cfg.as_ref().map_or_else(
        |_| (STATE_DB.to_owned(), LEDGER_DB.to_owned()),
        |c| {
            let s = |p: &std::path::Path| p.display().to_string();
            (s(&c.store.state_db), s(&c.store.ledger_db))
        },
    );
    let ledger_dir = parent(&ledger_db)?;
    let mut dirs: Vec<String> = vec![];
    for d in [parent(&state_db)?, ledger_dir.clone(), docker_root(r)?] {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    let paths: Vec<&str> = dirs.iter().map(String::as_str).collect();
    let free = free_bytes(r, &paths)?;
    let mut parts: Vec<Part> = paths
        .iter()
        .zip(&free)
        .map(|(p, f)| {
            let detail = format!("{p} {} free", gib(*f));
            if *f < min {
                Part::new(
                    Level::Fail,
                    format!(
                        "{detail}, below ledger.min_free_bytes ({}): ingest is refused",
                        gib(min)
                    ),
                    "free disk space now",
                )
            } else if *f < warn {
                Part::new(
                    Level::Warn,
                    format!("{detail}, below disk.warn_free_bytes ({})", gib(warn)),
                    "free disk space",
                )
            } else {
                Part::ok(detail)
            }
        })
        .collect();
    let ledger_free = paths
        .iter()
        .position(|p| *p == ledger_dir)
        .and_then(|i| free.get(i).copied());
    if let Some(line) = growth(r, ledger_free) {
        parts.push(Part::ok(line));
    }
    Ok(combine(D14, &parts))
}

/// `ledger.db` size and "≈ N days left" at its lifetime average growth: the size over the
/// days since the first ledger entry. `None` when any part cannot be read.
fn growth(r: &Run<'_>, free: Option<u64>) -> Option<String> {
    let size = std::fs::metadata(&r.ctx.versions.ledger.path).ok()?.len();
    let line = format!("ledger.db {}", gib(size));
    Some(match free.and_then(|f| days_left(r, size, f)) {
        Some(left) => format!("{line}; ≈ {left} days left (lifetime average)"),
        None => format!("{line}; growth not known yet"),
    })
}

/// Free bytes ÷ the lifetime growth rate (`size` over the seconds since the first entry).
fn days_left(r: &Run<'_>, size: u64, free: u64) -> Option<u128> {
    let api = r.api().ok()?;
    let first = r
        .block_on(api.query_ledger(QueryLedgerRequest {
            page_size: 1,
            order: Order::Asc as i32,
            ..QueryLedgerRequest::default()
        }))
        .ok()?;
    let ts = fort_core::ledger::ts::parse(&first.entries.first()?.ts).ok()?;
    // Under an hour of history says nothing about a daily rate.
    let secs = u128::from(r.now.duration_since(ts)?.as_secs());
    if secs < 3_600 {
        return None;
    }
    // free ÷ (size ÷ secs) bytes per second, in days; u128 cannot overflow here.
    (u128::from(free) * secs).checked_div(u128::from(size) * 86_400)
}

/// D16: the active stops (info).
pub fn d16(r: &Run<'_>) -> Result<Check, String> {
    let store = r.store().map_err(|e| format!("{e} ({FIX_STORE})"))?;
    let stops = r
        .block_on(store.stops.load_active())
        .map_err(|e| format!("stops cannot be read: {e}"))?;
    if stops.is_empty() {
        return Ok(D16.info("no active stop"));
    }
    let all = stops.iter().any(|s| s.scope == StopScope::All);
    let agents: Vec<String> = stops
        .iter()
        .filter_map(|s| match s.scope {
            StopScope::Agent(a) => Some(a.to_string()),
            StopScope::All => None,
        })
        .collect();
    let mut detail = vec![];
    if all {
        detail.push("global stop active: every agent is stopped".to_owned());
    }
    if !agents.is_empty() {
        detail.push(format!(
            "{} agent(s) stopped: {}",
            agents.len(),
            agents.join(", ")
        ));
    }
    Ok(D16.info(detail.join("; ")))
}
