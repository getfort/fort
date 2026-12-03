//! The report: a text table or JSON (design/11 §3.6), the schema line OPS-011 always prints,
//! and the exit code (0 with no `fail`, else 1).

use fort_store::sqlite::{Db, shipped_version};
use serde::Serialize;

use super::{Check, Level, Run};
use crate::output::Table;

/// One database's applied and supported schema version. `applied` is `None` when the
/// database could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DbSchema {
    /// The highest applied migration.
    pub applied: Option<i64>,
    /// The highest migration this binary ships.
    pub supported: i64,
}

/// Both databases' versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Schema {
    /// `state.db`.
    pub state: DbSchema,
    /// `ledger.db`.
    pub ledger: DbSchema,
}

/// What `fort doctor` found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// One row per check, in order.
    pub checks: Vec<Check>,
    /// The schema versions, printed even when D03 fails.
    pub schema: Schema,
    /// How many checks failed.
    pub failed: usize,
    /// How many checks warned.
    pub warnings: usize,
}

impl Report {
    /// Counts the results.
    pub fn new(checks: Vec<Check>, schema: Schema) -> Self {
        let count = |l: Level| checks.iter().filter(|c| c.result == l).count();
        let (failed, warnings) = (count(Level::Fail), count(Level::Warn));
        Self {
            checks,
            schema,
            failed,
            warnings,
        }
    }

    /// 0 with no `fail`, else 1 (OPS-011).
    pub fn exit_code(&self) -> u8 {
        if self.failed == 0 {
            crate::exit::OK
        } else {
            crate::exit::ERROR
        }
    }

    /// The text table, the schema line and the totals.
    pub fn text(&self, color: bool) -> String {
        let mut table = Table::new(&["ID", "CHECK", "RESULT", "DETAIL"]);
        for c in &self.checks {
            let result = match c.result {
                Level::Ok => "ok",
                Level::Warn => "WARN",
                Level::Fail => "FAIL",
                Level::Info => "info",
                Level::Skip => "skip",
            };
            let detail = if c.fix.is_empty() {
                c.detail.clone()
            } else {
                format!("{} ({})", c.detail, c.fix)
            };
            table = table.row([c.id, c.check, result, detail.as_str()]);
        }
        let version = |d: DbSchema| {
            let applied = d
                .applied
                .map_or_else(|| "unreadable".to_owned(), |a| a.to_string());
            format!("{applied}/{}", d.supported)
        };
        format!(
            "{}schema: state.db {}, ledger.db {} (applied/supported)\n{} failed, {} warnings\n",
            table.render(color),
            version(self.schema.state),
            version(self.schema.ledger),
            self.failed,
            self.warnings,
        )
    }

    /// The JSON form, one line.
    pub fn json(&self) -> String {
        // Every field is a plain string, number or enum: serialising cannot fail.
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Each database's applied version (read on its own) and the versions this binary ships.
pub fn schema(r: &Run<'_>) -> Schema {
    let v = r.ctx.versions;
    Schema {
        state: DbSchema {
            applied: v.state.applied.clone().ok(),
            supported: shipped_version(Db::State),
        },
        ledger: DbSchema {
            applied: v.ledger.applied.clone().ok(),
            supported: shipped_version(Db::Ledger),
        },
    }
}
