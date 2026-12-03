//! `fort doctor` (design/11 §3.6, OPS-011): checks D01–D22 of a running install, each `ok`,
//! `warn`, `fail`, `info` or `skip` with a one-line detail and a fix. It only reads: host state
//! through [`Sys`], files under the layout root, both databases through fort-store's read-only
//! opener (owner decision Q5) and fortd through its API. A check that errors is `fail`, never
//! `ok` (fail closed). Checks marked (r) are `skip` when not root.

pub mod console;
pub mod files;
pub mod fortd;
pub mod host;
pub mod journal;
pub mod nft;
pub mod report;
mod rollback;
pub mod store;

use fort_config::DaemonConfig;
use fort_config::install_record::InstallRecord;
use fort_core::time::TimestampMs;
use serde::Serialize;

pub use fortd::DoctorApi;
pub use report::{DbSchema, Report, Schema};
pub use store::{DbVersion, DoctorStore, Opened, Versions};

use super::keys::Layout;
use super::sys::Sys;

/// A check's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Healthy.
    Ok,
    /// Works, but needs attention.
    Warn,
    /// Broken: `fort doctor` exits 1.
    Fail,
    /// A fact, not a judgement.
    Info,
    /// Not run (not root).
    Skip,
}

/// One row of the report. `detail` and `fix` are fixed text plus ids, paths, versions and
/// counts: never a secret, a token or file contents (SEC-002).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    /// `D01`…`D22`.
    pub id: &'static str,
    /// The check's name in design/11 §3.6.
    pub check: &'static str,
    /// The result.
    pub result: Level,
    /// What was found.
    pub detail: String,
    /// What to do about it; empty when nothing is needed.
    pub fix: String,
}

/// A check's id and name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id(pub &'static str, pub &'static str);

impl Id {
    fn row(self, result: Level, detail: impl Into<String>, fix: impl Into<String>) -> Check {
        Check {
            id: self.0,
            check: self.1,
            result,
            detail: detail.into(),
            fix: fix.into(),
        }
    }

    /// `ok`.
    pub fn ok(self, detail: impl Into<String>) -> Check {
        self.row(Level::Ok, detail, "")
    }

    /// `warn`.
    pub fn warn(self, detail: impl Into<String>, fix: impl Into<String>) -> Check {
        self.row(Level::Warn, detail, fix)
    }

    /// `fail`.
    pub fn fail(self, detail: impl Into<String>, fix: impl Into<String>) -> Check {
        self.row(Level::Fail, detail, fix)
    }

    /// `info`.
    pub fn info(self, detail: impl Into<String>) -> Check {
        self.row(Level::Info, detail, "")
    }

    /// `skip`, for a check marked (r) when not root.
    pub fn skip_not_root(self) -> Check {
        self.row(Level::Skip, "needs root", "run: sudo fort doctor")
    }
}

/// The checks, in design/11 §3.6's order.
pub mod ids {
    use super::Id;

    /// Prerequisites (§3.1, re-run).
    pub const D01: Id = Id("D01", "prerequisites");
    /// Running versions against the record and the manifest.
    pub const D02: Id = Id("D02", "versions");
    /// Schema versions, pending migrations and backups.
    pub const D03: Id = Id("D03", "schema");
    /// Units active and recent restarts.
    pub const D04: Id = Id("D04", "units");
    /// Listeners.
    pub const D05: Id = Id("D05", "listeners");
    /// Gateway health and extensions.
    pub const D06: Id = Id("D06", "gateway health");
    /// Rendered config against the record (OPS-007).
    pub const D07: Id = Id("D07", "config drift");
    /// Gateway telemetry off (OPS-002).
    pub const D08: Id = Id("D08", "telemetry");
    /// Key and secret file modes and owners.
    pub const D09: Id = Id("D09", "key files");
    /// Certificate expiry.
    pub const D10: Id = Id("D10", "certificates");
    /// docker0 everywhere it is recorded.
    pub const D11: Id = Id("D11", "docker0");
    /// Relay and tool servers.
    pub const D12: Id = Id("D12", "tool servers");
    /// The `inet fort` table against `firewall.nft`.
    pub const D13: Id = Id("D13", "firewall");
    /// Free disk and ledger growth (OPS-017).
    pub const D14: Id = Id("D14", "disk");
    /// Checkpoints, verification and loss.
    pub const D15: Id = Id("D15", "ledger");
    /// Active stops.
    pub const D16: Id = Id("D16", "stop switch");
    /// Admins, the bootstrap token, OIDC and Slack.
    pub const D17: Id = Id("D17", "identity");
    /// Time sync.
    pub const D18: Id = Id("D18", "time sync");
    /// `--deep`: the canary sandbox.
    pub const D19: Id = Id("D19", "canary sandbox");
    /// Gateway to fortd extension auth.
    pub const D20: Id = Id("D20", "extension auth");
    /// Held Docker packages with an upgrade.
    pub const D21: Id = Id("D21", "held packages");
    /// The operator console's listener (design/17 §2.3).
    pub const D22: Id = Id("D22", "console");
}

use ids::{D01, D02, D03, D04, D05, D06, D07, D08, D09, D10, D11, D12, D13};
use ids::{D14, D15, D16, D17, D18, D19, D20, D21, D22};

/// What a doctor run reads.
pub struct Ctx<'a> {
    /// The host.
    pub sys: &'a dyn Sys,
    /// The install root (`/` in production).
    pub layout: &'a Layout,
    /// The runtime the store and API calls run on (the checks themselves are blocking).
    pub rt: tokio::runtime::Handle,
    /// fortd, or why there is no connection.
    pub api: Result<&'a dyn DoctorApi, String>,
    /// Both databases opened read-only, or why they could not be.
    pub store: Result<&'a DoctorStore, String>,
    /// Each database's applied version, read on its own (D03 and the schema line).
    pub versions: &'a Versions,
    /// `--deep`.
    pub deep: bool,
}

/// One run: the context and what every check shares.
pub struct Run<'a> {
    /// The context.
    pub ctx: &'a Ctx<'a>,
    /// `install.json`, or why it cannot be read.
    pub record: Result<InstallRecord, String>,
    /// `fortd.toml`, or why it cannot be read.
    pub cfg: Result<DaemonConfig, String>,
    /// Whether the run has root.
    pub root: bool,
    /// When the run started.
    pub now: TimestampMs,
    /// What `fort up` told this run (M25e); the default for every other run.
    pub flags: RunFlags,
}

/// What `fort up`'s S23 tells the checks about its own run (M25e).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunFlags {
    /// `fort up --local-auth --no-console` deferred the local administrator step: D17's "no
    /// enabled global admin" row warns instead of failing, in that run only. `fort doctor` and a
    /// plain `fort up` never set it.
    pub deferred_admin: bool,
}

impl<'a> Run<'a> {
    fn new(ctx: &'a Ctx<'a>) -> Self {
        let record = match super::up::load_record(ctx.layout) {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err("install.json is missing".to_owned()),
            Err(e) => Err(format!("install.json cannot be read: {e}")),
        };
        Self::with_record(ctx, record)
    }

    /// A run over `record`, which is not read from disk (`fort up`'s S23 hands in the record
    /// S24 is about to save).
    fn with_record(ctx: &'a Ctx<'a>, record: Result<InstallRecord, String>) -> Self {
        let cfg = fort_config::load(&ctx.layout.path(FORTD_TOML))
            .map_err(|_| "fortd.toml cannot be read".to_owned());
        Self {
            ctx,
            record,
            cfg,
            root: ctx.sys.euid() == 0,
            now: ctx.sys.now(),
            flags: RunFlags::default(),
        }
    }

    /// The install record, or an error naming why it is unusable.
    pub fn record(&self) -> Result<&InstallRecord, String> {
        self.record.as_ref().map_err(Clone::clone)
    }

    /// fortd's API, or an error naming why there is none.
    pub fn api(&self) -> Result<&dyn DoctorApi, String> {
        self.ctx.api.clone()
    }

    /// The read-only store, or an error naming why there is none.
    pub fn store(&self) -> Result<&DoctorStore, String> {
        self.ctx.store.clone()
    }

    /// Runs `fut` to completion on the run's runtime.
    pub fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.ctx.rt.block_on(fut)
    }
}

/// `/etc/fort/fortd.toml`.
pub const FORTD_TOML: &str = "/etc/fort/fortd.toml";

/// The fix printed for a check that could not run.
const FIX_ERRORED: &str = "the check could not run: see the detail";

type CheckFn = fn(&Run<'_>) -> Result<Check, String>;

/// Every check in order; D19 runs only with `--deep`.
const CHECKS: &[(Id, CheckFn)] = &[
    (D01, host::d01),
    (D02, files::d02),
    (D03, store::d03),
    (D04, host::d04),
    (D05, host::d05),
    (D06, fortd::d06),
    (D07, files::d07),
    (D08, host::d08),
    (D09, files::d09),
    (D10, files::d10),
    (D11, files::d11),
    (D12, store::d12),
    (D13, nft::d13),
    (D14, store::d14),
    (D15, fortd::d15),
    (D16, store::d16),
    (D17, store::d17),
    (D18, host::d18),
    (D19, d19),
    (D20, fortd::d20),
    (D21, host::d21),
    (D22, console::d22),
];

/// Runs every check. Any `Err` from a check is that check's `fail` (fail closed).
pub fn run(ctx: &Ctx<'_>) -> Report {
    run_checks(&Run::new(ctx))
}

/// [`run`] over `record` instead of the one on disk: `fort up` runs the checks before S24
/// writes `install.json`, against the record S24 will write.
pub fn run_with_record(ctx: &Ctx<'_>, record: InstallRecord) -> Report {
    run_with_record_flags(ctx, record, RunFlags::default())
}

/// [`run_with_record`] with `fort up`'s [`RunFlags`] for this run.
pub fn run_with_record_flags(ctx: &Ctx<'_>, record: InstallRecord, flags: RunFlags) -> Report {
    let mut r = Run::with_record(ctx, Ok(record));
    r.flags = flags;
    run_checks(&r)
}

fn run_checks(r: &Run<'_>) -> Report {
    let ctx = r.ctx;
    let checks = CHECKS
        .iter()
        .filter(|(id, _)| ctx.deep || *id != D19)
        .map(|(id, f)| f(r).unwrap_or_else(|e| id.fail(e, FIX_ERRORED)))
        .collect();
    Report::new(checks, report::schema(r))
}

/// D19 (`--deep`, owner decision Q1): no CLI-reachable way to start a canary sandbox exists
/// yet, so it fails rather than pretending.
#[allow(
    clippy::unnecessary_wraps,
    reason = "every check has the runner's signature"
)]
fn d19(_: &Run<'_>) -> Result<Check, String> {
    Ok(D19.fail(
        "not available in this release",
        "a later release adds the canary sandbox; run without --deep",
    ))
}
