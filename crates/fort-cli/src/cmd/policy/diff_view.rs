//! What `diff` compared against (SPA-518): a local side, no active bundle, or the active bundle as
//! `GetActiveBundle` returned it. With `--from active` the classification and the server's
//! runtime effects come from two separate reads; when they name different baselines, both are
//! shown with where each came from, never one consistent snapshot.

use fort_proto::v1::DiffBundleResponse;
use fort_warden_policy::DiffReport;
use fort_warden_policy::diff::to_json;
use fort_warden_policy::ir::PolicyIr;
use serde_json::{Value, json};

use super::ReportFormat;
use super::report::human_diff;
use crate::CliError;
use crate::output::json_value;

/// The baseline a diff's `from` side stands for.
pub(super) enum Baseline {
    /// A directory or bundle given with `--from`.
    Local,
    /// `GetActiveBundle` answered `NOT_FOUND`: the first apply. The compared IR is scratch.
    ActiveAbsent,
    /// The active bundle's source, compiled here; the hash that RPC reported is kept as given.
    ActivePresent {
        /// `GetActiveBundleResponse.bundle_hash`, verbatim.
        reported_bundle_hash: String,
    },
}

/// A compared side: its IR and what it stands for.
pub(super) struct LoadedSide {
    pub ir: PolicyIr,
    pub baseline: Baseline,
}

/// The unchanged shared report, its baseline and the server's view.
pub(super) struct DiffView<'a> {
    pub report: &'a DiffReport,
    pub baseline: &'a Baseline,
    pub server: Option<&'a DiffBundleResponse>,
}

/// The two baselines `--from active` observed, when they differ.
pub(super) struct Mismatch {
    /// The compiled active source's bundle hash; `None` when there was none.
    pub semantic: Option<String>,
    /// The hash `GetActiveBundle` reported for it.
    pub reported: Option<String>,
    /// `DiffBundle`'s baseline; `None` for its empty no-active-bundle answer.
    pub runtime: Option<String>,
}

impl DiffView<'_> {
    /// Whether the baseline is the absent active bundle of a first apply.
    pub(super) fn absent(&self) -> bool {
        matches!(self.baseline, Baseline::ActiveAbsent)
    }

    /// The semantic baseline's own bundle hash, or `None` for no active bundle.
    pub(super) fn baseline_hash(&self) -> Option<String> {
        (!self.absent()).then(|| format!("sha256:{}", self.report.from.bundle_hash))
    }

    /// For `--from active` online only: the observations, when they name different baselines.
    pub(super) fn mismatch(&self) -> Option<Mismatch> {
        let server = self.server?;
        let reported = match self.baseline {
            Baseline::Local => return None,
            Baseline::ActiveAbsent => None,
            Baseline::ActivePresent {
                reported_bundle_hash,
            } => Some(reported_bundle_hash.clone()),
        };
        let semantic = self.baseline_hash();
        let empty = server.active_bundle_hash.is_empty();
        let runtime = (!empty).then(|| server.active_bundle_hash.clone());
        let agree = semantic == runtime
            && reported
                .as_ref()
                .is_none_or(|r| Some(r) == semantic.as_ref());
        (!agree).then_some(Mismatch {
            semantic,
            reported,
            runtime,
        })
    }
}

impl Mismatch {
    fn json(&self) -> Value {
        json!({
            "semantic": {
                "source": "GetActiveBundle.source (compiled locally)",
                "bundle_hash": self.semantic,
                "reported_bundle_hash": self.reported,
            },
            "runtime": {"source": "DiffBundle.active_bundle_hash", "bundle_hash": self.runtime},
        })
    }
}

/// The report in `format`.
pub(super) fn text(view: &DiffView<'_>, format: ReportFormat) -> Result<String, CliError> {
    Ok(match format {
        ReportFormat::Json => format!("{:#}\n", json(view)?),
        ReportFormat::Human => human_diff(view),
    })
}

/// The shared report's JSON; an absent baseline's `from` hashes are null, the server's view is
/// added, and a mismatch adds both observations.
fn json(view: &DiffView<'_>) -> Result<Value, CliError> {
    let mut v = to_json(view.report);
    let obj = v
        .as_object_mut()
        .ok_or(CliError::Internal("the diff report is a JSON object"))?;
    if view.absent() {
        obj.insert(
            "from".to_owned(),
            json!({"bundle_hash": null, "ir_hash": null}),
        );
    }
    if let Some(s) = view.server {
        obj.insert("server".to_owned(), json_value(s)?);
    }
    if let Some(m) = view.mismatch() {
        obj.insert("baseline_mismatch".to_owned(), json!(true));
        obj.insert("baseline_observations".to_owned(), m.json());
    }
    Ok(v)
}
