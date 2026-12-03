//! `policy_diff` (design/09 §2.5): packs the repo at `path` (under `policy_roots`, OPM-008) with
//! the packer `fort apply` uses, then `PolicyService.DiffBundle`. Packer problems come back as
//! diagnostics with no daemon call; file contents are never returned. The full compile needs
//! the Cedar engine, which this crate may not link (architecture §B), so the daemon validates
//! the rest: a bundle it rejects comes back as `valid: false`, pointing at `fort policy
//! validate`.
//!
//! The packer refuses symlinks, devices and FIFOs inside the repo (E0302). A program running
//! as the operator that swaps the directory while it is packed is out of scope (owner decision
//! (a) on gate 2 round 3, design/09 §4).

use fort_core::BundleHash;
use fort_proto::v1::{
    BundleDiff, ChangeKind, Diagnostic, DiagnosticSeverity, ErrorCode, ObjectChange, RuntimeEffect,
};
use fort_warden_policy::{BundleSource, CanonicalBundle, Severity, canonical_bundle};
use prost::bytes::Bytes;
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Cx, Reply, fit_list, malformed, schema, set, size};
use crate::client::{ClientError, DiffBase};
use crate::errors::ToolError;
use crate::limits::{DIAGNOSTICS_MAX, resolve_under_roots};
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![route!(schema::policy_diff(), policy_diff)]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffIn {
    path: Option<String>,
    against: Option<String>,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn policy_diff(cx: Cx<'_>, p: DiffIn) -> Reply {
    let against = match p.against.as_deref() {
        None | Some("active") => DiffBase::Active,
        Some(h) if hex64(h) => DiffBase::Expected(
            h.parse::<BundleHash>()
                .map_err(|_| ToolError::invalid_argument())?,
        ),
        Some(_) => return Err(ToolError::invalid_argument()),
    };
    let s = &cx.mcp.settings;
    let path = p.path.unwrap_or_else(|| ".".into());
    let dir = resolve_under_roots(&path, &s.policy_roots, &s.cwd)?;
    if !dir.is_dir() {
        return Err(ToolError {
            hint: Some("pass the policy repo folder"),
            ..ToolError::invalid_argument()
        });
    }
    let packed = tokio::task::spawn_blocking(move || canonical_bundle(&BundleSource::Dir(dir)))
        .await
        .map_err(|_| ToolError::internal("packer"))?;
    let mut out = match packed {
        Err(diags) => {
            let diagnostics: Vec<Value> = diags.iter().map(local).collect();
            json!({"valid": false, "bundle_hash": "", "diagnostics": diagnostics})
        }
        Ok(bundle) => compare(&cx, bundle, against).await?,
    };
    if let Some(Value::Array(d)) = out.get_mut("diagnostics")
        && d.len() > DIAGNOSTICS_MAX
    {
        d.truncate(DIAGNOSTICS_MAX);
        set(&mut out, "diagnostics_truncated", true.into());
    }
    fit_list(&mut out, "diagnostics", s.limits.result);
    fit_diff(&mut out, s.limits.result);
    Ok(out)
}

/// Drops names from the longest `diff` list, setting `diff_truncated`, until `out` fits `cap`.
fn fit_diff(out: &mut Value, cap: usize) {
    while size(out) > cap {
        let Some(Value::Object(d)) = out.get_mut("diff") else {
            return;
        };
        let longest = d
            .values_mut()
            .filter_map(Value::as_array_mut)
            .max_by_key(|a| a.len());
        let Some(a) = longest else {
            return;
        };
        if a.pop().is_none() {
            return;
        }
        set(out, "diff_truncated", true.into());
    }
}

/// What a bundle the daemon rejects says: its diagnostics are the CLI's to show.
const INVALID: &str = "Fort rejected the bundle; run `fort policy validate <path>` to see why";

/// `DiffBundle` of the packed bundle, mapped to §2.5's fields.
async fn compare(cx: &Cx<'_>, bundle: CanonicalBundle, against: DiffBase) -> Reply {
    let tar = Bytes::from(bundle.tar);
    let r = match cx.mcp.daemon.policy_diff(tar, against).await {
        Ok(r) => r,
        Err(ClientError::Rpc(f)) if f.detail == Some(ErrorCode::BundleInvalid) => {
            let d = json!({"severity": "error", "code": "bundle_invalid", "message": INVALID});
            let hash = bundle.hash.to_string();
            return Ok(json!({"valid": false, "bundle_hash": hash, "diagnostics": [d]}));
        }
        Err(e) => return Err(e.into()),
    };
    let diagnostics = r.diagnostics.iter().map(remote);
    let diagnostics = diagnostics.collect::<Result<Vec<_>, _>>()?;
    let hash = if r.bundle_hash.is_empty() {
        bundle.hash.to_string()
    } else {
        r.bundle_hash
    };
    // Any error diagnostic makes the bundle invalid, whatever else the daemon said.
    let valid = !diagnostics
        .iter()
        .any(|d| d.get("severity").and_then(Value::as_str) == Some("error"));
    let mut out = json!({
        "valid": valid,
        "bundle_hash": hash,
        "against": r.active_bundle_hash,
        "diagnostics": diagnostics,
    });
    if let Some(d) = r.diff.as_ref() {
        set(&mut out, "diff", diff(d)?);
    }
    Ok(out)
}

fn local(d: &fort_warden_policy::Diagnostic) -> Value {
    let severity = match d.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    let mut v = json!({"severity": severity, "code": d.code.to_string(), "line": d.line, "message": d.message});
    if let Some(f) = &d.file {
        set(&mut v, "file", f.as_str().into());
    }
    v
}

fn remote(d: &Diagnostic) -> Reply {
    let severity = match DiagnosticSeverity::try_from(d.severity).map_err(|_| malformed())? {
        DiagnosticSeverity::Error => "error",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Unspecified => return Err(malformed()),
    };
    let mut v = json!({"severity": severity, "code": d.code, "line": d.line, "message": d.message});
    if !d.file.is_empty() {
        set(&mut v, "file", d.file.as_str().into());
    }
    Ok(v)
}

fn name(c: &ObjectChange) -> String {
    if c.name.is_empty() {
        c.project.clone()
    } else if c.project.is_empty() {
        c.name.clone()
    } else {
        format!("{}/{}", c.project, c.name)
    }
}

/// The names of `list`'s changes of `kind`.
fn of(list: &[ObjectChange], kind: ChangeKind) -> Result<Vec<String>, ToolError> {
    let mut out = Vec::new();
    for c in list {
        let k = ChangeKind::try_from(c.kind).map_err(|_| malformed())?;
        if k == ChangeKind::Unspecified {
            return Err(malformed());
        }
        if k == kind {
            out.push(name(c));
        }
    }
    Ok(out)
}

/// The API's `BundleDiff` as §2.5's `diff`.
fn diff(d: &BundleDiff) -> Reply {
    let changed: Vec<Value> = d
        .agents
        .iter()
        .filter(|c| c.kind == i32::from(ChangeKind::Changed))
        .map(|c| {
            let restart = c.effect == i32::from(RuntimeEffect::Recreate);
            json!({"agent": name(c), "fields": c.sections, "requires_restart": restart})
        })
        .collect();
    Ok(json!({
        "projects_added": of(&d.projects, ChangeKind::Added)?,
        "projects_removed": of(&d.projects, ChangeKind::Removed)?,
        "agents_added": of(&d.agents, ChangeKind::Added)?,
        "agents_removed": of(&d.agents, ChangeKind::Removed)?,
        "agents_changed": changed,
        "tools_added": of(&d.tool_servers, ChangeKind::Added)?,
        "tools_removed": of(&d.tool_servers, ChangeKind::Removed)?,
        "tools_changed": of(&d.tool_servers, ChangeKind::Changed)?,
    }))
}
