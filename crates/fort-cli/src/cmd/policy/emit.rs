//! `fort policy compile --emit`: the artefacts of a compiled repository (design/01 §2.12).

use std::path::Path;

use fort_warden_cedar::CedarEngine;
use fort_warden_policy::PolicyEngine as _;
use fort_warden_policy::ir::runtime::runtime_intents;

use super::side;
use crate::cmd::bundle::{failed, source};
use crate::{CliError, Ctx, exit};

/// `compile --emit`: writes the chosen artefacts under `out`.
pub(super) fn emit_files(
    dir: &Path,
    emit: &[String],
    out: &Path,
    ctx: &Ctx,
) -> Result<(), CliError> {
    const KINDS: [&str; 4] = ["ir", "cedar", "runtime", "bundle"];
    if let Some(bad) = emit.iter().find(|e| !KINDS.contains(&e.as_str())) {
        return Err(CliError::Usage(format!(
            "--emit `{bad}`: choose from ir, cedar, runtime, bundle"
        )));
    }
    let src = source(dir)?;
    let Some(c) = side(&src, ctx)? else {
        return Err(failed(exit::INVALID, ""));
    };
    let wants = |k: &str| emit.iter().any(|e| e == k);
    let put = |rel: &str, bytes: &[u8]| {
        let path = out.join(rel);
        path.parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, bytes))
            .map_err(|_| failed(exit::ERROR, format!("cannot write `{}`", path.display())))
    };
    if wants("bundle") {
        put("bundle.tar", &c.tar)?;
        put(
            "bundle.sha256",
            format!("sha256:{}  bundle.tar\n", c.ir.bundle_hash).as_bytes(),
        )?;
    }
    if wants("ir") {
        let ir =
            serde_jcs::to_vec(&c.ir).map_err(|_| CliError::Internal("IR does not serialise"))?;
        put("ir.json", &ir)?;
    }
    if wants("cedar") {
        let engine = CedarEngine;
        let loaded = engine
            .load(&c.ir)
            .map_err(|_| failed(exit::INVALID, "the Cedar engine refused the IR"))?;
        for (name, text) in engine.export(&loaded).files {
            put(&name, text.as_bytes())?;
        }
    }
    if wants("runtime") {
        for (key, intent) in runtime_intents(&c.ir) {
            let body = serde_json::to_vec_pretty(&intent)
                .map_err(|_| CliError::Internal("runtime intent does not serialise"))?;
            put(
                &format!("runtime/{}/{}.json", key.project, key.agent),
                &body,
            )?;
        }
    }
    Ok(())
}
