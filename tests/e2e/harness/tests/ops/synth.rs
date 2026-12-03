//! The synthetic forward chain (decisions 1 and 2): the shipped source plus k no-op migrations,
//! built by staging into `<run>/synthetic/<k>/` and listed in `images.json`'s
//! `synthetic_builds`. Only `ops_009_backup_retention` and `ops_004_newer_schema_refuses` use it.

use serde_json::Value;

use crate::ctx::Ctx;
use crate::util::{Context as _, Res, ensure};

/// One synthetic release.
#[derive(Debug, Clone)]
pub struct Synthetic {
    pub k: u64,
    pub state_schema: u64,
    pub ledger_schema: u64,
    pub fort: String,
}

/// The chain staging built, in order.
pub fn chain(ctx: &Ctx) -> Res<Vec<Synthetic>> {
    let text = std::fs::read_to_string(ctx.env.run.join("images.json")).ctx("images.json")?;
    let doc: Value = serde_json::from_str(&text).ctx("images.json")?;
    ensure(
        doc["synthetic_releases"] == true,
        "staging built no synthetic releases",
    )?;
    let mut out: Vec<Synthetic> = doc["synthetic_builds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| {
            let k = b["k"].as_u64()?;
            Some(Synthetic {
                k,
                state_schema: b["state_schema"].as_u64()?,
                ledger_schema: b["ledger_schema"].as_u64()?,
                fort: ctx
                    .env
                    .run
                    .join("synthetic")
                    .join(k.to_string())
                    .join("fort")
                    .to_string_lossy()
                    .into_owned(),
            })
        })
        .collect();
    out.sort_by_key(|s| s.k);
    ensure(!out.is_empty(), "images.json lists no synthetic builds")?;
    Ok(out)
}

/// `fort up` with release `k`'s binaries: exit code and output (the derived-supervisor switch
/// is applied again after it, `setup::up_with`).
pub fn reinstall(ctx: &mut Ctx, release: &Synthetic) -> Res<(i32, String)> {
    // A synthetic release replaces the installed binaries on purpose (the release directory keeps
    // the shipped version's name), which fortd's drift check records for each file (run 15: twice
    // per binary, over the two steps that reinstall).
    for binary in ["fort", "fortd"] {
        ctx.deliberate_drift
            .insert(format!("/opt/fort/releases/0.0.0/bin/{binary}"));
    }
    crate::setup::up_with(ctx, &release.fort, &[])
}
