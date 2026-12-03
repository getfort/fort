//! S07 (the pinned images, by digest) and S08 (the `fort-tools` network), through
//! `fort-toolhost` on its Docker client. With `--images-dir`, every `*.tar` there is loaded with
//! `docker load`, and each image must then be known by its manifest digest; an image without
//! it refuses (fail closed): nothing is pulled behind the operator's back.

use std::time::Duration;

use fort_config::toolhost::ToolhostConfig;
use fort_toolhost::container::NetworkInfo;
use fort_toolhost::container::image::{ensure_image, pinned_reference};
use fort_toolhost::network::{ensure_network, network_request};
use fort_toolhost::{ImageDigestRef, ToolHostError};

use super::super::fsops::{Change, Group, Planned, User};
use super::super::sys::{Cmd, bin, must};
use super::{UpCtx, UpError, UpOptions};

/// `docker load`'s deadline (an image is hundreds of MB).
const LOAD_DEADLINE: Duration = Duration::from_mins(10);

fn item(what: String, change: Change) -> Planned {
    Planned {
        path: what,
        change,
        user: User::Root,
        group: Group::Root,
        mode: 0,
    }
}

/// The three images, in pull order.
fn pinned<'c>(ctx: &'c UpCtx<'_>) -> [&'c ImageDigestRef; 3] {
    let o = &ctx.manifest.openshell;
    [&o.supervisor, &o.sandbox_runtime, &o.default_image]
}

/// Whether Docker knows `image` by its manifest digest.
fn present(ctx: &UpCtx<'_>, image: &ImageDigestRef) -> Result<bool, UpError> {
    let pinned = pinned_reference(image);
    let want = format!("@sha256:{}", image.digest());
    let info = ctx
        .rt
        .block_on(ctx.docker.get()?.inspect_image(&pinned))
        .map_err(|e| UpError::Failed(format!("S07 docker: {e}")))?;
    Ok(info.is_some_and(|i| i.repo_digests.iter().any(|d| d.ends_with(&want))))
}

/// S07. `apply` false only reports.
pub(crate) fn images(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    apply: bool,
) -> Result<Vec<Planned>, UpError> {
    if apply && let Some(dir) = &opts.images_dir {
        // Tarballs are loaded only when an image is missing: with every pinned image present
        // there is nothing to load.
        let mut all = true;
        for image in pinned(ctx) {
            all &= present(ctx, image)?;
        }
        if !all {
            load_all(ctx, dir)?;
        }
    }
    let mut items = Vec::new();
    for image in pinned(ctx) {
        let what = format!("image {}", pinned_reference(image));
        if present(ctx, image)? {
            items.push(item(what, Change::Skip));
            continue;
        }
        if apply {
            if opts.images_dir.is_some() {
                return Err(UpError::Failed(format!(
                    "{what}: not in --images-dir with its manifest digest (RepoDigests); \
                     nothing is pulled (OPS-006)"
                )));
            }
            ctx.rt
                .block_on(ensure_image(ctx.docker.get()?, image, None))
                .map_err(|e| UpError::Failed(format!("{what}: {e} (OPS-006)")))?;
        }
        items.push(item(what, Change::Create));
    }
    Ok(items)
}

/// `docker load -i` for every `*.tar` in `dir`, in name order.
fn load_all(ctx: &UpCtx<'_>, dir: &std::path::Path) -> Result<(), UpError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| UpError::Failed(format!("--images-dir {}: {e}", dir.display())))?;
    let mut tars: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "tar"))
        .collect();
    tars.sort();
    for t in tars {
        let t = t.to_string_lossy();
        must(
            ctx.sys,
            &Cmd::with_deadline(bin::DOCKER, &["load", "--input", &t], LOAD_DEADLINE),
        )?;
    }
    Ok(())
}

/// Whether an existing network has everything `ensure_network` asks for, read from the one
/// create request it is built from; the read-only twin of `ensure_network`'s check.
fn network_ok(info: &NetworkInfo, cfg: &ToolhostConfig) -> bool {
    let want = network_request(cfg);
    let subnet = want
        .ipam
        .and_then(|i| i.config)
        .and_then(|c| c.into_iter().next())
        .and_then(|c| c.subnet)
        .unwrap_or_default();
    let has = |wanted: Option<std::collections::HashMap<String, String>>,
               got: &std::collections::HashMap<String, String>| {
        wanted
            .unwrap_or_default()
            .iter()
            .all(|(k, v)| got.get(k) == Some(v))
    };
    info.driver == want.driver.unwrap_or_default()
        && info.subnets == [subnet]
        && has(want.options, &info.options)
        && has(want.labels, &info.labels)
        && info.ipv6 == want.enable_ipv6.unwrap_or(false)
}

/// S08: `fort-tools` on the resolved subnet (the same `[toolhost]` `fortd.toml` and the
/// firewall get).
pub(crate) fn network(
    ctx: &UpCtx<'_>,
    cfg: &ToolhostConfig,
    apply: bool,
) -> Result<Vec<Planned>, UpError> {
    let what = format!("network {} {}", cfg.network_name, cfg.subnet);
    let found = ctx
        .rt
        .block_on(ctx.docker.get()?.inspect_network(&cfg.network_name))
        .map_err(|e| UpError::Failed(format!("S08 docker: {e}")))?;
    // An existing network is only verified, never changed: a dry run applies the same check to
    // what it inspected (nothing that could create the network is called) and fails the same way.
    if let Some(info) = found.as_ref().filter(|_| !apply)
        && !network_ok(info, cfg)
    {
        return Err(UpError::Failed(format!(
            "{what}: {}",
            ToolHostError::Network
        )));
    }
    if apply {
        ctx.rt
            .block_on(ensure_network(ctx.docker.get()?, cfg))
            .map_err(|e| UpError::Failed(format!("{what}: {e}")))?;
    }
    let change = if found.is_some() {
        Change::Skip
    } else {
        Change::Create
    };
    Ok(vec![item(what, change)])
}
