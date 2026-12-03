//! The `upgrade` suite's setup: the fakes, the published release `cargo xtask e2e` staged in
//! `FORT_E2E_PREVIOUS`, and that release installed with the SRE fixture deployed in `sre`, as
//! the `control` suite deploys it but on the old release's own OpenShell and supervisor.

use std::path::PathBuf;

use fort_e2e::install;

use crate::common::{self, TrustedCa};
use crate::ctx::{Ctx, Env};
use crate::support;
use crate::util::{Context as _, Res};

/// The published release staging put in `<run>/previous/`.
pub struct Previous {
    /// Its `fort` (it installs the `fortd` next to it).
    pub fort: String,
    /// Its own pinned gateway tarball and images.
    pub tarball: PathBuf,
    pub images_dir: PathBuf,
}

impl Previous {
    fn read() -> Res<Self> {
        let dir = PathBuf::from(
            std::env::var("FORT_E2E_PREVIOUS")
                .ctx("FORT_E2E_PREVIOUS (set by cargo xtask e2e for the upgrade suite)")?,
        );
        Ok(Self {
            fort: dir.join("fort").to_string_lossy().into_owned(),
            tarball: dir.join("openshell-gateway.tar.gz"),
            images_dir: dir.join("images"),
        })
    }
}

/// The fakes started and trusted; nothing installed yet.
pub async fn begin(plan: &[&str]) -> Res<(Ctx, Previous, TrustedCa)> {
    let env = Env::read()?;
    let previous = Previous::read()?;
    let fakes = common::start_fakes(install::FAKE_MODEL_ADDR).await;
    let ca = TrustedCa::new(&format!("{}{}", fakes.idp_ca_pem, fakes.model.ca_pem()));
    Ok((Ctx::new("upgrade", env, fakes, plan)?, previous, ca))
}

/// The old release's `fort up`, the guard on Fort's accounts, the SRE fixture in `sre` and
/// `alice` bound there. Until `upgrade_fort_up_in_place`, every `fort` call runs the old CLI.
/// The derived supervisor is not switched on: the old sandboxes run the old pinned supervisor.
pub fn install_previous(ctx: &mut Ctx, previous: &Previous) -> Res<()> {
    ctx.env.fort.clone_from(&previous.fort);
    install::up(
        &ctx.cli,
        &previous.fort,
        &ctx.fakes.idp.issuer(),
        &previous.tarball,
        &previous.images_dir,
    )
    .ctx("the old release's fort up")?;
    support::fortd_ready()?;
    support::guard_accounts(&ctx.env)?;
    ctx.sign_in_applier()?;
    support::deploy_sre(ctx, "sre", &[])?;
    ctx.sign_in_approver("sre")
}
