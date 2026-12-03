//! The `control` suite's setup: the fakes, the install, the approver, and the SRE fixture
//! deployed in project `sre` (the plan's `ctx::setup`).

use fort_e2e::install;

use crate::common::{self, TrustedCa};
use crate::ctx::{Ctx, Env};
use crate::support;
use crate::util::{Context as _, Res};

/// The fakes started and trusted; nothing installed yet.
pub async fn begin(plan: &[&str]) -> Res<(Ctx, TrustedCa)> {
    let env = Env::read()?;
    let fakes = common::start_fakes(install::FAKE_MODEL_ADDR).await;
    let ca = TrustedCa::new(&format!("{}{}", fakes.idp_ca_pem, fakes.model.ca_pem()));
    Ok((Ctx::new("control", env, fakes, plan)?, ca))
}

/// `fort up`, the guard on Fort's accounts, the SRE fixture in `sre`, and `alice` bound there (`pat` applies).
pub fn install(ctx: &mut Ctx) -> Res<()> {
    install::up(
        &ctx.cli,
        &ctx.env.fort,
        &ctx.fakes.idp.issuer(),
        &ctx.env.tarball,
        &ctx.env.images_dir,
    )
    .ctx("fort up")?;
    support::fortd_ready()?;
    support::guard_accounts(&ctx.env)?;
    // Before any sandbox exists: the sandboxes' proxy must trust the fake model server.
    support::switch::on(ctx)?;
    // The first apply widens what agents may do: a person must pre-approve it (O1, API-013): `pat`, who is
    // not the approver, since whoever applies a policy that asks cannot decide its asks.
    ctx.sign_in_applier()?;
    support::deploy_sre(ctx, "sre", &[])?;
    support::switch::assert_supervisor_image(ctx, "drv")?;
    ctx.sign_in_approver("sre")
}
