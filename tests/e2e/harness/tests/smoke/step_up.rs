//! O1 on a real install (API-013): a bundle that widens is refused to the bootstrap admin until
//! a signed-in person pre-approves it, a pre-approval is spent by one apply, and a person's own
//! apply carries their own sign-in. Runs inside `e2e_smoke` (one install), after the lifecycle.

use fort_e2e::apply::{self, Applier};
use fort_e2e::cli::Cli;

use super::{Env, generation, step, until};

/// Applies as the bootstrap admin, expecting the daemon's pre-approval refusal; nothing may
/// have been applied.
fn refused(cli: &Cli, e: &Env, dir: &str, why: &str) {
    let out = apply::apply_as_admin(cli, &e.fort, dir, false).expect("run fort apply");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{why}: the apply was accepted");
    assert!(
        apply::needs_pre_approval(&stderr),
        "{why}: not the pre-approval refusal: {stderr}"
    );
    assert_eq!(generation(cli, e), None, "{why}: an agent exists");
}

fn admin_apply(cli: &Cli, e: &Env, dir: &str) {
    let out = apply::apply_as_admin(cli, &e.fort, dir, false).expect("run fort apply");
    assert!(
        out.status.success(),
        "fort apply {dir}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn agent_present(cli: &Cli, e: &Env, what: &str) {
    until(std::time::Duration::from_mins(3), what, || {
        generation(cli, e).is_some()
    });
}

// contract: API-013
pub(super) fn e2e_widening_apply_needs_step_up(
    cli: &Cli,
    e: &Env,
    person: &Applier,
    approve: &dyn Fn(&str) -> bool,
    dir: &dyn Fn(&str) -> String,
) {
    let (widening, empty) = (dir("policy"), dir("policy-empty"));
    step("the admin cannot apply a widening bundle on their own");
    refused(cli, e, &widening, "no pre-approval");
    step("a person pre-approves it; the admin applies it once");
    person
        .pre_approve(cli, &widening, approve)
        .expect("the pre-approval");
    admin_apply(cli, e, &widening);
    agent_present(cli, e, "the pre-approved agent");
    step("a bundle that removes agents needs no proof");
    admin_apply(cli, e, &empty);
    until(
        std::time::Duration::from_mins(3),
        "the agent's removal",
        || generation(cli, e).is_none(),
    );
    step("the spent pre-approval does not apply the widening bundle again");
    refused(cli, e, &widening, "a spent pre-approval");
    step("the person's own apply carries their own sign-in");
    person
        .apply(cli, &widening, false, approve)
        .expect("the person's own apply");
    agent_present(cli, e, "the agent applied by the person");
    admin_apply(cli, e, &empty);
}
