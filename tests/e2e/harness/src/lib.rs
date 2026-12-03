//! `fort-e2e`: the helpers and suites behind `cargo xtask e2e` (task M18a). A test-only crate:
//! no product crate depends on it, and `fort-testkit` is a dev-dependency (architecture §B).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod allow;
pub mod apply;
pub mod bounded;
pub mod cli;
pub mod dns;
pub mod dns_admit;
pub mod fixed;
pub mod guardlog;
pub mod install;
pub mod listeners;
pub mod local_image;
pub mod ready;
pub mod selftest;
pub mod selftest_dns;
pub mod supervisor;

/// The folder in a run's folder (`target/e2e/<run>`) where a suite writes the secrets it feeds
/// Fort (0700, files 0600). `cargo xtask e2e` removes it when the suite ends, before the run's
/// artefacts are collected, so no secret is ever in an uploaded artefact (M18d).
pub const PRIVATE_DIR: &str = "private";

/// The one step the security suite may record as `blocked:` and still pass, by name and exact
/// reason (coordinator decision on #211, `issuecomment-7045435318`; M20a's gate checks the
/// same exception): threat 37 has no sandbox-reachable test path.
pub const THREAT_37_STEP: &str = "threat_37_agent_policy_proposals_denied";
/// [`THREAT_37_STEP`]'s recorded reason, matched exactly.
pub const THREAT_37_BLOCKED: &str = "ICP-002 has no sandbox-reachable test path in this suite; the denial is covered by fort-openshell's interceptor unit tests over a mock gateway";

/// The file a suite writes in `<run>/<suite>/` once every step ran and its restore succeeded,
/// right before it fails on a blocked step. `cargo xtask e2e` then knows the suite's one libtest
/// failure is that assertion, not a failed restore or a crash, and records `blocked_only` in
/// `summary.json` for M20a's release gate (#212 Fable final at 8526731b5).
pub const BLOCKED_ONLY: &str = "blocked-only";

/// Writes [`BLOCKED_ONLY`] for `suite` in the run's folder (`FORT_E2E_RUN`). A failure is printed,
/// and leaves the run without the file, which the release gate refuses.
pub fn record_blocked_only(suite: &str) {
    let Some(run) = std::env::var_os("FORT_E2E_RUN") else {
        eprintln!("blocked-only: FORT_E2E_RUN is not set");
        return;
    };
    let path = std::path::Path::new(&run).join(suite).join(BLOCKED_ONLY);
    if let Err(e) = std::fs::write(&path, "") {
        eprintln!("blocked-only: {}: {e}", path.display());
    }
}
