//! O1 across a restart (API-013): a person pre-approves a widening bundle, the daemon restarts,
//! and a service-style apply over the admin socket uses it. The ledger's `bundle_applied` holds
//! the evidence the IdP gave when the person signed in (read back from the stored row), not
//! anything the restarted daemon made up.

use std::time::Duration;

use fort_core::ledger::payload::EntryBody;
use fort_core::ledger_payload::{AuthorisedKind, StepUpRecordMethod};
use fort_testkit::idp::FakeIdp;

use super::approved::Human;
use super::support::{Install, stop};
use super::{api, oidc, seed};

// contract: API-013
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_013_completed_proof_applied_after_a_restart_carries_its_original_evidence() {
    let idp = FakeIdp::start().await.unwrap();
    let mut install = Install::new().await;
    oidc::add_issuer(&mut install, &idp);
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let human = Human::sign_in(&idp, &install, &running).await;
    // The person signs in at the IdP and the daemon completes the pre-approval.
    human.preapprove(seed::source_tar(""), "").await;
    stop(running).await;
    while install.notified(Duration::from_millis(50)).is_some() {}

    // A second start: the proof is read from the store, and no one signs in again.
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    api::apply(&ch, seed::source_tar(""), "").await.unwrap();
    stop(running).await;

    let applied = install
        .system()
        .await
        .into_iter()
        .find_map(|b| match b {
            EntryBody::BundleApplied(p) => p.authorised_by().cloned(),
            _ => None,
        })
        .expect("bundle_applied names how the apply was authorised");
    assert_eq!(applied.kind, AuthorisedKind::Preapproval);
    assert_eq!(applied.principal.to_string(), human.id);
    assert_eq!(applied.method, StepUpRecordMethod::OidcDevice);
    assert_eq!(applied.idp_iss.as_deref(), Some(idp.issuer().as_str()));
    assert!(applied.auth_time.is_some(), "the IdP's auth_time is kept");
}
