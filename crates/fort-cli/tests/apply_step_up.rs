//! `fort apply` and the apply step-up (O1, API-013, design/06 §2.11, §3.13 step 6b): a human is
//! walked through the sign-in and the apply is sent again with the same `request_id` and the
//! challenge's id; a service account is told the command a human runs; `--pre-approve` begins a
//! `PREAPPROVE` and says what was approved. Against the fake control server, which refuses a
//! real apply with `STEP_UP_REQUIRED` until it names a challenge.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{ApplyBundleResponse, ApplyStepUpPurpose, ChallengeState};
use support::control::{Ctl, StepUpScript};
use support::{Fake, config_dir, example, run};

use ChallengeState::{Completed, Failed, Waiting};

fn applied() -> ApplyBundleResponse {
    ApplyBundleResponse {
        apply_id: "ap1".into(),
        bundle_hash: "sha256:bbbb".into(),
        ..ApplyBundleResponse::default()
    }
}

fn script(reason: &'static str, states: Vec<ChallengeState>) -> impl FnOnce(&mut Ctl) {
    move |c| {
        c.apply = applied();
        c.step_up = Some(StepUpScript {
            reason,
            states,
            refuse_dry_run: false,
            invalid_reason: None,
        });
    }
}

// contract: API-013, API-007
#[tokio::test]
async fn cli_apply_runs_the_step_up_and_retries() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Waiting, Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    // The person is told what widens, and where to sign in.
    assert!(
        r.err.contains("D101") && r.err.contains("ABCD-EFGH"),
        "{}",
        r.err
    );
    fake.ctl(|c| {
        assert_eq!(c.begins.len(), 1);
        assert_eq!(c.begins[0].purpose, i32::from(ApplyStepUpPurpose::Apply));
        assert!(c.gets.len() >= 2, "{}", c.gets.len());
        // Two applies: the refused one, and the retry naming the challenge, under one key.
        assert_eq!(c.applies.len(), 2);
        assert_eq!(c.applies[0].step_up_challenge_id, "");
        assert_eq!(
            c.applies[1].step_up_challenge_id,
            "01JB8Z5Q3W4X6Y7Z8A9BCDEFCH"
        );
        assert_eq!(c.request_ids.len(), 2);
        assert_eq!(c.request_ids[0], c.request_ids[1]);
        assert!(!c.request_ids[0].is_empty());
    });
}

// contract: API-013
#[tokio::test]
async fn cli_yes_never_skips_the_step_up() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert_eq!(fake.ctl(|c| c.begins.len()), 1, "--yes still signs in");
}

// contract: API-013
#[tokio::test]
async fn cli_dry_run_never_starts_one() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --dry-run"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    fake.ctl(|c| {
        assert!(c.begins.is_empty());
        assert!(c.applies.iter().all(|q| q.dry_run));
    });
}

// contract: API-013
#[tokio::test]
async fn cli_dry_run_refused_by_a_server_never_begins_one() {
    // The real server answers a dry run before step 6b; this one does not, and the CLI still
    // does not walk a step-up for a check that applies nothing.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        script("", vec![Completed])(c);
        if let Some(s) = c.step_up.as_mut() {
            s.refuse_dry_run = true;
        }
    });
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --dry-run"), "", None).await;
    assert_ne!(r.code, 0, "{}{}", r.out, r.err);
    assert!(fake.ctl(|c| c.begins.is_empty()), "nothing was begun");
}

// contract: API-013
#[tokio::test]
async fn cli_apply_local_account_is_not_sent_to_a_pre_approval() {
    // The server's own message, exit 6, no sign-in begun and no command that cannot work.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("local_account", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    assert!(!r.err.contains("--pre-approve"), "{}", r.err);
    assert!(fake.ctl(|c| c.begins.is_empty()), "nothing was begun");
}

// contract: API-013
#[tokio::test]
async fn cli_apply_cancelled_staged_row_does_not_begin_a_sign_in() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("step_up_missing", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    assert!(fake.ctl(|c| c.begins.is_empty()), "nothing was begun");
}

// contract: API-013
#[tokio::test]
async fn cli_step_up_required_exits_6_and_invalid_exits_4() {
    // Required with no way to sign in: 6. A proof the server then refuses: 4.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("step_up_unavailable", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        script("", vec![Completed])(c);
        if let Some(s) = c.step_up.as_mut() {
            s.invalid_reason = Some("binding_mismatch");
        }
    });
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 4, "{}{}", r.out, r.err);
    assert!(fake.ctl(|c| c.begins.len() == 1), "one sign-in, no loop");
}

// contract: API-013
#[tokio::test]
async fn cli_apply_service_account_prints_the_pre_approve_command() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("step_up_unavailable", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    assert!(
        r.err.contains(&format!("fort apply --pre-approve {a}")),
        "{}",
        r.err
    );
    assert!(fake.ctl(|c| c.begins.is_empty()), "nothing was begun");
}

// contract: API-013
#[tokio::test]
async fn cli_summary_too_large_does_not_begin() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("summary_too_large", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    // The server's message, not the pre-approve hint, and nothing begun.
    assert!(!r.err.contains("--pre-approve"), "{}", r.err);
    assert!(fake.ctl(|c| c.begins.is_empty()));
}

// contract: API-013
#[tokio::test]
async fn cli_pre_approve_prints_hash_base_and_expiry() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Waiting, Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --pre-approve -o table"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    // No bundle is active in the fake: the base is "none". The expiry is the challenge's.
    assert!(
        r.out
            .contains("Pre-approved bundle sha256:bbbb on none until 2027-01-15T08:00:00"),
        "{}",
        r.out
    );
    fake.ctl(|c| {
        assert_eq!(c.begins.len(), 1);
        assert_eq!(
            c.begins[0].purpose,
            i32::from(ApplyStepUpPurpose::Preapprove)
        );
        assert!(c.applies.is_empty(), "a pre-approval applies nothing");
    });
}

// contract: API-013
#[tokio::test]
async fn cli_a_failed_step_up_is_an_error() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Failed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.err.contains("the step-up failed"), "{}", r.err);
    assert_eq!(fake.ctl(|c| c.applies.len()), 1, "no retry after a failure");
}

// contract: API-013
#[tokio::test]
async fn cli_pre_approve_conflicts_with_dry_run_and_wait() {
    let cfg = config_dir();
    let _fake = Fake::signed_in(&cfg).await;
    let a = example("a").display().to_string();
    for flag in ["--dry-run", "--wait", "--allow-removals", "--yes"] {
        let r = run(&cfg, &format!("apply {a} --pre-approve {flag}"), "", None).await;
        assert_eq!(r.code, 2, "{flag}: {}{}", r.out, r.err);
    }
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn cli_pre_approve_names_the_approver_and_prints_the_url() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Waiting, Completed]));
    let a = example("a").display().to_string();
    let r = run(
        &cfg,
        &format!("apply {a} --pre-approve --approver ann -o table"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    // The approver is sent as named; the person is told to ask them, with the link, and no
    // device code is shown.
    fake.ctl(|c| {
        assert_eq!(c.begins.len(), 1);
        assert_eq!(c.begins[0].approver, "ann");
        assert_eq!(
            c.begins[0].purpose,
            i32::from(ApplyStepUpPurpose::Preapprove)
        );
    });
    assert!(
        r.err.contains("Ask ann to open this link")
            && r.err
                .contains("https://fort.example/auth/local/apply/01JB8Z5Q3W4X6Y7Z8A9BCDEFCH")
            && r.err.contains("Waiting for ann to confirm"),
        "{}",
        r.err
    );
    assert!(
        !r.err.contains("ABCD-EFGH") && !r.err.contains("sign in again"),
        "{}",
        r.err
    );
    assert!(r.out.contains("Pre-approved bundle"), "{}", r.out);
}

// contract: API-013
#[tokio::test]
async fn cli_pre_approve_approver_requires_pre_approve() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --approver ann"), "", None).await;
    assert_ne!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.err.contains("--pre-approve"), "{}", r.err);
    assert_eq!(
        fake.ctl(|c| c.begins.len() + c.applies.len()),
        0,
        "nothing was sent"
    );
}

// contract: API-013
#[tokio::test]
async fn cli_service_account_hint_names_approver() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(script("preapproval_required", vec![Completed]));
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    assert!(
        r.err.contains(&format!("fort apply --pre-approve {a}"))
            && r.err
                .contains(&format!("fort apply --pre-approve --approver <login> {a}")),
        "{}",
        r.err
    );
    assert_eq!(fake.ctl(|c| c.begins.len()), 0, "no sign-in was begun");
}
