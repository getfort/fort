//! `lint_profiles` against the fake (M10c E6): ids only, a read with no intent, fail closed.

use fort_core::provider::RenderedProfile;
use fort_core::runtime::RuntimeError;

use super::support::*;
use crate::client::profile_lint::verdict;
use crate::client::{FORT_PROFILE_SOURCE, LintFinding, ProfileLint};
use crate::pb::openshell::v1;
use crate::profiles::sentinel::{SENTINEL_ID, sentinel};

/// The sentinel and a copy of it under `id`.
fn two(id: &str) -> Vec<RenderedProfile> {
    let s = sentinel();
    let other = RenderedProfile {
        id: id.to_owned(),
        yaml: s.yaml.replace(SENTINEL_ID, id),
        sha256: s.sha256,
    };
    vec![s, other]
}

#[tokio::test]
async fn lint_profiles_default_accepts_everything() {
    let t = harness(Opts::default()).await;
    let got = t.rt.lint_profiles(&two("arc-acme-prod")).await.unwrap();
    let want = ProfileLint {
        supports_stable_placeholder: true,
        rejected: Vec::new(),
        findings: Vec::new(),
    };
    assert_eq!(got, want);
    assert!(t.fake.requests().is_empty(), "a read: nothing recorded");
}

// contract: PRV-001
#[tokio::test]
async fn prv_001_lint_accepts_fort_profiles_the_gateway_manages() {
    // The real gateway answers `valid: false` and "managed by source 'interceptor/fort'" for the
    // profiles Fort itself serves; that is not a defect in them.
    let t = harness(Opts::default()).await;
    t.fake.set_managed_profiles(
        "interceptor/fort",
        vec![SENTINEL_ID.to_owned(), "arc-acme-prod".to_owned()],
    );
    let got = t.rt.lint_profiles(&two("arc-acme-prod")).await.unwrap();
    assert!(got.rejected.is_empty(), "{got:?}");
    assert!(got.supports_stable_placeholder);
}

// contract: PRV-001
#[tokio::test]
async fn prv_001_lint_rejects_a_profile_managed_by_another_source() {
    let t = harness(Opts::default()).await;
    t.fake
        .set_managed_profiles("interceptor/other", vec!["arc-acme-prod".to_owned()]);
    let got = t.rt.lint_profiles(&two("arc-acme-prod")).await.unwrap();
    assert_eq!(got.rejected, vec!["arc-acme-prod".to_owned()]);
}

#[tokio::test]
async fn lint_findings_carry_the_reason_and_never_the_profile() {
    let t = harness(Opts::default()).await;
    t.fake.set_lint(
        true,
        vec!["arc-acme-prod".to_owned(), "arc-not-sent".to_owned()],
    );
    let sent = two("arc-acme-prod");
    let got = t.rt.lint_profiles(&sent).await.unwrap();
    assert_eq!(got.rejected, vec!["arc-acme-prod".to_owned()]);
    assert!(got.supports_stable_placeholder);
    // The reason (id, field, severity, the gateway's text) is there for fortd to log ...
    assert_eq!(
        got.findings,
        vec![LintFinding {
            profile_id: "arc-acme-prod".to_owned(),
            field: "id".to_owned(),
            severity: "error".to_owned(),
            message: "profile 'arc-acme-prod' is rejected by script".to_owned(),
        }]
    );
    // ... and nothing of the profile itself.
    let text = format!("{:?}", got.findings);
    assert!(!text.contains(&sent[1].yaml), "never the profile's YAML");
}

// contract: PRV-001
#[tokio::test]
async fn prv_001_lint_keeps_a_content_error_on_the_managed_profile_itself() {
    // The same profile has the managed answer and a content error: it stays rejected and the
    // content finding survives; only the managed answer is skipped.
    let t = harness(Opts::default()).await;
    t.fake
        .set_managed_profiles("interceptor/fort", vec!["arc-acme-prod".to_owned()]);
    t.fake.set_lint(true, vec!["arc-acme-prod".to_owned()]);
    let got = t.rt.lint_profiles(&two("arc-acme-prod")).await.unwrap();
    assert_eq!(got.rejected, vec!["arc-acme-prod".to_owned()]);
    assert_eq!(got.findings.len(), 1, "{:?}", got.findings);
    assert_eq!(
        got.findings[0].message,
        "profile 'arc-acme-prod' is rejected by script"
    );
}

// contract: PRV-001
#[tokio::test]
async fn prv_001_lint_rejects_content_errors_beside_managed_profiles() {
    // Profile A is managed (skipped); profile B has a content error (rejected).
    let t = harness(Opts::default()).await;
    t.fake
        .set_managed_profiles("interceptor/fort", vec![SENTINEL_ID.to_owned()]);
    t.fake.set_lint(true, vec!["arc-acme-prod".to_owned()]);
    let got = t.rt.lint_profiles(&two("arc-acme-prod")).await.unwrap();
    assert_eq!(got.rejected, vec!["arc-acme-prod".to_owned()]);
}

#[tokio::test]
async fn lint_profiles_reports_no_stable_placeholder() {
    let t = harness(Opts::default()).await;
    t.fake.set_lint(false, Vec::new());
    let got = t.rt.lint_profiles(&[sentinel()]).await.unwrap();
    assert!(!got.supports_stable_placeholder);
    assert!(got.rejected.is_empty());
}

#[tokio::test]
async fn lint_profiles_refuses_a_profile_that_does_not_convert() {
    let t = harness(Opts::default()).await;
    let mut bad = sentinel();
    bad.yaml = bad.yaml.replace("binaries: []", "extra: x\nbinaries: []");
    let err = t.rt.lint_profiles(&[bad]).await.unwrap_err();
    let RuntimeError::Rejected { reason } = err else {
        panic!("rejected: {err:?}");
    };
    assert_eq!(reason.code, "INVALID_ARGUMENT");
    assert!(!reason.message.contains("extra"), "fixed text");
}

fn diagnostic(id: &str, severity: &str) -> v1::ProviderProfileDiagnostic {
    v1::ProviderProfileDiagnostic {
        profile_id: id.to_owned(),
        severity: severity.to_owned(),
        ..Default::default()
    }
}

#[test]
fn lint_verdict_fails_closed() {
    let sent = two("arc-acme-prod");
    let all = vec!["arc-acme-prod".to_owned(), SENTINEL_ID.to_owned()];
    let answer = |valid, diagnostics| v1::LintProviderProfilesResponse {
        diagnostics,
        valid,
        supports_stable_placeholder: true,
    };
    let warning = answer(true, vec![diagnostic("arc-acme-prod", "WARNING")]);
    assert!(
        verdict(&sent, &warning).rejected.is_empty(),
        "a warning rejects nothing"
    );
    let unknown = answer(false, vec![diagnostic("arc-acme-prod", "fatal")]);
    assert_eq!(
        verdict(&sent, &unknown).rejected,
        vec!["arc-acme-prod".to_owned()]
    );
    let unattributed = answer(false, vec![diagnostic("", "error")]);
    assert_eq!(
        verdict(&sent, &unattributed).rejected,
        all,
        "names no profile sent"
    );
    let silent = answer(false, Vec::new());
    assert_eq!(
        verdict(&sent, &silent).rejected,
        all,
        "invalid without a diagnostic"
    );
}

fn full_diagnostic(
    id: &str,
    field: &str,
    severity: &str,
    message: &str,
) -> v1::ProviderProfileDiagnostic {
    v1::ProviderProfileDiagnostic {
        profile_id: id.to_owned(),
        field: field.to_owned(),
        severity: severity.to_owned(),
        message: message.to_owned(),
        ..Default::default()
    }
}

fn managed(id: &str) -> String {
    format!(
        "provider profile '{id}' is managed by source '{FORT_PROFILE_SOURCE}' and cannot be overwritten"
    )
}

fn answer(
    valid: bool,
    diagnostics: Vec<v1::ProviderProfileDiagnostic>,
) -> v1::LintProviderProfilesResponse {
    v1::LintProviderProfilesResponse {
        diagnostics,
        valid,
        supports_stable_placeholder: true,
    }
}

// contract: PRV-001
#[test]
fn prv_001_verdict_accepts_the_exact_managed_answer_alone() {
    let sent = two("arc-acme-prod");
    // The exact answer for a profile sent, and nothing else: accepted, even with `valid: false`.
    let exact = answer(
        false,
        vec![full_diagnostic(
            "arc-acme-prod",
            "id",
            "error",
            &managed("arc-acme-prod"),
        )],
    );
    let got = verdict(&sent, &exact);
    assert!(
        got.rejected.is_empty() && got.findings.is_empty(),
        "{got:?}"
    );
    // The case of the severity word does not matter.
    let upper = answer(
        false,
        vec![full_diagnostic(
            "arc-acme-prod",
            "id",
            "ERROR",
            &managed("arc-acme-prod"),
        )],
    );
    assert!(verdict(&sent, &upper).rejected.is_empty());
}

// contract: PRV-001
#[test]
fn prv_001_verdict_rejects_anything_but_the_exact_managed_answer() {
    let sent = two("arc-acme-prod");
    let all = vec!["arc-acme-prod".to_owned(), SENTINEL_ID.to_owned()];
    let bad = |d| verdict(&sent, &answer(false, vec![d]));
    let acme = |field: &str, severity: &str, text: &str| {
        full_diagnostic("arc-acme-prod", field, severity, text)
    };
    // Another text, another source, another field, a severity that is not `error`.
    let reworded = acme("id", "error", "managed by source 'interceptor/fort'");
    assert_eq!(bad(reworded).rejected, vec!["arc-acme-prod".to_owned()]);
    let other_source = managed("arc-acme-prod").replace("interceptor/fort", "interceptor/other");
    assert_eq!(
        bad(acme("id", "error", &other_source)).rejected,
        vec!["arc-acme-prod".to_owned()]
    );
    let field = acme("endpoints", "error", &managed("arc-acme-prod"));
    assert_eq!(bad(field).rejected, vec!["arc-acme-prod".to_owned()]);
    let fatal = acme("id", "fatal", &managed("arc-acme-prod"));
    assert_eq!(bad(fatal).rejected, vec!["arc-acme-prod".to_owned()]);
    // A profile that was not sent, or none named, rejects every profile.
    let unsent = full_diagnostic("arc-elsewhere", "id", "error", &managed("arc-elsewhere"));
    assert_eq!(bad(unsent).rejected, all, "names no profile sent");
    let nameless = full_diagnostic("", "id", "error", &managed(""));
    assert_eq!(bad(nameless).rejected, all);
}

// contract: PRV-001
#[test]
fn prv_001_verdict_keeps_other_findings_beside_a_managed_answer() {
    let sent = two("arc-acme-prod");
    let all = vec!["arc-acme-prod".to_owned(), SENTINEL_ID.to_owned()];
    // A managed answer beside a content error on another profile: only that one is rejected.
    let beside = answer(
        false,
        vec![
            full_diagnostic(SENTINEL_ID, "id", "error", &managed(SENTINEL_ID)),
            full_diagnostic("arc-acme-prod", "binaries", "error", "bad binary"),
        ],
    );
    let got = verdict(&sent, &beside);
    assert_eq!(got.rejected, vec!["arc-acme-prod".to_owned()]);
    assert_eq!(got.findings.len(), 1);
    // `valid: false` with no diagnostic at all still rejects everything, with a reason.
    let silent = verdict(&sent, &answer(false, Vec::new()));
    assert_eq!(silent.rejected, all);
    assert_eq!(silent.findings.len(), 1);
    assert_eq!(silent.findings[0].field, "valid");
}
