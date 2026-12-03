//! `fort apply` shows the server's diagnostics when it refuses a bundle with `BUNDLE_INVALID`
//! (SPA-615): code, file, line and message, in `fort policy validate`'s two forms, for a real
//! apply, a dry run and `--pre-approve`. The refusal itself and its exit code are unchanged.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{Diagnostic, DiagnosticSeverity, ValidateBundleResponse};
use serde_json::Value;
use support::{Fake, config_dir, example, run};

fn refused() -> Vec<Diagnostic> {
    vec![
        Diagnostic {
            severity: DiagnosticSeverity::Error.into(),
            code: "POL-E0404".into(),
            message: "provider `anthropic` is not registered".into(),
            file: "projects/sre/agents/sre-agent.yaml".into(),
            line: 16,
            column: 3,
            path: String::new(),
        },
        Diagnostic {
            severity: DiagnosticSeverity::Error.into(),
            code: "POL-E0405".into(),
            message: "tool server `ops` is not declared".into(),
            file: String::new(),
            line: 0,
            column: 0,
            path: String::new(),
        },
    ]
}

async fn signed_in() -> (std::path::PathBuf, Fake) {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.apply_invalid = Some(refused()));
    (cfg, fake)
}

/// The annotated form on stderr, ahead of the refusal's own line.
fn assert_annotated(err: &str) {
    assert!(
        err.contains("error[POL-E0404]: provider `anthropic` is not registered"),
        "{err}"
    );
    assert!(
        err.contains("--> projects/sre/agents/sre-agent.yaml:16:3"),
        "{err}"
    );
    assert!(
        err.contains("error[POL-E0405]: tool server `ops` is not declared"),
        "{err}"
    );
    let (first, refusal) = (err.find("POL-E0404").unwrap(), err.rfind("bundle invalid"));
    assert!(
        refusal.is_some_and(|r| first < r),
        "diagnostics first, then the refusal: {err}"
    );
}

#[tokio::test]
async fn apply_shows_the_servers_diagnostics_on_bundle_invalid() {
    let (cfg, fake) = signed_in().await;
    let a = example("a").display().to_string();
    // A real apply, as a table (the default) and with a dry run.
    for line in [
        format!("apply {a} --yes -o table"),
        format!("apply {a} --dry-run -o table"),
    ] {
        let r = run(&cfg, &line, "", None).await;
        assert_ne!(r.code, 0, "{line}: {}{}", r.out, r.err);
        assert_annotated(&r.err);
        assert_eq!(r.out, "", "{line}: nothing on stdout");
    }
    // The refusal is what it was: the same exit code as an apply refused without diagnostics.
    let with = run(&cfg, &format!("apply {a} --yes -o table"), "", None)
        .await
        .code;
    fake.ctl(|c| c.apply_invalid = Some(Vec::new()));
    let without = run(&cfg, &format!("apply {a} --yes -o table"), "", None).await;
    assert_eq!(with, without.code, "{}", without.err);
    assert!(!without.err.contains("error[POL-"), "{}", without.err);
}

#[tokio::test]
async fn apply_json_carries_validates_document_and_diagnostics() {
    let (cfg, fake) = signed_in().await;
    let a = example("a").display().to_string();
    let applied = run(&cfg, &format!("apply {a} --yes -o json"), "", None).await;
    assert_ne!(applied.code, 0, "{}{}", applied.out, applied.err);
    let doc: Value =
        serde_json::from_str(&applied.out).unwrap_or_else(|e| panic!("{e}: {}", applied.out));
    assert_eq!(doc["ok"], false);
    assert!(
        doc["bundle_hash"].as_str().unwrap().starts_with("sha256:"),
        "{doc}"
    );
    assert_eq!(doc["ir_hash"], Value::Null);
    let found = doc["diagnostics"].as_array().unwrap();
    assert_eq!(found.len(), 2, "{doc}");
    assert_eq!(found[0]["code"], "POL-E0404");
    assert_eq!(found[0]["file"], "projects/sre/agents/sre-agent.yaml");
    assert_eq!(
        (found[0]["line"].as_u64(), found[0]["column"].as_u64()),
        (Some(16), Some(3))
    );
    assert_eq!(
        found[0]["message"],
        "provider `anthropic` is not registered"
    );
    assert_eq!(
        (found[0]["severity"].as_str(), found[0]["origin"].as_str()),
        (Some("error"), Some("server"))
    );

    // The same diagnostics as `policy validate --server --format json` prints for them.
    fake.ctl(|c| {
        c.validate = ValidateBundleResponse {
            diagnostics: refused(),
            ..Default::default()
        }
    });
    let validate_run = run(
        &cfg,
        &format!("policy validate {a} --server --format json"),
        "",
        None,
    )
    .await;
    let validated: Value = serde_json::from_str(&validate_run.out)
        .unwrap_or_else(|e| panic!("{e}: {}", validate_run.out));
    assert_eq!(validated["diagnostics"], doc["diagnostics"]);
    assert_eq!(validated["bundle_hash"], doc["bundle_hash"]);

    // -o yaml gets the same document: JSON is valid YAML, so a YAML reader takes it as it is.
    let yaml = run(&cfg, &format!("apply {a} --yes -o yaml"), "", None).await;
    assert_eq!(yaml.out, applied.out, "{}", yaml.err);

    // -q: the errors only, annotated, on stderr; nothing on stdout.
    let quiet = run(&cfg, &format!("-q apply {a} --yes -o json"), "", None).await;
    assert_eq!(quiet.out, "", "{}", quiet.err);
    assert_annotated(&quiet.err);
}

#[tokio::test]
async fn pre_approve_shows_the_servers_diagnostics_too() {
    let (cfg, _fake) = signed_in().await;
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply --pre-approve {a} -o table"), "", None).await;
    assert_ne!(r.code, 0, "{}{}", r.out, r.err);
    assert_annotated(&r.err);
}

#[tokio::test]
async fn quiet_apply_shows_only_the_error_diagnostics() {
    let (cfg, fake) = signed_in().await;
    let mut diags = refused();
    diags.push(Diagnostic {
        severity: DiagnosticSeverity::Warning.into(),
        code: "POL-W0603".into(),
        message: "a warning the refusal also carries".into(),
        ..Diagnostic::default()
    });
    fake.ctl(|c| c.apply_invalid = Some(diags));
    let a = example("a").display().to_string();
    // As `policy validate -q`: the errors, not the warnings, on stderr.
    let quiet = run(&cfg, &format!("-q apply {a} --yes -o table"), "", None).await;
    assert_ne!(quiet.code, 0, "{}", quiet.err);
    assert_annotated(&quiet.err);
    assert!(!quiet.err.contains("POL-W0603"), "{}", quiet.err);
    // Without -q the warning is shown with them.
    let loud = run(&cfg, &format!("apply {a} --yes -o table"), "", None).await;
    assert!(loud.err.contains("warning[POL-W0603]"), "{}", loud.err);
}
