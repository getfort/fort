#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use fort_proto::v1::{Diagnostic, DiagnosticSeverity, EffectivePermission, ValidateBundleResponse};

use super::{merge, scopes_of};

fn perm(permission: &str, scope: &str) -> EffectivePermission {
    EffectivePermission {
        permission: permission.to_owned(),
        scope: scope.to_owned(),
    }
}

fn diag(file: &str, severity: DiagnosticSeverity) -> Diagnostic {
    Diagnostic {
        severity: severity.into(),
        code: "POL-E0001".to_owned(),
        file: file.to_owned(),
        ..Diagnostic::default()
    }
}

fn answer(ok: bool, diagnostics: Vec<Diagnostic>, hidden: u32) -> ValidateBundleResponse {
    ValidateBundleResponse {
        ok,
        bundle_hash: String::new(),
        diagnostics,
        hidden_diagnostics: hidden,
    }
}

#[test]
fn spa621_a_global_reader_reads_with_no_project() {
    let global = [
        perm("policy:read", "project:P1"),
        perm("policy:read", "global"),
    ];
    assert_eq!(scopes_of(&global), [""]);
    assert_eq!(scopes_of(&[]), [""]);
    assert_eq!(scopes_of(&[perm("policy:apply", "project:P1")]), [""]);
}

#[test]
fn spa621_a_project_reader_reads_at_each_project() {
    let p = [
        perm("policy:read", "project:P2"),
        perm("agents:read", "project:P3"),
        perm("policy:read", "project:P1"),
        perm("policy:read", "project:P2"),
    ];
    assert_eq!(scopes_of(&p), ["P1", "P2"]);
}

#[test]
fn spa621_withheld_errors_never_pass_as_valid() {
    use DiagnosticSeverity::{Error, Warning};
    // Two projects' answers over one bundle with three diagnostics: one each, one global.
    let a = answer(false, vec![diag("projects/a/x.yaml", Warning)], 2);
    let b = answer(false, vec![diag("projects/b/x.yaml", Warning)], 2);
    let got = merge(vec![a, b]);
    assert_eq!(got.len(), 3);
    assert_eq!(got[2].code, "hidden");
    assert_eq!(got[2].severity, i32::from(Error));
    // A shown error already fails it: the count is a warning.
    let c = answer(false, vec![diag("projects/a/x.yaml", Error)], 1);
    assert_eq!(merge(vec![c])[1].severity, i32::from(Warning));
    // Nothing withheld, nothing added.
    let d = answer(true, vec![diag("projects/a/x.yaml", Warning)], 0);
    assert_eq!(merge(vec![d]).len(), 1);
}
