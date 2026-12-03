use super::finding::Code;
use super::*;

#[test]
fn verify_code_table_is_fixed() {
    // design/04 §3.10: 21 error, 7 warn, 2 info codes.
    let count = |s: Severity| Code::ALL.iter().filter(|c| c.severity() == s).count();
    assert_eq!(
        (
            count(Severity::Error),
            count(Severity::Warn),
            count(Severity::Info)
        ),
        (21, 7, 2)
    );
    assert_eq!(finding::severity_of("loss_recorded"), Severity::Info);
    assert_eq!(finding::severity_of("uncovered_tail"), Severity::Warn);
    assert_eq!(
        finding::severity_of("no_such_code"),
        Severity::Error,
        "unknown codes fail closed"
    );
}

#[test]
fn verify_report_validity_ignores_warn_and_info() {
    let f = |code: &str| Finding {
        code: code.into(),
        stream: None,
        seq: None,
        detail: String::new(),
    };
    assert!(VerifyReport::new(vec![f("unanchored_keys"), f("loss_recorded")], 3, 1).is_valid());
    assert!(!VerifyReport::new(vec![f("seq_gap")], 3, 1).is_valid());
    assert!(!VerifyReport::new(vec![f("made_up")], 3, 1).is_valid());
    assert!(
        !VerifyReport::new(Vec::new(), 0, 0).is_valid(),
        "an empty export proves nothing"
    );
    let e = VerifyError::Read {
        path: "/x".into(),
        reason: "missing".into(),
    };
    assert_eq!(e.to_string(), "cannot read /x: missing");
}
