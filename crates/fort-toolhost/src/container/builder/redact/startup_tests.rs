use super::*;
use crate::container::StartupOutput;
use tokio::time::{Duration, Instant};
#[test]
fn api_002_complete_multiline_literals_are_redacted_before_tail() {
    // contract: API-002
    let r = Redactor::new(vec![
        Zeroizing::new("credential\ncontinuation".into()),
        Zeroizing::new("token".into()),
    ]);
    let raw =
        StartupOutput::try_from_parts(b"prefix credential\ncontinuation token\n", b"").unwrap();
    let (_tx, stop) = tokio::sync::watch::channel(());
    let out = r
        .startup_lines(&raw, Instant::now() + Duration::from_secs(2), &stop)
        .unwrap();
    let all = out
        .lines
        .iter()
        .map(|l| l.line.as_str())
        .collect::<String>();
    assert!(all.contains("[redacted]"));
    assert!(!all.contains("credential"));
    assert!(!all.contains("continuation"));
    assert!(!all.contains("token"));
}
#[test]
fn startup_redaction_caps_records_without_prefix_secret_leaks() {
    let r = Redactor::new(vec![Zeroizing::new("xxSECRETxx".into())]);
    let raw = StartupOutput::try_from_parts(
        format!("{}xxSECRETxx\n{}", "x".repeat(16380), "line\n".repeat(100)).as_bytes(),
        b"",
    )
    .unwrap();
    let (_tx, stop) = tokio::sync::watch::channel(());
    let out = r
        .startup_lines(&raw, Instant::now() + Duration::from_secs(2), &stop)
        .unwrap();
    assert!(out.truncated);
    assert!(out.lines.len() <= 99);
    assert!(
        out.lines
            .iter()
            .all(|l| l.line.len() <= 16384 && !l.line.contains("SECRET"))
    );
}

#[test]
fn startup_redaction_observes_stop_and_deadline_before_processing() {
    let r = Redactor::new(vec![Zeroizing::new("synthetic-secret".into())]);
    let raw = StartupOutput::try_from_parts(b"synthetic-secret", b"").unwrap();
    let (tx, stop) = tokio::sync::watch::channel(());
    assert!(r.startup_lines(&raw, Instant::now(), &stop).is_err());
    tx.send(()).unwrap();
    assert!(
        r.startup_lines(&raw, Instant::now() + Duration::from_secs(2), &stop)
            .is_err()
    );
}
