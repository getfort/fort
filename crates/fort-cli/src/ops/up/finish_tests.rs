use super::*;

#[test]
fn summary_next_steps() {
    let mut out = Vec::<u8>::new();
    let ca = Fingerprint::of_der(b"test CA");
    summary(&mut out, "10.0.1.12:7443", &ca);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("fort init`."), "{text}");
    assert!(!text.contains("example"), "{text}");
}
