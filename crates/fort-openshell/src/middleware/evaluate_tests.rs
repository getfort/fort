use fort_core::gate::Attestation;

use super::*;

fn allow() -> GateDecision {
    GateDecision::Allow {
        stamp: Some(Attestation {
            header_value: "v1.a.b".into(),
        }),
    }
}

#[test]
fn mutations_stay_within_the_limits() {
    // 63 distinct x-fort-* names fit (with the stamp, 64 mutations); 64 do not.
    let names = |n: usize| -> Vec<(String, String)> {
        (0..n)
            .map(|i| (format!("x-fort-h{i}"), "v".into()))
            .collect()
    };
    let ok = to_result(allow(), &names(63));
    assert_eq!(ok.header_mutations.len(), 64);
    assert_eq!(
        to_result(allow(), &names(64)).reason_code,
        "arc_deny_header_abuse"
    );
    // Over 32 KiB of mutations is abuse too.
    let long: Vec<(String, String)> = (0..10)
        .map(|i| (format!("x-fort-{i}-{}", "a".repeat(4000)), String::new()))
        .collect();
    assert_eq!(
        to_result(allow(), &long).reason_code,
        "arc_deny_header_abuse"
    );
    // Other headers are untouched.
    let plain = vec![("content-type".to_owned(), "application/json".to_owned())];
    assert_eq!(to_result(allow(), &plain).header_mutations.len(), 1);
}
