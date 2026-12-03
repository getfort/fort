//! SPA-681: the machine's own names get a loopback fixed answer, exactly, tagged `own_name`, on
//! every run.

use fort_e2e::dns::Allow;
use fort_e2e::fixed::Fixed;

use super::{LOOPBACK, distinct, own_names, with_own_names};

#[test]
fn every_host_has_its_own_names() {
    // contract: ARC-006
    // Whatever machine runs this: its `hostname`, once, exact.
    let names = own_names().unwrap();
    assert!(!names.is_empty());
    let printed = std::process::Command::new("hostname").output().unwrap();
    let short = String::from_utf8_lossy(&printed.stdout)
        .trim()
        .to_ascii_lowercase();
    assert_eq!(names[0], short.trim_end_matches('.'));
    assert!(names.iter().all(|n| !n.contains('*')));
}

#[test]
fn the_names_are_exact_lowercase_and_distinct() {
    let got = distinct([
        "ip-10-0-128-15\n".to_owned(),
        "IP-10-0-128-15.ec2.internal.\n".to_owned(),
    ]);
    assert_eq!(got, ["ip-10-0-128-15", "ip-10-0-128-15.ec2.internal"]);
    assert_eq!(distinct(["same".to_owned(), "same\n".to_owned()]), ["same"]);
    assert!(distinct([String::new(), "two words".to_owned()]).is_empty());
}

#[test]
fn own_names_join_the_declared_answers_and_are_never_an_allow() {
    // contract: ARC-006
    let allow = Allow::parse("ghcr.io\nlocalhost\n");
    let own = [
        "ip-10-0-128-15".to_owned(),
        "ip-10-0-128-15.ec2.internal".to_owned(),
    ];
    let text = with_own_names("e2e-v2.invalid 198.19.0.254", &own, &allow);
    let fixed = Fixed::parse(&text, &allow).unwrap();
    assert_eq!(fixed.len(), 3);
    for n in &own {
        assert_eq!(
            fixed.get(n).map(|a| a.to_string()),
            Some(LOOPBACK.to_owned()),
            "{n}"
        );
    }
    // Already declared, or allowed: left alone (an allowed name is never a fixed answer).
    let again = with_own_names(&text, &own, &allow);
    assert_eq!(Fixed::parse(&again, &allow).unwrap().len(), 3);
    let allowed = with_own_names("", &["localhost".to_owned()], &allow);
    assert!(allowed.is_empty());
    // Nothing else is answered: every other name still goes to the allowlist or is refused.
    assert!(fixed.get("ip-10-0-128-16").is_none());
}

#[test]
fn the_loopback_answer_is_the_parsers_own_name_address() {
    assert_eq!(LOOPBACK, fort_e2e::fixed::OWN_NAME_ADDR.to_string());
}
