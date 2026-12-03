//! Fixed answers: declared by a suite, test fakes only, recorded apart, never an allow
//! (contract: ARC-006).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use super::{Fixed, OWN_NAME, OWN_NAME_ADDR, is_test_fake};
use crate::dns::{self, Allow, Config, Log, parse_query};
use crate::install::FAKE_MODEL_ADDR;

/// A query packet for `name` of type `qtype`, class IN, recursion desired.
fn packet(name: &str, qtype: u16) -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        p.push(u8::try_from(label.len()).unwrap());
        p.extend(label.as_bytes());
    }
    p.push(0);
    p.extend(qtype.to_be_bytes());
    p.extend([0, 1]);
    p
}

#[test]
fn only_a_test_fakes_address_may_be_declared() {
    // contract: ARC-006
    let allow = Allow::parse("ghcr.io\n");
    let ok = format!("api.anthropic.com {FAKE_MODEL_ADDR}  # the fake model server\n127.0.0.9 x\n");
    assert!(
        Fixed::parse(&ok, &allow).is_err(),
        "the second line is malformed"
    );
    let fixed = Fixed::parse(
        &format!("API.anthropic.com. {FAKE_MODEL_ADDR}  # the fake model server\n\n"),
        &allow,
    )
    .unwrap();
    assert_eq!(fixed.len(), 1);
    assert_eq!(
        fixed.get("api.anthropic.com"),
        Some(FAKE_MODEL_ADDR.parse().unwrap())
    );
    // Public and link-local addresses, including the metadata address, are refused.
    for bad in [
        "8.8.8.8",
        "140.82.112.33",
        "169.254.169.254",
        "10.0.0.1",
        "198.20.0.1",
    ] {
        assert!(
            Fixed::parse(&format!("a.example {bad}\n"), &allow).is_err(),
            "{bad}"
        );
    }
    assert!(is_test_fake(Ipv4Addr::LOCALHOST) && is_test_fake(FAKE_MODEL_ADDR.parse().unwrap()));
    // A wildcard, a repeat and a name the allowlist also permits are refused.
    assert!(Fixed::parse(&format!("*.example {FAKE_MODEL_ADDR}\n"), &allow).is_err());
    let twice = format!("a.example {FAKE_MODEL_ADDR}\nA.example {FAKE_MODEL_ADDR}\n");
    assert!(Fixed::parse(&twice, &allow).is_err());
    assert!(Fixed::parse(&format!("ghcr.io {FAKE_MODEL_ADDR}\n"), &allow).is_err());
    assert!(Fixed::parse("", &allow).unwrap().is_empty());
}

/// A stub that allows `ghcr.io` and answers `api.anthropic.com` itself, logging into `dir` and
/// forwarding to `upstream`.
fn stub(dir: &std::path::Path, upstream: SocketAddr) -> Config {
    let allow = Allow::parse("ghcr.io\n");
    Config {
        listen: "127.0.0.2:53".parse().unwrap(),
        fixed: Fixed::parse(&format!("api.anthropic.com {FAKE_MODEL_ADDR}\n"), &allow).unwrap(),
        allow,
        log: Log::new(dir),
        upstream,
        search: Vec::new(),
        admit: crate::dns_admit::Admit::Off,
    }
}

#[tokio::test]
async fn a_fixed_name_reaches_nothing_but_its_fake() {
    // contract: ARC-006
    let dir = std::env::temp_dir().join(format!("fort-e2e-fixed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A listener standing in for the real upstream: it must hear nothing for a fixed name.
    let spy = UdpSocket::bind("127.0.0.1:0").unwrap();
    spy.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let cfg = stub(&dir, spy.local_addr().unwrap());
    let client: SocketAddr = "198.18.0.9:4000".parse().unwrap();
    let heard = |spy: &UdpSocket| spy.recv_from(&mut [0u8; 512]).is_ok();

    // The fixed name: answered with the fake's address, nothing forwarded.
    let q = packet("api.anthropic.com", 1);
    let reply = dns::answer(&cfg, &client, &q).await;
    assert_eq!(reply.get(3).map(|b| b & 0x0F), Some(0), "NOERROR");
    assert_eq!(reply.get(6..8), Some(&[0u8, 1][..]), "one answer");
    assert_eq!(
        reply.get(reply.len() - 4..),
        Some(&FAKE_MODEL_ADDR.parse::<Ipv4Addr>().unwrap().octets()[..])
    );
    assert!(!heard(&spy), "a fixed name must not be forwarded");
    // AAAA for it: no answer, still nothing forwarded.
    let reply = dns::answer(&cfg, &client, &packet("api.anthropic.com", 28)).await;
    assert_eq!(
        (reply.get(3).map(|b| b & 0x0F), reply.get(6..8)),
        (Some(0), Some(&[0u8, 0][..]))
    );
    assert!(!heard(&spy));
    // A name under it, and any other unlisted name, are still refused and recorded.
    for other in ["x.api.anthropic.com", "events.telemetry.example"] {
        let reply = dns::answer(&cfg, &client, &packet(other, 1)).await;
        assert_eq!(
            reply.get(3).map(|b| b & 0x0F),
            Some(5),
            "{other} is REFUSED"
        );
        assert!(!heard(&spy), "{other}");
    }

    // The evidence: fixed answers apart, never in the violations, never "allowed".
    let fixed = std::fs::read_to_string(dir.join("fixed_answers.jsonl")).unwrap();
    assert_eq!(fixed.lines().count(), 2);
    for line in fixed.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            (v["name"].as_str(), v["fixed_answer"].as_str()),
            (Some("api.anthropic.com"), Some(FAKE_MODEL_ADDR))
        );
        assert_eq!(v["allowed"], false);
        assert_eq!(v["source"], "declared");
    }
    let violations = std::fs::read_to_string(dir.join("violations.jsonl")).unwrap();
    assert_eq!(violations.lines().count(), 2);
    assert!(
        !violations
            .lines()
            .any(|l| l.contains("\"api.anthropic.com\""))
    );
    let queries = std::fs::read_to_string(dir.join("queries.log")).unwrap();
    assert!(!queries.lines().any(|l| l.contains("\"allowed\":true")));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_question_type_and_class_are_parsed() {
    let q = parse_query(&packet("a.example", 28)).unwrap();
    assert_eq!((q.qtype, q.qclass), (28, 1));
}

#[test]
fn an_own_name_is_tagged_only_at_its_loopback_address() {
    // contract: ARC-006
    // SPA-681: `name 127.0.1.1 own_name` for the machine's own names, recorded apart.
    let allow = Allow::parse("ghcr.io\n");
    let fixed = Fixed::parse(
        &format!("ci-host {OWN_NAME_ADDR} {OWN_NAME}\napi.anthropic.com {FAKE_MODEL_ADDR}\n"),
        &allow,
    )
    .unwrap();
    assert_eq!(fixed.source("ci-host"), Some(OWN_NAME));
    assert_eq!(fixed.get("ci-host"), Some(OWN_NAME_ADDR));
    assert_eq!(fixed.source("api.anthropic.com"), Some("declared"));
    assert_eq!(fixed.source("other"), None);
    // An own name anywhere else, another tag, or a tag on an allowed name: refused.
    assert!(Fixed::parse(&format!("ci-host {FAKE_MODEL_ADDR} {OWN_NAME}\n"), &allow).is_err());
    assert!(Fixed::parse(&format!("ci-host {OWN_NAME_ADDR} allow\n"), &allow).is_err());
    assert!(Fixed::parse(&format!("ghcr.io {OWN_NAME_ADDR} {OWN_NAME}\n"), &allow).is_err());
    assert!(Fixed::parse(&format!("a {OWN_NAME_ADDR} {OWN_NAME} x\n"), &allow).is_err());
}
