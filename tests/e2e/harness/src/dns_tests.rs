//! The stub's parsing, matching and answers (contract: ARC-006).

use std::net::{IpAddr, SocketAddr};

use super::{
    Allow, Log, parse_query, refused, search_base, search_from_resolv, upstream_from_resolv,
};

/// A query packet for `name` (type A, class IN), recursion desired.
fn packet(name: &str) -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|l| !l.is_empty()) {
        p.push(u8::try_from(label.len()).unwrap());
        p.extend(label.as_bytes());
    }
    p.push(0);
    p.extend([0, 1, 0, 1]);
    p
}

#[test]
fn arc_006_dns_stub_refuses_unlisted() {
    // contract: ARC-006
    let allow = Allow::parse("# registries\nghcr.io\n*.pkg.ghcr.io  # CDN\nNVCR.io.\n\n");
    assert!(allow.permits("ghcr.io"));
    assert!(allow.permits("GHCR.IO."));
    assert!(allow.permits("nvcr.io"));
    assert!(allow.permits("a.pkg.ghcr.io"));
    assert!(allow.permits("a.b.pkg.ghcr.io"));
    // A suffix entry covers names under it, not the suffix, and not a longer label.
    assert!(!allow.permits("pkg.ghcr.io"));
    assert!(!allow.permits("xpkg.ghcr.io"));
    assert!(!allow.permits("ghcr.io.evil.example"));
    assert!(!allow.permits("events.telemetry.data.nvidia.com"));
    assert!(!allow.permits(""));
}

#[test]
fn qname_parsing_and_refusal() {
    let p = packet("Probe.Fort-E2E.invalid");
    let q = parse_query(&p).unwrap();
    assert_eq!((q.id, q.name.as_str()), (0x1234, "probe.fort-e2e.invalid"));
    assert_eq!(q.question_end, p.len());
    // The refusal echoes the id and question, sets QR, RA, RD and RCODE 5, with no answers.
    let r = refused(&p, Some(&q));
    assert_eq!(&r[..2], &[0x12, 0x34]);
    assert_eq!(
        u16::from_be_bytes([r[2], r[3]]),
        0x8000 | 0x0100 | 0x0080 | 5
    );
    assert_eq!((r[4], r[5], r[6], r[7]), (0, 1, 0, 0));
    assert_eq!(&r[12..], &p[12..]);
    // Malformed input is refused too: a response, a compression pointer, a truncated name, a
    // label over 63 bytes, a second question.
    let mut response = p.clone();
    response[2] |= 0x80;
    assert!(parse_query(&response).is_none());
    let mut pointer = p.clone();
    pointer[12] = 0xC0;
    assert!(parse_query(&pointer).is_none());
    assert!(parse_query(&p[..p.len() - 6]).is_none());
    assert!(parse_query(&packet(&"a".repeat(64))).is_none());
    let mut two = p.clone();
    two[5] = 2;
    assert!(parse_query(&two).is_none());
    assert!(parse_query(&[]).is_none());
    let header_only = refused(&[0xAB, 0xCD], None);
    assert_eq!(&header_only[..2], &[0xAB, 0xCD]);
    assert_eq!(header_only[3] & 0x0F, 5);
}

#[test]
fn upstream_skips_the_stubs_own_addresses() {
    let own: Vec<IpAddr> = vec!["127.0.0.2".parse().unwrap()];
    let text = "# comment\nnameserver 127.0.0.2\nnameserver 10.0.0.2\nnameserver 10.0.0.3\n";
    let want: SocketAddr = "10.0.0.2:53".parse().unwrap();
    assert_eq!(upstream_from_resolv(text, &own), Some(want));
    assert_eq!(upstream_from_resolv("nameserver 127.0.0.2\n", &own), None);
    assert_eq!(upstream_from_resolv("", &own), None);
}

#[test]
fn evidence_that_cannot_be_written_is_an_error() {
    // contract: ARC-006
    let client: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let dir = std::env::temp_dir().join(format!("fort-e2e-dnslog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = Log::new(&dir);
    // A refused name lands in both files; an allowed one only in the query log.
    log.query(&client, "ok.example", true).unwrap();
    log.query(&client, "evil.example", false).unwrap();
    let queries = std::fs::read_to_string(dir.join("queries.log")).unwrap();
    let violations = std::fs::read_to_string(dir.join("violations.jsonl")).unwrap();
    assert_eq!(queries.lines().count(), 2);
    assert_eq!(violations.lines().count(), 1);
    assert!(violations.contains("evil.example") && !violations.contains("ok.example"));
    std::fs::remove_dir_all(&dir).unwrap();
    // A directory that is gone: the write fails, and the caller must stop answering.
    assert!(log.query(&client, "later.example", false).is_err());
}

#[test]
fn concurrent_stubs_never_interleave_evidence_records() {
    // contract: ARC-006 (two stub processes append to the same files; a torn line would be an
    // unreadable violation that survives the probe filter and fails a valid run)
    let dir = std::env::temp_dir().join(format!("fort-e2e-dnsrace-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let log = Log::new(&dir);
            std::thread::spawn(move || {
                let client: SocketAddr = format!("127.0.0.1:{}", 5000 + t).parse().unwrap();
                for i in 0..200 {
                    // Long names make a record big enough to span several small writes.
                    let name = format!("{}-{t}-{i}.race.example", "x".repeat(150));
                    log.query(&client, &name, false).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    for file in ["queries.log", "violations.jsonl"] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        assert_eq!(text.lines().count(), 8 * 200, "{file}");
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).expect("a whole JSON record");
            assert!(v["name"].as_str().unwrap().ends_with(".race.example"));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn search_domains_come_from_resolv_conf() {
    // contract: ARC-006
    let text = "nameserver 192.168.5.2\nsearch home Lan.Example\n# search nope\n";
    assert_eq!(search_from_resolv(text), ["home", "lan.example"]);
    assert_eq!(
        search_from_resolv("domain corp.example\n"),
        ["corp.example"]
    );
    assert!(search_from_resolv("searchy home\nnameserver 1.1.1.1\n").is_empty());
    assert!(search_from_resolv("").is_empty());
}

#[test]
fn a_search_domain_is_taken_off_the_name() {
    // contract: ARC-006
    let search = vec!["home".to_owned()];
    let base = |n: &str| search_base(n, &search);
    assert_eq!(base("ghcr.io.home").as_deref(), Some("ghcr.io"));
    assert_eq!(base("GHCR.io.Home.").as_deref(), Some("ghcr.io"));
    assert_eq!(
        base("a.probe.fort-e2e.invalid.home").as_deref(),
        Some("a.probe.fort-e2e.invalid")
    );
    // The domain itself, a longer label, an empty prefix, no search list and no domain at all.
    assert_eq!(base("home"), None);
    assert_eq!(base("evilhome"), None);
    assert_eq!(base(".home"), None);
    assert_eq!(base("ghcr.io"), None);
    assert_eq!(search_base("ghcr.io.home", &[]), None);
}

#[tokio::test]
async fn an_expansion_is_refused_and_logged_but_never_a_violation() {
    // contract: ARC-006
    let dir = std::env::temp_dir().join(format!("fort-e2e-expansion-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let spy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    spy.set_read_timeout(Some(std::time::Duration::from_millis(300)))
        .unwrap();
    let cfg = super::Config {
        listen: "127.0.0.2:53".parse().unwrap(),
        allow: Allow::parse("ghcr.io\n"),
        fixed: crate::fixed::Fixed::default(),
        log: Log::new(&dir),
        upstream: spy.local_addr().unwrap(),
        search: vec!["home".to_owned()],
        admit: crate::dns_admit::Admit::Off,
    };
    let client: SocketAddr = "198.18.0.9:4000".parse().unwrap();
    // The expansion of an allowed name: refused, nothing forwarded, no violation.
    let reply = super::answer(&cfg, &client, &packet("ghcr.io.home")).await;
    assert_eq!(reply.get(3).map(|b| b & 0x0F), Some(5), "REFUSED");
    assert!(spy.recv_from(&mut [0u8; 512]).is_err(), "never forwarded");
    // The self-test's own name under the search domain is exempt too.
    super::answer(&cfg, &client, &packet("x.probe.fort-e2e.invalid.home")).await;
    // The name itself, unlisted, is still a violation. So is an explicit lookup of an unlisted
    // name that merely ends in the search domain, with or without something expected under it.
    super::answer(&cfg, &client, &packet("evil.example")).await;
    super::answer(&cfg, &client, &packet("evil.example.home")).await;
    super::answer(&cfg, &client, &packet("exfil.home")).await;
    let violations = std::fs::read_to_string(dir.join("violations.jsonl")).unwrap();
    assert!(violations.contains("\"evil.example\""));
    assert!(violations.contains("evil.example.home") && violations.contains("exfil.home"));
    assert!(!violations.contains("ghcr.io.home") && !violations.contains("probe.fort-e2e"));
    let queries = std::fs::read_to_string(dir.join("queries.log")).unwrap();
    assert!(queries.contains("ghcr.io.home") && queries.contains("search_expansion"));
    std::fs::remove_dir_all(&dir).unwrap();
}
