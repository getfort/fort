use std::net::IpAddr;

use super::{
    BackendHost, ForbiddenDestinations, HostOrNet, RESERVED_EGRESS, ToolHostErrorKind,
    ToolServerName, ToolServerState,
};
use crate::policy_ir::{HostPattern, IpNet};

fn host(s: &str) -> HostOrNet {
    HostOrNet::Host(HostPattern::new(s).unwrap())
}

fn ip(s: &str) -> HostOrNet {
    HostOrNet::Ip(s.parse::<IpAddr>().unwrap())
}

fn net(s: &str) -> HostOrNet {
    HostOrNet::Net(s.parse::<IpNet>().unwrap())
}

fn sample() -> ForbiddenDestinations {
    let ops = ToolServerName::new("ops").unwrap();
    ForbiddenDestinations {
        tool_backends: vec![
            (
                ops.clone(),
                BackendHost::Host {
                    host: HostPattern::new("kube.internal.example").unwrap(),
                    ports: None,
                },
            ),
            (
                ops,
                BackendHost::Cidr {
                    net: "10.20.0.0/16".parse().unwrap(),
                    ports: Some([443].into_iter().collect()),
                },
            ),
        ],
        implicit: vec![
            BackendHost::Cidr {
                net: "172.30.0.0/24".parse().unwrap(),
                ports: None,
            },
            BackendHost::Host {
                host: HostPattern::new("10.0.0.7").unwrap(),
                ports: None,
            },
        ],
    }
}

#[test]
fn reserved_egress_entries_parse() {
    for h in RESERVED_EGRESS.hosts {
        assert!(HostPattern::new(*h).is_ok(), "{h}");
    }
    for n in RESERVED_EGRESS.nets {
        assert!(n.parse::<IpNet>().is_ok(), "{n}");
    }
}

fn empty() -> ForbiddenDestinations {
    ForbiddenDestinations {
        tool_backends: Vec::new(),
        implicit: Vec::new(),
    }
}

#[test]
fn ip_literals_in_disguise_never_pass() {
    // Resolvers read these as IPv4 addresses. Either `HostPattern` refuses them outright (once it
    // rejects names whose last label starts with a digit), or the forbidden set matches them:
    // `disguised_ip` stays as the backstop for any host that still parses.
    let f = empty();
    for t in ["0x7f000001", "0x7f.0x1", "0x7f.0.0.0x1", "a.0b"] {
        if let Ok(h) = HostPattern::new(t) {
            let target = HostOrNet::Host(h);
            assert!(f.matches_any(&target), "{t}");
            assert!(RESERVED_EGRESS.matches(&target), "{t}");
        }
    }
    assert!(!f.matches_any(&host("x0.example")));
}

#[test]
fn matches_any_covers_every_reserved_entry() {
    let f = empty();
    for h in RESERVED_EGRESS.hosts {
        assert!(f.matches_any(&host(h)), "{h}");
    }
    for n in RESERVED_EGRESS.nets {
        assert!(f.matches_any(&net(n)), "{n}");
    }
    for t in [
        host("api.localhost"),
        host("x.y.openshell.internal"),
        host("127.0.0.1"),
        ip("127.0.0.53"),
        ip("::1"),
        ip("169.254.169.254"),
        ip("fe80::1"),
        ip("0.0.0.0"),
        ip("::"),
        ip("::ffff:127.0.0.1"),
        net("::/0"),
        net("0.0.0.0/0"),
        net("127.1.0.0/16"),
    ] {
        assert!(f.matches_any(&t), "{t}");
    }
    for t in [host("api.openai.com"), ip("8.8.8.8"), net("203.0.113.0/24")] {
        assert!(!f.matches_any(&t), "{t}");
    }
    // An IPv6 spelling of an IPv4 network is refused outright, or matched like its IPv4 form.
    if let Ok(n) = "::ffff:127.0.0.0/104".parse::<IpNet>() {
        assert!(f.matches_any(&HostOrNet::Net(n)));
    }
}

#[test]
fn tool_backends_match_hosts_ips_and_nets() {
    let f = sample();
    let ops = ToolServerName::new("ops").unwrap();
    for t in [
        host("kube.internal.example"),
        host("*.internal.example"),
        host("10.20.3.4"),
        ip("10.20.255.1"),
        ip("::ffff:10.20.0.1"),
        net("10.0.0.0/8"),
        net("10.20.4.0/24"),
    ] {
        assert_eq!(f.tool_backends_match(&t), Some(&ops), "{t}");
    }
    for t in [
        host("other.example"),
        host("internal.example"),
        ip("10.21.0.1"),
        net("10.21.0.0/16"),
    ] {
        assert_eq!(f.tool_backends_match(&t), None, "{t}");
    }
}

#[test]
fn matches_any_includes_implicit() {
    let f = sample();
    for t in [
        ip("172.30.0.5"),
        host("172.30.0.9"),
        ip("10.0.0.7"),
        net("10.0.0.4/30"),
    ] {
        assert!(f.matches_any(&t), "{t}");
    }
    assert!(!f.matches_any(&ip("172.31.0.5")));
}

#[test]
fn ipv4_inside_ipv6_targets_match_ipv4_entries() {
    // contract: PRV-010 (an IPv6 spelling of a forbidden IPv4 destination is forbidden too:
    // compatible, mapped, translated, NAT64, local-use NAT64 and 6to4; SPA-296)
    let f = sample();
    let ops = ToolServerName::new("ops").unwrap();
    for t in [
        "::ac1e:5",
        "::ffff:0:ac1e:5",
        "64:ff9b::ac1e:5",
        "64:ff9b:1:ac1e:0:500::",
        "2002:ac1e:5::1",
        "64:ff9b::a00:7",
        "2002:a00:7::",
    ] {
        assert!(f.matches_any(&ip(t)), "{t}");
    }
    for t in [ip("64:ff9b::a14:304"), ip("2002:a14:304::1")] {
        assert_eq!(f.tool_backends_match(&t), Some(&ops), "{t}");
    }
    // A net that holds an IPv4-embedding range reaches every IPv4 address.
    for n in ["64:ff9b::/95", "2002::/15", "2000::/3", "::/80"] {
        assert_eq!(f.tool_backends_match(&net(n)), Some(&ops), "{n}");
        assert!(f.matches_any(&net(n)), "{n}");
    }
    for t in [
        ip("64:ff9b::ac1f:5"),
        ip("2002:ac1f:5::1"),
        ip("2001:db8::1"),
        net("2001:db8::/32"),
    ] {
        assert!(!f.matches_any(&t), "{t}");
    }
}

#[test]
fn reserved_egress_sees_ipv4_inside_ipv6() {
    // contract: PRV-010 (the E0607 part of the set; SPA-296)
    for t in [
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "64:ff9b::",
    ] {
        assert!(RESERVED_EGRESS.matches(&ip(t)), "{t}");
    }
    assert!(RESERVED_EGRESS.matches(&net("2002::/15")));
    for t in ["64:ff9b::808:808", "2002:808:808::1", "2001:db8::1"] {
        assert!(!RESERVED_EGRESS.matches(&ip(t)), "{t}");
    }
}

#[test]
fn ipv6_entries_holding_ipv4_match_ipv4_targets() {
    // contract: PRV-010 (a backend declared as an IPv6 net that holds an IPv4-embedding range
    // reaches IPv4 hosts, so agents may not reach those hosts directly; SPA-296)
    let ops = ToolServerName::new("ops").unwrap();
    let only = |n: &str| ForbiddenDestinations {
        tool_backends: vec![(
            ops.clone(),
            BackendHost::Cidr {
                net: n.parse().unwrap(),
                ports: None,
            },
        )],
        implicit: Vec::new(),
    };
    let nat64 = only("64:ff9b::/95");
    for t in [ip("10.9.9.9"), net("10.0.0.0/8"), ip("2002:a09:909::")] {
        assert_eq!(nat64.tool_backends_match(&t), Some(&ops), "{t}");
    }
    let plain = only("2001:db8::/32");
    for t in [ip("10.9.9.9"), net("0.0.0.0/0"), ip("64:ff9b::a09:909")] {
        assert_eq!(plain.tool_backends_match(&t), None, "{t}");
    }
}

#[test]
fn toolhost_enums_are_snake_case() {
    assert_eq!(
        serde_json::to_string(&ToolHostErrorKind::DigestMismatch).unwrap(),
        "\"digest_mismatch\""
    );
    assert_eq!(
        serde_json::to_string(&ToolServerState::CrashLoop).unwrap(),
        "\"crash_loop\""
    );
}
