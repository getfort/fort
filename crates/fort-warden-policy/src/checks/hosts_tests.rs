use super::*;

fn h(s: &str) -> Target {
    Target::host(&s.parse().unwrap_or_else(|e| panic!("{s}: {e:?}")))
}

fn net(s: &str) -> Target {
    Target::net(&s.parse().unwrap_or_else(|e| panic!("{s}: {e:?}")))
}

#[test]
fn host_label_overlap_table() {
    // contract: POL-007 (the overlap is conservative: every doubt overlaps)
    let cases = [
        ("api.acme.com", "api.acme.com", true),
        ("api.acme.com", "web.acme.com", false),
        ("*.acme.com", "api.acme.com", true),
        ("*.acme.com", "a.b.acme.com", false),
        ("**.acme.com", "a.b.acme.com", true),
        ("**.acme.com", "acme.com", false),
        ("**.acme.com", "*.acme.com", true),
        ("**.acme.com", "**.com", true),
        ("api-*.acme.com", "api-1.acme.com", true),
        ("api-*.acme.com", "web-1.acme.com", false),
        ("*-1.acme.com", "api-*.acme.com", true),
        ("a*b*c.acme.com", "axbyc.acme.com", true),
        ("a*b*c.acme.com", "axby.acme.com", false),
        ("*.localhost", "localhost", false),
        ("*.internal", "host.openshell.internal", false),
        ("**.internal", "host.openshell.internal", true),
    ];
    for (a, b, want) in cases {
        assert_eq!(h(a).overlaps(&h(b)), want, "{a} vs {b}");
        assert_eq!(h(b).overlaps(&h(a)), want, "{b} vs {a}");
    }
}

#[test]
fn net_overlap_table() {
    // contract: POL-007 (CIDRs intersect through the mapped IPv6 form; IPv6 nets that hold
    // IPv4 space overlap every IPv4 net)
    let cases = [
        (net("10.20.0.0/16"), net("10.20.5.0/24"), true),
        (net("10.20.0.0/16"), net("10.21.0.0/16"), false),
        (net("10.0.0.0/8"), h("10.1.2.3"), true),
        (net("10.0.0.0/8"), h("11.1.2.3"), false),
        (net("::/0"), net("127.0.0.0/8"), true),
        (net("64:ff9b::/32"), net("127.0.0.0/8"), true),
        (net("2002::/15"), net("127.0.0.0/8"), true),
        (net("::/64"), net("10.0.0.0/8"), true),
        (net("2001:db8::/32"), net("10.0.0.0/8"), false),
        (net("2001:db8::/32"), net("2001:db8:1::/48"), true),
        (net("::1/128"), net("127.0.0.0/8"), false),
        (h("api.acme.com"), net("0.0.0.0/0"), false),
    ];
    for (a, b, want) in cases {
        assert_eq!(a.overlaps(&b), want, "{a:?} vs {b:?}");
        assert_eq!(b.overlaps(&a), want, "{b:?} vs {a:?}");
    }
}

#[test]
fn ports_overlap_table() {
    let s = |p: &[u16]| p.iter().copied().collect::<BTreeSet<u16>>();
    assert!(ports_overlap(None, Some(&s(&[443]))));
    assert!(ports_overlap(Some(&s(&[443])), None));
    assert!(ports_overlap(Some(&s(&[80, 443])), Some(&s(&[443]))));
    assert!(!ports_overlap(Some(&s(&[80])), Some(&s(&[443]))));
}

#[test]
fn reserved_and_implicit_hold_ipv4_space_in_ipv6() {
    // contract: POL-007 (an IPv6 net holding IPv4 space is reserved when that space is)
    for t in [
        net("2002::/15"),
        net("64:ff9b::/32"),
        net("::/0"),
        net("127.0.0.0/8"),
        h("localhost"),
        h("x.localhost"),
        h("host.openshell.internal"),
        h("*.openshell.internal"),
        h("**.internal"),
        h("169.254.169.254"),
        net("fe80::/10"),
    ] {
        assert!(reserved(&t), "{t:?}");
    }
    for t in [
        h("api.pagerduty.com"),
        net("10.0.0.0/8"),
        net("2001:db8::/32"),
    ] {
        assert!(!reserved(&t), "{t:?}");
    }
    let implicit_set = [BackendHost::Cidr {
        net: "172.30.0.0/24".parse().unwrap(),
        ports: None,
    }];
    assert!(implicit(&net("2002::/15"), &implicit_set));
    assert!(implicit(&net("64:ff9b::/32"), &implicit_set));
    assert!(implicit(&h("172.30.0.7"), &implicit_set));
    assert!(!implicit(&net("10.0.0.0/8"), &implicit_set));
}
