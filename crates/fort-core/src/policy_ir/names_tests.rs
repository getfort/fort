use super::{
    AgentName, BinaryPattern, CompilerVersion, EnvName, HostPattern, ImageRef, IpNet, LabelKey,
    McpVersion, PathGlob, ProjectName, ProviderName, ReasonSlug, RepoPath, RuleId, ToolName,
    ToolPattern,
};

fn accepts<T>(parse: fn(&str) -> Result<T, crate::InvalidValue>, ok: &[&str], bad: &[&str]) {
    for s in ok {
        assert!(parse(s).is_ok(), "{s:?} rejected");
    }
    for s in bad {
        assert!(parse(s).is_err(), "{s:?} accepted");
    }
}

#[test]
fn project_names_fit_openshell_workspaces() {
    let max = format!("a{}", "b".repeat(18));
    let over = format!("a{}", "b".repeat(19));
    accepts(
        |s| ProjectName::new(s),
        &["sre", "a", "a-1", "a-b", &max],
        // A name ending in a hyphen is not a DNS-1123 label: OpenShell rejects it (SPA-321).
        &[
            "", "1sre", "Sre", "s_e", "sre-", "a-", "fort-", "a--", &over,
        ],
    );
    assert!(ProjectName::new("fort-probe").unwrap().is_probe());
    assert!(!ProjectName::new("sre").unwrap().is_probe());
}

#[test]
fn generic_names() {
    let max = format!("0{}", "a".repeat(62));
    let over = format!("0{}", "a".repeat(63));
    accepts(
        |s| AgentName::new(s),
        &["sre-agent", "0x", &max],
        &["", "-a", "a_b", "A", &over],
    );
    accepts(
        |s| ProviderName::new(s),
        &["anthropic", "my-llm"],
        &["1llm", &"a".repeat(32)],
    );
}

#[test]
fn tool_names_and_patterns() {
    accepts(
        |s| ToolName::new(s),
        &["get_logs", "ns.tool-1", "A"],
        &["", "get logs", "a*", &"a".repeat(129)],
    );
    accepts(|s| ToolPattern::new(s), &["get_*", "?x", "*"], &["", "a b"]);
}

#[test]
fn reason_slugs_fit_enf_010() {
    let max = format!("a{}", "b".repeat(54));
    accepts(
        |s| ReasonSlug::new(s),
        &["protected_namespace", &max],
        &["", "_a", "a-b", "1a", &format!("{max}c")],
    );
}

#[test]
fn misc_names() {
    accepts(
        |s| LabelKey::new(s),
        &["team", "acme.io/owner"],
        &["", ".a", "A"],
    );
    accepts(
        |s| EnvName::new(s),
        &["KUBE_TOKEN", "_x", "a1"],
        &["", "1A", "A-B"],
    );
    accepts(
        |s| CompilerVersion::new(s),
        &["fort-warden-policy@0.1.0"],
        &["", "a b"],
    );
    accepts(
        |s| RepoPath::new(s),
        &["projects/sre/agents/a.yaml", "fort.yaml"],
        &["", "/abs", "a//b", "a/../b", "a/./b", "a\\b"],
    );
    accepts(
        |s| PathGlob::new(s),
        &["/incidents/**"],
        &["incidents", "/a b"],
    );
}

#[test]
fn rule_ids() {
    accepts(
        |s| RuleId::new(s),
        &[
            "sre/agents/sre-agent#restart-needs-approval",
            "sre/rulesets/ops-read#r1",
        ],
        &[
            "sre/agents/sre-agent",
            "sre/tools/x#r",
            "Sre/agents/a#r",
            "sre/agents/a#R",
            "sre/agents/a/b#r",
        ],
    );
}

#[test]
fn hosts_and_binaries() {
    accepts(
        |s| HostPattern::new(s),
        &[
            "api.pagerduty.com",
            "*.example.com",
            "**.example.com",
            "10.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "2001:db8::1",
            "64:ff9b:2::1",
            "2003::1",
            "1password.com",
            "*.*.example.com",
            "0x.example.com",
            "a.x0",
        ],
        &[
            // Numbers to `inet_aton` and the WHATWG host parser: a decimal, octal or hex
            // last label makes the whole name an IPv4 address; any last label starting
            // with a digit is refused.
            "127.1",
            "a.0",
            "0x7f000001",
            "0x7f.0x1",
            "a.0x1",
            "a.0x",
            "*.0xff",
            "a.1b",
            // Wildcards that can only spell IPv4 addresses.
            "127.0.0.*",
            "10.*.*.*",
            "0x7f.*.*.*",
            "**.0.0.*",
            // IPv6 spellings of IPv4 addresses (mapped, compatible, NAT64).
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::7f00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::7f00:1",
            "::ffff:0:7f00:1", // IPv4-translated (RFC 2765)
            "2002:7f00:1::",   // 6to4
            "a.0xg",
            "",
            "API.example.com",
            "a..b",
            "example.com.",
            "a_b.com",
            "FE80::1",
            "0:0:0:0:0:0:0:1",
        ],
    );
    accepts(
        |s| BinaryPattern::new(s),
        &["/usr/local/bin/x", "/usr/bin/python3*", "/opt/.venv/bin/x"],
        &[
            "usr/bin/x",
            "/*",
            "/**",
            "/usr/../bin",
            "/",
            "/usr//bin",
            "//usr/bin",
            "/usr/./bin",
            "/.",
            "/usr/bin/",
            // Escapes and braces spell one path several ways.
            "/usr/bin/\\curl",
            "/usr/bin/curl\\",
            "/usr\\/bin/curl",
            "/{usr,etc}/bin/curl",
            "/usr/bin/{curl,wget}",
        ],
    );
}

#[test]
fn ip_nets_are_canonical() {
    accepts(
        str::parse::<IpNet>,
        &[
            "10.20.0.0/16",
            "0.0.0.0/0",
            "fe80::/10",
            "10.0.0.1/32",
            "::1/128",
            "::/127",
            // Wider nets that contain an embedding range are ordinary IPv6 space.
            "::/0",
            "64:ff9b::/32",
            "2000::/3",
        ],
        &[
            // IPv6 nets that only spell IPv4 addresses: write them as IPv4 nets.
            "::ffff:127.0.0.0/104",
            "::ffff:0:7f00:0/120",
            "::7f00:0/104",
            "::/96",
            "64:ff9b::7f00:0/120",
            "64:ff9b:1::/48",
            "2002:7f00::/24",
            "2002::/16",
            "10.20.0.1/16",
            "10.0.0.0/33",
            "10.0.0.0",
            "10.0.0.0/08",
            "fe80::1/10",
            "10.0.0.0/+8",
            "FE80::/10",
            " 10.0.0.0/8",
        ],
    );
    let n: IpNet = "10.20.0.0/16".parse().unwrap();
    assert_eq!(serde_json::to_string(&n).unwrap(), "\"10.20.0.0/16\"");
    assert_eq!(n.prefix(), 16);
}

#[test]
fn image_refs_need_registry_and_digest() {
    let hex = "a".repeat(64);
    let ok = format!("ghcr.io/acme/sre-agent:1.0@sha256:{hex}");
    let img: ImageRef = ok.parse().unwrap();
    assert_eq!(img.to_string(), ok);
    assert_eq!(img.reference(), "ghcr.io/acme/sre-agent:1.0");
    for bad in [
        format!("acme/sre-agent@sha256:{hex}"),
        "ghcr.io/acme/sre-agent:1.0".to_owned(),
        format!("ghcr.io/acme/sre-agent@sha256:{}", "A".repeat(64)),
        format!("ghcr.io@sha256:{hex}"),
    ] {
        assert!(bad.parse::<ImageRef>().is_err(), "{bad:?} accepted");
    }
    assert!(
        format!("localhost:5000/x@sha256:{hex}")
            .parse::<ImageRef>()
            .is_ok()
    );
}

#[test]
fn mcp_versions_use_revision_dates() {
    assert_eq!(
        serde_json::to_string(&McpVersion::V2025_06_18).unwrap(),
        "\"2025-06-18\""
    );
    assert!(serde_json::from_str::<McpVersion>("\"2024-11-05\"").is_err());
}

#[test]
fn names_validate_on_deserialise() {
    assert!(serde_json::from_str::<ProjectName>("\"Bad\"").is_err());
    assert_eq!(
        serde_json::from_str::<ProjectName>("\"sre\"")
            .unwrap()
            .as_str(),
        "sre"
    );
}

#[test]
fn reserved_reason_slugs_are_flagged_not_rejected() {
    for reserved in [
        "no_matching_rule",
        "stopped",
        "http_method",
        "mcp_json",
        "a2a_x",
        "limit_tokens",
        "declined_01jbb3x7k2m9q4r8s6t0v1w2y3",
    ] {
        let slug = ReasonSlug::new(reserved).unwrap();
        assert!(slug.is_reserved(), "{reserved:?} not flagged");
    }
    for free in ["stopped_namespace", "mcpx", "protected_namespace"] {
        assert!(
            !ReasonSlug::new(free).unwrap().is_reserved(),
            "{free:?} flagged"
        );
    }
}

// A wide IPv6 net is valid but can still reach IPv4 destinations; overlap checks (E0601/E0606/
// E0607, M02c) ask `overlaps_ipv4` instead of looking at the network address.
#[test]
fn ip_nets_report_ipv4_overlap() {
    for (net, overlaps) in [
        ("10.0.0.0/8", true),
        ("0.0.0.0/0", true),
        ("::/0", true),
        ("::fffe:0:0/95", true),
        ("2000::/3", true),
        ("64:ff9b::/32", true),
        ("fe80::/10", false),
        ("fc00::/7", false),
        ("2001:db8::/32", false),
        ("::1/128", false),
        ("::/127", false),
    ] {
        let n: IpNet = net.parse().unwrap();
        assert_eq!(n.overlaps_ipv4(), overlaps, "{net}");
    }
}
