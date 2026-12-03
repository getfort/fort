//! The self-test's probe set and its record filter (contract: ARC-006).

use super::{
    Expect, PROBE_DOMAIN, dns_probes, hidden_paths, in_container, is_inaccessible, is_probe_name,
    matches, post_install, pre_install, set_has, unexpected,
};
use crate::guardlog::{DnsViolation, Seen, Violation};

fn conn(dst: &str, dport: u16, uid: Option<u32>, iif: Option<&str>) -> Violation {
    Violation {
        src: "10.0.0.5".to_owned(),
        dst: dst.to_owned(),
        dport: Some(dport),
        proto: "TCP".to_owned(),
        uid,
        iif: iif.map(str::to_owned),
    }
}

fn name(n: &str) -> DnsViolation {
    DnsViolation {
        ts: 1,
        name: n.to_owned(),
        client: "127.0.0.1:1".to_owned(),
    }
}

#[test]
fn selftest_expected_records_are_exact() {
    // contract: ARC-006
    let seen = Seen {
        connections: vec![
            conn("192.0.2.1", 9, Some(65534), None),
            conn("192.0.2.1", 9, None, Some("docker0")),
            // A different port or address is not the probe, whatever else matches.
            conn("192.0.2.1", 80, Some(65534), None),
            conn("192.0.2.2", 9, Some(65534), None),
            conn("203.0.113.5", 443, Some(1001), None),
        ],
        names: vec![
            name("a.probe.fort-e2e.invalid"),
            name("probe.fort-e2e.invalid"),
            name("evil.example"),
            // The probe domain as a suffix of a longer label is not under it.
            name("xprobe.fort-e2e.invalid"),
            name("probe.fort-e2e.invalid.evil.example"),
        ],
    };
    let left = unexpected(&seen);
    assert_eq!(left.connections.len(), 3);
    assert!(
        left.connections
            .iter()
            .all(|v| !(v.dst == "192.0.2.1" && v.dport == Some(9)))
    );
    let names: Vec<&str> = left.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "evil.example",
            "xprobe.fort-e2e.invalid",
            "probe.fort-e2e.invalid.evil.example"
        ]
    );
    assert!(is_probe_name("deep.er.probe.fort-e2e.invalid"));
    assert!(!is_probe_name(&format!("x{PROBE_DOMAIN}")));
}

#[test]
fn every_kind_of_source_is_probed() {
    let image = "nvcr.io/nvidia/base/ubuntu@sha256:1";
    let pre = pre_install(image, 10);
    let labels: Vec<&str> = pre.iter().map(|p| p.label.as_str()).collect();
    assert!(labels.iter().any(|l| l.contains("fort-e2e-cli")));
    assert!(labels.contains(&"connection as nobody"));
    assert!(labels.iter().any(|l| l.contains("container on bridge")));
    assert!(
        labels
            .iter()
            .any(|l| l.contains("allowed name resolves from a container"))
    );
    for dns in ["127.0.0.53", "1.1.1.1:53", "getaddrinfo", "resolvectl"] {
        assert!(labels.iter().any(|l| l.contains(dns)), "{dns}");
    }
    let post = post_install(image, 990, 991);
    let labels: Vec<&str> = post.iter().map(|p| p.label.as_str()).collect();
    assert_eq!(
        labels,
        [
            "connection as fort",
            "connection as openshell",
            "connection from a container on fort-tools",
            "a direct DNS query from a container on fort-tools",
            "an embedded-resolver lookup from a container on fort-tools"
        ]
    );
    // Each DNS probe runs as its own guarded unit, numbered from the first.
    let units: Vec<String> = dns_probes(20)
        .iter()
        .flat_map(|p| p.argv.iter().filter(|a| a.starts_with("--unit=")).cloned())
        .collect();
    assert_eq!(
        units,
        [
            "--unit=fort-e2e-cli-20",
            "--unit=fort-e2e-cli-21",
            "--unit=fort-e2e-cli-22",
            "--unit=fort-e2e-cli-23"
        ]
    );
}

#[test]
fn a_record_must_match_its_source() {
    let new = Seen {
        connections: vec![
            conn("192.0.2.1", 9, Some(65534), None),
            conn("192.0.2.1", 9, None, Some("br-1234")),
        ],
        names: vec![name("x.probe.fort-e2e.invalid")],
    };
    assert!(matches(&Expect::Uid(65534), &new));
    assert!(!matches(&Expect::Uid(1001), &new));
    assert!(matches(&Expect::Iif("br-".to_owned()), &new));
    assert!(!matches(&Expect::Iif("docker0".to_owned()), &new));
    assert!(matches(
        &Expect::Name("x.probe.fort-e2e.invalid".to_owned()),
        &new
    ));
    assert!(!matches(
        &Expect::Name("y.probe.fort-e2e.invalid".to_owned()),
        &new
    ));
    assert!(!matches(&Expect::Connection, &Seen::default()));
    let c = in_container("img", "bridge", "docker0");
    assert_eq!(c.expect, Expect::Iif("docker0".to_owned()));
}

#[test]
fn the_query_script_waits_for_a_reply_only_when_asked() {
    use super::query_script;
    let probe = query_script("1.1.1.1", "a.probe.fort-e2e.invalid", false);
    assert!(probe.contains("s.sendto(q,('1.1.1.1',53))") && !probe.contains("recvfrom"));
    let ready = query_script("127.0.0.2", "ghcr.io", true);
    assert!(ready.contains("recvfrom") && ready.contains("sys.exit(0 if d[:2]==q[:2] else 1)"));
}

#[test]
fn isolation_is_judged_by_the_node_systemd_mounts() {
    assert!(is_inaccessible("0\n"));
    assert!(!is_inaccessible("666\n"));
    assert!(!is_inaccessible(""));
    // Both sockets a guarded unit must not reach, as the drop-ins hide them.
    assert_eq!(
        hidden_paths(),
        [
            "/run/systemd/resolve/io.systemd.Resolve",
            "/run/dbus/system_bus_socket"
        ]
    );
}

#[test]
fn set_membership_by_id_or_path() {
    let set = "table inet fort_e2e {\n set guarded_cgroups {\n  type cgroupsv2\n  elements = { 4521, 4533 }\n }\n}";
    assert!(set_has(set, 4521, "fortd.service"));
    assert!(!set_has(set, 452, "fortd.service"));
    let by_path = "elements = { system.slice/docker.service }";
    assert!(set_has(by_path, 1, "docker.service"));
    assert!(!set_has(by_path, 1, "fortd.service"));
}

#[test]
fn restarts_and_host_containers_are_probed() {
    let labels: Vec<String> = super::after_restart("img", 990)
        .into_iter()
        .map(|p| p.label)
        .collect();
    assert!(labels.iter().any(|l| l.contains("host-network")));
    assert!(labels.iter().any(|l| l.contains("container on bridge")));
    assert!(labels.contains(&"connection as fort".to_owned()));
    let pre: Vec<String> = super::pre_install("img", 1)
        .into_iter()
        .map(|p| p.label)
        .collect();
    assert!(pre.iter().any(|l| l.contains("host-network")));
    assert!(pre.iter().any(|l| l.contains("timedatectl answers")));
}

#[test]
fn the_readiness_probe_asks_a_name_the_stub_refuses_without_its_upstream() {
    // The readiness query must not depend on the upstream resolver or the guard's NAT, neither
    // of which is up yet; a probe-domain name is refused at once and counted as a self-test record.
    let source = include_str!("selftest.rs");
    assert!(source.contains("format!(\"ready.{PROBE_DOMAIN}\")"));
    assert!(super::is_probe_name(&format!(
        "ready.{}",
        super::PROBE_DOMAIN
    )));
}
