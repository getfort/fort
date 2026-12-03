//! The listener comparison against recorded `ss` output and cgroup files (contract: ARC-007).

use super::{Expect, compare, parse_tcp, parse_unix};

// The suites share this file; this test reads only the listeners.
#[allow(dead_code)]
#[path = "../../common/data.rs"]
mod data;

const TCP: &str = "\
LISTEN 0      4096       127.0.0.1:7443       0.0.0.0:*    users:((\"fortd\",pid=100,fd=9))
LISTEN 0      4096       127.0.0.1:7444       0.0.0.0:*    users:((\"fortd\",pid=100,fd=10))
LISTEN 0      4096       127.0.0.1:7417       0.0.0.0:*    users:((\"fortd\",pid=100,fd=11))
LISTEN 0      4096       127.0.0.1:7449       0.0.0.0:*    users:((\"fortd\",pid=100,fd=12))
LISTEN 0      4096       127.0.0.1:7451       0.0.0.0:*    users:((\"fortd\",pid=100,fd=14))
LISTEN 0      4096      172.17.0.1:7450       0.0.0.0:*    users:((\"fortd\",pid=100,fd=13))
LISTEN 0      4096       127.0.0.1:17670      0.0.0.0:*    users:((\"openshell-gatew\",pid=200,fd=7))
LISTEN 0      4096       127.0.0.1:17671      0.0.0.0:*    users:((\"openshell-gatew\",pid=200,fd=8))
LISTEN 0      4096       127.0.0.1:17672      0.0.0.0:*    users:((\"openshell-gatew\",pid=200,fd=9))
LISTEN 0      4096       127.0.0.1:34567      0.0.0.0:*    users:((\"fort-e2e\",pid=300,fd=5))
LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*    users:((\"systemd-resolve\",pid=400,fd=14))
LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:((\"sshd\",pid=500,fd=3))
LISTEN 0      128             [::]:22            [::]:*    users:((\"sshd\",pid=500,fd=4))
";

const UNIX: &str = "\
u_str LISTEN 0      4096   /run/fort/icp/validate.sock 30001  * 0 users:((\"fortd\",pid=100,fd=20))
u_str LISTEN 0      4096   /run/fort/icp/audit.sock    30002  * 0 users:((\"fortd\",pid=100,fd=21))
u_str LISTEN 0      4096   /run/fort/admin.sock        30003  * 0 users:((\"fortd\",pid=100,fd=22))
u_str LISTEN 0      4096   /run/systemd/private        30004  * 0
u_str LISTEN 0      4096   /var/run/docker.sock        30005  * 0
";

fn cgroup(pid: u32) -> Option<String> {
    match pid {
        100 => Some("0::/system.slice/fortd.service\n".to_owned()),
        200 => Some("0::/system.slice/openshell-gateway.service\n".to_owned()),
        300 => Some("0::/system.slice/fort-e2e-dns.service\n".to_owned()),
        400 => Some("0::/system.slice/systemd-resolved.service\n".to_owned()),
        500 => Some("0::/system.slice/ssh.service\n".to_owned()),
        _ => None,
    }
}

fn expect() -> Expect<'static> {
    Expect {
        tcp: data::EXPECTED_TCP,
        unix: data::EXPECTED_UNIX,
        docker0: "172.17.0.1",
        ports: data::FORT_PORTS,
    }
}

fn all(tcp: &str, unix: &str) -> Vec<super::Listener> {
    let mut v = parse_tcp(tcp);
    v.extend(parse_unix(unix));
    v
}

#[test]
fn spa_515_default_console_is_in_listener_snapshot() {
    // contract: ARC-007
    assert!(data::EXPECTED_TCP.contains(&"127.0.0.1:7451"));
    let without_console = TCP
        .lines()
        .filter(|line| !line.contains("127.0.0.1:7451"))
        .collect::<Vec<_>>()
        .join("\n");
    let diff = compare(&all(&without_console, UNIX), cgroup, &expect());
    assert_eq!(diff.missing, ["127.0.0.1:7451"]);
}

#[test]
fn arc_007_listener_diff() {
    // contract: ARC-007
    // Equal: the harness's, systemd-resolved's and sshd's listeners are ignored.
    let diff = compare(&all(TCP, UNIX), cgroup, &expect());
    assert!(diff.is_empty(), "{diff:?}");
    // Extra: a product listener nobody expects.
    let extra = TCP.replace("127.0.0.1:7449", "127.0.0.1:7455");
    let diff = compare(&all(&extra, UNIX), cgroup, &expect());
    assert_eq!(diff.extra, ["127.0.0.1:7455"]);
    assert_eq!(diff.missing, ["127.0.0.1:7449"]);
    // Missing: the relay is gone.
    let gone = TCP
        .lines()
        .filter(|l| !l.contains(":7450"))
        .collect::<Vec<_>>()
        .join(
            "
",
        )
        + "
";
    let diff = compare(&all(&gone, UNIX), cgroup, &expect());
    assert_eq!(diff.missing, ["172.17.0.1:7450"]);
    // A wildcard bind is its own difference, not also an extra.
    let wild = TCP
        .replace("127.0.0.1:7444", "0.0.0.0:7444")
        .replace("127.0.0.1:7417", "[::]:7417");
    let diff = compare(&all(&wild, UNIX), cgroup, &expect());
    assert_eq!(diff.wildcard, ["0.0.0.0:7444", "[::]:7417"]);
    assert!(diff.extra.is_empty());
    // An unowned listener on a Fort port.
    let ghost = TCP.replace("users:((\"fortd\",pid=100,fd=14))", "");
    let diff = compare(&all(&ghost, UNIX), cgroup, &expect());
    assert_eq!(diff.unowned, ["127.0.0.1:7451"]);
    // A product process's socket outside /run/fort/, abstract ones included.
    let stray = format!(
        "{UNIX}u_str LISTEN 0 4096 /tmp/debug.sock 30010 * 0 users:((\"fortd\",pid=100,fd=30))\n\
         u_str LISTEN 0 4096 @abstract 30011 * 0 users:((\"openshell-gatew\",pid=200,fd=31))\n"
    );
    let diff = compare(&all(TCP, &stray), cgroup, &expect());
    assert_eq!(diff.extra, ["/tmp/debug.sock", "@abstract"]);
    // The same path owned by a harness process is not the product's.
    let harness = format!(
        "{UNIX}u_str LISTEN 0 4096 /tmp/e2e.sock 30012 * 0 users:((\"fort-e2e\",pid=300,fd=5))\n"
    );
    assert!(compare(&all(TCP, &harness), cgroup, &expect()).is_empty());
    // An extra Unix socket under /run/fort/.
    let sock = format!("{UNIX}u_str LISTEN 0 4096 /run/fort/other.sock 30009 * 0\n");
    let diff = compare(&all(TCP, &sock), cgroup, &expect());
    assert_eq!(diff.extra, ["/run/fort/other.sock"]);
}

#[test]
fn ss_parsers() {
    let tcp = parse_tcp(TCP);
    assert_eq!(tcp.len(), 13);
    assert_eq!(tcp[0].pids, [100]);
    assert_eq!(tcp[0].addr, "127.0.0.1:7443");
    assert_eq!(parse_unix(UNIX).len(), 5);
    assert!(parse_tcp("State Recv-Q\n").is_empty());
}
