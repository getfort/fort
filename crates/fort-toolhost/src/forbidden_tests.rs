// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::BundleHash;
use fort_core::policy_ir::{
    BackendIr, BackendTarget, CompilerVersion, HealthCheck, HostPattern, IR_VERSION, IpNet, IrHash,
    McpOptions, PolicyIr, ProjectIr, ServerName, SourceRef, ToolResources, ToolServerIr,
};
use fort_core::toolhost::{BackendHost, HostOrNet, RESERVED_EGRESS};
use nix::net::if_::InterfaceFlags;

use super::*;

struct Fixed(Vec<IpAddr>);
impl HostInterfaces for Fixed {
    fn non_loopback_addrs(&self) -> Vec<IpAddr> {
        self.0.clone()
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn cidr(s: &str) -> BackendHost {
    BackendHost::Cidr {
        net: s.parse().unwrap(),
        ports: None,
    }
}

fn cfg() -> DaemonConfig {
    let mut c = DaemonConfig::default();
    c.openshell.docker0_ip = "172.17.0.1".into();
    c
}

/// One project `sre` with tool server `ops` declaring `backends`.
fn ir(backends: Vec<BackendIr>) -> PolicyIr {
    fn n<T: std::str::FromStr<Err: std::fmt::Debug>>(s: &str) -> T {
        s.parse().unwrap()
    }
    let source = SourceRef {
        file: n("projects/sre/tool-servers/ops.yaml"),
        line: 1,
        column: 1,
    };
    let ops = ToolServerIr {
        project: n("sre"),
        name: n("ops"),
        description: String::new(),
        image: format!("ghcr.io/acme/ops:1@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: None,
        listen_port: 8080,
        listen_path: "/mcp".into(),
        command: vec![],
        args: vec![],
        run_as: None,
        allow_root: false,
        env: BTreeMap::new(),
        credentials: vec![],
        backends,
        resources: ToolResources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 128,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: BTreeSet::new(),
            max_body_bytes: 1 << 20,
        },
        response_headers_timeout: Duration::from_secs(30),
        tools: BTreeMap::new(),
        source: source.clone(),
    };
    let sre = ProjectIr {
        name: n("sre"),
        description: String::new(),
        labels: BTreeMap::new(),
        tool_servers: BTreeMap::from([(n("ops"), ops)]),
        agents: BTreeMap::new(),
        source,
    };
    PolicyIr {
        ir_version: IR_VERSION,
        source_schema_version: 1,
        compiler_version: CompilerVersion::new("fort-warden-policy@0.0.0").unwrap(),
        bundle_hash: BundleHash::from_bytes([1; 32]),
        ir_hash: IrHash::from_bytes([1; 32]),
        projects: BTreeMap::from([(n("sre"), sre)]),
    }
}

fn backend(target: BackendTarget) -> BackendIr {
    BackendIr {
        target,
        ports: None,
    }
}

#[test]
fn forbidden_includes_every_listener() {
    // contract: PRV-010, TRU-003 (inputs, R75)
    let base = build_forbidden(&cfg(), None, &Fixed(vec![]));
    assert!(base.set.implicit.contains(&cidr("172.30.0.0/24")));
    assert!(base.set.implicit.contains(&cidr("172.17.0.1/32")));
    assert_eq!(
        base.set.implicit.len(),
        2,
        "loopback defaults contribute nothing"
    );
    assert!(base.listener_addrs.is_empty());

    let set: [fn(&mut DaemonConfig, SocketAddr); 7] = [
        |c, a| c.api.listen = a,
        |c, a| c.gate.listen = a,
        |c, a| c.ledger.otlp.listen = a,
        |c, a| c.metrics.listen = a,
        |c, a| c.openshell.endpoint = format!("https://{a}"),
        |c, a| c.a2a.gateway_service_addr = Some(a),
        |c, a| c.relay.bind = a.to_string(),
    ];
    for (i, put) in set.iter().enumerate() {
        let mut c = cfg();
        put(&mut c, "10.0.0.5:7000".parse().unwrap());
        let built = build_forbidden(&c, None, &Fixed(vec![]));
        assert_eq!(built.listener_addrs, vec![ip("10.0.0.5")], "listener {i}");
        assert!(
            built.set.implicit.contains(&cidr("10.0.0.5/32")),
            "listener {i}"
        );
    }

    let mut c = cfg();
    c.api.listen = "0.0.0.0:7443".parse().unwrap();
    let ifaces = Fixed(vec![
        ip("192.168.1.10"),
        ip("2001:db8::5"),
        ip("2002:c000:204::1"),
    ]);
    let built = build_forbidden(&c, None, &ifaces);
    assert_eq!(built.listener_addrs.len(), 3);
    for net in ["192.168.1.10/32", "2001:db8::5/128", "192.0.2.4/32"] {
        assert!(built.set.implicit.contains(&cidr(net)), "{net}");
    }
    assert!(!built.set.implicit.contains(&cidr("0.0.0.0/0")));

    // An IPv6 target containing the 6to4 listener still matches it, without a wider IPv6 entry.
    let wide = HostOrNet::Net("2000::/3".parse().unwrap());
    assert!(!built.set.implicit.iter().any(|b| b == &cidr("2002::/15")));
    assert!(built.set.matches_any(&wide));
    assert!(!built.set.matches_any(&HostOrNet::Ip(ip("8.8.8.8"))));
}

#[test]
fn forbidden_listener_forms_and_fail_closed() {
    // contract: PRV-010, TRU-003 (IPv6, mapped and named listeners; fail closed, ENF-011)
    let mut v6 = cfg();
    v6.openshell.endpoint = "https://[2001:db8::7]:17670".into();
    v6.gate.listen = "[::ffff:127.0.0.1]:7444".parse().unwrap(); // mapped loopback: nothing
    let built = build_forbidden(&v6, None, &Fixed(vec![]));
    assert_eq!(built.listener_addrs, vec![ip("2001:db8::7")]);
    v6.openshell.endpoint = "https://localhost:17670".into();
    assert!(
        build_forbidden(&v6, None, &Fixed(vec![]))
            .listener_addrs
            .is_empty()
    );

    // A mapped unspecified bind expands like 0.0.0.0.
    let mut mapped = cfg();
    mapped.api.listen = "[::ffff:0.0.0.0]:7443".parse().unwrap();
    let built = build_forbidden(&mapped, None, &Fixed(vec![ip("192.168.1.10")]));
    assert_eq!(built.listener_addrs, vec![ip("192.168.1.10")]);

    // Fail closed: nothing (or only loopback) to expand the unspecified bind to, or a gateway
    // endpoint named by a host name that cannot be read here.
    let mut c = cfg();
    c.api.listen = "0.0.0.0:7443".parse().unwrap();
    let mut named = cfg();
    named.openshell.endpoint = "https://gw.lan:17670".into();
    let mut subnet = cfg();
    subnet.toolhost.subnet = "not-a-net".into();
    let mut relay = cfg();
    relay.relay.bind = "eth0:7450".into();
    for built in [
        build_forbidden(&c, None, &Fixed(vec![])),
        build_forbidden(&c, None, &Fixed(vec![ip("127.0.0.2")])),
        build_forbidden(&named, None, &Fixed(vec![])),
        build_forbidden(&subnet, None, &Fixed(vec![])),
        build_forbidden(&DaemonConfig::default(), None, &Fixed(vec![])), // docker0_ip ""
        build_forbidden(&relay, None, &Fixed(vec![])),
    ] {
        assert!(built.set.implicit.contains(&cidr("0.0.0.0/0")));
        assert!(built.set.implicit.contains(&cidr("::/0")));
    }
}

#[test]
fn prv_010_console_listener_forbidden() {
    // contract: PRV-010 (an enabled console's non-loopback listener is forbidden, design/17 §2.3)
    let mut on = cfg();
    on.console.enabled = true;
    on.console.listen = "10.1.2.3:7451".parse().unwrap();
    let built = build_forbidden(&on, None, &Fixed(vec![]));
    assert_eq!(built.listener_addrs, vec![ip("10.1.2.3")]);
    assert!(built.set.implicit.contains(&cidr("10.1.2.3/32")));
    assert!(!built.set.implicit.contains(&cidr("0.0.0.0/0")));

    // An unspecified console bind expands to the interface addresses, like any listener.
    on.console.listen = "[::]:7451".parse().unwrap();
    let built = build_forbidden(&on, None, &Fixed(vec![ip("192.168.1.10")]));
    assert_eq!(built.listener_addrs, vec![ip("192.168.1.10")]);

    // Disabled, or on loopback (IPv4, IPv6 or mapped), the console adds nothing.
    let base = build_forbidden(&cfg(), None, &Fixed(vec![]));
    let mut off = cfg();
    off.console.enabled = false;
    off.console.listen = "10.1.2.3:7451".parse().unwrap();
    for listen in ["127.0.0.1:7451", "[::1]:7451", "[::ffff:127.0.0.1]:7451"] {
        let mut lo = cfg();
        lo.console.enabled = true;
        lo.console.listen = listen.parse().unwrap();
        assert_eq!(build_forbidden(&lo, None, &Fixed(vec![])), base, "{listen}");
    }
    let built = build_forbidden(&off, None, &Fixed(vec![]));
    assert_eq!(built, base);
    assert!(!built.set.implicit.contains(&cidr("10.1.2.3/32")));
}

#[test]
fn forbidden_embedded_ipv4_listeners() {
    // contract: PRV-010 (an IPv6 address that only spells IPv4 contributes its IPv4 /32, and
    // every IPv6 spelling of that address matches it; no wider net, so other IPv4 hosts stay
    // reachable; SPA-296)
    for v6 in [
        "::a01:203",
        "::ffff:10.1.2.3",
        "::ffff:0:a01:203",
        "64:ff9b::a01:203",
        "64:ff9b:1:a01:2:300::",
        "2002:a01:203::9",
    ] {
        let nets = host_nets(ip(v6));
        assert_eq!(nets, vec!["10.1.2.3/32".parse().unwrap()], "{v6}");
        let only = ForbiddenDestinations {
            tool_backends: vec![("ops".parse().unwrap(), all_ports(nets[0]))],
            implicit: vec![],
        };
        for t in [v6, "10.1.2.3", "64:ff9b::a01:203", "2002:a01:203::1"] {
            assert!(
                only.tool_backends_match(&HostOrNet::Ip(ip(t))).is_some(),
                "{v6} {t}"
            );
        }
        for t in ["8.8.8.8", "2002:808:808::1", "64:ff9b::a01:204"] {
            assert!(
                only.tool_backends_match(&HostOrNet::Ip(ip(t))).is_none(),
                "{v6} {t}"
            );
        }
    }
}

#[test]
fn forbidden_rebuilt_on_apply() {
    // contract: PRV-010 (an apply changes current().set.tool_backends before the reconciler runs)
    let cache = ForbiddenCache::new(Arc::new(cfg()), Arc::new(Fixed(vec![])));
    assert!(cache.current().set.tool_backends.is_empty());
    let host = HostPattern::new("k8s.example.com").unwrap();
    let net: IpNet = "10.20.0.0/16".parse().unwrap();
    let new = ir(vec![
        backend(BackendTarget::Host(host.clone())),
        backend(BackendTarget::Cidr(net)),
    ]);
    let built = cache.rebuild(Some(&new));
    assert_eq!(built, cache.current());
    assert_eq!(built.set.tool_backends.len(), 2);
    let ops = built.set.tool_backends_match(&HostOrNet::Host(host));
    assert_eq!(ops.map(ServerName::as_str), Some("ops"));
    assert!(built.set.matches_any(&HostOrNet::Ip(ip("10.20.3.4"))));
    assert!(!built.set.matches_any(&HostOrNet::Ip(ip("8.8.8.8"))));
    assert!(cache.for_compile().tool_backends.is_empty());
}

#[test]
fn forbidden_matches_e0607() {
    // contract: PRV-010 (matches_any is true for every RESERVED_EGRESS entry, R88)
    let built = build_forbidden(&cfg(), None, &Fixed(vec![]));
    for host in RESERVED_EGRESS.hosts {
        let concrete = host.replace("*.", "x.");
        let target = HostOrNet::Host(HostPattern::new(&concrete).unwrap());
        assert!(built.set.matches_any(&target), "{host}");
    }
    for net in RESERVED_EGRESS.nets {
        assert!(
            built.set.matches_any(&HostOrNet::Net(net.parse().unwrap())),
            "{net}"
        );
    }
    // The real set, not a forbid-everything stand-in.
    assert!(!built.set.matches_any(&HostOrNet::Ip(ip("8.8.8.8"))));
}

/// How long a test thread waits for another before failing.
const WAIT: Duration = Duration::from_secs(5);

/// One of the two cache writers, run on its own thread.
type Writer = Box<dyn FnOnce() + Send>;

/// Interfaces whose enumeration signals `entered` and then waits for `release`.
struct Paused {
    armed: Mutex<bool>,
    entered: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
}

impl HostInterfaces for Paused {
    fn non_loopback_addrs(&self) -> Vec<IpAddr> {
        if std::mem::take(&mut *self.armed.lock().unwrap()) {
            self.entered.lock().unwrap().send(()).unwrap();
            self.release.lock().unwrap().recv_timeout(WAIT).unwrap();
        }
        vec![]
    }
}

#[test]
fn forbidden_probe_does_not_regress_apply() {
    // contract: TRU-003 (R96: a probe refresh interleaved with an apply keeps the apply's backends)
    let new = ir(vec![backend(BackendTarget::Cidr(
        "10.20.0.0/16".parse().unwrap(),
    ))]);
    let want = build_forbidden(&cfg(), Some(&new), &Fixed(vec![]))
        .set
        .tool_backends
        .clone();
    for apply_first in [true, false] {
        let (entered_tx, entered) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let ifaces = Arc::new(Paused {
            armed: Mutex::new(false),
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
        });
        let mut config = cfg();
        config.api.listen = "0.0.0.0:7443".parse().unwrap(); // makes every build enumerate
        let cache = Arc::new(ForbiddenCache::new(Arc::new(config), ifaces.clone()));
        *ifaces.armed.lock().unwrap() = true;
        let apply: Writer = {
            let (cache, new) = (cache.clone(), new.clone());
            Box::new(move || drop(cache.rebuild(Some(&new))))
        };
        let probe: Writer = {
            let cache = cache.clone();
            Box::new(move || drop(cache.refresh_interfaces()))
        };
        let (early, late) = if apply_first {
            (apply, probe)
        } else {
            (probe, apply)
        };
        let first = thread::spawn(early);
        // The first writer holds the lock, mid-enumeration.
        entered
            .recv_timeout(WAIT)
            .expect("the first writer enumerates");
        let second = thread::spawn(late);
        thread::sleep(Duration::from_millis(50));
        assert!(
            !second.is_finished(),
            "the second writer waits for the first"
        );
        release.send(()).unwrap();
        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(
            cache.current().set.tool_backends,
            want,
            "apply_first={apply_first}"
        );
    }
}

#[test]
fn system_interfaces_non_loopback() {
    // contract: TRU-003 (R99: up, non-loopback addresses only, sorted and deduplicated)
    let got = SystemInterfaces::new().non_loopback_addrs();
    assert!(got.iter().all(|a| !a.is_loopback()), "{got:?}");
    assert!(
        got.windows(2).all(|w| w[0] < w[1]),
        "sorted, deduplicated: {got:?}"
    );
    let up: Vec<IpAddr> = nix::ifaddrs::getifaddrs()
        .unwrap()
        .filter(|i| {
            i.flags.contains(InterfaceFlags::IFF_UP)
                && !i.flags.contains(InterfaceFlags::IFF_LOOPBACK)
        })
        .filter_map(|i| {
            let a = i.address?;
            a.as_sockaddr_in()
                .map(|v4| IpAddr::V4(v4.ip()))
                .or_else(|| a.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip())))
        })
        .filter(|a| !a.is_loopback())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(got, up);
}
