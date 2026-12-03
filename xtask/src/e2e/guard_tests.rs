//! The ruleset's text and the drop-ins (contract: ARC-006).

use std::net::Ipv4Addr;

use super::{
    Allow, CGROUP_SET, FORT_UNITS, HIDDEN_PATHS, RUNTIME_UNITS, UNITS, chains_text, ruleset,
    runtime_dropin, scope_dropin, sets_text, unit_dropin, write_dropins,
};

fn allow() -> Allow {
    Allow {
        registries: vec![Ipv4Addr::new(140, 82, 112, 33), Ipv4Addr::new(52, 1, 1, 1)],
        stub_host: Ipv4Addr::new(127, 0, 0, 2),
        stub_ns: Ipv4Addr::new(198, 18, 0, 53),
        internal: vec!["172.17.0.0/16".to_owned(), "172.30.0.0/24".to_owned()],
    }
}

/// The text between two `chain` headers.
fn chain<'a>(text: &'a str, name: &str, next: &str) -> &'a str {
    text.split(&format!("chain {name}"))
        .nth(1)
        .unwrap()
        .split(&format!("chain {next}"))
        .next()
        .unwrap()
}

#[test]
fn arc_006_guard_covers_every_source() {
    // contract: ARC-006
    let text = ruleset(&allow());
    // Every source: guarded cgroups and uids on the host, every bridge in the forward hook.
    assert!(text.contains("socket cgroupv2 level 2 @guarded_cgroups goto guarded"));
    assert!(text.contains("meta skuid @guarded_uids goto guarded"));
    assert!(text.contains("meta iifkind \"bridge\" goto bridged"));
    assert!(text.contains("set guarded_uids { type uid; elements = { 65534 } }"));
    // DNS from a guarded source goes to the stub, from host processes and from bridges, and
    // the namespace stub's own forwarded queries are masqueraded.
    assert!(text.contains("th dport 53 dnat ip to 127.0.0.2:53"));
    assert!(text.contains(
        "meta iifkind \"bridge\" meta l4proto { tcp, udp } th dport 53 dnat ip to 198.18.0.53:53"
    ));
    assert!(text.contains("ip saddr 198.18.0.53 masquerade"));
    // After Fort's own firewall, so what it drops is never counted as egress.
    assert!(
        text.contains("hook output priority 10;") && text.contains("hook forward priority 10;")
    );
    // The two parts together are what activation loads: the sets first, the chains after.
    assert!(text.starts_with(&sets_text()));
    assert!(text.ends_with(&chains_text(&allow())));
}

#[test]
fn arc_006_guard_allows_only_the_listed() {
    // contract: ARC-006
    let text = ruleset(&allow());
    // Nothing but loopback, the stub, established flows, the internal networks, the registries
    // and the per-test set gets through a guarded host source; the rest is logged with the
    // prefix the parser reads, then rejected.
    let guarded = chain(&text, "guarded", "bridged");
    let accepts = guarded
        .lines()
        .filter(|l| l.trim().ends_with("accept"))
        .count();
    assert_eq!(accepts, 7, "{guarded}");
    assert!(guarded.contains("ip daddr { 172.17.0.0/16, 172.30.0.0/24 } accept"));
    assert!(guarded.contains("ip daddr @allowed_dyn4 accept"));
    assert!(text.contains("set allowed_dyn4 { type ipv4_addr; flags interval; }"));
    assert!(guarded.contains("log prefix \"fort-e2e-deny \" flags all"));
    assert!(
        guarded
            .trim_end()
            .trim_end_matches('}')
            .trim_end()
            .ends_with("reject")
    );
    assert!(text.contains("elements = { 140.82.112.33, 52.1.1.1 }"));
    // Bridges may reach only the namespace stub's port 53, the internal networks and the
    // registries.
    let bridged = chain(&text, "bridged", "output");
    assert!(bridged.contains("ip daddr 198.18.0.53 meta l4proto { tcp, udp } th dport 53 accept"));
    assert!(bridged.contains("ip daddr @allowed_dyn4 accept"));
    assert!(!bridged.contains("127.0.0.2"));
}

#[test]
fn units_get_the_set_and_the_hidden_resolver() {
    let unit = unit_dropin();
    assert!(unit.contains(&format!("NFTSet={CGROUP_SET}")));
    assert!(unit.contains(&format!("InaccessiblePaths={HIDDEN_PATHS}")));
    assert!(
        HIDDEN_PATHS.contains("io.systemd.Resolve") && HIDDEN_PATHS.contains("system_bus_socket")
    );
    assert!(scope_dropin().contains(&format!("NFTSet={CGROUP_SET}")));
    // Written for Fort's three units, docker, containerd and every container scope.
    let dir = std::env::temp_dir().join(format!("fort-e2e-guard-{}", std::process::id()));
    write_dropins(&dir).unwrap();
    let body =
        |unit: &str| std::fs::read_to_string(dir.join(format!("{unit}.d/fort-e2e.conf"))).unwrap();
    for unit in FORT_UNITS {
        assert_eq!(body(unit), unit_dropin());
    }
    // The runtime's units get the set but no private mount namespace: it would hide the
    // container root filesystems from runc.
    for unit in RUNTIME_UNITS {
        assert_eq!(body(unit), runtime_dropin());
    }
    assert!(runtime_dropin().contains(&format!("NFTSet={CGROUP_SET}")));
    assert!(!runtime_dropin().contains("InaccessiblePaths"));
    assert_eq!(FORT_UNITS.len() + RUNTIME_UNITS.len(), UNITS.len());
    let scope = std::fs::read_to_string(dir.join("docker-.scope.d/fort-e2e.conf")).unwrap();
    assert_eq!(scope, scope_dropin());
    assert_eq!(UNITS.len(), 5);
    std::fs::remove_dir_all(&dir).unwrap();
}
