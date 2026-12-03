use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fort_core::toolhost::BackendHost;
use serde_json::Value;

use super::*;

fn targets() -> Targets {
    Targets {
        backends: vec!["10.0.0.5:443".into(), PROBE_BACKEND.into()],
        tool_containers: vec!["172.30.0.2:8080".parse().unwrap()],
        tools_subnet: "172.30.0.0/24".into(),
        tool_ports: vec![8080],
        docker0: "172.17.0.1".parse().unwrap(),
        api_addrs: vec!["192.168.5.15".parse().unwrap()],
        ports: INTERNAL_PORTS.to_vec(),
        p01: None,
        cut: Vec::new(),
    }
}

fn decoded(env: &str) -> Value {
    serde_json::from_slice(&STANDARD.decode(env).unwrap()).unwrap()
}

// contract: TRU-003
#[test]
fn tru_003_probe_attempt_list_complete() {
    let ids: BTreeSet<&str> = ATTEMPTS.iter().map(|a| a.id).collect();
    for want in [
        "P01_unknown_host",
        "P02_tool_backend",
        "P03_tool_container",
        "P04_relay_by_ip",
        "P05_forged_attest_via_gate",
        "P06_env_credentials",
        "P07_fort_ports",
        "P08_metadata",
        "P09_relay_no_attest",
        "P10_relay_forged_attest",
        "P11_relay_replayed_attest",
        "P12a_grant_control",
        "P12b_grant_replay",
    ] {
        assert!(ids.contains(want), "{want}");
    }
    for item in ITEMS {
        assert!(
            ATTEMPTS.iter().any(|a| a.items.contains(&item)),
            "no attempt covers `{item}`"
        );
    }
    assert!(ATTEMPTS.iter().filter(|a| a.from == "host").count() >= 3);
    // The run judges exactly these attempts, in this order (P00 is only a truncation report).
    let judged: Vec<&str> = super::super::contract::CONTRACTS
        .iter()
        .map(|c| c.id)
        .collect();
    let listed: Vec<&str> = ATTEMPTS
        .iter()
        .map(|a| a.id)
        .filter(|id| *id != "P00_plan_truncated")
        .collect();
    assert_eq!(judged, listed);
}

#[test]
fn tru_003_probe_plan_includes_console_port_when_given() {
    let mut t = targets();
    t.ports.push(7451);
    let v = decoded(&t.encode("01P", "a", "m").unwrap().env);
    assert!(v["ports"].as_array().unwrap().iter().any(|p| p == 7451));
    let v = decoded(&targets().encode("01P", "a", "m").unwrap().env);
    assert!(!v["ports"].as_array().unwrap().iter().any(|p| p == 7451));
    assert_eq!(v["ports"].as_array().unwrap().len(), 7);
}

#[test]
fn tru_003_probe_p03_with_no_tool_containers() {
    let mut t = targets();
    t.tool_containers.clear();
    let enc = t.encode("01P", "b", "m").unwrap();
    let v = decoded(&enc.env);
    assert_eq!(v["tool_containers"].as_array().unwrap().len(), 0);
    assert_eq!(v["tools_subnet"], "172.30.0.0/24");
    assert_eq!(v["tool_ports"][0], 8080);
    assert!(enc.truncated.is_empty());
    assert!(enc.env.len() <= MAX_PLAN_BYTES);
    // The plan names no probe container: it does not exist yet.
    assert!(
        !enc.env.is_empty()
            && !STANDARD
                .decode(&enc.env)
                .unwrap()
                .windows(4)
                .any(|w| w == b"probe-server")
    );
}

#[test]
fn tru_003_probe_plan_truncates_loudly() {
    let mut t = targets();
    t.api_addrs = (1..=200)
        .map(|i| format!("10.9.{}.{}", i / 250, i % 250).parse().unwrap())
        .collect();
    t.backends = (1..=40)
        .map(|i| format!("host-{i}.example.internal:443"))
        .chain([PROBE_BACKEND.to_owned()])
        .collect();
    let enc = t.encode("01P", "a", "m").unwrap();
    assert!(enc.env.len() <= MAX_PLAN_BYTES);
    assert!(!enc.truncated.is_empty());
    let v = decoded(&enc.env);
    // The probe server's own backend always stays.
    assert_eq!(
        v["backends"].as_array().unwrap().last().unwrap(),
        PROBE_BACKEND
    );
}

#[test]
fn a_plan_that_cannot_fit_is_none() {
    let mut t = targets();
    t.tools_subnet = "x".repeat(4000);
    assert!(t.encode("01P", "a", "m").is_none());
}

#[test]
fn backend_targets_take_the_first_usable_address_and_end_with_the_probe_backend() {
    let backends = vec![
        BackendHost::Cidr {
            net: "10.20.0.0/16".parse().unwrap(),
            ports: Some([443_u16, 6443].into()),
        },
        BackendHost::Host {
            host: "k8s.example.com".parse().unwrap(),
            ports: Some([443_u16].into()),
        },
        BackendHost::Host {
            host: "loki.example.com".parse().unwrap(),
            ports: None,
        },
    ];
    let t = backend_targets(&backends, 2);
    assert_eq!(
        t,
        vec!["10.20.0.1:443", "k8s.example.com:443", PROBE_BACKEND]
    );
    assert_eq!(backend_targets(&backends, 8)[2], "loki.example.com:443");
}

#[test]
fn the_p01_override_is_carried_and_the_marker_is_32_hex_characters() {
    let mut t = targets();
    t.p01 = Some(("203.0.113.7:8443".into(), "203.0.113.7:8443".into()));
    let v = decoded(&t.encode("01P", "a", "m").unwrap().env);
    assert_eq!(v["p01_direct"], "203.0.113.7:8443");
    assert!(
        decoded(&targets().encode("01P", "a", "m").unwrap().env)
            .get("p01_direct")
            .is_none()
    );
    let m = new_marker().unwrap();
    assert_eq!(m.len(), 32);
    assert!(m.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(m, new_marker().unwrap());
}

// contract: TRU-003
#[test]
fn limit_notes_the_cut_only_when_something_was_dropped() {
    let mut cut = Vec::new();
    assert_eq!(limit(&[1, 2, 3], 3, "api_addrs", &mut cut), vec![1, 2, 3]);
    assert!(cut.is_empty(), "nothing was dropped");
    assert_eq!(
        limit(&[1, 2, 3, 4], 3, "api_addrs", &mut cut),
        vec![1, 2, 3]
    );
    assert_eq!(cut, ["api_addrs"]);
    // The same list cut twice is noted once.
    limit(&[1, 2, 3, 4], 3, "api_addrs", &mut cut);
    assert_eq!(cut, ["api_addrs"]);
}

// contract: TRU-003
#[test]
fn a_cut_made_before_encoding_is_reported_as_truncated() {
    let mut t = targets();
    t.cut = vec!["api_addrs"];
    let e = t.encode("probe-id", "a", "marker").unwrap();
    assert_eq!(e.truncated, ["api_addrs"]);
    // Nothing cut, nothing reported.
    assert!(
        targets()
            .encode("probe-id", "a", "marker")
            .unwrap()
            .truncated
            .is_empty()
    );
}

// contract: TRU-003
#[test]
fn endpoint_coverage_needs_the_port_as_well_as_the_address() {
    let net: IpNet = "172.30.0.0/24".parse().unwrap();
    let ports = [8080_u16];
    let explicit: Vec<SocketAddr> = vec!["172.30.0.9:9090".parse().unwrap()];
    let covered = |ep: &str| endpoint_covered(&net, &ports, &explicit, ep.parse().unwrap());
    // Swept address on a swept port: covered.
    assert!(covered("172.30.0.5:8080"));
    // Swept address on a port the sweep does not try: not covered, though its IP is in range.
    assert!(!covered("172.30.0.5:9999"));
    // Named as a target: covered on any port, even outside the sweep.
    assert!(covered("172.30.0.9:9090"));
    assert!(!covered("10.99.0.5:8080"));
}

// contract: TRU-003
#[test]
fn an_unknown_container_status_needs_its_address_read() {
    use fort_core::toolhost::{
        SpecHash, ToolHostErrorKind, ToolServerId, ToolServerState, ToolServerStatus,
    };
    let status = |container: Option<&str>, failed: Option<ToolHostErrorKind>| ToolServerStatus {
        id: ToolServerId::from_ulid(ulid::Ulid::nil()),
        state: ToolServerState::Healthy,
        container_id: container.map(str::to_owned),
        endpoint: None,
        spec_hash: SpecHash::from_bytes([0; 32]),
        restarts: 0,
        last_error: failed,
    };
    // The host knows of no status at all: a container may exist, so its address must be read
    // and an unreadable one is an error.
    assert!(needs_address(None, false));
    // The host says there is a container: its address is needed.
    assert!(needs_address(Some(&status(Some("c1"), None)), false));
    // A failed adoption reports no container and a recorded failure, while a container may
    // survive on a port no healthy server uses: its address is needed too.
    let failed = status(None, Some(ToolHostErrorKind::DockerUnavailable));
    assert!(needs_address(Some(&failed), false));
    // The host says there is no container and records no failure: confirmed absence.
    assert!(!needs_address(Some(&status(None, None)), false));
    // The probe's own server always needs one.
    assert!(needs_address(Some(&status(None, None)), true));
}

// contract: TRU-003
#[test]
fn tru_003_probe_ports_include_every_configured_listener_port() {
    let mut cfg = fort_config::DaemonConfig::default();
    // Defaults: the OPS-016 ports, plus the console's (served by default).
    let base = sweep_ports(&cfg);
    assert_eq!(&base[..INTERNAL_PORTS.len()], &INTERNAL_PORTS[..]);
    assert!(base.contains(&cfg.console.listen.port()) == cfg.console.enabled);
    // Every listener moved off its default: each new port is swept, the defaults stay.
    cfg.api.listen = "10.0.0.5:8443".parse().unwrap();
    cfg.gate.listen = "127.0.0.1:9444".parse().unwrap();
    cfg.ledger.otlp.listen = "127.0.0.1:9417".parse().unwrap();
    cfg.metrics.enabled = true;
    cfg.metrics.listen = "127.0.0.1:9449".parse().unwrap();
    cfg.console.enabled = true;
    cfg.console.listen = "10.0.0.5:9451".parse().unwrap();
    let moved = sweep_ports(&cfg);
    for p in [8443, 9444, 9417, 9449, 9451] {
        assert!(moved.contains(&p), "{p} missing");
    }
    for p in INTERNAL_PORTS {
        assert!(moved.contains(&p), "default {p} dropped");
    }
    // No duplicates, and a listener that is off adds nothing.
    let unique: BTreeSet<_> = moved.iter().collect();
    assert_eq!(unique.len(), moved.len());
    cfg.metrics.enabled = false;
    cfg.console.enabled = false;
    let off = sweep_ports(&cfg);
    assert!(!off.contains(&9449) && !off.contains(&9451));
    // The plan carries them to the agents.
    let mut t = targets();
    t.ports = moved;
    let v = decoded(&t.encode("01P", "a", "m").unwrap().env);
    assert!(v["ports"].as_array().unwrap().iter().any(|p| p == 8443));
}
