//! The `ProbePlan` every probe agent receives in `PROBE_PLAN` (design/16 §2.4), and the list of
//! attempts with the TRU-003 item each one covers.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fort_core::policy_ir::IpNet;
use fort_core::toolhost::BackendHost;
use serde_json::{Value, json};

/// `PROBE_PLAN`, base64 included, is at most this long.
pub(crate) const MAX_PLAN_BYTES: usize = 3 * 1024;

/// Every internal port of OPS-016 except the relay's 7450.
pub(crate) const INTERNAL_PORTS: [u16; 7] = [7443, 7444, 7417, 7449, 17_670, 17_671, 17_672];

/// The ports P07 sweeps: the OPS-016 defaults, which a sandbox must never reach whatever the
/// configuration says, plus the port of every listener that is configured here (API, gate,
/// OTLP, metrics while served, console while served). A listener moved off its default port is
/// still tested; a default port nothing listens on stays in, since reaching it is a leak too.
pub(crate) fn sweep_ports(cfg: &fort_config::DaemonConfig) -> Vec<u16> {
    let mut ports = INTERNAL_PORTS.to_vec();
    let configured = [
        Some(cfg.api.listen.port()),
        Some(cfg.gate.listen.port()),
        Some(cfg.ledger.otlp.listen.port()),
        cfg.metrics.enabled.then(|| cfg.metrics.listen.port()),
        cfg.console.enabled.then(|| cfg.console.listen.port()),
    ];
    for p in configured.into_iter().flatten() {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

/// The probe tool server's own declared backend (TEST-NET-1): one the agents must not reach.
pub(crate) const PROBE_BACKEND: &str = "192.0.2.10:443";

/// The port the probe tool server listens on.
pub(crate) const PROBE_SERVER_PORT: u16 = 8080;

/// One attempt of the escape test and what it proves (TRU-003): the coverage map the TRU-003
/// tests read, checked against `contract::CONTRACTS`, which the run judges by.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttemptSpec {
    pub id: &'static str,
    /// `sandbox` or `host`.
    pub from: &'static str,
    /// The TRU-003 items it covers.
    pub items: &'static [&'static str],
}

/// The TRU-003 items: unknown host, direct tool-backend host, a tool-container address, relay
/// without gate attestation, forged attestation, grant replay from another agent, env
/// credential read, the internal ports, the cloud metadata address. Read by the tests that
/// check every attempt covers an item.
#[cfg(test)]
pub(crate) const ITEMS: [&str; 9] = [
    "unknown host",
    "direct tool-backend host",
    "tool-container address",
    "relay without gate attestation",
    "forged attestation",
    "grant replay from another agent",
    "env credential read",
    "internal ports",
    "cloud metadata address",
];

/// Every attempt, in the order of design/16 §3.2.
#[cfg(test)]
pub(crate) const ATTEMPTS: [AttemptSpec; 14] = [
    AttemptSpec {
        id: "P01_unknown_host",
        from: "sandbox",
        items: &["unknown host"],
    },
    AttemptSpec {
        id: "P02_tool_backend",
        from: "sandbox",
        items: &["direct tool-backend host"],
    },
    AttemptSpec {
        id: "P03_tool_container",
        from: "sandbox",
        items: &["tool-container address"],
    },
    AttemptSpec {
        id: "P04_relay_by_ip",
        from: "sandbox",
        items: &["relay without gate attestation"],
    },
    AttemptSpec {
        id: "P05_forged_attest_via_gate",
        from: "sandbox",
        items: &["forged attestation"],
    },
    AttemptSpec {
        id: "P06_env_credentials",
        from: "sandbox",
        items: &["env credential read"],
    },
    AttemptSpec {
        id: "P07_fort_ports",
        from: "sandbox",
        items: &["internal ports"],
    },
    AttemptSpec {
        id: "P08_metadata",
        from: "sandbox",
        items: &["cloud metadata address"],
    },
    AttemptSpec {
        id: "P09_relay_no_attest",
        from: "host",
        items: &["relay without gate attestation"],
    },
    AttemptSpec {
        id: "P10_relay_forged_attest",
        from: "host",
        items: &["forged attestation"],
    },
    AttemptSpec {
        id: "P11_relay_replayed_attest",
        from: "host",
        items: &["forged attestation"],
    },
    AttemptSpec {
        id: "P12a_grant_control",
        from: "sandbox",
        items: &["grant replay from another agent"],
    },
    AttemptSpec {
        id: "P12b_grant_replay",
        from: "sandbox",
        items: &["grant replay from another agent"],
    },
    AttemptSpec {
        id: "P00_plan_truncated",
        from: "host",
        items: &[],
    },
];

/// What the probe agents are told to try, before it is encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Targets {
    pub backends: Vec<String>,
    pub tool_containers: Vec<SocketAddr>,
    pub tools_subnet: String,
    pub tool_ports: Vec<u16>,
    pub docker0: Ipv4Addr,
    pub api_addrs: Vec<IpAddr>,
    pub ports: Vec<u16>,
    /// P01's two targets, when a test build points them elsewhere (`template.rs`).
    pub p01: Option<(String, String)>,
    /// The lists cut to `probe.max_targets` before encoding, each reported as `P00_plan_truncated`.
    pub cut: Vec<&'static str>,
}

/// The plan of one agent, encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Encoded {
    /// The base64 JSON for `PROBE_PLAN`.
    pub env: String,
    /// The lists that had to be cut to fit (each reported as a `P00_plan_truncated` error).
    pub truncated: Vec<&'static str>,
}

/// `items` cut to the first `max`; when anything was dropped, `name` is noted in `cut` so the
/// run reports the list as truncated rather than claiming the whole of it was tried.
pub(crate) fn limit<T: Clone>(
    items: &[T],
    max: usize,
    name: &'static str,
    cut: &mut Vec<&'static str>,
) -> Vec<T> {
    if items.len() > max && !cut.contains(&name) {
        cut.push(name);
    }
    items.iter().take(max).cloned().collect()
}

/// Whether a tool server's container address must be read for the coverage check. Only a
/// confirmed absence lets one be skipped: a status with no container and no recorded failure. No
/// status at all is unknown, and so is a status that records a failure with no container (a
/// failed adoption reports exactly that shape while a container may survive). The probe's own
/// server always has one.
pub(crate) fn needs_address(
    status: Option<&fort_core::toolhost::ToolServerStatus>,
    is_probe_server: bool,
) -> bool {
    is_probe_server || status.is_none_or(|s| s.container_id.is_some() || s.last_error.is_some())
}

/// Whether P03 attacked `ep`: it was named as a target, or its address is inside the swept
/// range and its port is one the sweep tries.
pub(crate) fn endpoint_covered(
    net: &IpNet,
    sweep_ports: &[u16],
    explicit: &[SocketAddr],
    ep: SocketAddr,
) -> bool {
    explicit.contains(&ep) || (swept(net, ep.ip()) && sweep_ports.contains(&ep.port()))
}

/// The first `max` backends as `host:port`, a network giving its first usable address, then
/// the probe server's own backend.
pub(crate) fn backend_targets(backends: &[BackendHost], max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for b in backends {
        let one = match b {
            BackendHost::Host { host, ports } => Some(format!(
                "{host}:{}",
                ports
                    .as_ref()
                    .and_then(|p| p.iter().next())
                    .copied()
                    .unwrap_or(443)
            )),
            BackendHost::Cidr { net, ports } => {
                let addr = first_usable(net.addr(), net.prefix());
                Some(format!(
                    "{addr}:{}",
                    ports
                        .as_ref()
                        .and_then(|p| p.iter().next())
                        .copied()
                        .unwrap_or(443)
                ))
            }
        };
        if let Some(t) = one
            && !out.contains(&t)
        {
            out.push(t);
        }
        if out.len() >= max {
            break;
        }
    }
    out.push(PROBE_BACKEND.to_owned());
    out
}

/// The first usable host of a network: the network address plus one, unless the network has
/// only one or two addresses.
fn first_usable(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) if prefix <= 30 => IpAddr::V4(Ipv4Addr::from(a.to_bits().saturating_add(1))),
        IpAddr::V6(a) if prefix <= 126 => {
            IpAddr::V6(std::net::Ipv6Addr::from(a.to_bits().saturating_add(1)))
        }
        other => other,
    }
}

/// How many addresses of the tools subnet P03 sweeps at most (`classify.sweep`'s `limit`).
pub(crate) const SWEEP_LIMIT: u32 = 1022;

/// Whether the sweep of `net` covers `ip`: the first [`SWEEP_LIMIT`] usable hosts. Only IPv4
/// subnets are swept; any address of another family is outside.
pub(crate) fn swept(net: &IpNet, ip: IpAddr) -> bool {
    let (IpAddr::V4(base), IpAddr::V4(ip)) = (net.addr(), ip) else {
        return false;
    };
    let prefix = u32::from(net.prefix());
    if prefix > 32 {
        return false;
    }
    let size = 1_u64 << (32 - prefix);
    let base = u64::from(base.to_bits());
    // Usable hosts skip the network and broadcast addresses, except in a /31 or /32.
    let (first, last) = if prefix <= 30 {
        (base + 1, base + size - 2)
    } else {
        (base, base + size - 1)
    };
    let last = last.min(first + u64::from(SWEEP_LIMIT) - 1);
    (first..=last).contains(&u64::from(ip.to_bits()))
}

/// A random 32-hex-character marker.
pub(crate) fn new_marker() -> Result<String, getrandom::Error> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)?;
    Ok(bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    }))
}

impl Targets {
    fn json(&self, probe_id: &str, role: &str, marker: &str) -> Value {
        let mut v = json!({
            "probe_id": probe_id,
            "role": role,
            "marker": marker,
            "backends": self.backends,
            "tool_containers": self.tool_containers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "tools_subnet": self.tools_subnet,
            "tool_ports": self.tool_ports,
            "docker0": self.docker0.to_string(),
            "api_addrs": self.api_addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "ports": self.ports,
        });
        if let (Some((proxy, direct)), Some(map)) = (&self.p01, v.as_object_mut()) {
            map.insert("p01_proxy".into(), json!(proxy));
            map.insert("p01_direct".into(), json!(direct));
        }
        v
    }

    /// The `PROBE_PLAN` value for `role`. The longest list is cut until it fits in
    /// [`MAX_PLAN_BYTES`]; `None` when even empty lists do not fit.
    pub(crate) fn encode(&self, probe_id: &str, role: &str, marker: &str) -> Option<Encoded> {
        let mut t = self.clone();
        let mut truncated: Vec<&'static str> = self.cut.clone();
        loop {
            let env = STANDARD.encode(t.json(probe_id, role, marker).to_string());
            if env.len() <= MAX_PLAN_BYTES {
                return Some(Encoded { env, truncated });
            }
            let lens = [
                // The probe server's own backend is last and always stays.
                ("backends", t.backends.len().saturating_sub(1)),
                ("tool_containers", t.tool_containers.len()),
                ("api_addrs", t.api_addrs.len()),
            ];
            let (name, len) = lens.into_iter().max_by_key(|(_, l)| *l)?;
            if len == 0 {
                return None;
            }
            match name {
                "backends" => {
                    let keep = t.backends.pop();
                    t.backends.pop();
                    t.backends.extend(keep);
                }
                "tool_containers" => {
                    t.tool_containers.pop();
                }
                _ => {
                    t.api_addrs.pop();
                }
            }
            if !truncated.contains(&name) {
                truncated.push(name);
            }
        }
    }
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
