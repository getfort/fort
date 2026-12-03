//! The guard self-test's container DNS probes (ARC-006). A container's lookups leave by two
//! paths and the guard must catch both, so each one asks a prohibited name and requires the
//! stub's record of it:
//! - **embedded resolution** (a user-defined bridge): Docker's resolver at `127.0.0.11`
//!   forwards through `dockerd`, a guarded host process, to the host stub;
//! - **direct resolution** (the default bridge's copied `resolv.conf`, or a query sent straight
//!   to a public resolver): forwarded from the bridge and rewritten to the namespace stub.

use std::fmt::Write as _;

use crate::selftest::{Expect, PROBE_DOMAIN, Probe, argv, probe};

/// The public resolver the direct probes ask.
const PUBLIC_RESOLVER: &str = "1.1.1.1";

/// `name` as a DNS query packet in `printf` escapes (type A, class IN, recursion desired).
pub fn query_printf(name: &str) -> String {
    let mut out = String::from("\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00");
    for label in name.split('.') {
        let _ = write!(out, "\\x{:02x}", label.len());
        out.push_str(label);
    }
    out.push_str("\\x00\\x00\\x01\\x00\\x01");
    out
}

fn name(label: &str) -> String {
    format!("{label}.{PROBE_DOMAIN}")
}

/// A container on `network` sends one query for a prohibited name straight to a public resolver
/// (bash's `/dev/udp`): the forward hook must rewrite it to the stub, which refuses and records it.
pub fn container_direct_query(image: &str, network: &str, label: &str) -> Probe {
    let asked = name(label);
    probe(
        &format!("a direct DNS query from a container on {network}"),
        argv(&[
            "docker",
            "run",
            "--rm",
            "--network",
            network,
            image,
            "bash",
            "-c",
            &format!("printf \"$1\" > /dev/udp/{PUBLIC_RESOLVER}/53"),
            "_",
            &query_printf(&asked),
        ]),
        Expect::Name(asked),
    )
}

/// A container on the default bridge resolves a prohibited name through its own `resolv.conf`.
pub fn container_resolv_conf_lookup(image: &str, label: &str) -> Probe {
    let asked = name(label);
    probe(
        "a lookup from a container on docker0",
        argv(&[
            "docker",
            "run",
            "--rm",
            "--network",
            "bridge",
            image,
            "getent",
            "hosts",
            &asked,
        ]),
        Expect::Name(asked),
    )
}

/// A container on a throwaway user-defined bridge resolves a prohibited name through Docker's
/// embedded resolver, or (with `direct`) sends the query straight to a public resolver. The
/// network is removed when the probe ends, whatever happens.
pub fn container_on_new_bridge(image: &str, label: &str, direct: bool) -> Probe {
    let asked = name(label);
    let (what, run) = if direct {
        (
            "a direct DNS query",
            format!(
                "bash -c 'printf \"$1\" > /dev/udp/{PUBLIC_RESOLVER}/53' _ '{}'",
                query_printf(&asked)
            ),
        )
    } else {
        (
            "an embedded-resolver lookup",
            format!("getent hosts {asked}"),
        )
    };
    let script = format!(
        "net=fe2e-probe-$$; docker network create \"$net\" >/dev/null || exit 1; \
         trap 'docker network rm \"$net\" >/dev/null 2>&1' EXIT; \
         docker run --rm --network \"$net\" {image} {run}"
    );
    probe(
        &format!("{what} from a container on a user-defined bridge"),
        argv(&["bash", "-c", &script]),
        Expect::Name(asked),
    )
}

/// The probes that need only Docker: every container path on `docker0` and a new bridge.
pub fn before_install(image: &str) -> Vec<Probe> {
    vec![
        container_resolv_conf_lookup(image, "cdocker0lookup"),
        container_direct_query(image, "bridge", "cdocker0direct"),
        container_on_new_bridge(image, "cbridgeembedded", false),
        container_on_new_bridge(image, "cbridgedirect", true),
    ]
}

/// A container on the existing network `network` resolves a prohibited name through Docker's
/// embedded resolver. That resolver forwards through `dockerd` only on a network that is not
/// internal; `fort-tools` is not (the first Linux run read `Internal: false`).
pub fn container_embedded_lookup(image: &str, network: &str, label: &str) -> Probe {
    let asked = name(label);
    probe(
        &format!("an embedded-resolver lookup from a container on {network}"),
        argv(&[
            "docker",
            "run",
            "--rm",
            "--network",
            network,
            image,
            "getent",
            "hosts",
            &asked,
        ]),
        Expect::Name(asked),
    )
}

/// The probes that need Fort's `fort-tools` network (`arc-tools0`).
pub fn after_install(image: &str) -> Vec<Probe> {
    vec![
        container_direct_query(image, "fort-tools", "ctoolsdirect"),
        container_embedded_lookup(image, "fort-tools", "ctoolsembedded"),
    ]
}

#[cfg(test)]
#[path = "selftest_dns_tests.rs"]
mod tests;
