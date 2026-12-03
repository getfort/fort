//! The namespace the bridges' DNS stub lives in (`fort-e2e-dns`): joined to the host by a veth
//! pair with a /32 route each way, so neither `route_localnet` nor Fort's input drop on
//! `arc-tools0` is involved. The source of a container's query is the container's address and
//! the packet takes the forward path to the stub.

use std::net::Ipv4Addr;
use std::process::Command;

use fort_e2e::install::FAKE_MODEL_ADDR;

use super::teardown::{self, Runner, Step, run_steps};
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The namespace.
pub const NAMESPACE: &str = "fort-e2e-dns";
/// The host end of the pair.
pub const HOST_IF: &str = "fe2e-h";
/// The namespace end of the pair.
pub const NS_IF: &str = "fe2e-n";
/// The host end's address.
pub const HOST_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The dummy interface that carries the fake model server's address.
pub const FAKE_IF: &str = "fe2e-fake";
/// The stub's address inside the namespace.
pub const STUB_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 53);

/// The `ip` commands that create the namespace, in order. Pure, so a test reads them.
pub fn prepare_commands() -> Vec<Vec<String>> {
    let ip = |args: &[&str]| args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
    let ns = |args: &[&str]| {
        let mut v = ip(&["netns", "exec", NAMESPACE, "ip"]);
        v.extend(args.iter().map(|a| (*a).to_owned()));
        v
    };
    vec![
        ip(&["netns", "add", NAMESPACE]),
        ip(&[
            "link", "add", HOST_IF, "type", "veth", "peer", "name", NS_IF,
        ]),
        ip(&["link", "set", NS_IF, "netns", NAMESPACE]),
        ip(&["addr", "add", &format!("{HOST_ADDR}/32"), "dev", HOST_IF]),
        ip(&["link", "set", HOST_IF, "up"]),
        ip(&["route", "add", &format!("{STUB_ADDR}/32"), "dev", HOST_IF]),
        ns(&["addr", "add", &format!("{STUB_ADDR}/32"), "dev", NS_IF]),
        ns(&["link", "set", NS_IF, "up"]),
        ns(&["link", "set", "lo", "up"]),
        ns(&["route", "add", &format!("{HOST_ADDR}/32"), "dev", NS_IF]),
        ns(&[
            "route",
            "add",
            "default",
            "via",
            &HOST_ADDR.to_string(),
            "dev",
            NS_IF,
        ]),
        // The fake model server's address, outside the set `RegisterProvider` forbids (PRV-010).
        ip(&["link", "add", FAKE_IF, "type", "dummy"]),
        ip(&[
            "addr",
            "add",
            &format!("{FAKE_MODEL_ADDR}/32"),
            "dev",
            FAKE_IF,
        ]),
        ip(&["link", "set", FAKE_IF, "up"]),
    ]
}

/// Docker sets the FORWARD policy to DROP and runs `DOCKER-USER` first, for traffic that is
/// not its own. The namespace stub's upstream queries enter through the veth and leave through
/// the host interface, neither of which is a Docker bridge, so they need narrow accepts there:
/// the stub's DNS out, and the replies back. `verb` is `-I` or `-D`.
pub fn forward_rules(verb: &str) -> Vec<Vec<String>> {
    let rule = |parts: &[&str]| {
        let mut v = vec![verb.to_owned(), "DOCKER-USER".to_owned()];
        v.extend(parts.iter().map(|p| (*p).to_owned()));
        v
    };
    let stub = STUB_ADDR.to_string();
    vec![
        rule(&[
            "-i", HOST_IF, "-s", &stub, "-p", "udp", "--dport", "53", "-j", "ACCEPT",
        ]),
        rule(&[
            "-i", HOST_IF, "-s", &stub, "-p", "tcp", "--dport", "53", "-j", "ACCEPT",
        ]),
        rule(&[
            "-o",
            HOST_IF,
            "-d",
            &stub,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]),
    ]
}

/// Creates the namespace and checks the host reaches the stub's address.
pub fn prepare() -> Result<()> {
    teardown::stalls_to_error(&remove())?;
    for args in prepare_commands() {
        cmd::stdout(Command::new("ip").args(&args))?;
    }
    for args in forward_rules("-I") {
        cmd::stdout(Command::new("iptables").args(&args))?;
    }
    let ping = cmd::output(Command::new("ping").args(["-c1", "-W2", &STUB_ADDR.to_string()]))?;
    if ping.status.success() {
        Ok(())
    } else {
        Err(XtaskError::E2e(format!(
            "the DNS namespace at {STUB_ADDR} does not answer a ping"
        )))
    }
}

/// The commands that delete what [`prepare`] made, 30 s each: the forward rules, the
/// namespace, and the two interfaces.
pub fn remove_steps() -> Vec<Step> {
    let mut steps: Vec<Step> = forward_rules("-D")
        .iter()
        .map(|rule| {
            let mut argv = vec!["iptables"];
            argv.extend(rule.iter().map(String::as_str));
            Step::new(&argv, 30)
        })
        .collect();
    steps.push(Step::new(&["ip", "netns", "del", NAMESPACE], 30));
    steps.push(Step::new(&["ip", "link", "del", HOST_IF], 30));
    steps.push(Step::new(&["ip", "link", "del", FAKE_IF], 30));
    steps
}

/// [`remove`] through `run`: the stalls, one line each.
#[must_use]
pub fn remove_with(run: &Runner<'_>) -> Vec<String> {
    run_steps(&remove_steps(), run)
}

/// Deletes what [`prepare`] made, with time limits; missing pieces are fine. The stalls, one
/// line each.
#[must_use]
pub fn remove() -> Vec<String> {
    remove_with(&teardown::real())
}

#[cfg(test)]
mod tests {
    use super::{HOST_IF, NAMESPACE, STUB_ADDR, forward_rules, prepare_commands};

    #[test]
    fn namespace_commands_are_ordered_and_route_both_ways() {
        let lines: Vec<String> = prepare_commands().iter().map(|c| c.join(" ")).collect();
        assert_eq!(lines.first().unwrap(), &format!("netns add {NAMESPACE}"));
        let at = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        // The pair exists before either end is configured, and the host reaches the stub by a
        // /32 route while the namespace's default goes back through the host.
        assert!(at("type veth") < at(&format!("addr add 198.18.0.1/32 dev {HOST_IF}")));
        assert!(at("link set fe2e-n netns") < at(&format!("addr add {STUB_ADDR}/32")));
        assert!(
            lines
                .iter()
                .any(|l| l == &format!("route add {STUB_ADDR}/32 dev {HOST_IF}"))
        );
        assert!(lines.iter().any(|l| l.contains("default via 198.18.0.1")));
        // The fake model server's own address, on a dummy interface.
        assert!(lines.iter().any(|l| l == "link add fe2e-fake type dummy"));
        assert!(
            lines
                .iter()
                .any(|l| l == "addr add 198.19.0.10/32 dev fe2e-fake")
        );
    }

    #[test]
    fn the_namespace_stub_may_cross_dockers_forward_chain() {
        let rules: Vec<String> = forward_rules("-I").iter().map(|r| r.join(" ")).collect();
        // Out: only its DNS, over UDP and TCP. Back: only replies of those flows.
        assert_eq!(rules.len(), 3);
        assert!(rules[0].contains("-i fe2e-h -s 198.18.0.53 -p udp --dport 53"));
        assert!(rules[1].contains("-p tcp --dport 53"));
        assert!(
            rules[2].contains("-o fe2e-h -d 198.18.0.53")
                && rules[2].contains("ESTABLISHED,RELATED")
        );
        assert!(
            rules
                .iter()
                .all(|r| r.starts_with("-I DOCKER-USER ") && r.ends_with("-j ACCEPT"))
        );
        // Removal is the same rules with -D.
        assert!(forward_rules("-D").iter().all(|r| r[0] == "-D"));
    }
}
