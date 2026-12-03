//! The security fixture cases (`tests/vectors/security/cases.json`, design/01 §3.4 and the
//! T-POL vectors): each applies text edits to worked example A, may add server inputs, and
//! lists the `(code, file, line, column)` of every error, and of every warning when given.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use fort_core::toolhost::HostOrNet;
use serde::Deserialize;

use crate::compile::{DnsCheck, DnsError, compile};
use crate::compile_tests::{Edit, add_egress, local_env, server_env, source, with_server};
use crate::diag::{Diagnostic, Severity};

type Found = (String, String, u32, u32);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    test: String,
    edits: Vec<Edit>,
    #[serde(default)]
    server: Option<ServerInputs>,
    expect: Vec<Found>,
    #[serde(default)]
    warnings: Option<Vec<Found>>,
}

/// Overrides of `server_env()`: registered providers and their endpoints, stored secrets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerInputs {
    #[serde(default)]
    providers: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    secrets: Option<Vec<String>>,
    #[serde(default)]
    provider_env: Option<BTreeMap<String, Vec<String>>>,
}

fn endpoint(s: &str) -> HostOrNet {
    if let Ok(ip) = s.parse::<IpAddr>() {
        HostOrNet::Ip(ip)
    } else if let Ok(net) = s.parse() {
        HostOrNet::Net(net)
    } else {
        HostOrNet::Host(s.parse().unwrap())
    }
}

fn diagnostics(case: &Case) -> Vec<Diagnostic> {
    let env = match &case.server {
        None => local_env(),
        Some(inputs) => {
            let mut server = server_env();
            if let Some(providers) = &inputs.providers {
                let registered = providers
                    .iter()
                    .map(|(name, ends)| {
                        (
                            name.parse().unwrap(),
                            ends.iter().map(|e| endpoint(e)).collect(),
                        )
                    })
                    .collect();
                server.registered_providers =
                    BTreeMap::from([("sre".parse().unwrap(), registered)]);
            }
            if let Some(names) = &inputs.provider_env {
                let registered = names
                    .iter()
                    .map(|(p, ns)| {
                        (
                            p.parse().unwrap(),
                            ns.iter().map(|n| n.parse().unwrap()).collect(),
                        )
                    })
                    .collect();
                server.registered_provider_env =
                    BTreeMap::from([("sre".parse().unwrap(), registered)]);
            }
            if let Some(secrets) = &inputs.secrets {
                let stored: BTreeSet<_> = secrets.iter().map(|s| s.parse().unwrap()).collect();
                server.tool_secrets = BTreeMap::from([("sre".parse().unwrap(), stored)]);
            }
            with_server(server)
        }
    };
    let (_dir, src) = source(&case.edits);
    match compile(&src, &env) {
        Ok(c) => c.warnings,
        Err(d) => d,
    }
}

fn found(diags: &[Diagnostic], severity: Severity) -> Vec<Found> {
    crate::compile_tests::found(diags, severity)
}

fn run(test: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/security/cases.json");
    let cases: Vec<Case> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mine: Vec<&Case> = cases.iter().filter(|c| c.test == test).collect();
    assert!(!mine.is_empty(), "no cases for {test}");
    for case in mine {
        let diags = diagnostics(case);
        assert_eq!(
            found(&diags, Severity::Error),
            case.expect,
            "{}: {diags:#?}",
            case.name
        );
        if let Some(warnings) = &case.warnings {
            assert_eq!(&found(&diags, Severity::Warning), warnings, "{}", case.name);
        }
    }
}

#[test]
fn every_case_has_a_test() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/security/cases.json");
    let cases: Vec<Case> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let known = [
        "pol_007",
        "pol_007_h",
        "pol_007_i",
        "pol_007_ipv4_space_in_ipv6",
        "pol_013",
        "pol_014",
        "pol_015",
        "env",
        "refs",
        "prv_006",
        "prv_001_optout",
    ];
    for c in &cases {
        assert!(known.contains(&c.test.as_str()), "{}: {}", c.name, c.test);
    }
}

#[test]
fn pol_007_governed_backend_overlap() {
    // contract: POL-007 (T-POL-007-a…g: egress that overlaps a governed backend, in any
    // project, on overlapping ports is E0601 at the host or `allowed_ips` entry)
    run("pol_007");
}

#[test]
fn pol_007_h_provider_backend_overlap() {
    // contract: POL-007 (T-POL-007-h: a registered endpoint of a declared provider that overlaps
    // a backend declared in the bundle, in any project, is E0602, with no forbidden backends
    // given by the server)
    run("pol_007_h");
}

#[test]
fn prv_006_compile_env_collision() {
    // contract: PRV-006 (two declared providers sharing an env name is E0608 at the second)
    run("prv_006");
}

#[test]
fn prv_001_optout_env_reserved() {
    // contract: PRV-001 (the anthropic opt-out names in the agent's env are E0605 when it
    // declares a provider registered at `api.anthropic.com`)
    run("prv_001_optout");
}

#[test]
fn pol_007_i_provider_endpoint_forbidden() {
    // contract: POL-007 (T-POL-007-i, PRV-010, R81: a declared provider endpoint in the tools
    // subnet, docker0, loopback or the relay host is E0606 at the provider name)
    run("pol_007_i");
}

#[test]
fn pol_007_ipv4_space_in_ipv6() {
    // contract: POL-007 (R88: IPv6 nets holding IPv4 space are reserved, and implicit
    // server-side, when that space is)
    run("pol_007_ipv4_space_in_ipv6");
}

#[test]
fn pol_013_provider_host_overlap() {
    // contract: POL-013 (T-POL-013-a: egress to a provider host, declared or not, is E0603)
    run("pol_013");
}

#[test]
fn pol_014_protocol_and_relay_host() {
    // contract: POL-014 (T-POL-014-a: `protocol: mcp` is E0604; egress to the relay host E0607)
    run("pol_014");
}

#[test]
fn pol_015_regex_bounds() {
    // contract: POL-015 (T-POL-015-a: backreference, look-around, over-long or over-size
    // patterns are E0502 at the predicate; nested quantifiers compile)
    run("pol_015");
}

#[test]
fn env_names_and_values() {
    // design/01 §2.4.3: reserved env names and placeholder values are
    // E0605, secret-looking names W0101, at the entry.
    run("env");
}

#[test]
fn diagnostics_point_at_the_entry() {
    // design/01 §2.11: references, kinds and lints point at their entry:
    // E0401, E0403, E0406, E0407, E0504, W0406, W0602.
    run("refs");
}

/// `sneaky.example.com` resolves into the ops backend CIDR, `fails.example.com` times out,
/// everything else is public.
struct Fixed;

impl DnsCheck for Fixed {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        match host {
            "fails.example.com" => Err(DnsError::Timeout),
            "sneaky.example.com" => Ok(vec![
                "93.184.216.34".parse().unwrap(),
                "10.20.9.9".parse().unwrap(),
            ]),
            _ => Ok(vec!["93.184.216.34".parse().unwrap()]),
        }
    }
}

#[test]
fn w0603_hostname_resolving_into_a_backend() {
    // contract: POL-007 (design/01 §3.4: a hostname resolving into a backend CIDR is W0603; a
    // failed lookup reports nothing)
    let edits = [add_egress(
        "  - name: sneaky\n    host: sneaky.example.com\n    ports: [443]\n    protocol: tcp\n  - name: down\n    host: fails.example.com\n    ports: [443]\n    protocol: tcp\n",
    )];
    let mut server = server_env();
    server.dns = Some(Arc::new(Fixed));
    let (_dir, src) = source(&edits);
    let c = compile(&src, &with_server(server)).unwrap();
    let file = crate::compile_tests::AGENT.to_owned();
    assert_eq!(
        found(&c.warnings, Severity::Warning),
        [("W0603".to_owned(), file, 19, 11)]
    );
}
