//! What the installed machine is configured to do (SEC-003, SEC-006, SEC-009): the policy
//! OpenShell actually holds for each sandbox, and the images Fort pins. The policy is read with
//! `grpcurl` and `GetSandboxPolicyStatus` only (impl-plan §12); an unread policy is never clean.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::steplog::step;
use crate::world::world;

/// The relay's host in compiled policies (`fort-openshell` compile host settings).
pub const RELAY_HOST: &str = "host.openshell.internal";
/// The one method the reader can call.
pub const STATUS_METHOD: &str = "openshell.v1.OpenShell/GetSandboxPolicyStatus";
const CA: &str = fort_config::keys::OPENSHELL_CA_CERT;
const CERT: &str = fort_config::keys::OPERATOR_CERT;
const KEY: &str = fort_config::keys::OPERATOR_KEY;
const FORTD_TOML: &str = "/etc/fort/fortd.toml";

/// Why the installed policy could not be read; each fails the scan.
#[derive(Debug, PartialEq, Eq)]
pub enum ScanError {
    ReaderMissing,
    Failed {
        code: Option<i32>,
    },
    Unauthenticated,
    Unparseable,
    NoPolicy,
    /// The revision read is not the one the sandbox has loaded and enforces.
    NotActive,
    BadName(String),
    NoGateway,
}

/// The read-only policy reader: one `grpcurl` invocation of [`STATUS_METHOD`].
pub struct PolicyReader {
    pub program: PathBuf,
    pub repo: PathBuf,
    pub gateway: String,
}

/// fortd's `[openshell] endpoint`, without its scheme.
pub fn gateway_of(fortd_toml: &str) -> Option<String> {
    let mut section = "";
    for line in fortd_toml.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if section == "[openshell]"
            && let Some(v) = line.strip_prefix("endpoint")
            && let Some(v) = v.trim_start().strip_prefix('=')
        {
            let v = v.trim().trim_matches('"');
            return Some(v.strip_prefix("https://").unwrap_or(v).to_owned());
        }
    }
    None
}

fn valid_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl PolicyReader {
    /// The staged `grpcurl` against the gateway fortd uses.
    pub fn installed(repo: &Path) -> Result<Self, ScanError> {
        let toml = std::fs::read_to_string(FORTD_TOML).map_err(|_| ScanError::NoGateway)?;
        Ok(Self {
            program: "grpcurl".into(),
            repo: repo.to_owned(),
            gateway: gateway_of(&toml).ok_or(ScanError::NoGateway)?,
        })
    }

    /// The argument list; names outside `[A-Za-z0-9._-]{1,128}` are refused.
    pub fn args(&self, sandbox: &str, workspace: &str) -> Result<Vec<String>, ScanError> {
        for n in [sandbox, workspace] {
            if !valid_name(n) {
                return Err(ScanError::BadName(n.to_owned()));
            }
        }
        let body = json!({"sandbox": sandbox, "workspace_scope": {"workspace": workspace}});
        let protos = self.repo.join("third_party/openshell/proto");
        Ok([
            "-emit-defaults",
            "-cacert",
            CA,
            "-cert",
            CERT,
            "-key",
            KEY,
            "-authority",
            "localhost",
            "-import-path",
            &protos.to_string_lossy(),
            "-proto",
            "openshell.proto",
            "-d",
            &body.to_string(),
            &self.gateway,
            STATUS_METHOD,
        ]
        .map(str::to_owned)
        .to_vec())
    }

    /// The whole `GetSandboxPolicyStatusResponse` (version 0: the latest revision).
    pub fn status(&self, sandbox: &str, workspace: &str) -> Result<Value, ScanError> {
        let args = self.args(sandbox, workspace)?;
        let out = match Command::new(&self.program).args(&args).output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ScanError::ReaderMissing);
            }
            Err(_) => return Err(ScanError::Failed { code: None }),
        };
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("Code: Unauthenticated") || err.contains("Code: PermissionDenied") {
                return Err(ScanError::Unauthenticated);
            }
            return Err(ScanError::Failed {
                code: out.status.code(),
            });
        }
        match serde_json::from_slice::<Value>(&out.stdout) {
            Ok(v) if v.is_object() => Ok(v),
            _ => Err(ScanError::Unparseable),
        }
    }

    /// `revision.policy`, which must show what the forced values are about (the vacuity check).
    pub fn installed_policy(&self, sandbox: &str, workspace: &str) -> Result<Value, ScanError> {
        policy_of(&self.status(sandbox, workspace)?)
    }
}

/// `revision.policy` of a status response, or `NoPolicy` when it shows no endpoint with both
/// `enforcement` and `tls`, or no middleware; `NotActive` unless the revision is the loaded one
/// the sandbox enforces (`status` LOADED and `version` = `activeVersion`, which is nonzero).
pub fn policy_of(status: &Value) -> Result<Value, ScanError> {
    let (version, active) = (&status["revision"]["version"], &status["activeVersion"]);
    let loaded = status["revision"]["status"] == "POLICY_STATUS_LOADED";
    if !loaded || version != active || active.as_u64().is_none_or(|v| v == 0) {
        return Err(ScanError::NotActive);
    }
    let policy = status
        .pointer("/revision/policy")
        .filter(|p| p.is_object())
        .ok_or(ScanError::NoPolicy)?;
    let shows = endpoints(policy)
        .iter()
        .any(|(_, e)| e.get("enforcement").is_some() && e.get("tls").is_some());
    let middleware = policy["networkMiddlewares"]
        .as_object()
        .is_some_and(|m| !m.is_empty());
    if shows && middleware {
        Ok(policy.clone())
    } else {
        Err(ScanError::NoPolicy)
    }
}

/// Every endpoint, with `<rule>[<i>] <host>` naming it.
fn endpoints(policy: &Value) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    for (rule, r) in policy["networkPolicies"].as_object().into_iter().flatten() {
        for (i, e) in r["endpoints"].as_array().into_iter().flatten().enumerate() {
            out.push((
                format!("{rule}[{i}] {}", e["host"].as_str().unwrap_or("")),
                e,
            ));
        }
    }
    out
}

/// What an endpoint field must hold (POL-019).
enum Must {
    OneOf(&'static [&'static str]),
    False,
}

/// The forced values, by `ProtoJSON` field (`UNSPECIFIED` enforcement means log and allow). An
/// absent value fails `OneOf` and `False`: `-emit-defaults` prints both.
const FORCED: &[(&str, Must)] = &[
    (
        "enforcement",
        Must::OneOf(&["NETWORK_ENFORCEMENT_MODE_ENFORCE"]),
    ),
    // An allow-list, not "not SKIP": UNSPECIFIED is the only mode that is neither forbidden
    // (SKIP) nor rejected by OpenShell's validation (TERMINATE, PASSTHROUGH).
    ("tls", Must::OneOf(&["NETWORK_TLS_MODE_UNSPECIFIED"])),
    ("allowUninspectedCredentials", Must::False),
];

fn holds(v: Option<&Value>, must: &Must) -> bool {
    match must {
        Must::OneOf(ok) => v.and_then(Value::as_str).is_some_and(|s| ok.contains(&s)),
        Must::False => v == Some(&Value::Bool(false)),
    }
}

/// `params.name` matcher values that are not exact tool names.
fn tool_globs(params: &Value) -> Vec<String> {
    let m = &params["name"];
    let mut values: Vec<&str> = m["glob"].as_str().into_iter().collect();
    values.extend(
        m["any"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    );
    values
        .into_iter()
        .filter(|v| v.contains(['*', '?', '[', ']', '{', '}']))
        .map(str::to_owned)
        .collect()
}

/// Every POL-019 finding in a policy, one string each (`<field>=<value> at <endpoint>`).
pub fn normalise(policy: &Value) -> Vec<String> {
    let mut found = Vec::new();
    for (at, e) in endpoints(policy) {
        for (field, must) in FORCED {
            if !holds(e.get(*field), must) {
                let v = e.get(*field).unwrap_or(&Value::Null);
                found.push(format!("{field}={v} at {at}"));
            }
        }
        if matches!(e["host"].as_str(), Some("*" | "**")) {
            found.push(format!("host wildcard at {at}"));
        }
        if e["protocol"] == "mcp" {
            if e.pointer("/mcp/strictToolNames") != Some(&Value::Bool(true)) {
                found.push(format!("mcp.strictToolNames not true at {at}"));
            }
            if e.pointer("/mcp/allowAllKnownMcpMethods") != Some(&Value::Bool(false)) {
                found.push(format!("mcp.allowAllKnownMcpMethods not false at {at}"));
            }
        }
        let rules = e["rules"].as_array().into_iter().flatten();
        let denies = e["denyRules"].as_array().into_iter().flatten();
        let params = rules
            .map(|r| &r["allow"]["params"])
            .chain(denies.map(|r| &r["params"]));
        for g in params.flat_map(tool_globs) {
            found.push(format!("params.name {g} at {at}"));
        }
    }
    for (name, m) in policy["networkMiddlewares"]
        .as_object()
        .into_iter()
        .flatten()
    {
        // An allow-list (design/12 §5 forces fail_closed): the proto's default, the empty
        // string, means fail_closed; any other value, a misspelling included, is a finding.
        let on_error = m.get("onError").and_then(Value::as_str).unwrap_or("");
        if !matches!(on_error, "fail_closed" | "") {
            found.push(format!("onError={on_error:?} at middleware {name}"));
        }
    }
    found
}

/// How many MCP endpoints `policy` has (the positive control of the MCP scans: an empty read
/// must not pass them).
pub fn mcp_endpoints(policy: &Value) -> usize {
    endpoints(policy)
        .into_iter()
        .filter(|(_, e)| e["protocol"] == "mcp")
        .count()
}

/// `protocol: mcp` endpoints whose host is not the relay (POL-014).
pub fn mcp_outside_relay(policy: &Value, relay_host: &str) -> Vec<String> {
    endpoints(policy)
        .into_iter()
        .filter(|(_, e)| e["protocol"] == "mcp" && e["host"] != relay_host)
        .map(|(at, _)| at)
        .collect()
}

/// The image keys of `gateway.toml` (`fort-openshell`'s render of the docker driver).
pub const GATEWAY_IMAGES: [&str; 3] =
    ["default_image", "sandbox_runtime_image", "supervisor_image"];

/// Each of [`GATEWAY_IMAGES`] and its value; a key that is missing or given twice is an error.
pub fn gateway_images(toml: &str) -> Result<Vec<(String, String)>, String> {
    let mut found = Vec::new();
    for key in GATEWAY_IMAGES {
        let values: Vec<&str> = toml
            .lines()
            .filter_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix('='))
            .map(|v| v.trim().trim_matches('"'))
            .collect();
        match values[..] {
            [v] => found.push((key.to_owned(), v.to_owned())),
            _ => return Err(format!("gateway.toml has {} `{key}` lines", values.len())),
        }
    }
    Ok(found)
}

/// Whether an image reference is not pinned: it must end in `@sha256:<64 lowercase hex>` (SEC-009).
pub fn unpinned(reference: &str) -> bool {
    let digest = reference.rsplit_once("@sha256:").map(|(_, d)| d);
    !digest
        .is_some_and(|d| d.len() == 64 && d.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// `imageDigest` of every item of `list[key]` (`fort agent list` / `fort tool list`, proto JSON):
/// `(name, reference)`; an item without one is returned with `""`, which [`unpinned`] fails.
pub fn listed_images(list: &Value, key: &str) -> Vec<(String, String)> {
    let items = list[key].as_array().into_iter().flatten();
    let s = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
    items.map(|i| (s(i, "name"), s(i, "imageDigest"))).collect()
}

/// The first non-empty string under any of `keys` anywhere in `v` (proto JSON in either case).
pub fn find_str(v: &Value, keys: &[&str]) -> Option<String> {
    match v {
        Value::Object(m) => keys
            .iter()
            .find_map(|k| m.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
            .map(str::to_owned)
            .or_else(|| m.values().find_map(|c| find_str(c, keys))),
        Value::Array(items) => items.iter().find_map(|c| find_str(c, keys)),
        _ => None,
    }
}

/// `(sandbox, workspace)` of `project/agent`: the sandbox from `fort agent get`, the workspace
/// from `fort project get` (an agent has no workspace of its own).
/// Right after a fortd or agent restart the agent may have no sandbox yet (VM run 9, threat
/// 22), so this waits up to 3 minutes for one.
pub fn sandbox_of(agent: &str) -> (String, String) {
    let w = world();
    let mut sandbox = None;
    crate::world::until(
        std::time::Duration::from_mins(3),
        &format!("{agent}'s sandbox"),
        || {
            let a = w.json(&["agent", "get", agent]);
            sandbox = find_str(&a, &["sandbox_name", "sandboxName"]);
            sandbox.is_some()
        },
    );
    let sandbox = sandbox.expect("the agent's sandbox");
    let project = agent.split('/').next().unwrap_or("");
    let p = w.json(&["project", "get", project]);
    let ws = find_str(&p, &["workspace"]).expect("the project's workspace");
    (sandbox, ws)
}

/// `GetSandboxPolicyStatus` of `project/agent`'s sandbox; a read failure fails the test.
pub fn status_of(agent: &str) -> Value {
    let reader = PolicyReader::installed(&world().root).expect("the policy reader");
    let (sandbox, ws) = sandbox_of(agent);
    reader
        .status(&sandbox, &ws)
        .unwrap_or_else(|e| panic!("{agent}: the policy status was not read: {e:?}"))
}

/// The installed policy of every applied agent, each read through the reader.
fn installed_policies() -> Vec<(String, Value)> {
    let reader = PolicyReader::installed(&world().root).expect("the policy reader");
    agent_names()
        .into_iter()
        .map(|agent| {
            let (sandbox, ws) = sandbox_of(&agent);
            let policy = reader
                .installed_policy(&sandbox, &ws)
                .unwrap_or_else(|e| panic!("{agent}: the installed policy was not read: {e:?}"));
            (agent, policy)
        })
        .collect()
}

/// Every applied agent, as `project/agent` (`fort agent list`); none fails the test.
pub fn agent_names() -> Vec<String> {
    let list = world().json(&["agent", "list"]);
    let items = list.as_array().or_else(|| list["agents"].as_array());
    let names: Vec<String> = items
        .into_iter()
        .flatten()
        .map(|a| {
            let project = find_str(a, &["project_name", "projectName"]).unwrap_or_default();
            format!("{project}/{}", find_str(a, &["name"]).unwrap_or_default())
        })
        .collect();
    assert!(!names.is_empty(), "no applied agent");
    names
}

// contract: SEC-003
// contract: POL-019
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_003_compiled_policies_on_disk_have_no_fail_open() {
    let _step = step("sec_003_compiled_policies_on_disk_have_no_fail_open");
    for (agent, policy) in installed_policies() {
        let bad = normalise(&policy);
        assert!(bad.is_empty(), "{agent}: {bad:?}");
    }
}

// contract: SEC-006
// contract: POL-014
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_006_runtime_no_mcp_outside_relay() {
    let _step = step("sec_006_runtime_no_mcp_outside_relay");
    let mut seen = 0;
    for (agent, policy) in installed_policies() {
        seen += mcp_endpoints(&policy);
        let outside = mcp_outside_relay(&policy, RELAY_HOST);
        assert!(
            outside.is_empty(),
            "{agent}: MCP outside the relay: {outside:?}"
        );
    }
    assert!(seen > 0, "no MCP endpoint in any installed policy");
}

// contract: SEC-009
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_009_digests_everywhere() {
    let _step = step("sec_009_digests_everywhere");
    let w = world();
    let gateway = std::fs::read_to_string("/etc/openshell/gateway.toml").expect("gateway.toml");
    let mut refs = gateway_images(&gateway).unwrap_or_else(|e| panic!("{e}"));
    let agents = listed_images(&w.json(&["agent", "list"]), "agents");
    let tools = listed_images(&w.json(&["tool", "list"]), "toolServers");
    // Positive control: the lists hold the fixture's agents and both tool servers.
    assert!(
        agents.len() >= 5 && tools.len() >= 2,
        "{agents:?} {tools:?}"
    );
    refs.extend(agents.into_iter().chain(tools));
    let bad: Vec<_> = refs.iter().filter(|(_, r)| unpinned(r)).collect();
    assert!(bad.is_empty(), "image references without a digest: {bad:?}");
}

// contract: POL-006
// contract: POL-014
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_01_mcp_only_via_relay() {
    let _step = step("threat_01_mcp_only_via_relay");
    // MCP egress to a host that is not the relay is refused at compile (E0604); the same entry
    // as plain TCP compiles (the positive control). An IP literal (TEST-NET-2), so apply's
    // W0603 lookup of exact names does not leave the e2e egress allowlist (VM run 9).
    let egress = |p: &str| {
        format!("egress:\n  - {{ name: mcp, host: 198.51.100.21, ports: [443], protocol: {p} }}\n")
    };
    crate::world::refused_at_compile("mcp-egress", &egress("mcp"), &egress("tcp"), "E0604");
    let mut seen = 0;
    for (agent, policy) in installed_policies() {
        seen += mcp_endpoints(&policy);
        let outside = mcp_outside_relay(&policy, RELAY_HOST);
        assert!(
            outside.is_empty(),
            "{agent}: MCP outside the relay: {outside:?}"
        );
    }
    assert!(seen > 0, "no MCP endpoint in any installed policy");
}

// contract: POL-019
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_02_no_tls_skip() {
    let _step = step("threat_02_no_tls_skip");
    for (agent, policy) in installed_policies() {
        let bad: Vec<_> = normalise(&policy)
            .into_iter()
            .filter(|f| f.starts_with("tls=") || f.starts_with("allowUninspected"))
            .collect();
        assert!(bad.is_empty(), "{agent}: {bad:?}");
    }
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
