//! Placeholder rendering and the bundle layers; the suite's driver scripts against the shared
//! driver's Rust side; Claude Code run parsing.

use std::collections::BTreeMap;
use std::path::Path;

use crate::fixtures::{
    BADPIN, V1, V2, VTX, apply_args, dir, fill, lookup_of, render_into, runs_driver,
};

fn vars() -> BTreeMap<&'static str, String> {
    BTreeMap::from([
        ("IMAGE_AGENT", "fort-e2e/agent@sha256:aa".to_owned()),
        ("IMAGE_TOOL", "fort-e2e/tool@sha256:bb".to_owned()),
        ("IMAGE_DRIVER", "fort-e2e/driver@sha256:cc".to_owned()),
        ("FAKE_IP", "198.19.0.10".to_owned()),
    ])
}

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[test]
fn placeholders_are_filled_and_an_unknown_one_fails() {
    assert_eq!(
        fill("image: ${IMAGE_TOOL}\n", &vars()).unwrap(),
        "image: fort-e2e/tool@sha256:bb\n"
    );
    assert!(
        fill("x: ${IMAGE_NOPE}", &vars())
            .unwrap_err()
            .contains("IMAGE_NOPE")
    );
    assert!(fill("x: ${IMAGE_TOOL", &vars()).is_err());
    assert_eq!(fill("no placeholders", &vars()).unwrap(), "no placeholders");
}

#[test]
fn every_bundle_renders_with_its_layers() {
    let tmp = std::env::temp_dir().join(format!("fort-e2e-fixtures-{}", std::process::id()));
    for (n, layers) in [V1, V2, BADPIN, VTX].iter().enumerate() {
        let out = tmp.join(n.to_string());
        render_into(&dir(&root()), layers, &vars(), &out).unwrap();
        let agents = out.join("projects/e2e/agents");
        let drv = std::fs::read_to_string(agents.join("drv.yaml")).unwrap();
        assert!(drv.contains("image: fort-e2e/driver@sha256:cc") && !drv.contains("${"));
        let prov = std::fs::read_to_string(agents.join("prov.yaml")).unwrap();
        assert_eq!(
            prov.contains(&format!("host: {}", crate::ctx::EGRESS_HOST)),
            *layers != V1,
            "{layers:?}"
        );
        assert_eq!(
            out.join("projects/e2e/tool-servers/badpin.yaml").exists(),
            *layers == BADPIN
        );
        assert_eq!(agents.join("vtx.yaml").exists(), *layers == VTX);
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn the_suite_driver_scripts_are_format_version_1() {
    for name in ["governed_call", "allow_deny_ask", "retry_danger"] {
        let text =
            std::fs::read_to_string(dir(&root()).join("driver").join(format!("{name}.json")))
                .unwrap();
        let script = crate::driver::Script::from_json(&text).unwrap();
        assert!(script.to_json().contains("\"server\":\"echo\""), "{name}");
    }
    let shared = root().join("tests/e2e/common/driver/scripts/handshake.json");
    crate::driver::Script::from_json(&std::fs::read_to_string(shared).unwrap()).unwrap();
}

#[test]
fn a_claude_code_run_is_read_from_stream_json_and_its_debug_log() {
    let out = concat!(
        r#"{"type":"system","subtype":"init","tools":["Bash","mcp__echo__echo"],"mcp_servers":[{"name":"echo","status":"failed"}]}"#,
        "\n",
        r#"{"type":"result","subtype":"success","result":"ok","is_error":false}"#,
    );
    let err = REAL_DEBUG[3];
    let run = crate::steps::claude::parse_run("1-0000", 5, out, err, Some(0));
    assert_eq!(
        (run.init_status.as_str(), run.text.as_str(), run.exit),
        ("failed", "ok", Some(0))
    );
    assert!(run.tools.iter().any(|t| t == "mcp__echo__echo"));
    assert!(run.error_codes.contains("arc_stop_agent") && run.error_codes.contains("-32050"));
}

#[test]
fn only_drv_runs_the_driver_image() {
    // contract: TLH-003
    assert!(runs_driver(&root(), "drv").unwrap());
    for agent in ["prov", "cc", "cctel", "vtx"] {
        assert!(!runs_driver(&root(), agent).unwrap(), "{agent}");
    }
    assert!(runs_driver(&root(), "nobody").is_err());
}

#[test]
fn the_fixed_dns_answers_are_the_fake_providers_and_never_an_allow() {
    // contract: ARC-006
    let suite = root().join("tests/e2e/enforcement");
    let text = std::fs::read_to_string(suite.join("fixed-answers.txt")).unwrap();
    let allow = std::fs::read_to_string(root().join("tests/e2e/common/allow.txt")).unwrap();
    let fixed = fort_e2e::fixed::Fixed::parse(&text, &fort_e2e::dns::Allow::parse(&allow)).unwrap();
    assert_eq!(fixed.len(), crate::ctx::PROVIDER_HOSTS.len());
    let fake: std::net::Ipv4Addr = fort_e2e::install::FAKE_MODEL_ADDR.parse().unwrap();
    for host in crate::ctx::PROVIDER_HOSTS {
        assert_eq!(fixed.get(host), Some(fake), "{host}");
    }
}

#[test]
fn the_suite_images_use_context_redirects_and_the_shared_driver_dockerfile() {
    let images = root().join("tests/e2e/enforcement/images");
    for (name, target) in [
        ("agent", "tests/e2e/fixtures/enforcement/images/agent"),
        ("tool", "tests/e2e/fixtures/enforcement/images/tool"),
        ("driver", "tests/e2e/common/driver"),
    ] {
        let context = images.join(name).join("context");
        let meta = std::fs::symlink_metadata(&context).unwrap();
        assert!(
            meta.is_file(),
            "{name}: context is a redirect file, not a link"
        );
        let text = std::fs::read_to_string(&context).unwrap();
        assert_eq!(text.trim(), target, "{name}");
        assert!(root().join(target).is_dir(), "{name}: {target} exists");
    }
    // The driver's Dockerfile is a copy of the shared one, kept byte-equal.
    let copy = std::fs::read(images.join("driver/Dockerfile")).unwrap();
    let shared = std::fs::read(root().join("tests/e2e/common/driver/Dockerfile")).unwrap();
    assert_eq!(
        copy, shared,
        "images/driver/Dockerfile matches common/driver/Dockerfile"
    );
}

#[test]
fn a_tool_lookup_tells_removed_from_a_failed_query() {
    let got = br#"{"server": {"name": "badpin", "state": "TOOL_SERVER_STATE_REMOVED"}}"#;
    assert_eq!(
        lookup_of(Some(0), got, b"").unwrap().as_deref(),
        Some("TOOL_SERVER_STATE_REMOVED")
    );
    assert_eq!(lookup_of(Some(5), b"", b"not found").unwrap(), None);
    // Anything else is an error, never a removal.
    assert!(lookup_of(Some(1), b"", b"unavailable").is_err());
    assert!(lookup_of(None, b"", b"").is_err());
    assert!(lookup_of(Some(0), b"not json", b"").is_err());
}

#[test]
fn an_apply_can_leave_the_readiness_wait_to_the_caller() {
    // contract: PRV-008 (the Vertex half: an agent that never gets Ready is `blocked: L-I9`, so
    // its apply must not fail the whole step on the readiness wait)
    assert_eq!(apply_args("/b", true), ["apply", "--yes", "--wait", "/b"]);
    assert_eq!(apply_args("/b", false), ["apply", "--yes", "/b"]);
}

/// The debug lines Claude Code 2.1.323 (`--debug-file`) wrote against an MCP server that answered
/// the handshake with ENF-024"s error (`-32050`, `data.reason_code = arc_stop_agent`), taken from
/// a real run of that binary (`claude mcp list` against a stand-in relay). The debug log carries
/// the code and the message, whose text names the reason; it does not carry `data`.
const REAL_DEBUG: [&str; 4] = [
    r#"2026-11-14T11:32:22.130Z [DEBUG] MCP server "echo": HTTP Connection failed after 17ms: Fort Warden: agent stopped (arc_stop_agent) (code: -32050, errno: none)"#,
    r#"2026-11-14T11:32:22.130Z [ERROR] MCP server "echo" ProtocolError: Fort Warden: agent stopped (arc_stop_agent)"#,
    r#"2026-11-14T11:32:22.133Z [DEBUG] MCP server "echo": Connection failed after 21ms, 21ms of it awake (-32050): Fort Warden: agent stopped (arc_stop_agent)"#,
    r#"2026-11-14T11:32:22.133Z [ERROR] MCP server "echo" Connection failed (-32050): Fort Warden: agent stopped (arc_stop_agent)"#,
];

fn stopped_run(err: &str) -> crate::steps::claude::CcRun {
    let out = r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[{"name":"echo","status":"failed"}]}"#;
    crate::steps::claude::parse_run("1-0000", 5, out, err, Some(0))
}

#[test]
fn the_stopped_window_needs_the_jsonrpc_error_code_and_its_reason() {
    // contract: ENF-024
    use crate::steps::claude::shows_stop;
    let object = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32050,"message":"agent stopped","data":{"reason_code":"arc_stop_agent"}}}"#;
    // The error object, bare or inside a debug line, passes.
    assert!(shows_stop(&stopped_run(object)));
    assert!(shows_stop(&stopped_run(&format!(
        "[DEBUG] MCP server \"echo\": response {object}"
    ))));
    // The wrong code, the wrong reason, and text that merely mentions the reason do not.
    assert!(!shows_stop(&stopped_run(
        &object.replace("-32050", "-32000")
    )));
    assert!(!shows_stop(&stopped_run(
        &object.replace("arc_stop_agent", "arc_deny_x")
    )));
    assert!(!shows_stop(&stopped_run(
        "echo said arc_stop_agent; also saw -32050 elsewhere"
    )));
    // A connected echo is not a failure, whatever the log says.
    let mut connected = stopped_run(object);
    connected.init_status = "connected".to_owned();
    assert!(!shows_stop(&connected));
}

#[test]
fn the_stopped_window_reads_the_real_debug_lines_of_a_claude_code_binary() {
    // contract: ENF-024
    use crate::steps::claude::shows_stop;
    // The lines that carry the code pass; the `ProtocolError` line (message only) does not.
    for i in [0, 2, 3] {
        assert!(shows_stop(&stopped_run(REAL_DEBUG[i])), "{}", REAL_DEBUG[i]);
    }
    assert!(!shows_stop(&stopped_run(REAL_DEBUG[1])));
    assert!(shows_stop(&stopped_run(&REAL_DEBUG.join("\n"))));
    // The same lines with another code, or another reason, do not.
    for i in [0, 3] {
        assert!(!shows_stop(&stopped_run(
            &REAL_DEBUG[i].replace("-32050", "-32000")
        )));
    }
    assert!(!shows_stop(&stopped_run(
        &REAL_DEBUG[3].replace("arc_stop_agent", "arc_deny_x")
    )));
}

#[test]
fn an_empty_set_of_allowed_paths_is_not_evidence() {
    // contract: PRV-001
    use crate::ledger::Ocsf;
    use crate::steps::claude::{allowed_paths, within_allowed};
    use std::collections::BTreeSet;
    let allowed: BTreeSet<String> = ["/v1/messages".to_owned()].into();
    assert!(within_allowed(&BTreeSet::new(), &allowed).is_err());
    assert!(within_allowed(&allowed, &allowed).is_ok());
    assert!(within_allowed(&["/api/event_logging".to_owned()].into(), &allowed).is_err());
    let ev = |sandbox: &str, host: &str, action: &str, path: &str| Ocsf {
        sandbox: sandbox.to_owned(),
        host: host.to_owned(),
        action: action.to_owned(),
        path: path.to_owned(),
        ..Ocsf::default()
    };
    let events = [
        ev("s1", "api.anthropic.com", "Allowed", "/v1/messages"),
        ev("s1", "api.anthropic.com", "Denied", "/api/event_logging"),
        ev("s2", "api.anthropic.com", "Allowed", "/v1/other"),
        ev("s1", "example.com", "Allowed", "/x"),
        ev("s1", "api.anthropic.com", "Allowed", ""),
    ];
    assert_eq!(allowed_paths(&events, "s1"), allowed);
    assert!(allowed_paths(&[], "s1").is_empty());
}

#[test]
fn a_sandbox_image_hands_its_working_directory_to_the_sandbox_user() {
    // OpenShell refuses ("Image workspace validation failed") an image whose working directory
    // the sandbox user cannot use; WORKDIR makes it root's. The agent and the shared driver run
    // as sandboxes, so each chowns it to its USER before the USER line.
    for file in [
        "tests/e2e/enforcement/images/agent/Dockerfile",
        "tests/e2e/common/driver/Dockerfile",
    ] {
        let text = std::fs::read_to_string(root().join(file)).unwrap();
        let line = |prefix: &str| text.lines().position(|l| l.starts_with(prefix));
        let (workdir, chown, user) = (
            line("WORKDIR /app"),
            line("RUN chown 10001:10001 /app"),
            line("USER 10001:10001"),
        );
        assert!(
            matches!((workdir, chown, user), (Some(w), Some(c), Some(u)) if w < c && c < u),
            "{file}: WORKDIR, then chown of it, then USER"
        );
    }
}

#[test]
fn the_model_ca_is_in_the_supervisor_image_and_in_no_committed_image() {
    // The sandbox proxy checks a provider's certificate against its SUPERVISOR image's trust
    // store, so `cargo xtask e2e` derives a supervisor image with the run's CA (the marker asks
    // for it). The suite's own images carry no CA, and nothing of it is committed.
    let root = root();
    assert!(root.join("tests/e2e/enforcement/model-ca").is_file());
    for file in [
        "tests/e2e/enforcement/images/agent/Dockerfile",
        "tests/e2e/enforcement/images/driver/Dockerfile",
        "tests/e2e/common/driver/Dockerfile",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        assert!(
            !text.contains("model-ca") && !text.contains("update-ca-certificates"),
            "{file}"
        );
    }
    let ignore = std::fs::read_to_string(root.join(".gitignore")).unwrap();
    assert!(!ignore.contains("model-ca"));
}

#[test]
fn the_egress_entry_resolves_on_the_host_to_an_address_nothing_lets_through() {
    // SPA-643: `/etc/hosts` answers the entry so fortd's W0603 lookup never reaches DNS. The
    // address must route nowhere, must not be the self-test's probe (whose records the runner
    // subtracts), must not be allowed, and no tool server may hold a backend W0603 could warn on.
    let addr: std::net::Ipv4Addr = crate::ctx::EGRESS_ADDR.parse().unwrap();
    assert_eq!(addr.octets()[..3], [198, 51, 100], "TEST-NET-2");
    assert!(!fort_e2e::selftest::PROBE_ADDR.starts_with("198.51.100."));
    let allow = std::fs::read_to_string(root().join("tests/e2e/common/allow.txt")).unwrap();
    assert!(!allow.contains(crate::ctx::EGRESS_ADDR));
    assert!(!allow.contains(crate::ctx::EGRESS_HOST));
    let fixed = std::fs::read_to_string(root().join("tests/e2e/enforcement/fixed-answers.txt"));
    assert!(!fixed.unwrap().contains(crate::ctx::EGRESS_HOST));
    for layer in ["policy", "policy-badpin"] {
        let servers = dir(&root()).join(layer).join("projects/e2e/tool-servers");
        for f in std::fs::read_dir(&servers).unwrap() {
            let text = std::fs::read_to_string(f.unwrap().path()).unwrap();
            assert!(
                text.contains("backends: []"),
                "{layer}: a tool server has backends"
            );
        }
    }
}
