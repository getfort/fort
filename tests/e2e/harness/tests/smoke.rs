//! The smoke suite (task M18a): install, `fort doctor`, the listeners snapshot, a lifecycle
//! under the guard, and the egress verdict. Run only by `cargo xtask e2e --suite smoke`, as
//! root on a disposable machine, with the egress guard up and the staged files named in
//! `FORT_E2E_*`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support: a failed step fails the test"
)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fort_e2e::apply::{self, Applier};
use fort_e2e::cli::{Cli, host, host_stdout};
use fort_e2e::listeners::{self, Expect};
use fort_e2e::{install, ready, selftest};

#[path = "../../common/mod.rs"]
mod common;

use common::data::{EXPECTED_TCP, EXPECTED_UNIX, FORT_PORTS, TELEMETRY_HOSTS};

#[path = "smoke/step_up.rs"]
mod step_up;

/// The person who confirms widening applies: their OS user and the IdP `sub` they sign in as.
const APPLIER: &str = "fort-applier";

struct Env {
    root: PathBuf,
    run: PathBuf,
    fort: String,
    tarball: PathBuf,
    images: PathBuf,
    image: String,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by cargo xtask e2e"))
}

fn env() -> Env {
    Env {
        root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."),
        run: PathBuf::from(var("FORT_E2E_RUN")),
        fort: format!("{}/fort", var("FORT_E2E_RELEASE_DIR")),
        tarball: PathBuf::from(var("FORT_E2E_TARBALL")),
        images: PathBuf::from(var("FORT_E2E_IMAGES")),
        image: var("FORT_E2E_IMAGE"),
    }
}

fn step(name: &str) {
    eprintln!("== e2e_smoke: {name}");
}

/// docker0's IPv4 address.
fn docker0_ip() -> String {
    let out =
        host_stdout("ip", &["-4", "-o", "addr", "show", "docker0"]).expect("ip addr show docker0");
    let cidr = out
        .split_whitespace()
        .skip_while(|t| *t != "inet")
        .nth(1)
        .expect("docker0 has an address");
    cidr.split('/').next().expect("an address").to_owned()
}

fn uid_of(user: &str) -> u32 {
    host_stdout("id", &["-u", user])
        .expect("id -u")
        .trim()
        .parse()
        .expect("a uid")
}

/// Runs a guarded `fort` call and requires success; returns its stdout.
fn fort(cli: &Cli, e: &Env, args: &[&str]) -> String {
    let out = cli.fort(&e.fort, args).expect("run fort");
    assert!(
        out.status.success(),
        "fort {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Polls `check` until it returns true or `limit` passes.
fn until(limit: Duration, what: &str, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// A number as protobuf JSON writes it: `uint64` fields are strings (`"1"`).
fn number(v: &serde_json::Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

/// The first number under `key` anywhere in `json`.
fn find_u64(v: &serde_json::Value, key: &str) -> Option<u64> {
    match v {
        serde_json::Value::Object(map) => map
            .get(key)
            .and_then(number)
            .or_else(|| map.values().find_map(|c| find_u64(c, key))),
        serde_json::Value::Array(items) => items.iter().find_map(|c| find_u64(c, key)),
        _ => None,
    }
}

fn generation(cli: &Cli, e: &Env) -> Option<u64> {
    let out = cli
        .fort(&e.fort, &["agent", "get", "smoke/smoke-agent", "--json"])
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    find_u64(&v, "generation")
}

/// Waits for fortd's `READY` (`/readyz` 200 on the API listener); a daemon that never gets
/// ready fails the run here, with the tail of its journal.
fn fortd_ready(what: &str) {
    step(&format!("fortd is ready {what}"));
    let journal = || {
        let args = ["-u", "fortd.service", "-n", "80", "--no-pager"];
        host_stdout("journalctl", &args).unwrap_or_else(|e| format!("(no journal: {e})"))
    };
    ready::wait_until(
        Duration::from_mins(2),
        Duration::from_secs(1),
        || ready::readyz(ready::READYZ_URL),
        journal,
    )
    .unwrap_or_else(|why| panic!("{why}"));
}

fn e2e_smoke_doctor(cli: &Cli, e: &Env) {
    // `fort doctor` exits 0 on a healthy install (Q4: a green run also needs M07e and M10c).
    let out = cli
        .fort(&e.fort, &["doctor", "--json"])
        .expect("run fort doctor");
    assert!(
        out.status.success(),
        "fort doctor: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Restarting `docker` and `fortd` gives their cgroups new IDs. systemd must insert them into
/// the guarded set again, and a fresh container (its `docker-<id>.scope` is new too) must still
/// be guarded. Each probe must leave a fresh record.
fn restarts(e: &Env, fort_uid: u32, _openshell_uid: u32) {
    for unit in ["docker.service", "fortd.service"] {
        let out = host("systemctl", &["restart", unit]).expect("systemctl restart");
        assert!(
            out.status.success(),
            "restart {unit}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    until(Duration::from_mins(1), "docker after its restart", || {
        host("docker", &["info"]).is_ok_and(|o| o.status.success())
    });
    until(Duration::from_mins(1), "fortd after its restart", || {
        selftest::main_pid("fortd.service").is_ok()
    });
    for unit in [
        "docker.service",
        "fortd.service",
        "openshell-gateway.service",
    ] {
        selftest::in_guarded_set(unit).expect("restarted unit in the guarded set");
    }
    selftest::run(&selftest::after_restart(&e.image, fort_uid), &e.run)
        .expect("probes after the restarts");
}

fn arc_007_listeners_snapshot(docker0: &str) {
    // contract: ARC-007
    let tcp = host_stdout("ss", &["-Hltnp"]).expect("ss -ltnp");
    let unix = host_stdout("ss", &["-Hlxp"]).expect("ss -lx");
    let mut all = listeners::parse_tcp(&tcp);
    all.extend(listeners::parse_unix(&unix));
    let cgroup = |pid: u32| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
    let expect = Expect {
        tcp: EXPECTED_TCP,
        unix: EXPECTED_UNIX,
        docker0,
        ports: FORT_PORTS,
    };
    let diff = listeners::compare(&all, cgroup, &expect);
    assert!(
        diff.is_empty(),
        "listeners differ from architecture §A: {diff:?}"
    );
}

/// `fort apply --yes --wait <dir>` as the bootstrap admin; a widening bundle is pre-approved by
/// `person` when the daemon asks for it (O1).
fn apply_to(cli: &Cli, e: &Env, person: &Applier, approve: &dyn Fn(&str) -> bool, dir: &str) {
    apply::apply_pre_approved(cli, &e.fort, person, dir, true, approve)
        .unwrap_or_else(|why| panic!("{why}"));
}

fn lifecycle(cli: &Cli, e: &Env, person: &Applier, approve: &dyn Fn(&str) -> bool) {
    let fixture = common::fixture(&e.root, "smoke");
    let dir = |name: &str| fixture.join(name).to_string_lossy().into_owned();
    fort(cli, e, &["project", "create", "smoke", "--wait"]);
    let base = format!("https://{}:443/v1", install::FAKE_MODEL_ADDR);
    let cidr = format!("{}/32", install::FAKE_MODEL_ADDR);
    let add = [
        "provider",
        "add",
        "openai-compatible",
        "--name",
        "fake-model",
        "--project",
        "smoke",
        "--base-url",
        &base,
        "--auth",
        "bearer",
        "--api-key-env",
        "E2E_MODEL_KEY",
        "--key-env",
        "MODEL_KEY",
        "--base-url-env",
        "MODEL_URL",
        "--allowed-ip",
        &cidr,
    ];
    let out = cli
        .fort_env(&e.fort, &[("E2E_MODEL_KEY", common::MODEL_KEY)], &add)
        .expect("provider add");
    assert!(
        out.status.success(),
        "provider add: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    apply_to(cli, e, person, approve, &dir("policy"));
    until(
        Duration::from_mins(3),
        "the agent's first generation",
        || generation(cli, e) == Some(1),
    );
    apply_to(cli, e, person, approve, &dir("policy-v2"));
    until(
        Duration::from_mins(3),
        "the agent's second generation",
        || generation(cli, e) == Some(2),
    );
    apply_to(cli, e, person, approve, &dir("policy-empty"));
    step_up::e2e_widening_apply_needs_step_up(cli, e, person, approve, &dir);
}

fn arc_006_egress_allowlist(run: &Path) {
    // contract: ARC-006
    let left =
        selftest::unexpected(&selftest::read(run).expect("the guard's evidence is readable"));
    assert!(
        left.connections.is_empty(),
        "connections outside the allowlist: {:?}",
        left.connections
    );
    assert!(
        left.names.is_empty(),
        "names outside the allowlist: {:?}",
        left.names
    );
}

fn arc_006_no_telemetry_hosts(run: &Path) {
    // contract: ARC-006
    let queries = std::fs::read_to_string(run.join("dns/queries.log")).unwrap_or_default();
    for host_name in TELEMETRY_HOSTS {
        assert!(!queries.contains(host_name), "a query for {host_name}");
    }
    // The live kernel log: the run directory's `guard.log` is only written at the end.
    let seen = selftest::read(run).expect("the guard's evidence is readable");
    let dsts: Vec<&str> = seen.connections.iter().map(|v| v.dst.as_str()).collect();
    for host_name in TELEMETRY_HOSTS {
        let addrs = host_stdout("getent", &["ahostsv4", host_name]).unwrap_or_default();
        for ip in addrs.lines().filter_map(|l| l.split_whitespace().next()) {
            assert!(!dsts.contains(&ip), "a connection to {host_name} at {ip}");
        }
    }
}

#[test]
fn protobuf_json_numbers_are_strings() {
    let v: serde_json::Value =
        serde_json::from_str(r#"{"agent":{"name":"a","generation":"2"}}"#).unwrap();
    assert_eq!(find_u64(&v, "generation"), Some(2));
    let n: serde_json::Value = serde_json::from_str(r#"[{"generation":3}]"#).unwrap();
    assert_eq!(find_u64(&n, "generation"), Some(3));
    assert_eq!(find_u64(&v, "missing"), None);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
async fn e2e_smoke() {
    let e = env();
    let docker0 = docker0_ip();
    step("start the fakes and trust the IdP's CA");
    let fakes = common::start_fakes(install::FAKE_MODEL_ADDR).await;
    let _ca = common::TrustedCa::new(&fakes.idp_ca_pem);
    let cli = Cli::new();
    step("fort up");
    install::up(&cli, &e.fort, &fakes.idp.issuer(), &e.tarball, &e.images).expect("fort up");
    fortd_ready("after fort up");
    step("Fort's units cannot reach the system resolver");
    for unit in ["fortd.service", "openshell-gateway.service"] {
        selftest::verify_isolation(unit).expect("resolver isolation");
    }
    step("guard Fort's accounts and run the post-install self-test");
    let (fort_uid, openshell_uid) = (uid_of("fort"), uid_of("openshell"));
    let uids = format!("{{ {fort_uid}, {openshell_uid} }}");
    let added = host(
        "nft",
        &["add", "element", "inet", "fort_e2e", "guarded_uids", &uids],
    )
    .expect("nft");
    assert!(
        added.status.success(),
        "nft add element: {}",
        String::from_utf8_lossy(&added.stderr)
    );
    selftest::run(
        &selftest::post_install(&e.image, fort_uid, openshell_uid),
        &e.run,
    )
    .expect("post-install self-test");
    step("restarted units keep their guard membership");
    restarts(&e, fort_uid, openshell_uid);
    fortd_ready("after its restart");
    step("fort doctor");
    e2e_smoke_doctor(&cli, &e);
    step("listeners snapshot");
    arc_007_listeners_snapshot(&docker0);
    step("a person signs in who can pre-approve widening applies (O1)");
    let approve = |code: &str| fakes.idp.approve(code, APPLIER);
    let person = apply::provision_applier(&cli, &e.fort, APPLIER, &approve)
        .unwrap_or_else(|why| panic!("{why}"));
    step("lifecycle under the guard");
    lifecycle(&cli, &e, &person, &approve);
    step("egress verdict");
    arc_006_egress_allowlist(&e.run);
    arc_006_no_telemetry_hosts(&e.run);
}
