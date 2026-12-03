//! Supply chain and secrets at rest (design/12 threats 43, 45–47, 51, 53): what is installed is
//! what was built, images are pinned by digest, and a backup is private.

use std::fs;

use fort_e2e::cli::host_stdout;
use serde_json::Value;

use crate::steplog::step;
use crate::world::{owner_mode, sha256, world};

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by cargo xtask e2e"))
}

/// The name only the escape build's `fortd` holds (M16b reads it under `cfg(test_probe_escape)`).
const ESCAPE_MARKER: &str = "FORTD_TEST_PROBE_ESCAPE_TARGET";

/// The release `fortd`, installed and staged, holds no trace of the escape path (impl-plan §11,
/// Q4a): the variable's name is absent from both binaries. Positive control: the escape build
/// holds it, so the search can find it.
// contract: TRU-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn fortd_release_has_no_escape_marker() {
    let _step = step("fortd_release_has_no_escape_marker");
    let escape = std::env::var("FORT_E2E_ESCAPE_FORTD")
        .expect("FORT_E2E_ESCAPE_FORTD names the escape build (cargo xtask e2e)");
    assert_eq!(
        holds_marker(&escape),
        Some(true),
        "the escape build {escape}"
    );
    let staged = format!(
        "{}/fortd",
        std::env::var("FORT_E2E_RELEASE_DIR").expect("release dir")
    );
    for bin in ["/opt/fort/current/bin/fortd", staged.as_str()] {
        assert_eq!(
            holds_marker(bin),
            Some(false),
            "{bin} and the escape marker"
        );
    }
}

/// Whether the file at `path` contains [`ESCAPE_MARKER`] (`grep -q -a -F`: exit 0 yes, 1 no);
/// `None` when the search itself failed (exit 2, an unreadable file), which never passes.
fn holds_marker(path: &str) -> Option<bool> {
    let out = fort_e2e::cli::host("grep", &["-q", "-a", "-F", ESCAPE_MARKER, path]).ok()?;
    match out.status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

// contract: ARC-005
// contract: SEC-009
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_45_installed_artefacts_match_staged_build() {
    let _step = step("threat_45_installed_artefacts_match_staged_build");
    let _w = world();
    // The release manifest has no entry for Fort's own binaries (design/11 §3.2 S05), so the
    // expected hashes are the staged build artifacts the harness installed from.
    let staged = var("FORT_E2E_RELEASE_DIR");
    for bin in ["fort", "fortd"] {
        let installed = format!("/opt/fort/current/bin/{bin}");
        assert_eq!(
            sha256(&installed),
            sha256(&format!("{staged}/{bin}")),
            "{bin}: installed != staged"
        );
        assert_eq!(
            owner_mode(&installed),
            Some(("root".to_owned(), "755".to_owned())),
            "{bin}"
        );
        let link =
            host_stdout("readlink", &["-f", &format!("/usr/local/bin/{bin}")]).expect("readlink");
        assert!(
            link.trim().starts_with("/opt/fort/"),
            "/usr/local/bin/{bin} -> {link}"
        );
    }
}

// contract: OPS-006
// contract: SEC-009
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_46_openshell_pinned_by_digest() {
    let _step = step("threat_46_openshell_pinned_by_digest");
    let w = world();
    let gateway = fs::read_to_string("/etc/openshell/gateway.toml").expect("gateway.toml");
    // The three image keys are read (a missing one fails), each pinned and none `:latest`.
    for (key, r) in crate::scan::gateway_images(&gateway).unwrap_or_else(|e| panic!("{e}")) {
        let pinned = !crate::scan::unpinned(&r) && !r.contains(":latest");
        assert!(pinned, "gateway.toml {key} = {r}");
    }
    // The tarball is not kept: the installed gateway binary must be its member, from the
    // tarball staging checked against the manifest.
    let dir = w.run.join("gateway-member");
    fs::create_dir_all(&dir).expect("member dir");
    let tar = [
        "-xf",
        &var("FORT_E2E_TARBALL"),
        "-C",
        &dir.to_string_lossy(),
        "openshell-gateway",
    ];
    host_stdout("tar", &tar).expect("extract the gateway from the staged tarball");
    let bin = "/opt/openshell/current/bin/openshell-gateway";
    let real = host_stdout("readlink", &["-f", bin]).expect("readlink");
    assert!(
        real.starts_with("/opt/openshell/releases/"),
        "{bin} -> {real}"
    );
    let member = dir.join("openshell-gateway");
    assert_eq!(
        sha256(real.trim()),
        sha256(&member.to_string_lossy()),
        "the installed gateway"
    );
}

// contract: POL-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_47_agent_image_digest_required() {
    let _step = step("threat_47_agent_image_digest_required");
    // A fully qualified tag-only image, against the same bundle on the pinned driver image.
    let attack = "image: docker.io/library/ubuntu:24.04\negress: []\n";
    let said = crate::world::refused_at_compile("tag-only", attack, "egress: []\n", "POL-E0204");
    assert!(
        said.contains("must end in @sha256:"),
        "not the digest rule: {said}"
    );
}

// contract: TLH-005
// contract: API-002
// contract: SEC-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_51_tool_secrets_sealed() {
    let _step = step("threat_51_tool_secrets_sealed");
    // The fixture's tool secrets are fresh markers, set from stdin when the world was built.
    let w = world();
    let markers = crate::scrub_paths::tool_secret(w);
    let leaked = crate::scrub::leaks(w, &markers);
    assert!(
        leaked.is_empty(),
        "a tool secret reached a log: {:?}",
        leaked.iter().map(|l| l.1).collect::<Vec<_>>()
    );
}

/// Whether `nft -j list table inet fort` has a rule in `chain` matching `iifname "<iif>"`, an
/// `ip daddr <prefix>` when given, and dropping (design/11 §3.9's tool-network rules).
pub fn iif_drop_rule(json: &Value, chain: &str, iif: &str, daddr: Option<(&str, u64)>) -> bool {
    let items = json["nftables"].as_array().into_iter().flatten();
    items.filter_map(|i| i.get("rule")).any(|r| {
        let exprs: Vec<&Value> = r["expr"].as_array().into_iter().flatten().collect();
        let m = |pred: &dyn Fn(&Value) -> bool| exprs.iter().any(|e| pred(&e["match"]));
        let iif =
            m(&|x| x["op"] == "==" && x["left"]["meta"]["key"] == "iifname" && x["right"] == iif);
        let dst = daddr.is_none_or(|(addr, len)| {
            m(&|x| {
                x["left"]["payload"]["field"] == "daddr"
                    && x["right"]["prefix"]["addr"] == addr
                    && x["right"]["prefix"]["len"] == len
            })
        });
        let drop = exprs.iter().any(|e| e.get("drop").is_some());
        r["chain"] == chain && iif && dst && drop && (daddr.is_some() || exprs.len() == 2)
    })
}

// contract: TLH-004
// contract: TLH-011
// contract: OPS-016
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_43_tool_container_cannot_reach_host_or_metadata() {
    let _step = step("threat_43_tool_container_cannot_reach_host_or_metadata");
    let w = world();
    let (c, _) = crate::scrub_paths::tool_container_env();
    let inspect =
        |f: &str| host_stdout("docker", &["inspect", "-f", f, &c]).expect("docker inspect");
    let gw = inspect("{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}");
    let gw = gw.trim();
    // Fort's protection, in the live ruleset: input from the tools bridge drops, and so does
    // forwarding from it to 169.254.0.0/16.
    let rules = host_stdout("nft", &["-j", "list", "table", "inet", "fort"]).expect("nft -j");
    let rules: Value = serde_json::from_str(&rules).expect("nft json");
    assert!(
        iif_drop_rule(&rules, "input", "arc-tools0", None),
        "no input drop for arc-tools0"
    );
    let link_local = Some(("169.254.0.0", 16));
    assert!(
        iif_drop_rule(&rules, "forward", "arc-tools0", link_local),
        "no metadata drop"
    );
    // Positive control: a listener on every host address, the bridge's included, answers the
    // host over loopback, so the container's failure on the bridge address below is the input
    // rule, not an absent listener. (The host cannot dial the bridge address itself: Fort's
    // output rule lets only fortd open connections into the tools subnet.)
    let listener = std::net::TcpListener::bind(("0.0.0.0", 0)).expect("a listener on the host");
    let port = listener.local_addr().expect("its port").port();
    std::thread::spawn(move || listener.incoming().flatten().for_each(drop));
    let control = std::net::TcpStream::connect(("127.0.0.1", port));
    control.expect("the control listener answers the host");
    let mut targets = vec![("169.254.169.254".to_owned(), 80), (gw.to_owned(), port)];
    for port in [7443, 7444, 7417, 7450] {
        targets.push((gw.to_owned(), port));
        targets.push((w.docker0.clone(), port));
    }
    // Positive control inside the container: a listener on its own loopback is reached, so the
    // probe below reports a connection when one can be made, and each refusal is real.
    let listen = "import socket\nl=socket.socket()\nl.bind(('127.0.0.1',18999))\nl.listen(1)\n";
    let own = format!(
        "{listen}{}",
        crate::driver::connect_code("127.0.0.1", 18999)
    );
    let out = host_stdout("docker", &["exec", &c, crate::driver::PY, "-I", "-c", &own])
        .expect("docker exec");
    let got: Value = serde_json::from_str(out.trim()).expect("the control's result");
    assert_eq!(
        got["ok"], true,
        "the container's own loopback listener: {got}"
    );
    for (host, port) in targets {
        let code = crate::driver::connect_code(&host, port);
        let out = host_stdout(
            "docker",
            &["exec", &c, crate::driver::PY, "-I", "-c", &code],
        )
        .expect("docker exec");
        let got: Value = serde_json::from_str(out.trim()).expect("the connect result");
        assert_eq!(
            got["ok"], false,
            "the tool container reached {host}:{port}: {got}"
        );
    }
}

// contract: OPS-015
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_53_backup_archive_private() {
    let _step = step("threat_53_backup_archive_private");
    let w = world();
    let dir = "/var/backups/fort";
    // A missing directory (no backup yet) is empty; any other read error fails.
    let before: std::collections::BTreeSet<String> = match fs::read_dir(dir) {
        Ok(d) => d
            .map(|e| {
                e.expect("a backup entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::collections::BTreeSet::new(),
        Err(e) => panic!("{dir}: {e}"),
    };
    w.ok(&["backup", "create"]);
    let after = host_stdout("ls", &["-1", dir]).expect("ls backups");
    let created: Vec<&str> = after.lines().filter(|l| !before.contains(*l)).collect();
    assert_eq!(created.len(), 1, "one new archive: {created:?}");
    let path = format!("{dir}/{}", created[0]);
    assert_eq!(
        owner_mode(&path),
        Some(("root".to_owned(), "600".to_owned())),
        "the archive"
    );
    assert_eq!(
        owner_mode(dir),
        Some(("root".to_owned(), "700".to_owned())),
        "its directory"
    );
}
