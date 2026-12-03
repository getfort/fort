//! The fake model's CA for the sandbox proxy (SPA-612, #407). The proxy lives in each sandbox's
//! supervisor, which trusts only its own image's certificate store, so threats 42, 48 and 49
//! need the run's derived supervisor (the pinned one plus that CA; `tests/e2e/security/model-ca`
//! asks `cargo xtask e2e` for it). It is switched on around those tests only: the switch edits
//! the installed `gateway.toml`, and D07 must find the rendered file everywhere else (threats
//! 35, 36 and the escape test's restore check).

use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use fort_e2e::cli::host_stdout;
use fort_e2e::supervisor::{restore_supervisor_if_left, use_derived_supervisor};
use serde_json::Value;

use crate::drivers::restart;
use crate::world::{Undo, until, world};

/// Runs `f` with the derived supervisor. The gateway restart stops and starts every sandbox, and
/// whether a sandbox then picks up the new image is not documented, so `agents` are restarted
/// and each must then run a container of the derived image. However `f` ends, `gateway.toml`
/// goes back byte for byte, every agent runs again, and `agents` are restarted onto the pinned
/// supervisor, none of their containers running the derived image.
pub fn with_model_ca(agents: &[&str], f: impl FnOnce()) {
    let run = world().run.clone();
    let derived = derived_image(&run);
    use_derived_supervisor(&run).expect("the derived supervisor in gateway.toml");
    let _undo = Undo(|| {
        restore_supervisor_if_left().expect("gateway.toml restored");
        wait_gateway();
        for a in agents {
            restart(a);
            let images = images_of(a);
            let back = !images.iter().any(|i| is_image(i, &derived));
            assert!(back, "{a} after the restore: {images:?}");
        }
        for a in crate::scan::agent_names() {
            running(&a);
        }
    });
    wait_gateway();
    for a in agents {
        restart(a);
        let images = images_of(a);
        assert!(
            images.iter().any(|i| is_image(i, &derived)),
            "{a}'s sandbox runs {images:?}, not the derived supervisor {derived}"
        );
    }
    f();
}

/// Whether a container's `Config.Image` is `reference` (`<repo>@sha256:<id>`): Docker reports a
/// container made from a local image by its id, `sha256:<id>` (VM run 12), or by the reference.
fn is_image(seen: &str, reference: &str) -> bool {
    seen == reference || reference.rsplit_once('@').is_some_and(|(_, id)| seen == id)
}

/// `supervisor_proof.image` of the run's `images.json`, which must record a derived supervisor:
/// without one the model threats would fail on an unrelated certificate error.
fn derived_image(run: &Path) -> String {
    let text = std::fs::read_to_string(run.join("images.json")).expect("images.json");
    let v: Value = serde_json::from_str(&text).expect("images.json");
    assert_eq!(
        v["supervisor_derived"], true,
        "staging derived no supervisor (tests/e2e/security/model-ca): {v}"
    );
    let image = v.pointer("/supervisor_proof/image").and_then(Value::as_str);
    image.expect("supervisor_proof.image").to_owned()
}

/// The gateway's gRPC port answers: `use_derived_supervisor` and the restore return when the
/// unit has started, not when the gateway is ready (#407).
pub fn wait_gateway() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 17670));
    until(Duration::from_mins(2), "the gateway on 17670", || {
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
    });
}

/// `agent` runs (`fort agent get`).
fn running(agent: &str) {
    let w = world();
    until(Duration::from_mins(3), &format!("{agent} running"), || {
        let a = w.fort(&["agent", "get", agent, "--json"]);
        String::from_utf8_lossy(&a.stdout).contains("RUNNING")
    });
}

/// `Config.Image` of every running container of `agent`'s sandbox (by its name; OpenShell's
/// container naming is not documented, so no name pattern is assumed). None is an error.
fn images_of(agent: &str) -> Vec<String> {
    let (sandbox, _) = crate::scan::sandbox_of(agent);
    let names = host_stdout("docker", &["ps", "--format", "{{.Names}}"]).expect("docker ps");
    let mine: Vec<&str> = names.lines().filter(|n| n.contains(&sandbox)).collect();
    assert!(
        !mine.is_empty(),
        "no running container of {agent}'s sandbox {sandbox}"
    );
    mine.iter()
        .map(|n| {
            let args = ["inspect", "--format", "{{.Config.Image}}", n];
            let image = host_stdout("docker", &args).expect("docker inspect");
            image.trim().to_owned()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::is_image;

    #[test]
    fn a_container_image_matches_by_reference_or_by_id() {
        let derived = "localhost/fort-e2e/supervisor@sha256:fe37";
        assert!(is_image(derived, derived));
        assert!(is_image("sha256:fe37", derived));
        assert!(!is_image("sha256:fb21", derived));
        assert!(!is_image("ghcr.io/o/supervisor@sha256:aa", derived));
    }
}
