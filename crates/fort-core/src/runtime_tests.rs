use std::collections::{BTreeSet, HashMap};
use std::process::Command;

use proptest::prelude::*;
use serde_json::Value;
use ulid::Ulid;

use super::{OpId, SandboxIndex, SandboxName, WorkspaceRef};
use crate::ids::{AgentId, Generation, SandboxId};

proptest! {
    #[test]
    fn op_id_round_trips(bytes: [u8; 16]) {
        let id = OpId::from_random(bytes);
        let text = id.to_string();
        prop_assert_eq!(text.len(), 36);
        prop_assert_eq!(text.as_bytes()[14], b'4');
        prop_assert_eq!(text.parse::<OpId>().unwrap(), id);
        let json = serde_json::to_string(&id).unwrap();
        prop_assert_eq!(serde_json::from_str::<OpId>(&json).unwrap(), id);
    }
}

#[test]
fn op_id_rejects_other_texts() {
    let good = "0f8fad5b-d9cb-469f-a165-70867728950e";
    assert!(good.parse::<OpId>().is_ok());
    for bad in [
        "",
        "0F8FAD5B-D9CB-469F-A165-70867728950E",
        "0f8fad5bd9cb469fa16570867728950e",
        "0f8fad5b-d9cb-169f-a165-70867728950e",
        "0f8fad5b-d9cb-469f-c165-70867728950e",
        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
        "0f8fad5b-d9cb-469f-a165-70867728950g",
        "0f8fad5b-d9cb-469f-a16570867728950e-",
    ] {
        assert!(bad.parse::<OpId>().is_err(), "{bad}");
    }
}

#[test]
fn runtime_names_validate() {
    assert!(SandboxName::new("a0123456789abcdefgh").is_ok());
    assert!(SandboxName::new("a0123456789abcdefghi").is_err());
    assert!(SandboxName::new("a-b").is_err());
    assert!(WorkspaceRef::new("sre").is_ok());
    assert!(WorkspaceRef::new("Sre").is_err());
}

#[test]
fn sandbox_index_routes_ended_sandboxes() {
    let index = SandboxIndex::new();
    let id = SandboxId::new("sbx-1").unwrap();
    let name = SandboxName::new("aabc").unwrap();
    let agent = AgentId::from_ulid(Ulid::from_parts(7, 7));
    index.insert(id.clone(), name.clone(), agent, Generation::FIRST);
    assert_eq!(index.get(&id), Some((agent, Generation::FIRST)));
    assert_eq!(index.by_name(&name), Some((agent, Generation::FIRST)));
    assert!(index.is_active(&id));
    index.end(&id);
    assert!(!index.is_active(&id));
    assert!(!index.is_active(&SandboxId::new("unknown").unwrap()));
    assert_eq!(index.get(&id), Some((agent, Generation::FIRST)));
    assert_eq!(index.get(&SandboxId::new("other").unwrap()), None);
}

/// Crates whose types must never reach core (ARC-001, ARC-002, ARC-009).
const FORBIDDEN: &[&str] = &[
    "opentelemetry-proto",
    "sqlx",
    "sqlx-core",
    "tonic",
    "prost",
    "cedar-policy",
    "bollard",
];

/// The host target triple, from `cargo -vV`.
fn host_triple() -> String {
    let out = Command::new(env!("CARGO"))
        .arg("-vV")
        .output()
        .expect("cargo -vV runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .expect("cargo -vV names the host")
        .to_owned()
}

/// From `cargo metadata`: the package ids fort-core links on the host (normal and build
/// dependencies, transitively), every package's name, and the workspace members. Filtered to
/// the host so `--offline` needs only the crates a host build already fetched.
fn core_dependency_closure() -> (Vec<String>, HashMap<String, String>, BTreeSet<String>) {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .args(["--filter-platform", &host_triple()])
        .arg("--manifest-path")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: HashMap<String, String> = meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["id"].as_str().unwrap().to_owned(),
                p["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let members: BTreeSet<String> = meta["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_owned())
        .collect();
    let nodes: HashMap<&str, &Value> = meta["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["id"].as_str().unwrap(), n))
        .collect();
    let root = names
        .iter()
        .find(|(_, n)| *n == "fort-core")
        .unwrap()
        .0
        .clone();
    // Keyed by package id, so a second version of a crate is walked too.
    let mut seen = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(id) = todo.pop() {
        for dep in nodes[id.as_str()]["deps"].as_array().unwrap() {
            let linked = dep["dep_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["kind"].as_str() != Some("dev"));
            let pkg = dep["pkg"].as_str().unwrap().to_owned();
            if linked && seen.insert(pkg.clone()) {
                todo.push(pkg);
            }
        }
    }
    (seen.into_iter().collect(), names, members)
}

// contract: ARC-001
#[test]
fn core_has_no_openshell_dependency() {
    let (deps, names, members) = core_dependency_closure();
    assert!(
        deps.iter().any(|d| names[d] == "ulid"),
        "the closure was computed"
    );
    let forbidden: Vec<&String> = deps
        .iter()
        .filter(|d| {
            let name = names[*d].as_str();
            members.contains(*d) || name.starts_with("openshell") || FORBIDDEN.contains(&name)
        })
        .map(|d| &names[d])
        .collect();
    assert!(forbidden.is_empty(), "fort-core links {forbidden:?}");
}
