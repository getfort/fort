//! ARC-001: only `fort-openshell` depends on OpenShell protos and `opentelemetry-proto`. The
//! generated code is crate-private (the `compile_fail` example on `compile::CompiledSandbox`), so the only
//! way in is a dependency, which this test looks for in every other member's manifest.
//! `cargo xtask check-deps` enforces the same rule over `cargo metadata` in CI (M01b).
#![allow(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::fs;
use std::path::{Path, PathBuf};

/// Every member manifest except this crate's, `xtask` included.
fn other_manifests() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = vec![root.join("xtask/Cargo.toml")];
    for dir in ["crates", "bins"] {
        for entry in fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            let manifest = path.join("Cargo.toml");
            if manifest.is_file() && !path.ends_with("fort-openshell") {
                found.push(manifest);
            }
        }
    }
    found
}

/// A dependency line naming an OpenShell proto crate: a key, a `[….dependencies.<name>]`
/// table header, or a rename through `package = …`.
fn names_openshell_proto(line: &str) -> bool {
    let line = line.split('#').next().unwrap_or_default().trim();
    let key = match line.strip_prefix('[') {
        Some(header) => header.rsplit("dependencies.").next().unwrap_or_default(),
        None => line,
    };
    let key = key.split(['=', '.', ' ', ']']).next().unwrap_or_default();
    key == "opentelemetry-proto"
        || key.starts_with("openshell")
        || line.contains("\"opentelemetry-proto\"")
        || line.contains("package = \"openshell")
}

// contract: ARC-001
#[test]
fn arc_001_only_the_adapter_depends_on_openshell_protos() {
    assert!(names_openshell_proto("[dependencies.opentelemetry-proto]"));
    assert!(names_openshell_proto(
        "otel = { package = \"opentelemetry-proto\" }"
    ));
    let manifests = other_manifests();
    assert!(
        manifests.len() > 20,
        "every member was found: {manifests:?}"
    );
    let own = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(
        own.lines().any(names_openshell_proto),
        "the scan recognises a dependency"
    );
    for manifest in manifests {
        let text = fs::read_to_string(&manifest).unwrap();
        let hits: Vec<&str> = text.lines().filter(|l| names_openshell_proto(l)).collect();
        assert!(hits.is_empty(), "{}: {hits:?}", manifest.display());
    }
}
