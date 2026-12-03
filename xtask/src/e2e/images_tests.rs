//! The probe pin, the Docker image-store switch and `images.json`.

use std::collections::BTreeMap;

use super::super::stage::embedded_manifest;
use super::{
    build_args, containerd_store, context_dir, daemon_json_with_containerd, images_json, pin_probe,
    probe_pinned,
};

const SOURCE: &str = "pub const OTHER: u8 = 1;\npub const EMBEDDED: &str = r#\"fort_version = \"0.1.0\"\n\
[openshell]\nversion = \"0.1.5\"\n[openshell.gateway.x86_64]\nurl = \"https://example.test/gw-x86_64.tar.gz\"\nsha256 = \"aa\"\n\
[openshell.gateway.aarch64]\nurl = \"https://example.test/gw-aarch64.tar.gz\"\nsha256 = \"bb\"\n\
[openshell.images]\nsupervisor = \"ghcr.io/nvidia/openshell/supervisor@sha256:1\"\nsandbox_runtime = \"ghcr.io/nvidia/openshell/sandbox@sha256:2\"\n\
default_image = \"nvcr.io/nvidia/base/ubuntu@sha256:3\"\n[fort.images]\nprobe           = \"ghcr.io/getfort/fort-probe@sha256:<…>\"\n\"#;\n";

/// The manifest as shipped on `main`, which pins the released probe (release prep, SPA-275).
const SHIPPED: &str = include_str!("../../../crates/fort-config/src/manifest.rs");

/// [`SHIPPED`] without its `[fort.images]` table (it runs to the next blank line).
fn shipped_without_images() -> String {
    let start = SHIPPED.find("[fort.images]\n").unwrap();
    let end = start + SHIPPED[start..].find("\n\n").unwrap() + 2;
    format!("{}{}", &SHIPPED[..start], &SHIPPED[end..])
}

#[test]
fn probe_pin_replaces_the_placeholder_and_changes_only_it() {
    let patched = pin_probe(SOURCE, "fort-e2e/probe@sha256:feed").unwrap();
    assert!(patched.contains("probe           = \"fort-e2e/probe@sha256:feed\""));
    assert!(!patched.contains("<…>"));
    assert_eq!(patched.lines().count(), SOURCE.lines().count());
    assert!(patched.contains("supervisor = \"ghcr.io/nvidia/openshell/supervisor@sha256:1\""));
    assert!(probe_pinned(&embedded_manifest(&patched).unwrap()));
    // No embedded manifest, or a `probe` key outside [fort.images]: nothing to pin into.
    assert!(pin_probe("[openshell]\nversion = \"1\"\n", "x").is_err());
}

#[test]
fn probe_pin_adds_the_key_when_the_manifest_has_none() {
    // contract: ARC-006 (the accepted scratch-manifest build must work on the shipped manifest)
    let unpinned = shipped_without_images();
    let patched = pin_probe(&unpinned, "fort-e2e/probe@sha256:abc1").unwrap();
    let table = embedded_manifest(&patched).unwrap();
    assert!(probe_pinned(&table));
    assert_eq!(
        table["fort"]["images"]["probe"].as_str(),
        Some("fort-e2e/probe@sha256:abc1")
    );
    // Everything else is as shipped, and the Rust around the manifest is untouched.
    let shipped = embedded_manifest(SHIPPED).unwrap();
    assert_eq!(table["openshell"], shipped["openshell"]);
    assert_eq!(table["profiles"], shipped["profiles"]);
    assert!(patched.contains("pub const EMBEDDED: &str = r#\""));
    assert!(patched.contains("\"#;\n\n#[cfg(test)]"));
    // The shipped pin is replaced, not repeated: a source-mode build pins its own probe.
    let patched = pin_probe(SHIPPED, "fort-e2e/probe@sha256:abc3").unwrap();
    let table = embedded_manifest(&patched).unwrap();
    assert_eq!(
        table["fort"]["images"]["probe"].as_str(),
        Some("fort-e2e/probe@sha256:abc3")
    );
    assert_eq!(patched.matches("\n[fort.images]\n").count(), 1);
    // A header with no key under it gets the key under the header.
    let header_only = SOURCE.replace(
        "probe           = \"ghcr.io/getfort/fort-probe@sha256:<…>\"\n",
        "",
    );
    let patched = pin_probe(&header_only, "fort-e2e/probe@sha256:abc2").unwrap();
    assert!(probe_pinned(&embedded_manifest(&patched).unwrap()));
}

#[test]
fn probe_pinned_reads_a_digest_not_the_placeholder() {
    let m = embedded_manifest(SOURCE).unwrap();
    assert!(!probe_pinned(&m), "the placeholder is not a pin");
    let pinned = SOURCE.replace("fort-probe@sha256:<…>", "fort-probe@sha256:0123");
    assert!(probe_pinned(&embedded_manifest(&pinned).unwrap()));
    assert!(probe_pinned(&embedded_manifest(SHIPPED).unwrap()));
}

#[test]
fn local_images_need_the_containerd_store() {
    // The classic store's image ID is a config hash, so `repo@sha256:<id>` would be pulled.
    assert!(!containerd_store(
        "[[Backing Filesystem extfs] [Supports d_type true]]"
    ));
    assert!(containerd_store(
        "[[driver-type io.containerd.snapshotter.v1]]"
    ));
    let merged =
        daemon_json_with_containerd("{\"log-level\": \"warn\", \"features\": {\"x\": true}}")
            .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&merged).unwrap();
    assert_eq!(doc["features"]["containerd-snapshotter"], true);
    assert_eq!(doc["features"]["x"], true);
    assert_eq!(doc["log-level"], "warn");
    let fresh: serde_json::Value =
        serde_json::from_str(&daemon_json_with_containerd("").unwrap()).unwrap();
    assert_eq!(fresh["features"]["containerd-snapshotter"], true);
    assert!(daemon_json_with_containerd("[1]").is_err());
    assert!(daemon_json_with_containerd("{\"features\": 3}").is_err());
}

#[test]
fn images_json_marks_a_rewritten_manifest() {
    let images = BTreeMap::from([("probe".to_owned(), "sha256:ab".to_owned())]);
    let marked: serde_json::Value =
        serde_json::from_str(&images_json(&images, &["fort.images.probe".to_owned()])).unwrap();
    assert_eq!(marked["manifest_rewritten"], true);
    assert_eq!(marked["rewritten"][0], "fort.images.probe");
    assert_eq!(marked["images"]["probe"], "sha256:ab");
    let plain: serde_json::Value =
        serde_json::from_str(&images_json(&BTreeMap::default(), &[])).unwrap();
    assert_eq!(plain["manifest_rewritten"], false);
}

/// A scratch repository: `shared/ctx` (a directory), and an `images/probe` with a Dockerfile.
fn scratch(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("fort-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let image = root.join("tests/e2e/demo/images/probe");
    std::fs::create_dir_all(&image).unwrap();
    std::fs::write(image.join("Dockerfile"), "FROM scratch\n").unwrap();
    std::fs::create_dir_all(root.join("shared/ctx")).unwrap();
    (root, image)
}

#[test]
fn the_context_directory_is_the_build_context() {
    let (root, image) = scratch("ctx");
    // Without a `context` the image's own directory is the context.
    let plain = build_args(&root, &image, "fort-e2e/probe:local").unwrap();
    assert_eq!(plain[..3], ["build", "-t", "fort-e2e/probe:local"]);
    assert_eq!(plain[4], image.join("Dockerfile").to_string_lossy());
    assert_eq!(plain[5], image.to_string_lossy());
    // With a directory, the Dockerfile stays put and the context is the directory beside it.
    std::fs::create_dir_all(image.join("context")).unwrap();
    let ctx = build_args(&root, &image, "fort-e2e/probe:local").unwrap();
    assert_eq!(ctx[4], image.join("Dockerfile").to_string_lossy());
    assert_eq!(ctx[5], image.join("context").to_string_lossy());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_one_line_context_file_redirects_inside_the_repository() {
    // contract: ARC-006 (a redirect can't reach outside the repository)
    let (root, image) = scratch("redirect");
    let want = root.canonicalize().unwrap().join("shared/ctx");
    let write = |text: &str| std::fs::write(image.join("context"), text).unwrap();
    // A valid redirect, relative to the repository root, or absolute under it.
    write("shared/ctx\n");
    assert_eq!(context_dir(&root, &image).unwrap(), want);
    write(&format!("{}\n", want.display()));
    assert_eq!(context_dir(&root, &image).unwrap(), want);
    // Escapes are refused: `..`, an absolute path outside, and a nested `..`.
    for bad in ["../outside", "shared/../../outside", "/etc", "/"] {
        write(bad);
        assert!(context_dir(&root, &image).is_err(), "{bad}");
    }
    // A missing target, a file, the repository root itself, and an empty or two-line file.
    std::fs::write(root.join("shared/file"), "x").unwrap();
    for bad in [
        "shared/nope",
        "shared/file",
        ".",
        "",
        "shared/ctx\nshared/ctx\n",
    ] {
        write(bad);
        assert!(context_dir(&root, &image).is_err(), "{bad:?}");
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[cfg(unix)]
#[test]
fn a_context_never_follows_a_symlink() {
    // contract: ARC-006
    let (root, image) = scratch("symlink");
    let outside = std::env::temp_dir().join(format!("fort-e2e-out-{}", std::process::id()));
    std::fs::create_dir_all(&outside).unwrap();
    // A link inside the repository that leads outside, and one that leads inside: neither.
    std::os::unix::fs::symlink(&outside, root.join("shared/escape")).unwrap();
    std::os::unix::fs::symlink(root.join("shared/ctx"), root.join("shared/alias")).unwrap();
    for bad in ["shared/escape", "shared/alias", "shared/escape/x"] {
        std::fs::write(image.join("context"), bad).unwrap();
        assert!(context_dir(&root, &image).is_err(), "{bad}");
    }
    // `context` itself a link to a directory is refused too.
    std::fs::remove_file(image.join("context")).unwrap();
    std::os::unix::fs::symlink(root.join("shared/ctx"), image.join("context")).unwrap();
    assert!(context_dir(&root, &image).is_err());
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}
