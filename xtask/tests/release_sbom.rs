//! The release SBOM (`CycloneDX` 1.5 from `cargo tree`) and the third-party notices (task M20a).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::collections::BTreeSet;
use std::path::PathBuf;

use release_support::{key, manifest, scratch, write};
use serde_json::Value;
use xtask::release::build::{Arch, BINARIES};
use xtask::release::exec::{Call, System, checked};
use xtask::release::sbom::{self, Crate, Meta};
use xtask::release::verify::check_sbom;
use xtask::release::{features, manifest as pins, notices, npm};

fn meta() -> Meta {
    Meta {
        fort_version: "0.0.0".to_owned(),
        license: "Apache-2.0".to_owned(),
        commit: "abc1234".to_owned(),
        rustc: "rustc 1.95.0".to_owned(),
        target: "x86_64-unknown-linux-musl".to_owned(),
        epoch: 1_700_000_000,
    }
}

fn registry(name: &str, dir: PathBuf) -> Crate {
    Crate {
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
        license: Some("MIT OR Apache-2.0".to_owned()),
        checksum: Some("c".repeat(64)),
        dir,
    }
}

/// A workspace `app` → `lib`, with a build-dependency `bld` and a dev-dependency `dev`: its crates
/// and `cargo tree`'s package set.
fn graph_fixture() -> (PathBuf, Vec<Crate>, BTreeSet<String>) {
    let dir = scratch("sbom-graph");
    let pkg = |name: &str, deps: &str| {
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n\n{deps}"
        )
    };
    write(
        &dir,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"app\", \"lib\", \"bld\", \"dev\"]\n",
    );
    write(
        &dir,
        "app/Cargo.toml",
        &pkg(
            "app",
            "[dependencies]\nlib = { path = \"../lib\" }\n[build-dependencies]\nbld = { path = \"../bld\" }\n[dev-dependencies]\ndev = { path = \"../dev\" }\n",
        ),
    );
    write(&dir, "app/src/main.rs", "fn main() {}\n");
    write(&dir, "app/build.rs", "fn main() {}\n");
    for name in ["lib", "bld", "dev"] {
        write(&dir, &format!("{name}/Cargo.toml"), &pkg(name, ""));
        write(&dir, &format!("{name}/src/lib.rs"), "");
    }
    checked(
        &System,
        &Call::new("cargo", ["generate-lockfile", "--offline"]).cwd(dir.to_str().unwrap()),
    )
    .unwrap();
    let target = "x86_64-unknown-linux-musl";
    let crates = sbom::gather(&System, &dir, &["app"], target, true).unwrap();
    let tree: BTreeSet<String> = features::tree(&System, &dir, &["app"], target, true)
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(
        tree,
        BTreeSet::from(["app", "bld", "lib"].map(str::to_owned))
    );
    (dir, crates, tree)
}

/// The cargo components are `cargo tree`'s set (plus the fixture registry crate `serde`), sorted
/// and unique, with the gateway tarball, the four images and the static runtime (Rust std, musl).
fn check_components(components: &[Value], tree: &BTreeSet<String>) {
    let runtime: Vec<&str> = components
        .iter()
        .filter_map(|c| c["purl"].as_str())
        .filter(|p| p.starts_with("pkg:generic/") && !p.contains("openshell-gateway"))
        .collect();
    assert_eq!(
        runtime.len(),
        3,
        "rust-std, musl, llvm-libunwind: {runtime:?}"
    );
    let libraries: BTreeSet<String> = components
        .iter()
        .filter(|c| {
            c["type"] == "library"
                && c["purl"]
                    .as_str()
                    .is_some_and(|p| p.starts_with("pkg:cargo/"))
        })
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect();
    let mut expect = tree.clone();
    expect.insert("serde".to_owned());
    assert_eq!(
        libraries, expect,
        "the cargo components are cargo tree's package set"
    );
    let purls: Vec<&str> = components
        .iter()
        .map(|c| c["purl"].as_str().unwrap())
        .collect();
    let mut sorted = purls.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(purls, sorted, "sorted by purl, none repeated");
    for c in components {
        assert!(c["name"].is_string() && c["version"].is_string(), "{c}");
    }
    let serde = components.iter().find(|c| c["name"] == "serde").unwrap();
    assert_eq!(serde["hashes"][0]["alg"], "SHA-256");
    let containers = components
        .iter()
        .filter(|c| c["type"] == "container")
        .count();
    assert_eq!(
        containers, 4,
        "supervisor, sandbox, default and probe images"
    );
    assert!(components.iter().any(|c| c["type"] == "application"
        && c["hashes"][0]["content"]
            == "c32085d64ccef037121c0e87bee1a57d6e886d77f77bb8b260cb08f0a6cce6a3"));
}

#[test]
fn sbom_lists_build_graph() {
    let (dir, crates, tree) = graph_fixture();
    assert_eq!(
        tree,
        BTreeSet::from(["app", "bld", "lib"].map(str::to_owned))
    );
    let mut all = crates;
    all.push(registry("serde", dir.clone()));
    let pinned = pins::read(&manifest(&key(1))).unwrap();
    let text = sbom::render(&meta(), &all, &pinned, Arch::X86_64).unwrap();
    assert_eq!(
        text,
        sbom::render(&meta(), &all, &pinned, Arch::X86_64).unwrap(),
        "same input, same bytes"
    );
    let bom: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.5");
    assert!(
        bom["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:")
    );
    assert_eq!(bom["metadata"]["component"]["version"], "0.0.0");
    assert_eq!(bom["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
    assert_eq!(
        bom["metadata"]["component"]["licenses"][0]["expression"],
        "Apache-2.0"
    );
    check_components(bom["components"].as_array().unwrap(), &tree);
    assert!(
        pins::scan_images(&text).is_empty(),
        "every image in the SBOM by digest"
    );
}

/// `<texts>/copyrights.toml` recording `line` for `name` `version`'s licence `id`.
fn record(texts: &std::path::Path, (name, version): (&str, &str), id: &str, line: &str) {
    let toml = format!(
        "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"https://example.test\"\n[package.lines]\n\"{id}\" = [\"{line}\"]\n"
    );
    write(texts, "copyrights.toml", &toml);
}

#[test]
fn notices_carry_every_licence_text() {
    let dir = scratch("notices");
    write(&dir, "serde/LICENSE-MIT", "MIT text\n");
    write(&dir, "serde/NOTICE", "notice text\n");
    write(&dir, "bare/Cargo.toml", "");
    write(&dir, "texts/MIT.txt", "standard MIT\n");
    write(&dir, "texts/Apache-2.0.txt", "standard Apache\n");
    write(
        &dir,
        "texts/LLVM-exception.txt",
        "standard LLVM exception\n",
    );
    record(
        &dir.join("texts"),
        ("bare", "1.0.0"),
        "MIT",
        "Copyright (c) Bare Authors",
    );
    let texts = dir.join("texts");
    let local = Crate {
        source: None,
        checksum: None,
        ..registry("fort-core", dir.join("nowhere"))
    };
    let text = notices::render(
        &[registry("serde", dir.join("serde")), local.clone()],
        &texts,
    )
    .unwrap();
    assert!(text.contains("serde 1.0.0") && text.contains("MIT OR Apache-2.0"));
    assert!(text.contains("MIT text") && text.contains("notice text"));
    assert!(
        !text.contains("fort-core"),
        "workspace crates are Fort's own"
    );
    // No crate falls back to a standard text (the runtime's always does: Rust std and musl).
    assert!(
        !text.contains("The crate ships no licence file"),
        "no fallback needed"
    );
    // A crate with no licence file of its own: the standard texts of its declared licence.
    let bare = registry("bare", dir.join("bare"));
    let text = notices::render(&[bare.clone(), local], &texts).unwrap();
    assert!(text.contains("bare 1.0.0") && text.contains("ships no licence file"));
    // SPA-673: the elected alternative and its recorded line, above the pointer to its text.
    assert!(
        text.contains("Licence: MIT OR Apache-2.0\nElected licence: MIT\n\nCopyright (c) Bare Authors\n\nThe crate ships no licence file; the standard text of MIT is"),
        "{text}"
    );
    assert!(
        text.contains("--- MIT (standard text) ---\nstandard MIT")
            && text.contains("standard Apache")
    );
    for license in [Some("GPL-3.0-only"), Some("MIT AND BSD-3-Clause"), None] {
        let c = Crate {
            license: license.map(str::to_owned),
            ..bare.clone()
        };
        let refused = notices::render(&[c], &texts).unwrap_err();
        assert!(
            refused.iter().any(|f| f.message.contains("bare 1.0.0")),
            "{license:?}"
        );
    }
}

#[test]
fn notices_cover_the_release_graph() {
    // The real `fort` and `fortd` graph for both targets, read offline, with the committed texts.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    for arch in Arch::ALL {
        let crates = sbom::gather(&System, &root, &BINARIES, arch.triple(), true).unwrap();
        let text = notices::render(&crates, &root.join(notices::LICENCE_TEXTS)).unwrap();
        assert!(
            text.contains("\ncedar-policy 4.14.0\n")
                && text.contains("--- Apache-2.0 (standard text) ---")
        );
        // SPA-673: the crates without a top-level licence file. crc-catalog's REUSE folder, the
        // recorded tonic-prost line, and asn1-rs-impl under its Apache-2.0 alternative.
        assert!(
            text.contains(
                "--- LICENSES/MIT.txt ---\nMIT License\n\nCopyright (c) 2019 Akhil Velagapudi"
            ),
            "crc-catalog"
        );
        assert!(
            text.contains("tonic-prost 0.14.6\nLicence: MIT\n\nCopyright (c) 2025 Lucio Franco\n"),
            "tonic-prost"
        );
        assert!(
            text.contains("asn1-rs-impl 0.2.0\nLicence: MIT/Apache-2.0\nElected licence: Apache-2.0\n\nThe crate ships no licence file; the standard text of Apache-2.0 is"),
            "asn1-rs-impl"
        );
    }
}

#[test]
fn sbom_release_selection_has_unique_refs_and_its_own_gateway() {
    // The real release graph (`fort` and `fortd`), read offline: no build.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let pinned = pins::read(&manifest(&key(1))).unwrap();
    for arch in Arch::ALL {
        let crates = sbom::gather(&System, &root, &BINARIES, arch.triple(), true).unwrap();
        assert!(
            ["fort", "fortd"]
                .iter()
                .all(|b| crates.iter().any(|c| c.name == *b))
        );
        let text = sbom::render(&meta(), &crates, &pinned, arch).unwrap();
        let bom: Value = serde_json::from_str(&text).unwrap();
        let mut refs = vec![bom["metadata"]["component"]["bom-ref"].as_str().unwrap()];
        refs.extend(
            bom["components"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["bom-ref"].as_str().unwrap()),
        );
        let unique: BTreeSet<&str> = refs.iter().copied().collect();
        assert_eq!(
            unique.len(),
            refs.len(),
            "every bom-ref is unique ({arch:?})"
        );
        assert_eq!(check_sbom("sbom", &text, &pinned, arch), [], "{arch:?}");
        let other = if arch == Arch::X86_64 {
            Arch::Aarch64
        } else {
            Arch::X86_64
        };
        let found = check_sbom("sbom", &text, &pinned, other);
        assert!(
            found
                .iter()
                .any(|f| f.message.contains("another architecture's gateway")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|f| f.message.contains(&format!("gateway.{}", other.name())))
        );
    }
}

#[test]
fn release_inventory_lists_embedded_console_packages() {
    // fortd embeds console/dist (design/17 §2.5): its npm packages reach the SBOM and the notices.
    let dir = scratch("npm-inventory");
    write(&dir, "react/LICENSE", "MIT License\nCopyright (c) Meta\n");
    // Installed, and shipping no licence file: it falls back to the standard text (SPA-679: a
    // folder that does not exist refuses instead).
    std::fs::create_dir_all(dir.join("protobuf")).unwrap();
    let report = serde_json::json!({
        "MIT": [{"name": "react", "versions": ["19.3.1"], "paths": [dir.join("react")]}],
        "Apache-2.0 AND BSD-3-Clause": [{
            "name": "@bufbuild/protobuf", "versions": ["2.16.0"],
            "paths": [dir.join("protobuf")], "license": "Apache-2.0 AND BSD-3-Clause"
        }],
    });
    let packages = npm::parse(&report.to_string()).unwrap();
    assert_eq!(packages.len(), 2);
    let pinned = pins::read(&manifest(&key(1))).unwrap();
    let text = sbom::render(&meta(), &packages, &pinned, Arch::X86_64).unwrap();
    assert!(text.contains("\"pkg:npm/react@19.3.1\""), "{text}");
    assert!(
        text.contains("\"pkg:npm/%40bufbuild/protobuf@2.16.0\""),
        "{text}"
    );
    let texts = dir.join("texts");
    write(&texts, "Apache-2.0.txt", "Apache text\n");
    write(&texts, "BSD-3-Clause.txt", "BSD text\n");
    // The static runtime (Rust std, musl) always needs the MIT text.
    write(&texts, "MIT.txt", "MIT text\n");
    write(&texts, "LLVM-exception.txt", "LLVM exception text\n");
    record(
        &texts,
        ("@bufbuild/protobuf", "2.16.0"),
        "BSD-3-Clause",
        "Copyright Buf",
    );
    let notes = notices::render(&packages, &texts).unwrap();
    assert!(
        notes.contains("react 19.3.1") && notes.contains("Copyright (c) Meta"),
        "{notes}"
    );
    assert!(
        notes.contains("@bufbuild/protobuf 2.16.0") && notes.contains("BSD text"),
        "{notes}"
    );
    // A report that can't be trusted refuses, never ships an empty inventory.
    for bad in [
        "{}".to_owned(),
        "[]".to_owned(),
        r#"{"MIT":[{"name":"react","versions":["1"],"paths":[]}]}"#.to_owned(),
        r#"{"MIT":[{"versions":["1"],"paths":["/x"]}]}"#.to_owned(),
    ] {
        assert!(npm::parse(&bad).is_err(), "{bad}");
    }
}
