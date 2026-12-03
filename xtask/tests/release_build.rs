//! `cargo xtask release` build-side checks: the manifest pins, the tag rule, static ELF binaries,
//! the testkit feature, and the probe-escape build marker (task M20a).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use release_support::{PROBE, elf, key, manifest, manifest_rs, scratch, write};
use xtask::release::build::{self, Arch};
use xtask::release::exec::{Call, Ran, System, checked};
use xtask::release::{elf as elf_check, features, manifest as pins, markers, tags};

fn messages(findings: &[xtask::report::Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn release_refuses_unpinned_manifest() {
    // contract: OPS-006
    let k = key(1);
    let filled = manifest(&k);
    assert_eq!(messages(&pins::check_pinned(&filled)), "");
    let no_probe = filled.replace(&format!("probe = \"{PROBE}\""), "");
    assert!(messages(&pins::check_pinned(&no_probe)).contains("fort.images.probe"));
    let tagged = filled.replace(PROBE, "ghcr.io/getfort/fort-probe:0.1.0");
    assert!(messages(&pins::check_pinned(&tagged)).contains("fort.images.probe"));
    let no_signing = filled.replace(
        &format!("[signing]\nminisign_pubkey = \"{}\"", k.public),
        "",
    );
    assert!(messages(&pins::check_pinned(&no_signing)).contains("signing.minisign_pubkey"));
    let short = filled.replace(
        &k.public,
        "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn",
    );
    assert!(messages(&pins::check_pinned(&short)).contains("42 bytes"));
    let no_vertex = filled.replace("vertex            = ", "# vertex = ");
    assert!(messages(&pins::check_pinned(&no_vertex)).contains("profiles.vertex"));
    // The real checkout pins everything: the owner's key, and the probe digest from the
    // release-prep PR.
    let real = pins::embedded(&release_support_root()).unwrap();
    assert_eq!(messages(&pins::check_pinned(&real)), "");
    assert!(
        pins::check_pinned("not toml = [")
            .iter()
            .any(|f| f.message.contains("TOML"))
    );
}

fn release_support_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn release_images_by_digest() {
    // contract: SEC-009
    let k = key(1);
    assert!(pins::scan_images(&manifest(&k)).is_empty());
    let tagged = manifest(&k).replace(PROBE, "ghcr.io/getfort/fort-probe:0.1.0");
    assert_eq!(
        pins::scan_images(&tagged),
        ["ghcr.io/getfort/fort-probe:0.1.0"]
    );
    let dockerfile = "FROM python:3.12-slim AS base\nFROM base\nFROM scratch\n";
    assert_eq!(pins::scan_images(dockerfile), ["FROM python:3.12-slim"]);
    let pinned = format!(
        "FROM --platform=$BUILDPLATFORM docker.io/library/python@sha256:{}\n",
        "a".repeat(64)
    );
    assert!(pins::scan_images(&pinned).is_empty());
    let short = format!("x = \"ghcr.io/a/b@sha256:{}\"", "a".repeat(12));
    assert_eq!(pins::scan_images(&short).len(), 1);
    let purl = format!(
        "pkg:oci/fort-probe@sha256%3A{}?repository_url=ghcr.io/getfort/fort-probe",
        "b".repeat(64)
    );
    assert!(pins::scan_images(&purl).is_empty());
}

#[test]
fn release_tag_matches_version() {
    let rc = tags::parse_tag("v0.0.0-rc").unwrap();
    assert_eq!((rc.version, rc.rc), ((0, 0, 0), Some(0)));
    assert_eq!(tags::parse_tag("v0.0.0-rc.2").unwrap().rc, Some(2));
    assert!(tags::check_version(&rc, "0.0.0").is_ok());
    assert!(tags::check_version(&tags::parse_tag("v0.0.1").unwrap(), "0.0.0").is_err());
    for bad in [
        "v0.0",
        "0.0.0",
        "v0.0.0-beta",
        "v01.0.0",
        "v0.0.0-rc.0",
        "v0.0.0-rc.",
    ] {
        assert!(tags::parse_tag(bad).is_err(), "{bad}");
    }
}

#[test]
fn release_binaries_static_for_arch() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let m = release_support::machine(arch);
        assert_eq!(
            messages(&elf_check::check("fort", &elf(m, false, 0, b""), arch)),
            ""
        );
        let info = elf_check::inspect(&elf(m, true, 2, b"")).unwrap();
        assert!(info.interp);
        assert_eq!((info.machine, info.needed), (m, 2));
        assert!(
            messages(&elf_check::check("fort", &elf(m, true, 0, b""), arch)).contains("PT_INTERP")
        );
        assert!(
            messages(&elf_check::check("fort", &elf(m, false, 1, b""), arch)).contains("DT_NEEDED")
        );
    }
    let x86 = elf(62, false, 0, b"");
    assert!(messages(&elf_check::check("fortd", &x86, Arch::Aarch64)).contains("e_machine 62"));
    assert!(messages(&elf_check::check("fortd", &x86[..70], Arch::X86_64)).contains("fortd"));
    assert!(!elf_check::check("fortd", b"#!/bin/sh\n", Arch::X86_64).is_empty());
    assert_eq!(
        Arch::from_triple("x86_64-unknown-linux-musl"),
        Some(Arch::X86_64)
    );
    assert_eq!(
        Arch::from_triple("aarch64-unknown-linux-musl"),
        Some(Arch::Aarch64)
    );
    assert_eq!(Arch::from_triple("x86_64-unknown-linux-gnu"), None);
}

#[test]
fn release_refuses_probe_escape_build() {
    let embedded = manifest(&key(1));
    let mut payload = embedded.as_bytes().to_vec();
    let clean = elf(62, false, 0, &payload);
    assert_eq!(
        messages(&build::check_built(
            "fortd",
            &clean,
            Arch::X86_64,
            &embedded
        )),
        ""
    );
    payload.extend_from_slice(b"FORTD_TEST_PROBE_ESCAPE_TARGET");
    let escape = elf(62, false, 0, &payload);
    let found = messages(&build::check_built(
        "fortd",
        &escape,
        Arch::X86_64,
        &embedded,
    ));
    assert!(
        found.contains("fortd") && found.contains("FORTD_TEST_PROBE_ESCAPE_TARGET"),
        "{found}"
    );
    assert!(messages(&markers::check_binary("fortd", &escape)).contains("fortd"));
    let no_manifest = elf(62, false, 0, b"other");
    assert!(
        messages(&build::check_built(
            "fort",
            &no_manifest,
            Arch::X86_64,
            &embedded
        ))
        .contains("EMBEDDED")
    );
    let cfg = "--cfg test_probe_escape";
    for var in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
        let env = BTreeMap::from([(var.to_owned(), cfg.to_owned())]);
        let refused = markers::owned_env(&env, "/src", "/cargo").unwrap_err();
        assert!(messages(&refused).contains(var));
    }
    let dir = scratch("escape-config");
    write(
        &dir,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"--cfg\", \"test_probe_escape\"]\n",
    );
    let found =
        markers::check_config(&[dir.join(".cargo/config.toml"), dir.join("absent.toml")]).unwrap();
    assert!(messages(&found).contains("config.toml"));
}

#[test]
fn release_config_rustflags_cannot_inject_cfg() {
    for var in markers::CALLER_ENV {
        let env = BTreeMap::from([((*var).to_owned(), "x".to_owned())]);
        assert!(markers::owned_env(&env, "/src", "/cargo").is_err(), "{var}");
    }
    let env = BTreeMap::from([("PATH".to_owned(), "/bin".to_owned())]);
    let owned = markers::owned_env(&env, "/src", "/cargo").unwrap();
    let flags = &owned.iter().find(|(k, _)| k == "RUSTFLAGS").unwrap().1;
    assert!(flags.contains("+crt-static") && flags.contains("--remap-path-prefix=/src=."));

    // A crate whose config asks for the cfg: the build command xtask runs overrides it.
    let dir = scratch("config-rustflags");
    let host = host_triple();
    let config = format!(
        "[build]\nrustflags = [\"--cfg\", \"test_probe_escape\"]\n[target.{host}]\nrustflags = [\"--cfg\", \"test_probe_escape\"]\n"
    );
    write(&dir, ".cargo/config.toml", &config);
    write(
        &dir,
        "Cargo.toml",
        "[workspace]\n\n[package]\nname = \"fort\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lints.rust]\nunexpected_cfgs = { level = \"warn\", check-cfg = ['cfg(test_probe_escape)'] }\n",
    );
    let main = "fn main() {\n    #[cfg(test_probe_escape)]\n    println!(\"FORTD_TEST_PROBE_ESCAPE_TARGET\");\n    println!(\"ok\");\n}\n";
    write(&dir, "src/main.rs", main);
    let target_dir = dir.join("target");
    let lock = Call::new("cargo", ["generate-lockfile", "--offline"]).cwd(dir.to_str().unwrap());
    checked(&System, &lock).unwrap();
    // The fixture has only `fort`; it is built for the host with xtask's own flags.
    let mut call = build::cargo_build(&dir, &host, &target_dir, &["fort"], &owned).unwrap();
    call.args
        .extend(["--offline".to_owned(), "-j".to_owned(), "2".to_owned()]);
    assert!(
        !call.args.iter().any(|a| a == "config"),
        "no cargo config call: {:?}",
        call.args
    );
    checked(&System, &call).unwrap();
    let bin = fs::read(target_dir.join(&host).join("release/fort")).unwrap();
    assert!(markers::check_binary("fort", &bin).is_empty());
}

fn host_triple() -> String {
    let out = checked(&System, &Call::new("rustc", ["-vV"])).unwrap();
    let text = String::from_utf8(out).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap()
        .to_owned()
}

#[test]
fn release_escape_markers_match_source() {
    let dir = scratch("escape-markers");
    let gated = "#[cfg(test_probe_escape)]\nfn escape() -> Option<String> {\n    std::env::var(\"FORTD_TEST_PROBE_ESCAPE_TARGET\").ok()\n}\n";
    write(&dir, "crates/a/src/lib.rs", gated);
    assert_eq!(messages(&markers::source_markers(&dir).unwrap()), "");
    write(
        &dir,
        "crates/b/src/lib.rs",
        "#[cfg(test_probe_escape)]\nfn other() {}\n",
    );
    assert!(messages(&markers::source_markers(&dir).unwrap()).contains("crates/b/src/lib.rs"));
    fs::remove_dir_all(dir.join("crates/b")).unwrap();
    write(
        &dir,
        "bins/c/src/main.rs",
        "fn main() { let _ = std::env::var(\"FORTD_TEST_PROBE_ESCAPE_TARGET\"); }\n",
    );
    assert!(messages(&markers::source_markers(&dir).unwrap()).contains("bins/c/src/main.rs"));
    fs::remove_dir_all(dir.join("bins")).unwrap();
    write(
        &dir,
        "crates/d/src/lib.rs",
        "pub fn d() -> bool { cfg!(test_probe_escape) }\n",
    );
    assert!(messages(&markers::source_markers(&dir).unwrap()).contains("cfg!"));
    fs::remove_dir_all(dir.join("crates/d")).unwrap();
    // `cfg(not(..))` is in every normal build: a marker there is outside a gated item.
    write(
        &dir,
        "crates/e/src/lib.rs",
        "#[cfg(not(test_probe_escape))]\nfn e() -> &'static str { \"FORTD_TEST_PROBE_ESCAPE_TARGET\" }\n",
    );
    assert!(messages(&markers::source_markers(&dir).unwrap()).contains("crates/e/src/lib.rs"));
    fs::remove_dir_all(dir.join("crates/e")).unwrap();
    // A whole test file never ships: a gated test there needs no marker.
    write(
        &dir,
        "crates/f/src/f_tests.rs",
        "#[cfg(test_probe_escape)]\n#[test]\nfn escape_build() {}\n",
    );
    assert_eq!(messages(&markers::source_markers(&dir).unwrap()), "");
    // The real tree holds the same rules: M16b's `template.rs` names the marker in its gated item.
    assert_eq!(
        messages(&markers::source_markers(&release_support_root()).unwrap()),
        ""
    );
}

#[test]
fn release_refuses_testkit_endpoints() {
    let dir = scratch("testkit");
    let lib = "[package]\nname = \"lib\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[features]\ntestkit-endpoints = []\n";
    write(&dir, "lib/Cargo.toml", lib);
    write(&dir, "lib/src/lib.rs", "");
    write(&dir, "app/src/main.rs", "fn main() {}\n");
    write(
        &dir,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"app\", \"lib\"]\n",
    );
    let app = |deps: &str| {
        format!("[package]\nname = \"app\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n{deps}")
    };
    let cases = [
        ("[dependencies]\nlib = { path = \"../lib\" }\n", true),
        (
            "[dependencies]\nlib = { path = \"../lib\" }\n[dev-dependencies]\nlib = { path = \"../lib\", features = [\"testkit-endpoints\"] }\n",
            true,
        ),
        (
            "[dependencies]\nlib = { path = \"../lib\", features = [\"testkit-endpoints\"] }\n",
            false,
        ),
    ];
    for (deps, clean) in cases {
        write(&dir, "app/Cargo.toml", &app(deps));
        checked(
            &System,
            &Call::new("cargo", ["generate-lockfile", "--offline"]).cwd(dir.to_str().unwrap()),
        )
        .unwrap();
        let found =
            features::check_no_testkit(&System, &dir, &["app"], "x86_64-unknown-linux-musl", true)
                .unwrap();
        assert_eq!(found.is_empty(), clean, "{deps}: {}", messages(&found));
        if !clean {
            assert!(messages(&found).contains("lib"));
        }
    }
    let failing = |_: &Call| Ok(Ran::failed("cargo tree: no lock"));
    assert!(features::check_no_testkit(&failing, &dir, &["app"], "x", true).is_err());
}

#[test]
fn extract_embedded_reads_the_raw_string() {
    let text = manifest(&key(2));
    assert_eq!(pins::extract_embedded(&manifest_rs(&text)).unwrap(), text);
    assert!(pins::extract_embedded("pub const OTHER: &str = \"\";").is_err());
    let twice = format!("{}{}", manifest_rs("a"), manifest_rs("b"));
    assert!(pins::extract_embedded(&twice).is_err());
}

#[test]
fn release_fortd_embeds_console() {
    // design/17 §2.5: a fortd without the built console serves only the "console not built" page.
    let index = b"<!doctype html><script type=\"module\" src=\"/assets/app-1a2b3c.js\"></script>";
    let mut payload = b"before".to_vec();
    payload.extend_from_slice(index);
    let built = elf(62, false, 0, &payload);
    assert_eq!(messages(&build::check_console("fortd", &built, index)), "");
    let fallback = elf(
        62,
        false,
        0,
        b"console not built: run cargo xtask console build",
    );
    let found = messages(&build::check_console("fortd", &fallback, index));
    assert!(
        found.contains("fortd") && found.contains(build::CONSOLE_INDEX),
        "{found}"
    );
    assert!(!messages(&build::check_console("fortd", &built, b"")).is_empty());
}
