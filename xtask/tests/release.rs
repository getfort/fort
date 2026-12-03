//! `cargo xtask release assemble`, `verify` and `sign` over a fixture checkout and `dist`, with a
//! fake runner for the tools and throwaway keys (task M20a).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::fs;
use std::path::{Path, PathBuf};

use release_support::{
    Fake, Key, checkout, dist, elf, gates, key, manifest, manifest_rs, minisig, run_folder,
    scratch, write,
};
use xtask::release::assemble::{self, render_install};
use xtask::release::exec::{Call, Ran};
use xtask::release::verify::{self, Opts};
use xtask::release::{sign, sums};
use xtask::report::{Finding, Result};

fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// A checkout trusting `trusted`, and a release assembled from a `dist` embedding `release_key`.
struct Setup {
    root: PathBuf,
    out: PathBuf,
    fake: Fake,
}

fn setup(name: &str, trusted: &Key, release_key: &Key) -> Setup {
    let dir = scratch(name);
    let built = checkout(&dir.join("built"), &manifest(release_key));
    let dist = dist(&dir, &manifest(release_key));
    let out = dir.join("release");
    let fake = Fake::default();
    let found = assemble::assemble(
        &|c: &Call| fake.run(c),
        &built,
        "v0.0.0-rc",
        &dist,
        &out,
        "linux",
    )
    .unwrap();
    assert_eq!(messages(&found), "");
    let root = checkout(&dir, &manifest(trusted));
    *fake.main.borrow_mut() = Some(manifest_rs(&manifest(trusted)));
    *fake.run.borrow_mut() = Some(run_folder(&dir, &out, &dist));
    Setup { root, out, fake }
}

fn run_verify(s: &Setup, opts: &Opts) -> Result<Vec<Finding>> {
    verify::verify(&|c: &Call| s.fake.run(c), &s.root, &s.out, opts)
}

fn unsigned() -> Opts {
    Opts {
        unsigned: true,
        ..Opts::default()
    }
}

#[test]
fn release_manifest_hashes_match_artifacts() {
    // contract: OPS-006
    let a = key(1);
    let s = setup("hashes", &a, &a);
    let names: Vec<String> = fs::read_to_string(s.out.join("SHA256SUMS"))
        .unwrap()
        .lines()
        .map(|l| l[66..].to_owned())
        .collect();
    assert_eq!(names, assemble::layout("0.0.0"));
    assert_eq!(
        fs::read_to_string(s.out.join("release.toml")).unwrap(),
        manifest(&a)
    );
    assert_eq!(messages(&run_verify(&s, &unsigned()).unwrap()), "");
    for name in assemble::layout("0.0.0") {
        let path = s.out.join(&name);
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        bad[good.len() / 2] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert!(
            messages(&run_verify(&s, &unsigned()).unwrap()).contains(&name),
            "{name}"
        );
        fs::write(&path, &good).unwrap();
    }
    write(&s.out, "extra.txt", "x");
    assert!(messages(&run_verify(&s, &unsigned()).unwrap()).contains("extra.txt"));
    fs::remove_file(s.out.join("extra.txt")).unwrap();
    let install = fs::read(s.out.join("install.sh")).unwrap();
    fs::remove_file(s.out.join("install.sh")).unwrap();
    assert!(messages(&run_verify(&s, &unsigned()).unwrap()).contains("install.sh"));
    fs::write(s.out.join("install.sh"), install).unwrap();
    let sums_text = fs::read_to_string(s.out.join("SHA256SUMS")).unwrap();
    let dotted = sums_text.replacen("  install.sh", "  ../install.sh", 1);
    fs::write(s.out.join("SHA256SUMS"), dotted).unwrap();
    assert!(messages(&run_verify(&s, &unsigned()).unwrap()).contains(".."));
    fs::write(s.out.join("SHA256SUMS"), &sums_text).unwrap();
    assert_eq!(messages(&run_verify(&s, &unsigned()).unwrap()), "");
}

/// Changes a fixture `dist` (its folder, the manifest text).
type Spoil = fn(&Path, &str);

#[test]
fn release_archive_contents_checked() {
    // contract: OPS-006
    let a = key(1);
    let dir = scratch("archive-contents");
    let text = manifest(&a);
    let cases: [(&str, Spoil); 2] = [
        ("does not embed", |d, _| {
            for arch in ["x86_64", "aarch64"] {
                fs::write(
                    d.join(arch).join("fortd"),
                    elf(62, false, 0, b"no manifest"),
                )
                .unwrap();
            }
        }),
        ("release.toml", |d, t| {
            for arch in ["x86_64", "aarch64"] {
                fs::write(
                    d.join(arch).join("release.toml"),
                    format!("{t}\n# changed\n"),
                )
                .unwrap();
            }
        }),
    ];
    for (expect, spoil) in cases {
        let case = dir.join(expect.replace(' ', "-"));
        let built = checkout(&case.join("built"), &text);
        let d = dist(&case, &text);
        spoil(&d, &text);
        // The suites passed on these binaries: the gates name them (verify is what refuses).
        gates(&d, &text, false);
        let fake = Fake::default();
        let out = case.join("release");
        let found = assemble::assemble(
            &|c: &Call| fake.run(c),
            &built,
            "v0.0.0-rc",
            &d,
            &out,
            "linux",
        )
        .unwrap();
        // assemble refuses a changed release.toml itself; a binary without the manifest is verify's.
        if expect == "release.toml" {
            assert!(messages(&found).contains("release.toml"));
            continue;
        }
        assert_eq!(messages(&found), "");
        let root = checkout(&case, &text);
        let got = verify::verify(&|c: &Call| fake.run(c), &root, &out, &unsigned()).unwrap();
        assert!(messages(&got).contains(expect), "{}", messages(&got));
    }
}

#[test]
fn release_signature_legacy_mode() {
    let a = key(1);
    assert_eq!(
        messages(&sums::check_legacy(&minisig(&a, "Ed"), &a.public)),
        ""
    );
    assert!(
        messages(&sums::check_legacy(&minisig(&a, "ED"), &a.public)).contains("minisign -S -l")
    );
    assert!(messages(&sums::check_legacy(&minisig(&key(2), "Ed"), &a.public)).contains("key id"));
    assert!(!sums::check_legacy("garbage", &a.public).is_empty());
}

#[test]
fn release_signature_needs_trusted_key() {
    // contract: OPS-006
    let (a, b) = (key(1), key(2));
    // Self-consistent under B (assets, release.toml, install.sh, signature), trusted key A.
    let s = setup("trusted-b", &a, &b);
    fs::write(s.out.join("SHA256SUMS.minisig"), minisig(&b, "Ed")).unwrap();
    *s.fake.signer.borrow_mut() = Some(b.id);
    let found = messages(&run_verify(&s, &Opts::default()).unwrap());
    assert!(found.contains("key id"), "{found}");
    // B-signed sums but the trusted key A in release.toml: refused at the key equality.
    let s = setup("trusted-mixed", &b, &a);
    fs::write(s.out.join("SHA256SUMS.minisig"), minisig(&b, "Ed")).unwrap();
    *s.fake.signer.borrow_mut() = Some(b.id);
    let found = messages(&run_verify(&s, &Opts::default()).unwrap());
    assert!(found.contains("minisign_pubkey"), "{found}");
    // Consistent under the trusted key: passes, signed.
    let s = setup("trusted-a", &a, &a);
    fs::write(s.out.join("SHA256SUMS.minisig"), minisig(&a, "Ed")).unwrap();
    *s.fake.signer.borrow_mut() = Some(a.id);
    assert_eq!(messages(&run_verify(&s, &Opts::default()).unwrap()), "");
    // A failed `minisign -V` refuses even with the right key id.
    *s.fake.signer.borrow_mut() = None;
    assert!(messages(&run_verify(&s, &Opts::default()).unwrap()).contains("minisign"));

    // The trust anchor: the checkout's manifest.rs, never the release folder.
    write(
        &s.out,
        "crates/fort-config/src/manifest.rs",
        &manifest_rs(&manifest(&b)),
    );
    assert_eq!(
        verify::trusted_key(&s.root, &s.out, &Opts::default()).unwrap(),
        a.public
    );
    let inside = Opts {
        trusted_key: Some(s.out.join("key.pub")),
        ..Opts::default()
    };
    write(
        &s.out,
        "key.pub",
        &format!("untrusted comment: k\n{}\n", b.public),
    );
    assert!(verify::trusted_key(&s.root, &s.out, &inside).is_err());
    let unsigned_root = checkout(&scratch("trusted-none"), "fort_version = \"0.0.0\"\n");
    assert!(verify::trusted_key(&unsigned_root, &s.out, &Opts::default()).is_err());
    let explicit = scratch("trusted-file").join("ephemeral.pub");
    fs::write(
        &explicit,
        format!("untrusted comment: minisign public key\n{}\n", b.public),
    )
    .unwrap();
    let opts = Opts {
        trusted_key: Some(explicit),
        signature_only: true,
        ..Opts::default()
    };
    assert_eq!(
        verify::trusted_key(&unsigned_root, &s.out, &opts).unwrap(),
        b.public
    );
}

#[test]
fn release_signature_only_checks_just_the_signature() {
    let (a, eph) = (key(1), key(5));
    let s = setup("signature-only", &a, &a);
    let file = scratch("signature-only-key").join("eph.pub");
    fs::write(&file, format!("untrusted comment: k\n{}\n", eph.public)).unwrap();
    fs::write(s.out.join("SHA256SUMS.minisig"), minisig(&eph, "Ed")).unwrap();
    *s.fake.signer.borrow_mut() = Some(eph.id);
    let opts = Opts {
        signature_only: true,
        trusted_key: Some(file),
        ..Opts::default()
    };
    assert_eq!(messages(&run_verify(&s, &opts).unwrap()), "");
    let both = Opts {
        signature_only: true,
        unsigned: true,
        ..Opts::default()
    };
    assert!(run_verify(&s, &both).is_err());
}

#[test]
fn release_refuses_probe_escape_build_in_verify() {
    let a = key(1);
    let dir = scratch("verify-escape");
    let text = manifest(&a);
    let d = dist(&dir, &text);
    let mut payload = text.as_bytes().to_vec();
    payload.extend_from_slice(b"FORTD_TEST_PROBE_ESCAPE_TARGET");
    fs::write(d.join("aarch64/fortd"), elf(183, false, 0, &payload)).unwrap();
    gates(&d, &text, false);
    let fake = Fake::default();
    let out = dir.join("release");
    let built = checkout(&dir.join("built"), &text);
    assemble::assemble(
        &|c: &Call| fake.run(c),
        &built,
        "v0.0.0-rc",
        &d,
        &out,
        "linux",
    )
    .unwrap();
    let root = checkout(&dir, &text);
    let found =
        messages(&verify::verify(&|c: &Call| fake.run(c), &root, &out, &unsigned()).unwrap());
    assert!(
        found.contains("fortd") && found.contains("FORTD_TEST_PROBE_ESCAPE_TARGET"),
        "{found}"
    );
}

#[test]
fn release_assemble_refuses_bad_inputs() {
    let a = key(1);
    let dir = scratch("assemble-refuses");
    let text = manifest(&a);
    let d = dist(&dir, &text);
    let built = checkout(&dir.join("built"), &text);
    let fake = Fake::default();
    let run = |c: &Call| fake.run(c);
    assert!(assemble::assemble(&run, &built, "v0.0.0-rc", &d, &dir.join("o1"), "macos").is_err());
    let found = assemble::assemble(&run, &built, "v0.0.1", &d, &dir.join("o2"), "linux").unwrap();
    assert!(messages(&found).contains("0.0.1"));
    let unpinned = checkout(
        &dir.join("unpinned"),
        &text.replace("[signing]", "[nosigning]"),
    );
    let found = assemble::assemble(&run, &unpinned, "v0.0.0-rc", &d, &dir.join("o3"), "linux");
    assert!(found.is_err() || !found.unwrap().is_empty());
    let failing = |c: &Call| {
        if c.program == "tar" {
            Ok(Ran::failed("tar: broke"))
        } else {
            fake.run(c)
        }
    };
    assert!(
        assemble::assemble(&failing, &built, "v0.0.0-rc", &d, &dir.join("o4"), "linux").is_err()
    );
}

#[test]
fn install_sh_renders() {
    let a = key(1);
    let tpl = release_support::INSTALL_TEMPLATE;
    let out = render_install(tpl, "0.0.0", &a.public, "https://example.invalid/r").unwrap();
    assert!(out.contains(&a.public) && out.contains("\"0.0.0\"") && !out.contains("__"));
    let extra = format!("{tpl}X=__FORT_OTHER__\n");
    assert!(
        messages(&render_install(&extra, "0.0.0", &a.public, "u").unwrap_err())
            .contains("__FORT_OTHER__")
    );
    // The real template: every placeholder filled, no unpinned image, and `sh -n` parses it.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let real = fs::read_to_string(root.join("install.sh")).unwrap();
    let out = render_install(&real, "0.0.0", &a.public, "https://example.invalid/r").unwrap();
    assert!(out.contains(&format!("FORT_PUBKEY=\"{}\"", a.public)));
    assert!(xtask::release::manifest::scan_images(&out).is_empty());
    let file = scratch("install-real").join("install.sh");
    fs::write(&file, out).unwrap();
    let parsed = std::process::Command::new("sh")
        .arg("-n")
        .arg(&file)
        .status()
        .unwrap();
    assert!(parsed.success());
}

#[test]
fn sums_refuse_bad_lines() {
    let layout = vec!["a".to_owned(), "b".to_owned()];
    let hex = "0".repeat(64);
    assert!(sums::read(&format!("{hex}  a\n{hex}  b\n"), &layout).is_ok());
    for bad in [
        format!("{hex}  a\n{hex}  a\n"),
        format!("{hex}  /a\n"),
        format!("{hex}  c\n"),
        format!("{hex} a\n"),
        format!("{}  a\n", "0".repeat(63)),
    ] {
        assert!(sums::read(&bad, &layout).is_err(), "{bad}");
    }
}

#[test]
fn release_sign_signs_only_a_verified_release_at_its_tag() {
    let a = key(1);
    let s = setup("sign", &a, &a);
    let work = scratch("sign-work");
    let run = |c: &Call| s.fake.run(c);
    // Off the tag: nothing is downloaded or signed.
    assert!(sign::sign(&run, &s.root, "v0.0.0-rc", None, &work).is_err());
    assert!(!s.fake.programs().contains(&"minisign".to_owned()));
    // Two rc tags on one commit: signing the second still finds the checkout at its tag.
    *s.fake.at_tags.borrow_mut() = vec!["v0.0.0-rc.1".to_owned(), "v0.0.0-rc".to_owned()];
    *s.fake.draft.borrow_mut() = Some(s.out.clone());
    *s.fake.signer.borrow_mut() = Some(a.id);
    assert_eq!(
        messages(&sign::sign(&run, &s.root, "v0.0.0-rc", None, &work).unwrap()),
        ""
    );
    let calls = s.fake.calls.borrow();
    let signing = calls
        .iter()
        .find(|c| c.program == "minisign" && c.args.contains(&"-S".to_owned()))
        .unwrap();
    assert!(signing.args.contains(&"-l".to_owned()) && signing.interactive);
    let last = calls.last().unwrap();
    assert_eq!(
        (last.program.as_str(), last.args.get(1).map(String::as_str)),
        ("gh", Some("upload"))
    );
    drop(calls);
    // A release that fails `verify --unsigned` is never signed.
    let tampered = scratch("sign-tampered");
    for entry in fs::read_dir(&s.out).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), tampered.join(entry.file_name())).unwrap();
        }
    }
    fs::write(tampered.join("install.sh"), "#!/bin/sh\n").unwrap();
    let fake = Fake::default();
    *fake.at_tags.borrow_mut() = vec!["v0.0.0-rc".to_owned()];
    *fake.draft.borrow_mut() = Some(tampered);
    *fake.main.borrow_mut() = s.fake.main.borrow().clone();
    *fake.run.borrow_mut() = s.fake.run.borrow().clone();
    let found = sign::sign(
        &|c: &Call| fake.run(c),
        &s.root,
        "v0.0.0-rc",
        None,
        &scratch("sign-work2"),
    )
    .unwrap();
    assert!(messages(&found).contains("install.sh"));
    assert!(
        !fake
            .calls
            .borrow()
            .iter()
            .any(|c| c.program == "minisign" && c.args.contains(&"-S".to_owned()))
    );
}

#[test]
fn release_gates_bind_the_tested_binaries() {
    let a = key(1);
    let dir = scratch("gates-bind");
    let text = manifest(&a);
    let d = dist(&dir, &text);
    let built = checkout(&dir.join("built"), &text);
    let fake = Fake::default();
    let run = |c: &Call| fake.run(c);
    // A binary swapped after the suites passed: every gate for that architecture refuses.
    fs::write(
        d.join("x86_64/fort"),
        elf(62, false, 0, format!("{text}rebuilt").as_bytes()),
    )
    .unwrap();
    let found = messages(
        &assemble::assemble(&run, &built, "v0.0.0-rc", &d, &dir.join("o1"), "linux").unwrap(),
    );
    assert!(
        found.contains("enforcement on x86_64 tested other binaries"),
        "{found}"
    );
    assert!(!found.contains("on aarch64"), "{found}");
    gates(&d, &text, false);
    let found =
        assemble::assemble(&run, &built, "v0.0.0-rc", &d, &dir.join("o2"), "linux").unwrap();
    assert_eq!(messages(&found), "");
}

#[test]
fn release_binaries_stay_executable() {
    use std::os::unix::fs::PermissionsExt as _;
    let a = key(1);
    let dir = scratch("exec-bits");
    let text = manifest(&a);
    let d = dist(&dir, &text);
    let built = checkout(&dir.join("built"), &text);
    let fake = Fake::default();
    let run = |c: &Call| fake.run(c);
    // assemble stages both binaries 0755, so the archives list them -rwxr-xr-x and verify passes.
    let out = dir.join("release");
    assert_eq!(
        messages(&assemble::assemble(&run, &built, "v0.0.0-rc", &d, &out, "linux").unwrap()),
        ""
    );
    let root = checkout(&dir, &text);
    assert_eq!(
        messages(&verify::verify(&run, &root, &out, &unsigned()).unwrap()),
        ""
    );
    // An archive whose fortd lost its exec bit (sums rewritten) is refused by verify.
    let archive = out.join("fort-0.0.0-aarch64-linux.tar.gz");
    let listing = fs::read_to_string(&archive).unwrap();
    let spoiled = listing.replace("fortd\t-rwxr-xr-x", "fortd\t-rw-r--r--");
    assert_ne!(listing, spoiled);
    fs::write(&archive, spoiled).unwrap();
    sums::write(&out, &assemble::layout("0.0.0")).unwrap();
    let found = messages(&verify::verify(&run, &root, &out, &unsigned()).unwrap());
    assert!(found.contains("fortd: is not executable"), "{found}");
    // A non-executable dist binary is refused by assemble, naming it.
    fs::set_permissions(d.join("x86_64/fortd"), fs::Permissions::from_mode(0o644)).unwrap();
    let found = messages(
        &assemble::assemble(&run, &built, "v0.0.0-rc", &d, &dir.join("o2"), "linux").unwrap(),
    );
    assert!(found.contains("x86_64/fortd: is not executable"), "{found}");
}
