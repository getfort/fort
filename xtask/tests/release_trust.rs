//! Where a release's trust comes from (#212 gate 3, round 1): a tag on main with main's key, a
//! clean checkout, and a draft that is exactly what a successful release run assembled and tested.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::fs;
use std::path::PathBuf;

use release_support::{
    Fake, checkout, dist, key, manifest, manifest_rs, run_folder, scratch, write,
};
use xtask::release::exec::Call;
use xtask::release::{assemble, markers, sign, trust};
use xtask::report::Finding;

struct Setup {
    root: PathBuf,
    out: PathBuf,
    run: PathBuf,
    work: PathBuf,
    fake: Fake,
}

/// A draft of `v0.0.0` assembled from `dist`, a checkout at that tag on main with main's key, and
/// the successful release run that assembled and tested the draft.
fn setup(name: &str) -> Setup {
    let dir = scratch(name);
    let a = key(1);
    let built = checkout(&dir.join("built"), &manifest(&a));
    let dist = dist(&dir, &manifest(&a));
    let out = dir.join("release");
    let fake = Fake::default();
    let found = assemble::assemble(
        &|c: &Call| fake.run(c),
        &built,
        "v0.0.0",
        &dist,
        &out,
        "linux",
    )
    .unwrap();
    assert_eq!(messages(&found), "");
    let root = checkout(&dir, &manifest(&a));
    *fake.main.borrow_mut() = Some(manifest_rs(&manifest(&a)));
    *fake.at_tags.borrow_mut() = vec!["v0.0.0".to_owned()];
    *fake.draft.borrow_mut() = Some(out.clone());
    *fake.signer.borrow_mut() = Some(a.id);
    let run = run_folder(&dir, &out, &dist);
    *fake.run.borrow_mut() = Some(run.clone());
    let work = dir.join("work");
    Setup {
        root,
        out,
        run,
        work,
        fake,
    }
}

fn messages(found: &[Finding]) -> String {
    found
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The draft is signed, as `sign` leaves it, so `publish` has something to publish.
fn signed(s: &Setup) {
    let sums = s.out.join("SHA256SUMS");
    let call = Call::new(
        "minisign",
        ["-S", "-l", "-s", "k", "-m", sums.to_str().unwrap()],
    );
    s.fake.run(&call).unwrap();
}

fn publish(s: &Setup) -> xtask::report::Result<Vec<Finding>> {
    sign::publish(&|c: &Call| s.fake.run(c), &s.root, "v0.0.0", &s.work)
}

fn check(s: &Setup, tag: &str, publishing: bool) -> xtask::report::Result<Vec<Finding>> {
    trust::check(&|c: &Call| s.fake.run(c), &s.root, "test", tag, publishing).map(|(_, f)| f)
}

#[test]
fn release_trust_passes_a_tag_on_main_with_mains_key() {
    let s = setup("trust-ok");
    assert_eq!(messages(&check(&s, "v0.0.0", true).unwrap()), "");
}

#[test]
fn release_trust_refuses_a_branch_or_an_untagged_checkout() {
    let s = setup("trust-ref");
    // A branch name (or anything that is not v<x.y.z>) is no release tag.
    assert!(check(&s, "main", false).is_err());
    assert!(check(&s, "feature/x", false).is_err());
    // A well-formed tag the checkout is not at.
    assert!(check(&s, "v0.0.1", false).is_err());
}

#[test]
fn release_trust_refuses_a_commit_off_main() {
    let s = setup("trust-off-main");
    *s.fake.off_main.borrow_mut() = true;
    let found = messages(&check(&s, "v0.0.0", false).unwrap());
    assert!(found.contains("is not on main"), "{found}");
}

#[test]
fn release_trust_refuses_a_key_main_does_not_carry() {
    let s = setup("trust-key");
    *s.fake.main.borrow_mut() = Some(manifest_rs(&manifest(&key(2))));
    let found = messages(&check(&s, "v0.0.0", false).unwrap());
    assert!(found.contains("differs from main's"), "{found}");
    // No readable origin/main refuses outright.
    *s.fake.main.borrow_mut() = None;
    assert!(check(&s, "v0.0.0", false).is_err());
}

#[test]
fn release_publish_never_publishes_an_rc() {
    let s = setup("trust-rc");
    assert!(check(&s, "v0.0.0-rc", true).is_err());
}

#[test]
fn release_sign_refuses_a_dirty_checkout() {
    let s = setup("trust-dirty");
    *s.fake.dirty.borrow_mut() = true;
    let run = |c: &Call| s.fake.run(c);
    assert!(sign::sign(&run, &s.root, "v0.0.0", None, &s.work).is_err());
    assert!(!s.fake.programs().contains(&"minisign".to_owned()));
}

#[test]
fn release_publish_publishes_a_signed_draft_the_run_tested() {
    let s = setup("trust-publish");
    signed(&s);
    assert_eq!(messages(&publish(&s).unwrap()), "");
    let calls = s.fake.calls.borrow();
    assert!(calls.iter().any(|c| c.program == "gh"
        && c.args.iter().any(|a| a == "edit")
        && c.args.iter().any(|a| a == "--draft=false")));
}

#[test]
fn release_sign_and_publish_rerun_over_a_failed_attempt() {
    // #212 Fable final P3: a failed attempt's scratch folders never block the next one.
    let s = setup("trust-rerun");
    let run = |c: &Call| s.fake.run(c);
    // A failed attempt left the draft download and the run folder, with a stale file in each.
    write(&s.work.join("v0.0.0"), "stale.txt", "left over\n");
    // `run-7`: the Fake's run of the tag.
    let leftover = s.work.join("run-7");
    write(&leftover, "stale.txt", "left over\n");
    assert_eq!(
        messages(&sign::sign(&run, &s.root, "v0.0.0", None, &s.work).unwrap()),
        ""
    );
    assert!(!s.work.join("v0.0.0/stale.txt").exists());
    assert!(!leftover.join("stale.txt").exists());
    // The signature upload replaces an earlier one.
    assert!(s.fake.calls.borrow().iter().any(|c| c.program == "gh"
        && c.args.iter().any(|a| a == "upload")
        && c.args.iter().any(|a| a == "--clobber")));
    signed(&s);
    assert_eq!(messages(&publish(&s).unwrap()), "");
    assert_eq!(messages(&publish(&s).unwrap()), "");
}

#[test]
fn release_publish_refuses_a_draft_no_run_tested() {
    let s = setup("trust-no-run");
    signed(&s);
    *s.fake.run.borrow_mut() = None;
    let found = messages(&publish(&s).unwrap());
    assert!(found.contains("the draft was never tested"), "{found}");
    assert!(
        !s.fake
            .calls
            .borrow()
            .iter()
            .any(|c| c.args.iter().any(|a| a == "edit"))
    );
}

#[test]
fn release_publish_refuses_a_replaced_draft_asset() {
    // contract: OPS-006 (a replaced artefact is never released)
    let s = setup("trust-replaced");
    signed(&s);
    write(&s.run, "SHA256SUMS", "0000  other\n");
    let found = messages(&publish(&s).unwrap());
    assert!(found.contains("a draft asset was replaced"), "{found}");
}

#[test]
fn release_publish_refuses_binaries_the_gates_did_not_test() {
    // contract: OPS-006
    let s = setup("trust-untested");
    signed(&s);
    for entry in fs::read_dir(s.run.join("gates")).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        let at = text.find("\"fortd_sha256\":\"").unwrap() + 16;
        let changed = format!("{}{}{}", &text[..at], "0".repeat(64), &text[at + 64..]);
        fs::write(&path, changed).unwrap();
    }
    let found = messages(&publish(&s).unwrap());
    assert!(
        found.contains("is not the binary the release run's e2e gates tested"),
        "{found}"
    );
}

#[test]
fn release_build_refuses_rustc_wrappers_from_env_and_config() {
    let mut env = std::collections::BTreeMap::new();
    env.insert("CARGO_BUILD_RUSTC_WRAPPER".to_owned(), "sccache".to_owned());
    let refused = markers::owned_env(&env, "/c", "/h").unwrap_err();
    assert!(messages(&refused).contains("CARGO_BUILD_RUSTC_WRAPPER is set"));
    let dir = scratch("trust-config");
    let nested = dir.join("parent/checkout");
    fs::create_dir_all(&nested).unwrap();
    // A wrapper set in a parent folder's config reaches the build too.
    write(
        &dir.join("parent/.cargo"),
        "config.toml",
        "[build]\nrustc-wrapper = \"w\"\n",
    );
    let files = markers::config_files(&nested, "/nonexistent-cargo-home");
    let found = messages(&markers::check_config(&files).unwrap());
    assert!(found.contains("sets build.rustc-wrapper"), "{found}");
    write(
        &dir.join("parent/.cargo"),
        "config.toml",
        "[alias]\nxtask = \"run -p xtask --\"\n",
    );
    assert_eq!(messages(&markers::check_config(&files).unwrap()), "");
    write(&dir.join("parent/.cargo"), "config.toml", "[build\n");
    let found = messages(&markers::check_config(&files).unwrap());
    assert!(found.contains("does not parse as TOML"), "{found}");
}

#[test]
fn release_sbom_and_notices_name_the_static_runtime() {
    use xtask::release::{notices, runtime, sbom};
    let toolchain = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rust-toolchain.toml"),
    )
    .unwrap();
    // A toolchain bump must revisit the bundled musl version.
    assert!(toolchain.contains(&format!("channel = \"{}\"", runtime::TOOLCHAIN)));
    let parts = runtime::components(
        "rustc 1.95.0 (abc 2026-01-01)",
        "aarch64-unknown-linux-musl",
    );
    let purls: Vec<String> = parts.unwrap().into_iter().map(|r| r.purl).collect();
    assert_eq!(
        purls,
        [
            "pkg:generic/rust-std@1.95.0",
            "pkg:generic/musl@1.2.5",
            "pkg:generic/llvm-libunwind@1.95.0"
        ]
    );
    assert!(runtime::components("not rustc", "x86_64-unknown-linux-musl").is_err());
    let text = manifest(&key(1));
    let pinned = xtask::release::manifest::read(&text).unwrap();
    let bom = sbom::render(
        &release_support::sbom_meta(),
        &[],
        &pinned,
        release_support::ARCHES[0],
    );
    let bom = bom.unwrap();
    assert!(bom.contains("pkg:generic/musl@1.2.5") && bom.contains("pkg:generic/rust-std@1.95.0"));
    let texts = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(notices::LICENCE_TEXTS);
    let notes = notices::render(&[], &texts).unwrap();
    assert!(notes.contains(runtime::MUSL_COPYRIGHT) && notes.contains("rust-std 1.95.0"));
    assert!(notes.contains("--- MIT (standard text) ---"));
    assert!(notes.contains("llvm-libunwind 1.95.0"));
    assert!(notes.contains("--- LLVM-exception (standard text) ---"));
}

#[test]
fn release_archive_listing_refuses_odd_names_and_repeats() {
    use xtask::release::verify::{self, Opts};
    let s = setup("trust-listing");
    let unsigned = Opts {
        unsigned: true,
        ..Opts::default()
    };
    let archive = s.out.join("fort-0.0.0-x86_64-linux.tar.gz");
    let original = fs::read_to_string(&archive).unwrap();
    let verify = |label: &str| {
        let sums = xtask::release::sums::sha256_hex(&fs::read(&archive).unwrap());
        let list = fs::read_to_string(s.out.join("SHA256SUMS")).unwrap();
        let fixed: String = list
            .lines()
            .map(|l| {
                if l.ends_with("x86_64-linux.tar.gz") {
                    format!("{sums}  fort-0.0.0-x86_64-linux.tar.gz\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        fs::write(s.out.join("SHA256SUMS"), fixed).unwrap();
        let found = verify::verify(&|c: &Call| s.fake.run(c), &s.root, &s.out, &unsigned);
        format!("{label}: {}", messages(&found.unwrap()))
    };
    let fortd = original
        .lines()
        .find(|l| l.contains("/fortd\t"))
        .unwrap()
        .to_owned();
    fs::write(&archive, format!("{original}{fortd}\n")).unwrap();
    let found = verify("repeat");
    assert!(found.contains("is listed more than once"), "{found}");
    let spaced = fortd.replacen("/fortd\t", "/x fort-0.0.0-x86_64-linux/fortd\t", 1);
    fs::write(&archive, format!("{original}{spaced}\n")).unwrap();
    let found = verify("space");
    assert!(
        found.contains("is not one of the archive's folder"),
        "{found}"
    );
}

const FOLDER: &str = "fort-0.0.0-x86_64-linux";

fn names() -> String {
    let files = [
        "",
        "fort",
        "fortd",
        "release.toml",
        "THIRD-PARTY-NOTICES.txt",
    ];
    let lines: Vec<String> = files.iter().map(|f| format!("{FOLDER}/{f}")).collect();
    lines.join("\n") + "\n"
}

#[test]
fn release_archive_listing_reads_gnu_tar_and_bsdtar() {
    use xtask::release::verify::check_listing;
    let check = |long: &str| messages(&check_listing(&names(), long, "a.tar.gz", FOLDER));
    // GNU tar 1.35 (`tar -tvzf`, the Linux runners): six fields.
    let gnu = format!(
        "drwxr-xr-x root/root 0 2026-11-23 20:03 {FOLDER}/\n\
         -rwxr-xr-x root/root 1 2026-11-23 20:03 {FOLDER}/fort\n\
         -rwxr-xr-x root/root 1 2026-11-23 20:03 {FOLDER}/fortd\n\
         -rw-r--r-- root/root 1 2026-11-23 20:03 {FOLDER}/release.toml\n\
         -rw-r--r-- root/root 1 2026-11-23 20:03 {FOLDER}/THIRD-PARTY-NOTICES.txt\n"
    );
    assert_eq!(check(&gnu), "");
    // bsdtar 3.5.3 (`/usr/bin/tar -tvzf` on the owner's Mac): nine fields.
    let bsd = format!(
        "drwxr-xr-x  0 root   wheel       0 Nov 23 20:03 {FOLDER}/\n\
         -rwxr-xr-x  0 root   wheel       1 Nov 23 20:03 {FOLDER}/fort\n\
         -rwxr-xr-x  0 root   wheel       1 Nov 23 20:03 {FOLDER}/fortd\n\
         -rw-r--r--  0 root   wheel       1 Nov 23  2025 {FOLDER}/release.toml\n\
         -rw-r--r--  0 root   wheel       1 Nov 23 20:03 {FOLDER}/THIRD-PARTY-NOTICES.txt\n"
    );
    assert_eq!(check(&bsd), "");
    // Either layout still refuses a non-executable binary, a link and a stray entry.
    let found = check(&bsd.replacen("-rwxr-xr-x", "-rw-r--r--", 1));
    assert!(found.contains("is not executable"), "{found}");
    let link = gnu.replacen(
        &format!("-rwxr-xr-x root/root 1 2026-11-23 20:03 {FOLDER}/fortd"),
        &format!("lrwxrwxrwx root/root 0 2026-11-23 20:03 {FOLDER}/fortd -> /bin/sh"),
        1,
    );
    assert!(check(&link).contains("is not one of"));
    let stray = messages(&check_listing(
        &format!("{}{FOLDER}/extra\n", names()),
        &gnu,
        "a.tar.gz",
        FOLDER,
    ));
    assert!(stray.contains("extra"), "{stray}");
}

#[test]
fn release_archive_listing_accepts_this_machines_tar() {
    // The real `tar` here: GNU tar on Linux (CI), bsdtar on the owner's Mac (`release sign`).
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("trust-real-tar");
    let folder = dir.join(FOLDER);
    fs::create_dir_all(&folder).unwrap();
    for (file, mode) in [
        ("fort", 0o755),
        ("fortd", 0o755),
        ("release.toml", 0o644),
        ("THIRD-PARTY-NOTICES.txt", 0o644),
    ] {
        fs::write(folder.join(file), "x").unwrap();
        fs::set_permissions(folder.join(file), fs::Permissions::from_mode(mode)).unwrap();
    }
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    let archive = dir.join("a.tar.gz");
    let made = std::process::Command::new("tar")
        .args([
            "-czf",
            archive.to_str().unwrap(),
            "-C",
            dir.to_str().unwrap(),
            FOLDER,
        ])
        .status()
        .unwrap();
    assert!(made.success());
    let found = xtask::release::verify::listing(
        &xtask::release::exec::System,
        archive.to_str().unwrap(),
        "a.tar.gz",
        FOLDER,
    )
    .unwrap();
    assert_eq!(messages(&found), "");
}
