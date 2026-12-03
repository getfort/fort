//! Fort's own licence files in every release archive and in the probe image (SPA-655): the
//! checkout's `LICENSE`, `LICENSE-TRIAL` and `COMMERCIAL-LICENSE.md` ship byte for byte, and a
//! release build, assemble or verify refuses when one is missing, empty, the wrong licence or
//! changed on the way.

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

use release_support::{Fake, LICENCES, checkout, dist, key, licences, manifest, scratch, write};
use xtask::release::assemble::{self, ARCHIVE_FILES};
use xtask::release::build::{self, Arch};
use xtask::release::exec::{Call, Ran};
use xtask::release::licence;
use xtask::release::verify::{self, Opts};
use xtask::report::Finding;

fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn release_the_real_checkout_has_its_licence_files() {
    // contract: OPS-006
    // The repository's own files pass, and the probe image's copies are byte-equal to them.
    let found = licence::check(&repo_root());
    assert_eq!(messages(&found), "");
    let root = repo_root();
    for file in licence::FILES {
        let ours = fs::read(root.join(file)).unwrap();
        let copy = fs::read(root.join(licence::PROBE_CONTEXT).join(file)).unwrap();
        assert_eq!(ours, copy, "{file}");
    }
    // The probe's Dockerfile copies all three into the image.
    let dockerfile = fs::read_to_string(root.join("examples/probe/Dockerfile")).unwrap();
    for file in licence::FILES {
        assert!(
            dockerfile.contains(file),
            "the Dockerfile does not COPY {file}"
        );
    }
    // `install.sh` puts them beside the binaries.
    let install = fs::read_to_string(root.join("install.sh")).unwrap();
    let list = install
        .lines()
        .find(|l| l.starts_with("for file in fort fortd"))
        .unwrap();
    for file in licence::FILES {
        assert!(list.contains(file), "install.sh does not install {file}");
    }
}

#[test]
fn release_archives_list_the_licence_files() {
    // contract: OPS-006
    for file in licence::FILES {
        assert!(ARCHIVE_FILES.contains(&file), "{file}");
    }
    assert!(ARCHIVE_FILES.contains(&"THIRD-PARTY-NOTICES.txt"), "kept");
    assert_eq!(ARCHIVE_FILES.len(), 7);
}

#[test]
fn release_licence_check_refuses_a_file_that_may_not_ship() {
    // contract: OPS-006
    let dir = scratch("licence-check");
    let root = checkout(&dir, &manifest(&key(1)));
    assert_eq!(messages(&licence::check(&root)), "");
    let good = LICENCES[0].1;
    let cases: [(&str, &str, &str); 7] = [
        ("LICENSE", "", "is empty"),
        ("LICENSE", "# Apache License\n", "does not contain"),
        (
            "LICENSE",
            &format!("{good}\nApache License, Version 2.0\n"),
            "says `Apache License`",
        ),
        (
            "LICENSE",
            "# PolyForm Noncommercial License 1.0.0\n",
            "Required Notice",
        ),
        ("LICENSE-TRIAL", "# MIT\n", "PolyForm Free Trial"),
        ("COMMERCIAL-LICENSE.md", "", "is empty"),
        (
            "LICENSE",
            &format!("{good}\nFort is open source.\n"),
            "open source",
        ),
    ];
    for (file, text, expect) in cases {
        let case = checkout(
            &dir.join(file).join(expect.replace(' ', "-")),
            &manifest(&key(1)),
        );
        write(&case, file, text);
        let found = messages(&licence::check(&case));
        assert!(
            found.contains(expect) && found.contains(file),
            "{file} {expect}: {found}"
        );
    }
    // A missing file, a missing probe copy, a probe copy that differs, a link in place of a file.
    for file in licence::FILES {
        let case = checkout(&dir.join("missing").join(file), &manifest(&key(1)));
        fs::remove_file(case.join(file)).unwrap();
        assert!(
            messages(&licence::check(&case)).contains(file),
            "missing {file}"
        );
        let case = checkout(&dir.join("no-copy").join(file), &manifest(&key(1)));
        fs::remove_file(case.join("examples/probe").join(file)).unwrap();
        let found = messages(&licence::check(&case));
        assert!(found.contains(&format!("examples/probe/{file}")), "{found}");
        let case = checkout(&dir.join("old-copy").join(file), &manifest(&key(1)));
        write(&case, &format!("examples/probe/{file}"), "an older text\n");
        let found = messages(&licence::check(&case));
        assert!(found.contains("differs from the root"), "{found}");
    }
    let case = checkout(&dir.join("linked"), &manifest(&key(1)));
    fs::remove_file(case.join("LICENSE")).unwrap();
    std::os::unix::fs::symlink(case.join("LICENSE-TRIAL"), case.join("LICENSE")).unwrap();
    assert!(messages(&licence::check(&case)).contains("not a regular file"));
}

#[test]
fn release_build_refuses_without_the_licence_files() {
    // contract: OPS-006
    // The checks `release build` and `preflight` share: a checkout missing a licence file refuses.
    let dir = scratch("licence-preflight");
    let runner = |_: &Call| Ok(Ran::ok(""));
    let root = checkout(&dir.join("ok"), &manifest(&key(1)));
    let clean = build::preflight_static(&runner, &root, None).unwrap();
    assert_eq!(messages(&clean), "");
    let root = checkout(&dir.join("bare"), &manifest(&key(1)));
    fs::remove_file(root.join("COMMERCIAL-LICENSE.md")).unwrap();
    let found = build::preflight_static(&runner, &root, None).unwrap();
    assert!(
        messages(&found).contains("COMMERCIAL-LICENSE.md"),
        "{}",
        messages(&found)
    );
}

#[test]
fn release_build_copies_the_licence_files_beside_the_binaries() {
    // contract: OPS-006
    let dir = scratch("licence-copy");
    let root = checkout(&dir.join("root"), &manifest(&key(1)));
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    assert_eq!(messages(&licence::copy(&root, &out).unwrap()), "");
    for (file, text) in LICENCES {
        assert_eq!(fs::read_to_string(out.join(file)).unwrap(), text, "{file}");
    }
    // A file that cannot be read is a refusal, not a smaller archive.
    fs::remove_file(root.join("LICENSE-TRIAL")).unwrap();
    let found = licence::copy(&root, &out).unwrap();
    assert!(messages(&found).contains("LICENSE-TRIAL"));
}

/// An assembled release, and the checkout it was verified against.
fn assembled(name: &str, spoil: impl Fn(&Path, &Path)) -> (Vec<Finding>, PathBuf, PathBuf) {
    let dir = scratch(name);
    let text = manifest(&key(1));
    let built = checkout(&dir.join("built"), &text);
    let dist = dist(&dir, &text);
    spoil(&built, &dist);
    let out = dir.join("release");
    let fake = Fake::default();
    let found = assemble::assemble(
        &|c: &Call| fake.run(c),
        &built,
        "v0.0.0-rc",
        &dist,
        &out,
        "linux",
    );
    (
        found.unwrap_or_else(|e| vec![Finding::new("TEST", e.to_string())]),
        out,
        built,
    )
}

#[test]
fn release_assemble_packs_the_licence_files() {
    // contract: OPS-006
    let (found, out, _) = assembled("licence-assemble", |_, _| {});
    assert_eq!(messages(&found), "");
    let archive =
        fs::read_to_string(out.join(assemble::archive_name("0.0.0", Arch::X86_64))).unwrap();
    let folder = assemble::archive_dir("0.0.0", Arch::X86_64);
    for file in licence::FILES {
        assert!(
            archive.contains(&format!("{folder}/{file}\t")),
            "{file}: {archive}"
        );
    }
}

#[test]
fn release_assemble_refuses_a_missing_or_changed_licence_file() {
    // contract: OPS-006
    for file in licence::FILES {
        let (found, _, _) = assembled(&format!("licence-assemble-missing-{file}"), |_, dist| {
            fs::remove_file(dist.join("x86_64").join(file)).unwrap();
        });
        assert!(
            messages(&found).contains(file),
            "missing {file}: {}",
            messages(&found)
        );
        let (found, out, _) = assembled(&format!("licence-assemble-changed-{file}"), |_, dist| {
            fs::write(dist.join("aarch64").join(file), "changed on the way\n").unwrap();
        });
        let found = messages(&found);
        assert!(
            found.contains("differs from the checkout's file") && found.contains(file),
            "{found}"
        );
        assert!(
            !out.join("SHA256SUMS").exists(),
            "no sums for a refused release"
        );
    }
    // The checkout itself must hold the file too.
    let (found, _, _) = assembled("licence-assemble-no-root", |built, _| {
        fs::remove_file(built.join("LICENSE")).unwrap();
    });
    assert!(messages(&found).contains("LICENSE"), "{}", messages(&found));
}

#[test]
fn release_verify_refuses_an_archive_whose_licence_differs() {
    // contract: OPS-006
    let dir = scratch("licence-verify");
    let text = manifest(&key(1));
    let built = checkout(&dir.join("built"), &text);
    let dist = dist(&dir, &text);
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
    let root = checkout(&dir.join("trusted"), &text);
    *fake.main.borrow_mut() = Some(release_support::manifest_rs(&text));
    let unsigned = Opts {
        unsigned: true,
        ..Opts::default()
    };
    let run = |root: &Path| verify::verify(&|c: &Call| fake.run(c), root, &out, &unsigned).unwrap();
    assert_eq!(messages(&run(&root)), "");
    for file in licence::FILES {
        let kept = fs::read(root.join(file)).unwrap();
        fs::write(root.join(file), "a different licence\n").unwrap();
        let found = messages(&run(&root));
        assert!(
            found.contains(file) && found.contains("differs from the checkout's file"),
            "{file}: {found}"
        );
        fs::remove_file(root.join(file)).unwrap();
        assert!(
            messages(&run(&root)).contains(file),
            "missing in the checkout: {file}"
        );
        fs::write(root.join(file), kept).unwrap();
    }
    licences(&root);
    assert_eq!(messages(&run(&root)), "");
}
