//! The release notices' hardening (SPA-679, SPA-680): a package whose folder does not exist
//! refuses the release, and the six gaps the reviews of #431 found in how licence files are
//! found, read and complemented.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use release_support::{scratch, write};
use xtask::release::notices;
use xtask::release::sbom::Crate;

/// A registry crate `name` 1.0.0 under `license`, in `dir`.
fn crate_in(name: &str, dir: PathBuf, license: &str) -> Crate {
    Crate {
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
        license: Some(license.to_owned()),
        checksum: Some("c".repeat(64)),
        dir,
    }
}

/// A texts folder with these standard texts (and the runtime's), and a copyright for `bare`.
fn texts(dir: &Path, ids: &[&str]) -> PathBuf {
    for id in ["MIT", "Apache-2.0", "LLVM-exception"].iter().chain(ids) {
        write(dir, &format!("texts/{id}.txt"), &format!("standard {id}\n"));
    }
    write(
        dir,
        "texts/copyrights.toml",
        "[[package]]\nname = \"bare\"\nversion = \"1.0.0\"\nsource = \"https://example.test\"\n[package.lines]\n\"MIT\" = [\"Copyright (c) bare\"]\n",
    );
    dir.join("texts")
}

fn headings(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| l.starts_with("--- ") && !l.contains("standard text"))
        .collect()
}

fn refusals(result: Result<String, Vec<xtask::report::Finding>>) -> String {
    result
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn notices_refuse_a_package_whose_folder_does_not_exist() {
    // contract: OPS-006
    // SPA-679: pnpm reports folders from the lockfile before the console is installed.
    let dir = scratch("hardening-missing-folder");
    let texts = texts(&dir, &[]);
    for licence in ["MIT", "Apache-2.0"] {
        let gone = crate_in("react", dir.join("not-installed"), licence);
        let refused = refusals(notices::render(&[gone], &texts));
        assert!(
            refused.contains("react 1.0.0") && refused.contains("its folder does not exist"),
            "{licence}: {refused}"
        );
    }
    // A path that is a file, not a folder, refuses too.
    write(&dir, "afile", "x");
    let refused = refusals(notices::render(
        &[crate_in("file", dir.join("afile"), "MIT")],
        &texts,
    ));
    assert!(refused.contains("file 1.0.0"), "{refused}");
    // Only a folder that exists and holds no licence file falls back to the standard text.
    fs::create_dir_all(dir.join("bare")).unwrap();
    let text = notices::render(&[crate_in("bare", dir.join("bare"), "MIT")], &texts).unwrap();
    assert!(
        text.contains("ships no licence file; the standard text of MIT"),
        "{text}"
    );
}

#[test]
fn notices_find_copyright_and_unlicense_files() {
    // contract: OPS-006
    // SPA-680 item 1.
    let dir = scratch("hardening-names");
    let sys = dir.join("sys");
    write(&sys, "LICENSE", "own licence\n");
    write(&sys, "COPYRIGHT", "Copyright (c) the holder\n");
    write(&sys, "UNLICENSE", "public domain\n");
    write(&sys, "vendor/lib/COPYRIGHT.md", "vendored copyright\n");
    write(&sys, "vendor/lib/UNLICENSE.txt", "vendored unlicense\n");
    write(&sys, "AUTHORS", "a list of people\n");
    let text = notices::render(&[crate_in("sys", sys, "MIT")], &texts(&dir, &[])).unwrap();
    assert_eq!(
        headings(&text),
        [
            "--- COPYRIGHT ---",
            "--- LICENSE ---",
            "--- UNLICENSE ---",
            "--- vendor/lib/COPYRIGHT.md ---",
            "--- vendor/lib/UNLICENSE.txt ---",
        ],
        "{text}"
    );
    // AUTHORS names people and is no licence text: a crate with only that still falls back.
    let only = dir.join("only");
    write(&only, "AUTHORS", "a list of people\n");
    let text = notices::render(&[crate_in("bare", only, "MIT")], &texts(&dir, &[])).unwrap();
    assert!(text.contains("The crate ships no licence file"), "{text}");
    assert!(headings(&text).is_empty(), "{text}");
}

#[test]
fn notices_read_a_licence_file_that_is_not_utf8_and_refuse_one_they_cannot_read() {
    // contract: OPS-006
    // SPA-680 item 3.
    let dir = scratch("hardening-unreadable");
    let sys = dir.join("sys");
    fs::create_dir_all(&sys).unwrap();
    fs::write(sys.join("LICENSE"), b"Copyright (c) Andr\xe9 Holder\n").unwrap();
    write(&sys, "LICENSES/MIT.txt", "reuse text\n");
    let text = notices::render(&[crate_in("sys", sys.clone(), "MIT")], &texts(&dir, &[])).unwrap();
    assert!(
        text.contains("--- LICENSE ---\nCopyright (c) Andr\u{fffd} Holder\n"),
        "{text}"
    );
    assert!(
        text.contains("--- LICENSES/MIT.txt ---\nreuse text\n"),
        "{text}"
    );

    for file in ["LICENSE", "LICENSES/MIT.txt"] {
        let path = sys.join(file);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read(&path).is_ok();
        let result = notices::render(&[crate_in("sys", sys.clone(), "MIT")], &texts(&dir, &[]));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        if readable {
            continue; // Running as root: permissions do not stop the read.
        }
        let refused = refusals(result);
        assert!(
            refused.contains("cannot read") && refused.contains(file),
            "{file}: {refused}"
        );
    }
}

#[test]
fn notices_read_licence_folders_of_any_case_and_their_subfolders() {
    // contract: OPS-006
    // SPA-680 item 4: a lowercase `licenses/` is missed on Linux; subfolders were never read.
    let dir = scratch("hardening-reuse-case");
    let lower = dir.join("lower");
    write(&lower, "licenses/MIT.txt", "lowercase folder text\n");
    write(&lower, "licenses/nested/BSD-3-Clause.txt", "nested text\n");
    let text = notices::render(&[crate_in("lower", lower, "MIT")], &texts(&dir, &[])).unwrap();
    assert_eq!(
        headings(&text),
        [
            "--- licenses/MIT.txt ---",
            "--- licenses/nested/BSD-3-Clause.txt ---"
        ],
        "{text}"
    );
    let upper = dir.join("upper");
    write(&upper, "LICENSE", "own\n");
    write(&upper, "LICENSES/ISC.txt", "isc text\n");
    write(&upper, "LICENSES/more/Zlib.txt", "zlib text\n");
    let text = notices::render(&[crate_in("upper", upper, "MIT")], &texts(&dir, &[])).unwrap();
    assert_eq!(
        headings(&text),
        [
            "--- LICENSE ---",
            "--- LICENSES/ISC.txt ---",
            "--- LICENSES/more/Zlib.txt ---"
        ],
        "{text}"
    );
}

#[test]
fn notices_take_every_file_of_a_vendored_licences_folder() {
    // contract: OPS-006
    // SPA-680 item 6: a vendored library laid out the REUSE way keeps its licence texts.
    let dir = scratch("hardening-vendored-reuse");
    let sys = dir.join("sys");
    write(&sys, "LICENSE", "own\n");
    write(&sys, "vendor/foo/LICENSES/Weird-1.0.txt", "weird licence\n");
    write(
        &sys,
        "vendor/foo/LICENSES/deeper/Other.txt",
        "other licence\n",
    );
    write(&sys, "vendor/bar/licenses/ISC.txt", "isc licence\n");
    write(
        &sys,
        "vendor/foo/src/main.c",
        "int main(void) { return 0; }\n",
    );
    let text = notices::render(&[crate_in("sys", sys, "MIT")], &texts(&dir, &[])).unwrap();
    assert_eq!(
        headings(&text),
        [
            "--- LICENSE ---",
            "--- vendor/bar/licenses/ISC.txt ---",
            "--- vendor/foo/LICENSES/Weird-1.0.txt ---",
            "--- vendor/foo/LICENSES/deeper/Other.txt ---",
        ],
        "{text}"
    );
    assert!(!text.contains("int main"), "{text}");
}

#[test]
fn notices_carry_the_standard_text_of_every_declared_licence() {
    // contract: OPS-006
    // SPA-680 item 5: a crate that ships files still has its declared licences' standard texts in
    // the notices, so a file that points at texts the crate does not ship is covered.
    let dir = scratch("hardening-declared");
    let sys = dir.join("sys");
    write(&sys, "LICENSE", "see third_party/ for the rest\n");
    let texts = texts(&dir, &["BSD-3-Clause"]);
    let text = notices::render(
        &[crate_in("sys", sys.clone(), "MIT AND BSD-3-Clause")],
        &texts,
    )
    .unwrap();
    assert!(
        text.contains("--- BSD-3-Clause (standard text) ---\nstandard BSD-3-Clause\n"),
        "{text}"
    );
    assert!(text.contains("--- MIT (standard text) ---\n"), "{text}");
    // A declared licence with no reviewed text is no refusal while the crate ships its own files.
    let text = notices::render(&[crate_in("sys", sys, "ISC")], &texts).unwrap();
    assert!(text.contains("--- LICENSE ---\nsee third_party/"), "{text}");
    assert!(!text.contains("ISC (standard text)"), "{text}");
}
