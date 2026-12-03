//! The notices of code vendored inside a crate, such as the C library a `-sys` crate compiles
//! (SPA-678): every licence, copying and notice file below the crate's root, once per text.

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

use release_support::{scratch, write};
use xtask::release::build::{Arch, BINARIES};
use xtask::release::exec::System;
use xtask::release::notices;
use xtask::release::sbom::{self, Crate};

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

/// A texts folder with the standard texts the runtime section needs, and no copyright list.
fn texts(dir: &Path) -> PathBuf {
    for id in ["MIT", "Apache-2.0", "LLVM-exception"] {
        write(dir, &format!("texts/{id}.txt"), &format!("standard {id}\n"));
    }
    dir.join("texts")
}

#[test]
fn notices_carry_the_licence_files_of_vendored_code() {
    let dir = scratch("notices-vendored");
    let sys = dir.join("sys");
    write(
        &sys,
        "LICENSE-MIT",
        "bindings MIT, Copyright (c) the bindings\n",
    );
    write(&sys, "LICENSES/Apache-2.0.txt", "reuse Apache\n");
    write(
        &sys,
        "c_src/lib/v3/LICENSE",
        "C library, Copyright (c) Holder\n",
    );
    write(
        &sys,
        "third_party/fiat/COPYING",
        "fiat MIT, Copyright (c) fiat authors\n",
    );
    write(&sys, "src/vendor/NOTICE.md", "vendored notice\n");
    // The same texts again: the crate's own licence, and a second copy of a vendored one.
    write(
        &sys,
        "c_src/lib/v2/LICENSE",
        "C library, Copyright (c) Holder\n",
    );
    write(
        &sys,
        "tests/LICENSE-MIT",
        "bindings MIT, Copyright (c) the bindings\n",
    );
    // Not vendored code of this crate: other npm packages, and a link out of the crate.
    write(&sys, "node_modules/other/LICENSE", "another package\n");
    write(&dir, "outside/LICENSE", "outside the crate\n");
    std::os::unix::fs::symlink(dir.join("outside"), sys.join("linked")).unwrap();
    write(&sys, "src/lib.rs", "// not a licence\n");

    let text = notices::render(&[crate_in("sys", sys, "MIT")], &texts(&dir)).unwrap();
    let headings: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("--- ") && !l.contains("standard text"))
        .collect();
    assert_eq!(
        headings,
        [
            "--- LICENSE-MIT ---",
            "--- LICENSES/Apache-2.0.txt ---",
            "--- c_src/lib/v2/LICENSE ---",
            "--- src/vendor/NOTICE.md ---",
            "--- third_party/fiat/COPYING ---",
        ],
        "{text}"
    );
    assert!(text.contains("--- c_src/lib/v2/LICENSE ---\nC library, Copyright (c) Holder\n"));
    assert!(text.contains("fiat MIT, Copyright (c) fiat authors\n"));
    assert_eq!(text.matches("C library, Copyright").count(), 1, "{text}");
    assert_eq!(text.matches("bindings MIT").count(), 1, "{text}");
    for absent in ["another package", "outside the crate", "not a licence"] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
}

#[test]
fn notices_add_vendored_files_to_the_fallback() {
    // A crate with no licence file of its own still falls back to the standard text, and its
    // vendored code's licence follows.
    let dir = scratch("notices-vendored-fallback");
    let bare = dir.join("bare");
    write(
        &bare,
        "vendor/zlib/LICENSE",
        "zlib, Copyright (c) zlib authors\n",
    );
    let texts = texts(&dir);
    write(
        &dir,
        "texts/copyrights.toml",
        "[[package]]\nname = \"bare\"\nversion = \"1.0.0\"\nsource = \"https://example.test\"\n[package.lines]\nMIT = [\"Copyright (c) bare\"]\n",
    );
    let text = notices::render(&[crate_in("bare", bare, "MIT")], &texts).unwrap();
    assert!(
        text.contains("bare 1.0.0\nLicence: MIT\n\nCopyright (c) bare\n\nThe crate ships no licence file; the standard text of MIT is under \"Standard licence texts\" below.\n\n--- vendor/zlib/LICENSE ---\nzlib, Copyright (c) zlib authors\n"),
        "{text}"
    );
}

#[test]
fn notices_refuse_a_vendored_folder_they_cannot_read() {
    let dir = scratch("notices-vendored-unreadable");
    let sys = dir.join("sys");
    write(&sys, "LICENSE", "own\n");
    write(&sys, "c_src/LICENSE", "vendored\n");
    let locked = sys.join("c_src");
    fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&locked).is_ok();
    let result = notices::render(&[crate_in("sys", sys, "MIT")], &texts(&dir));
    fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    if readable {
        return; // Running as root: permissions do not stop the read.
    }
    let refused = result.unwrap_err();
    assert!(
        refused.iter().any(|f| f.message.contains("cannot read")),
        "{refused:?}"
    );
}

/// Words in a file name that mark a licence text, a copyright holder's notice or a list of people.
/// Deliberately wider than the production rule (`LICENSE`, `LICENCE`, `COPYING`, `NOTICE`,
/// `COPYRIGHT` and `UNLICENSE` prefixes), so a name it misses shows up here (SPA-680 item 2).
const WIDE: [&str; 8] = [
    "LICEN",
    "COPYING",
    "COPYRIGHT",
    "NOTICE",
    "AUTHORS",
    "PATENT",
    "CONTRIBUTORS",
    "CREDITS",
];

/// Source and build files whose names merely contain one of those words (`license.rs`,
/// `licenses.json`): code and data, not licence texts.
const NOT_TEXT: [&str; 14] = [
    "rs", "c", "h", "cc", "cpp", "hpp", "py", "sh", "js", "mjs", "json", "toml", "cmake", "S",
];

/// Whether a wide-pattern file is no licence text: an `AUTHORS`, `CONTRIBUTORS` or `CREDITS`
/// list names people, and the notices leave it out on purpose (it must not stop a crate falling
/// back to its standard text). Every other match must be in the notices.
fn not_a_licence(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path).to_ascii_uppercase();
    ["AUTHORS", "CONTRIBUTORS", "CREDITS"]
        .iter()
        .any(|p| file.starts_with(p))
}

/// Every file below `dir`'s root whose name is wide-matched (outside `node_modules`, not following
/// links), plus every file of any `LICENSES` or `licenses` folder: `(path from the root, text)`.
fn nested(dir: &Path, rel: &str, all: bool, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.map(Result::unwrap) {
        let kind = entry.file_type().unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let upper = name.to_ascii_uppercase();
        let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
        if kind.is_dir() && name != "node_modules" && !(rel.is_empty() && upper == "LICENSES") {
            nested(&entry.path(), &path, all || upper == "LICENSES", out);
        } else if kind.is_file()
            && (all
                || (!rel.is_empty()
                    && WIDE.iter().any(|w| upper.contains(w))
                    && !NOT_TEXT.contains(&ext)))
        {
            let text = String::from_utf8_lossy(&fs::read(entry.path()).unwrap()).into_owned();
            out.push((path, text));
        }
    }
}

#[test]
fn notices_cover_the_vendored_code_of_the_release_graph() {
    // The real `fort` and `fortd` graph for both targets, read offline, with the committed texts.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    for arch in Arch::ALL {
        let crates = sbom::gather(&System, &root, &BINARIES, arch.triple(), true).unwrap();
        let text = notices::render(&crates, &root.join(notices::LICENCE_TEXTS)).unwrap();
        assert!(
            text.contains("--- aws-lc/third_party/fiat/LICENSE ---\nThe MIT License (MIT)\n\nCopyright (c) 2015-2020 the fiat-crypto authors"),
            "aws-lc-sys's fiat-crypto"
        );
        assert!(
            text.contains("--- sqlcipher/LICENSE ---\n"),
            "libsqlite3-sys's sqlcipher"
        );
        assert!(
            text.contains("--- third_party/fiat/LICENSE ---\n"),
            "ring's fiat-crypto"
        );
        // mimalloc's C library (fortd's allocator) ships the same licence in `v2/` and `v3/`: once.
        assert!(
            text.contains("--- c_src/mimalloc/v2/LICENSE ---\n"),
            "libmimalloc-sys's mimalloc"
        );
        assert_eq!(
            text.matches("Copyright (c) 2018-2025 Microsoft Corporation, Daan Leijen")
                .count(),
            1,
            "mimalloc's licence once"
        );
        // Every crate of the graph: each vendored licence text is in the notices.
        for c in crates.iter().filter(|c| c.source.is_some()) {
            let mut found = Vec::new();
            nested(&c.dir, "", false, &mut found);
            for (path, body) in found {
                if !not_a_licence(&path) {
                    assert!(text.contains(&body), "{} {}: {path}", c.name, c.version);
                }
            }
        }
    }
}
