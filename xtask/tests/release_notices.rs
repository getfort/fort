//! The notices of crates and packages that ship no licence file of their own: the elected
//! licence alternative, the holder's recorded copyright lines, and the refusals (SPA-670,
//! SPA-673).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::path::{Path, PathBuf};

use release_support::{scratch, write};
use xtask::release::sbom::Crate;
use xtask::release::{fallback, notices, npm};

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

/// A texts folder with these standard texts and `copyrights` as its copyright list.
fn texts(dir: &Path, ids: &[&str], copyrights: &str) -> PathBuf {
    for id in ids {
        write(dir, &format!("texts/{id}.txt"), &format!("standard {id}\n"));
    }
    write(dir, "texts/copyrights.toml", copyrights);
    dir.join("texts")
}

/// One `[[package]]` entry for `bare` 1.0.0 with `lines` as its `[package.lines]` body.
fn entry(lines: &str) -> String {
    format!(
        "[[package]]\nname = \"bare\"\nversion = \"1.0.0\"\nsource = \"https://example.test\"\n[package.lines]\n{lines}"
    )
}

const IDS: [&str; 6] = [
    "MIT",
    "Apache-2.0",
    "BSD-3-Clause",
    "ISC",
    "LLVM-exception",
    "Unicode-3.0",
];

fn refused_for(texts: &Path, c: &Crate, what: &str) {
    let refused = notices::render(std::slice::from_ref(c), texts).unwrap_err();
    assert!(
        refused
            .iter()
            .any(|f| f.message.contains(&format!("{} 1.0.0", c.name)) && f.message.contains(what)),
        "{:?}: {refused:?}",
        c.license
    );
}

#[test]
fn notices_committed_texts_cover_the_console_packages() {
    // SPA-670: `@bufbuild/protobuf` 2.16.0 ships no licence file and declares
    // `(Apache-2.0 AND BSD-3-Clause)`; the committed texts and copyright lines cover both. A
    // licence with no committed text still refuses.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let texts = root.join(notices::LICENCE_TEXTS);
    let bare = scratch("bufbuild-bare");
    let report = |licence: &str| {
        serde_json::json!({ licence: [{
            "name": "@bufbuild/protobuf", "versions": ["2.16.0"], "paths": [bare.clone()]
        }]})
        .to_string()
    };
    let packages = npm::parse(&report("(Apache-2.0 AND BSD-3-Clause)")).unwrap();
    let text = notices::render(&packages, &texts).unwrap();
    assert!(
        text.contains("@bufbuild/protobuf 2.16.0\nLicence: (Apache-2.0 AND BSD-3-Clause)\n\nCopyright 2021-2026 Buf Technologies, Inc.\nCopyright 2008 Google Inc.  All rights reserved.\n\nThe crate ships no licence file; the standard text of Apache-2.0 and BSD-3-Clause is")
            && text.contains("--- BSD-3-Clause (standard text) ---\nRedistribution and use"),
        "{text}"
    );
    let unknown = npm::parse(&report("(Apache-2.0 AND BSD-4-Clause)")).unwrap();
    let refused = notices::render(&unknown, &texts).unwrap_err();
    assert!(
        refused
            .iter()
            .any(|f| f.message.contains("@bufbuild/protobuf 2.16.0")
                && f.message.contains("BSD-4-Clause")),
        "{refused:?}"
    );
}

#[test]
fn notices_refuse_a_licence_needing_a_notice_with_no_recorded_line() {
    // SPA-673: only `fallback::NOTICE_FREE` licences may go without the holder's line: MIT, BSD,
    // ISC and a newly added text (Unicode-3.0) need one, matched ignoring case. `/` mixed with
    // `AND` is one alternative, so its Apache-2.0 cannot waive the rest.
    let dir = scratch("notices-copyright");
    let texts = texts(&dir, &IDS, "");
    write(&dir, "bare/Cargo.toml", "");
    for license in [
        "BSD-3-Clause",
        "MIT",
        "ISC",
        "Unicode-3.0",
        "Apache-2.0 AND BSD-3-Clause",
        "MIT OR ISC",
        "MIT/Apache-2.0 AND BSD-3-Clause",
        "MIT/Apache-2.0 and BSD-3-Clause",
        "MIT, Apache-2.0",
        "MIT or ISC",
    ] {
        refused_for(
            &texts,
            &crate_in("bare", dir.join("bare"), license),
            "copyright",
        );
    }
    assert_eq!(
        fallback::alternatives("MIT/Apache-2.0 AND BSD-3-Clause"),
        [["Apache-2.0", "BSD-3-Clause", "MIT"]]
    );
    // Apache-2.0 alone needs no line, and neither does a crate that ships its own file, REUSE
    // `LICENSES/` folder included.
    write(&dir, "own/LICENSE", "MIT License\nCopyright (c) Own\n");
    write(&dir, "reuse/LICENSES/MIT.txt", "Copyright (c) Reuse\n");
    let crates = [
        crate_in("bare", dir.join("bare"), "Apache-2.0"),
        crate_in("own", dir.join("own"), "MIT"),
        crate_in("reuse", dir.join("reuse"), "MIT"),
    ];
    let text = notices::render(&crates, &texts).unwrap();
    assert!(text.contains("Copyright (c) Own"));
    assert!(
        text.contains("--- LICENSES/MIT.txt ---\nCopyright (c) Reuse"),
        "{text}"
    );
}

#[test]
fn notices_name_the_elected_alternative() {
    // #428 round 1 P2-1: an `OR` ships under one alternative, which the notices name, and only
    // its standard texts are pointed to.
    let dir = scratch("notices-elected");
    write(&dir, "bare/Cargo.toml", "");
    let texts = texts(&dir, &IDS, "");
    for (license, elected, ids) in [
        ("MIT OR Apache-2.0", "Apache-2.0", "Apache-2.0"),
        ("MIT/Apache-2.0", "Apache-2.0", "Apache-2.0"),
        ("(ISC OR Apache-2.0)", "Apache-2.0", "Apache-2.0"),
        ("MIT or Apache-2.0", "Apache-2.0", "Apache-2.0"),
        (
            "Apache-2.0 WITH LLVM-exception OR MIT",
            "Apache-2.0 WITH LLVM-exception",
            "Apache-2.0 and LLVM-exception",
        ),
    ] {
        let c = crate_in("bare", dir.join("bare"), license);
        let text = notices::render(&[c], &texts).unwrap();
        assert!(
            text.contains(&format!("Licence: {license}\nElected licence: {elected}\n\nThe crate ships no licence file; the standard text of {ids} is")),
            "{text}"
        );
    }
    // With MIT's line recorded, the first alternative is elected, under that line.
    let texts = texts_with(&dir, &entry("\"mit\" = [\"Copyright (c) Bare\"]\n"));
    let c = crate_in("bare", dir.join("bare"), "MIT OR Apache-2.0");
    let text = notices::render(&[c], &texts).unwrap();
    assert!(
        text.contains("Elected licence: MIT\n\nCopyright (c) Bare\n\nThe crate ships no licence file; the standard text of MIT is"),
        "{text}"
    );
}

fn texts_with(dir: &Path, copyrights: &str) -> PathBuf {
    write(dir, "texts/copyrights.toml", copyrights);
    dir.join("texts")
}

#[test]
fn notices_need_a_line_for_every_licence_under_and() {
    // #428 round 1 P2-2: under `AND`, each licence needing a notice needs its own holder's line.
    let dir = scratch("notices-and");
    write(&dir, "bare/Cargo.toml", "");
    let c = crate_in("bare", dir.join("bare"), "MIT AND BSD-3-Clause");
    let texts = texts(&dir, &IDS, &entry("\"MIT\" = [\"Copyright (c) M\"]\n"));
    refused_for(&texts, &c, "records none for BSD-3-Clause");
    let both = entry("\"MIT\" = [\"Copyright (c) M\"]\n\"BSD-3-Clause\" = [\"Copyright (c) B\"]\n");
    let text = notices::render(std::slice::from_ref(&c), &texts_with(&dir, &both)).unwrap();
    assert!(
        text.contains("Licence: MIT AND BSD-3-Clause\n\nCopyright (c) B\nCopyright (c) M\n\nThe crate ships no licence file"),
        "{text}"
    );
    // #428 round 2 P3: lines under an id the licence does not name refuse; lines for the side of an
    // `OR` that is not elected are fine.
    let stray = entry("\"MIT\" = [\"M\"]\n\"BSD-3-Clause\" = [\"B\"]\n\"ISC\" = [\"I\"]\n");
    let texts = texts_with(&dir, &stray);
    refused_for(&texts, &c, "does not name");
    let either = crate_in("bare", dir.join("bare"), "Apache-2.0 OR MIT");
    let texts = texts_with(&dir, &entry("\"MIT\" = [\"M\"]\n"));
    let text = notices::render(&[either], &texts).unwrap();
    assert!(text.contains("Elected licence: Apache-2.0\n"), "{text}");
}

#[test]
fn notices_refuse_an_untrusted_copyright_list() {
    let dir = scratch("notices-copyright-list");
    write(&dir, "bare/Cargo.toml", "");
    let c = crate_in("bare", dir.join("bare"), "Apache-2.0");
    let no_source =
        "[[package]]\nname = \"bare\"\nversion = \"1.0.0\"\n[package.lines]\n\"MIT\" = [\"C\"]\n";
    for bad in [
        "not toml = [".to_owned(),
        no_source.to_owned(),
        entry(""),
        entry("\"MIT\" = []\n"),
        entry("\"MIT\" = [\" \"]\n"),
        entry("\" \" = [\"C\"]\n"),
        entry("\"MIT\" = [\"C\"]\n\"mit\" = [\"D\"]\n"),
        format!("{}extra = 1\n", entry("\"MIT\" = [\"C\"]\n")),
        format!(
            "{}\n{}",
            entry("\"MIT\" = [\"C\"]\n"),
            entry("\"MIT\" = [\"D\"]\n")
        ),
    ] {
        let texts = texts(&dir, &IDS, &bad);
        let refused = notices::render(std::slice::from_ref(&c), &texts).unwrap_err();
        assert!(
            refused.iter().any(|f| f
                .location
                .as_deref()
                .is_some_and(|a| a.ends_with("copyrights.toml"))),
            "{bad}: {refused:?}"
        );
    }
}

#[test]
fn notices_split_a_licence_into_its_alternatives() {
    assert_eq!(
        notices::spdx_ids("(MIT/Apache-2.0) AND Apache-2.0 WITH LLVM-exception"),
        ["Apache-2.0", "LLVM-exception", "MIT"]
    );
    assert_eq!(
        fallback::alternatives("(Apache-2.0 OR MIT)"),
        [["Apache-2.0"], ["MIT"]]
    );
    assert_eq!(
        fallback::alternatives("MIT/Apache-2.0"),
        [["MIT"], ["Apache-2.0"]]
    );
    assert_eq!(
        fallback::alternatives("(MIT OR Apache-2.0) AND (ISC OR BSD-3-Clause)"),
        [["Apache-2.0", "BSD-3-Clause", "ISC", "MIT"]]
    );
    // #428 round 2 P3: operators in any case; a `,`, or `/` mixed with `and`, is one alternative.
    assert_eq!(
        fallback::alternatives("MIT or Apache-2.0"),
        [["MIT"], ["Apache-2.0"]]
    );
    for mixed in ["MIT/Apache-2.0 and BSD-3-Clause", "MIT, Apache-2.0"] {
        assert_eq!(fallback::alternatives(mixed).len(), 1, "{mixed}");
    }
    assert_eq!(
        fallback::alternatives("Apache-2.0 WITH LLVM-exception OR MIT"),
        [vec!["Apache-2.0", "LLVM-exception"], vec!["MIT"]]
    );
}
