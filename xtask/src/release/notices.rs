//! `THIRD-PARTY-NOTICES.txt` (owner question 3, answer a): shipping binaries built from MIT,
//! Apache and BSD crates means shipping their licence texts. For each third-party crate of the build
//! graph, and each npm package of the console fortd embeds: its name, version and declared
//! licence, then every `LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*`, `COPYRIGHT*` and
//! `UNLICENSE*` file in its folder and every file of its REUSE `LICENSES/` folder (any case, with
//! its subfolders), then the same of the code vendored in its subfolders, such as the C library a
//! `-sys` crate compiles (every file of a `LICENSES/` folder there). One with no file of its own
//! uses the standard texts in [`LICENCE_TEXTS`] of the licence alternative [`fallback::elect`]
//! picks, under the copyright lines [`fallback::COPYRIGHTS`] records for it; one that cannot
//! refuses the release, naming it. The standard text of every licence a package declares, when
//! there is one, is in the notices too. A package whose folder does not exist (pnpm lists
//! folders before they are installed), and a licence file or folder that cannot be read, refuse
//! the release (SPA-679, SPA-680). The statically linked runtime ([`super::runtime`]: Rust's
//! standard library and musl libc) comes first, with musl's copyright line and the standard texts
//! of their licences.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use super::fallback;
use super::sbom::Crate;
use crate::report::Finding;

/// The reviewed standard licence texts, `<SPDX id>.txt`, for crates that ship none.
pub const LICENCE_TEXTS: &str = "release/licence-texts";

/// The notices file in each archive.
pub const FILE: &str = "THIRD-PARTY-NOTICES.txt";

const RULE: &str = "================================================================";

/// The names, upper-cased, that start a licence file: the licence texts and notices a package
/// ships. `AUTHORS` and `CONTRIBUTORS` lists are not here: they name people, are no licence text,
/// and one alone must not stop a crate from falling back to the standard text of its licence.
const PREFIXES: [&str; 6] = [
    "LICENSE",
    "LICENCE",
    "COPYING",
    "NOTICE",
    "COPYRIGHT",
    "UNLICENSE",
];

/// The folder REUSE-style packages keep licence texts in; any case (a Linux filesystem tells
/// `licenses/` from `LICENSES/`, macOS's does not).
const REUSE: &str = "LICENSES";

fn is_reuse(name: &str) -> bool {
    name.eq_ignore_ascii_case(REUSE)
}

/// A crate's own `LICENSE*`, `COPYING*` and `NOTICE*` files, and every file of a REUSE-style
/// `LICENSES/` folder and its subfolders (named `LICENSES/<path>`). A folder that exists but cannot
/// be read, or a file in it that cannot, refuses; the text is decoded lossily.
fn licence_files(c: &Crate) -> Result<Vec<(String, String)>, Finding> {
    let mut top = Vec::new();
    let mut reuse = Vec::new();
    for entry in fs::read_dir(&c.dir).map_err(|e| unreadable(&c.dir, &e))? {
        let entry = entry.map_err(|e| unreadable(&c.dir, &e))?;
        let kind = entry
            .file_type()
            .map_err(|e| unreadable(&entry.path(), &e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_file() && licence_name(&name) {
            top.push((name, read_lossy(&entry.path())?));
        } else if kind.is_dir() && is_reuse(&name) {
            walk(&entry.path(), &name, true, &mut reuse)?;
        }
    }
    top.sort();
    reuse.sort();
    top.extend(reuse);
    Ok(top)
}

fn licence_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    PREFIXES.iter().any(|p| upper.starts_with(p))
}

fn read_lossy(path: &Path) -> Result<String, Finding> {
    let bytes = fs::read(path).map_err(|e| unreadable(path, &e))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The licence files of code vendored below a crate's root (SPA-678), such as the C library a
/// `-sys` crate compiles: every `LICENSE*`, `COPYING*` and `NOTICE*` file in its subfolders, and
/// every file of a `LICENSES/` folder there (SPA-680), named by its path from the root, sorted.
/// The root's own REUSE `LICENSES/` folder [`licence_files`] reads is left out, as are
/// `node_modules` folders (other npm packages, listed on their own) and symbolic links. A file
/// whose text is already in `own` or earlier in the list is left out. A folder or file it cannot
/// read refuses; the crate's own folder is checked to exist before this runs.
fn vendored_files(c: &Crate, own: &[(String, String)]) -> Result<Vec<(String, String)>, Finding> {
    let mut found = Vec::new();
    walk(&c.dir, "", false, &mut found)?;
    found.sort();
    let mut seen: BTreeSet<String> = own.iter().map(|(_, t)| t.clone()).collect();
    found.retain(|(_, t)| seen.insert(t.clone()));
    Ok(found)
}

/// Walks `dir` (`rel` below the crate's root). With `all`, inside a REUSE `LICENSES/` folder, every
/// file counts, whatever its name.
fn walk(dir: &Path, rel: &str, all: bool, out: &mut Vec<(String, String)>) -> Result<(), Finding> {
    for entry in fs::read_dir(dir).map_err(|e| unreadable(dir, &e))? {
        let entry = entry.map_err(|e| unreadable(dir, &e))?;
        let kind = entry
            .file_type()
            .map_err(|e| unreadable(&entry.path(), &e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if kind.is_dir() && name != "node_modules" && !(rel.is_empty() && is_reuse(&name)) {
            walk(&entry.path(), &path, all || is_reuse(&name), out)?;
        } else if kind.is_file() && (all || (!rel.is_empty() && licence_name(&name))) {
            out.push((path, read_lossy(&entry.path())?));
        }
    }
    Ok(())
}

fn unreadable(path: &Path, e: &std::io::Error) -> Finding {
    Finding::new("RELEASE", format!("cannot read: {e}")).at(path.display().to_string())
}

/// The SPDX identifiers in a licence expression (`MIT OR Apache-2.0`, the legacy `MIT/Apache-2.0`,
/// `Apache-2.0 WITH LLVM-exception`): every one, operators (in any case) dropped.
pub fn spdx_ids(expression: &str) -> Vec<String> {
    let mut ids: Vec<String> = expression
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '/' | ','))
        .filter(|w| {
            !w.is_empty()
                && !["OR", "AND", "WITH"]
                    .iter()
                    .any(|op| w.eq_ignore_ascii_case(op))
        })
        .map(str::to_owned)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Rust's standard library and musl, linked into every release binary; their licence texts are
/// the standard ones, added to `used`.
fn runtime_section(text: &mut String, used: &mut BTreeSet<String>) {
    use super::runtime::{MUSL_COPYRIGHT, MUSL_VERSION, STD_LICENSE, TOOLCHAIN, UNWIND_LICENSE};
    let _ = write!(
        text,
        "\n{RULE}\nrust-std {TOOLCHAIN} (Rust's standard library, linked into both binaries)\nLicence: {STD_LICENSE}\n\nIts standard licence texts are under \"Standard licence texts\" below.\n\n{RULE}\nmusl {MUSL_VERSION} (the C library, linked into both binaries)\nLicence: MIT\n\n{MUSL_COPYRIGHT}\n\nThe standard MIT text is under \"Standard licence texts\" below.\n\n{RULE}\nllvm-libunwind {TOOLCHAIN} (LLVM's unwinder from the Rust toolchain, linked into both binaries)\nLicence: {UNWIND_LICENSE}\n\nIts standard licence texts are under \"Standard licence texts\" below.\n"
    );
    used.extend(spdx_ids(STD_LICENSE));
    used.extend(spdx_ids(UNWIND_LICENSE));
    used.insert("MIT".to_owned());
}

/// The section of a crate with no licence file of its own: the alternative elected
/// ([`fallback::elect`]) when its licence offered a choice, the holder's recorded lines, then a
/// pointer to that alternative's standard texts (added to `used`).
fn fallback_section(
    c: &Crate,
    texts: &Path,
    recorded: &fallback::Lines,
    text: &mut String,
    used: &mut BTreeSet<String>,
) -> Result<(), Finding> {
    let elected = fallback::elect(c, texts, recorded)?;
    if elected.chosen {
        let _ = writeln!(text, "Elected licence: {}", elected.expression);
    }
    if !elected.lines.is_empty() {
        text.push('\n');
        for line in &elected.lines {
            let _ = writeln!(text, "{line}");
        }
    }
    let _ = writeln!(
        text,
        "\nThe crate ships no licence file; the standard text of {} is under \"Standard licence texts\" below.",
        elected.ids.join(" and ")
    );
    used.extend(elected.ids);
    Ok(())
}

/// One third-party crate's files below its heading: its own licence files, the fallback when it
/// has none, then those of the code vendored in it. Every reason it cannot be covered is returned
/// (its folder does not exist, a file or folder cannot be read, no standard text fits).
fn crate_section(
    c: &Crate,
    texts: &Path,
    recorded: &fallback::Lines,
    text: &mut String,
    used: &mut BTreeSet<String>,
) -> Result<(), Vec<Finding>> {
    if !c.dir.is_dir() {
        // pnpm lists folders from the lockfile before they are installed; a folder that is not
        // there is not a package that ships no licence file (SPA-679).
        let m = format!(
            "{} {}: its folder does not exist, so its licence files cannot be read (a release build runs `cargo xtask console build` first)",
            c.name, c.version
        );
        return Err(vec![
            Finding::new("RELEASE", m).at(c.dir.display().to_string()),
        ]);
    }
    // Every licence a package declares has its standard text in the notices (SPA-680 item 5), when
    // a reviewed one exists; one that ships its own files and has none relies on them.
    let licence = c.license.as_deref().unwrap_or("not declared");
    used.extend(
        spdx_ids(licence)
            .into_iter()
            .filter(|id| texts.join(format!("{id}.txt")).is_file()),
    );
    let files = licence_files(c).map_err(|f| vec![f])?;
    let mut missing = Vec::new();
    if files.is_empty()
        && let Err(f) = fallback_section(c, texts, recorded, text, used)
    {
        missing.push(f);
    }
    let vendored = vendored_files(c, &files).unwrap_or_else(|f| {
        missing.push(f);
        Vec::new()
    });
    for (name, body) in files.into_iter().chain(vendored) {
        let _ = write!(text, "\n--- {name} ---\n{body}");
        if !body.ends_with('\n') {
            text.push('\n');
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// The notices text. A third-party crate's own licence files, then those of the code vendored in
/// it, are copied; a crate with none of its own uses
/// the standard texts of [`LICENCE_TEXTS`] for its declared licence, labelled as such, appended
/// once, under its [`fallback::COPYRIGHTS`] lines. A crate for which [`fallback::elect`] finds no
/// alternative refuses.
pub fn render(crates: &[Crate], texts: &Path) -> Result<String, Vec<Finding>> {
    let recorded = fallback::copyrights(texts).map_err(|f| vec![f])?;
    let mut third: Vec<&Crate> = crates.iter().filter(|c| c.source.is_some()).collect();
    third.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    third.dedup_by(|a, b| a.name == b.name && a.version == b.version);
    let mut text = String::from(
        "Third-party software in the fort and fortd binaries (Rust's standard library and musl libc, the Rust crates, and the npm packages of the console fortd embeds), with the licence texts they ship.\n",
    );
    let mut missing = Vec::new();
    let mut used = BTreeSet::new();
    runtime_section(&mut text, &mut used);
    for c in third {
        let licence = c.license.as_deref().unwrap_or("not declared");
        let _ = write!(
            text,
            "\n{RULE}\n{} {}\nLicence: {licence}\n",
            c.name, c.version
        );
        if let Err(fs) = crate_section(c, texts, &recorded, &mut text, &mut used) {
            missing.extend(fs);
        }
    }
    if !used.is_empty() {
        let _ = write!(text, "\n{RULE}\nStandard licence texts\n");
    }
    for id in used {
        let path = texts.join(format!("{id}.txt"));
        match fs::read_to_string(&path) {
            Ok(body) => {
                let _ = write!(text, "\n--- {id} (standard text) ---\n{body}");
            }
            Err(e) => missing.push(
                Finding::new("RELEASE", format!("cannot read: {e}")).at(path.display().to_string()),
            ),
        }
    }
    if missing.is_empty() {
        Ok(text)
    } else {
        Err(missing)
    }
}
