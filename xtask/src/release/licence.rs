//! Fort's own licence files in every release (SPA-655): the root `LICENSE` (`PolyForm` Noncommercial
//! 1.0.0 with the Required Notice line), `LICENSE-TRIAL` (`PolyForm` Free Trial 1.0.0, which
//! `COMMERCIAL-LICENSE.md` and the root `Cargo.toml` licence expression both name) and
//! `COMMERCIAL-LICENSE.md` ship in each archive beside `THIRD-PARTY-NOTICES.txt`, and in the probe
//! image. The text is never edited here: a build refuses unless the checkout's files are present,
//! are the licences the owner chose (RESOLUTIONS R120), and the probe image's copies are
//! byte-equal to them.

use std::fs;
use std::path::Path;

use crate::report::{Finding, Result, XtaskError};

/// The files that ship in each archive, in this order, named as they are at the repository root.
pub const FILES: [&str; 3] = ["LICENSE", "LICENSE-TRIAL", "COMMERCIAL-LICENSE.md"];

/// The probe image's build context: it holds a copy of each of [`FILES`], so the image carries them.
pub const PROBE_CONTEXT: &str = "examples/probe";

/// Text each licence file must contain, and text none may: the root `LICENSE` is the noncommercial
/// licence with its Required Notice, not an Apache-2.0 text left from before R120.
const REQUIRED: [(&str, &[&str]); 3] = [
    (
        "LICENSE",
        &[
            "PolyForm Noncommercial License 1.0.0",
            "Required Notice: Copyright Mahmoud Nashef",
        ],
    ),
    ("LICENSE-TRIAL", &["PolyForm Free Trial License 1.0.0"]),
    ("COMMERCIAL-LICENSE.md", &["Commercial licence"]),
];

/// What Fort's own licence files must never say: Fort is source-available, and never Apache-2.0
/// (SPA-655) or open source.
const FORBIDDEN: [&str; 3] = ["Apache License", "Apache-2.0", "open source"];

fn at(file: &str, message: impl Into<String>) -> Finding {
    Finding::new("RELEASE", message).at(file)
}

/// The bytes of `root/file`, or why there are none: it must be a regular file with content.
/// A symbolic link is refused, so an archive never packs whatever a link points at.
pub fn read(root: &Path, file: &str) -> std::result::Result<Vec<u8>, Finding> {
    let path = root.join(file);
    let regular = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
    if !regular {
        return Err(at(file, "missing, or not a regular file"));
    }
    match fs::read(&path) {
        Ok(bytes) if !bytes.is_empty() => Ok(bytes),
        Ok(_) => Err(at(file, "is empty")),
        Err(e) => Err(at(file, format!("cannot read: {e}"))),
    }
}

/// Why the checkout's licence files may not ship: each of [`FILES`] at the repository root must be
/// present and be the licence it is named for (`REQUIRED`, none of `FORBIDDEN`), and the probe
/// image's copy of each must be byte-equal to it.
pub fn check(root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for (file, required) in REQUIRED {
        let bytes = match read(root, file) {
            Ok(bytes) => bytes,
            Err(f) => {
                out.push(f);
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        for want in required {
            if !text.contains(want) {
                out.push(at(file, format!("does not contain `{want}`")));
            }
        }
        // `COMMERCIAL-LICENSE.md` says what Fort is not; only the licence texts are scanned.
        for banned in FORBIDDEN.iter().filter(|_| file != "COMMERCIAL-LICENSE.md") {
            if text
                .to_ascii_lowercase()
                .contains(&banned.to_ascii_lowercase())
            {
                out.push(at(file, format!("says `{banned}`")));
            }
        }
        let copy = format!("{PROBE_CONTEXT}/{file}");
        match read(root, &copy) {
            Ok(theirs) if theirs == bytes => {}
            Ok(_) => out.push(at(&copy, format!("differs from the root {file}"))),
            Err(f) => out.push(f),
        }
    }
    out
}

/// Copies each of [`FILES`] from the repository root into `out`: the files `release build` leaves
/// beside the binaries. A file that cannot be read refuses the build.
pub fn copy(root: &Path, out: &Path) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    for file in FILES {
        let dest = out.join(file);
        match read(root, file) {
            Ok(bytes) => fs::write(&dest, bytes).map_err(XtaskError::io(&dest))?,
            Err(f) => found.push(f),
        }
    }
    Ok(found)
}
