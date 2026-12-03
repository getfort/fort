//! The canonical bundle and its hash (design/01 §2.3, POL-001).

use fort_core::BundleHash;
use sha2::{Digest, Sha256};

use crate::diag::{DiagCode, DiagOrigin, Diagnostic};
use crate::source::layout::{self, BundleFile, BundleSource, MAX_BUNDLE_BYTES, MAX_FILES};
use crate::source::tar;

/// The largest tar a bundle within its limits can produce: a header and up to 511 bytes of
/// padding per file, the content, and the two end blocks. Larger input is refused unread.
const MAX_TAR_BYTES: usize = MAX_FILES * 1024 + MAX_BUNDLE_BYTES + 1024;

/// A bundle in canonical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalBundle {
    /// The canonical POSIX ustar bytes.
    pub tar: Vec<u8>,
    /// `SHA-256(tar)`.
    pub hash: BundleHash,
    /// The included files with their normalised content, sorted by path: what the compiler
    /// parses (design/01 §3.1 step 2).
    pub files: Vec<BundleFile>,
}

/// Reads a source into its canonical tar and hash. A [`BundleSource::Tar`] must already be
/// canonical: it is re-canonicalised and refused with `E0306` (`bundle_not_canonical`) unless
/// the re-emitted bytes are identical, so a client-supplied hash is never trusted.
pub fn canonical_bundle(source: &BundleSource) -> Result<CanonicalBundle, Vec<Diagnostic>> {
    let files = match source {
        BundleSource::Dir(root) => layout::read_dir(root)?,
        BundleSource::Tar(bytes) => {
            if bytes.len() > MAX_TAR_BYTES {
                let message = "bundle tar is larger than any bundle within the limits";
                return Err(vec![Diagnostic::file_error(DiagCode::E0106, None, message)]);
            }
            // Every entry takes at least one block, so this never cuts a bundle short: past
            // MAX_FILES the layout reports E0106.
            let entries = tar::read(bytes, MAX_TAR_BYTES / 512).ok_or_else(not_canonical)?;
            layout::read_entries(entries)?
        }
    };
    let tar = tar::write(
        files
            .iter()
            .map(|f| (f.path.as_str(), f.content.as_bytes())),
    )
    .ok_or_else(|| {
        // Unreachable: the layout refuses every path ustar cannot store (E0304).
        let message = "internal error: an included path does not fit a ustar header";
        vec![Diagnostic::bundle_error(
            DiagCode::E0901,
            message,
            DiagOrigin::Local,
        )]
    })?;
    if let BundleSource::Tar(bytes) = source
        && *bytes != tar
    {
        return Err(not_canonical());
    }
    let hash = BundleHash::from_bytes(Sha256::digest(&tar).into());
    Ok(CanonicalBundle { tar, hash, files })
}

fn not_canonical() -> Vec<Diagnostic> {
    vec![Diagnostic::bundle_error(
        DiagCode::E0306,
        "bundle tar is not canonical: re-emitting it gives different bytes",
        DiagOrigin::Local,
    )]
}

/// The bundle hash `fort policy hash` prints.
pub fn bundle_hash(source: &BundleSource) -> Result<BundleHash, Vec<Diagnostic>> {
    canonical_bundle(source).map(|b| b.hash)
}

#[cfg(test)]
#[path = "hash_tests.rs"]
mod tests;
