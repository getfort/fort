//! The offline common-password blocklist (design/18 §2, AUTH-018): the vendored `SecLists` list
//! in `third_party/seclists/` (MIT; provenance and hashes in its `PROVENANCE.md`), embedded at
//! build time. Nothing is downloaded at run time (ARC-006). Entries are folded once, with the
//! same [`fold`] the candidate password goes through, so both sides use one function.

use std::sync::LazyLock;

use unicode_normalization::UnicodeNormalization as _;

/// The vendored list, one entry per line (15–128 code points each).
pub(crate) const SOURCE: &str = include_str!("../../../../third_party/seclists/common-15.txt");

static FOLDED: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut all: Vec<String> = SOURCE.lines().filter(|l| !l.is_empty()).map(fold).collect();
    all.sort_unstable();
    all.dedup();
    all
});

/// NFKC, then lowercase: only for comparing with the blocklist and the username, never for
/// storing or hashing a password.
pub(crate) fn fold(s: &str) -> String {
    s.nfkc().collect::<String>().to_lowercase()
}

/// True if `password`, folded, is on the list.
pub(crate) fn contains(password: &str) -> bool {
    FOLDED.binary_search(&fold(password)).is_ok()
}

/// Entries after folding and deduplication (tests check the list loaded).
#[cfg(test)]
pub(crate) fn len() -> usize {
    FOLDED.len()
}
