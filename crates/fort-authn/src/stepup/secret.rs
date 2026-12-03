//! The step-up client secret, read once from its file at start-up. The file must not be
//! readable by group or others (SEC-001); the secret is held zeroised and never logged or shown
//! in `Debug`.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::config::OidcConfigError;

/// Largest secret file accepted.
const MAX_SECRET: u64 = 4096;

/// The secret in `path`: one line of text, trailing newline removed. Errors name the file and
/// the reason, never the contents.
pub(crate) fn read(path: &Path) -> Result<Zeroizing<String>, OidcConfigError> {
    let bad =
        |why: &str| OidcConfigError::StepUpClientSecret(path.display().to_string(), why.into());
    let mut file = std::fs::File::open(path).map_err(|e| bad(&e.kind().to_string()))?;
    let meta = file.metadata().map_err(|e| bad(&e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(bad("not a regular file"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(bad("readable by group or others; run `chmod 600` on it"));
    }
    if meta.len() > MAX_SECRET {
        return Err(bad("larger than 4 KiB"));
    }
    let mut text = Zeroizing::new(String::new());
    (&mut file)
        .take(MAX_SECRET)
        .read_to_string(&mut text)
        .map_err(|_| bad("not UTF-8 text"))?;
    let secret = text.trim_end_matches(['\n', '\r']);
    if secret.is_empty() || secret.chars().any(char::is_control) {
        return Err(bad("must be one non-empty line"));
    }
    Ok(Zeroizing::new(secret.to_owned()))
}
