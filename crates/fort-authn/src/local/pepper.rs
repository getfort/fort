//! The local-password pepper (`keys/local-password.pepper`, design/18 §2, SEC-010): its own
//! 32-byte key, never `token.pepper`. `fort up` creates it; this only reads it, under the same
//! checks as the token pepper (a regular file owned by this user, no group or world bits,
//! exactly 32 bytes). fortd with `auth.local.enabled` refuses to start on any error, so a
//! missing or replaced pepper is never silently recreated over existing verifiers.

use std::path::{Path, PathBuf};

use crate::tokens::{Loaded, Pepper, TokenError, read_pepper};

/// Why the local-password pepper is unusable. Never carries key material.
#[derive(thiserror::Error, Debug)]
pub enum LocalPepperError {
    /// No file at the path.
    #[error("{}: missing; `fort up` creates it", path.display())]
    Missing {
        /// The path.
        path: PathBuf,
    },
    /// The file fails a safety check.
    #[error("{}: {why}", path.display())]
    Unsafe {
        /// The path.
        path: PathBuf,
        /// Which check failed.
        why: &'static str,
    },
    /// Reading it failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
}

/// Loads the local-password pepper at `path`. Never creates or repairs the file.
pub fn load_local_pepper(path: &Path) -> Result<Pepper, LocalPepperError> {
    let path_buf = || path.to_owned();
    match read_pepper(path) {
        Ok(Loaded::Ok(p)) => Ok(p),
        Ok(Loaded::Missing) => Err(LocalPepperError::Missing { path: path_buf() }),
        Ok(Loaded::Bad(why)) => Err(LocalPepperError::Unsafe {
            path: path_buf(),
            why,
        }),
        Err(TokenError::Io { path, source }) => Err(LocalPepperError::Io { path, source }),
        Err(e) => Err(LocalPepperError::Io {
            path: path_buf(),
            source: std::io::Error::other(e.to_string()),
        }),
    }
}
