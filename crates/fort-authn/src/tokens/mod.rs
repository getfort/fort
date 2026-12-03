//! Local service-account tokens (design/05 §2.4, §3.3): `arc_pat_<prefix>_<secret>`, stored as a
//! peppered argon2id hash and shown once (AUTH-002), verified and issued by [`LocalTokens`]. No
//! token, secret, pepper or hash appears in a log, an error, `Debug` or `Display`.

use std::path::PathBuf;
use std::time::Duration;

use fort_store::StoreError;

mod cache;
mod format;
mod hash;
mod issue;
mod verify;
mod workers;

pub(crate) use hash::{Loaded, hash as phc_hash, read as read_pepper, verify as phc_verify};
pub use hash::{Pepper, PepperState};
pub use issue::{IssueError, IssueRequest, IssuedToken};
pub use verify::LocalTokens;
pub use workers::HashWorkers;
pub(crate) use workers::WorkerError;

pub(crate) use format::{parse_bearer_local, random32};

/// Characters in a token: `arc_pat_`, 10, `_`, 52.
pub const TOKEN_LEN: usize = 71;
/// Active (unrevoked, unexpired) tokens per service account.
pub const MAX_ACTIVE: u32 = 10;
/// Shortest token lifetime.
pub const TTL_MIN: Duration = Duration::from_hours(1);
/// Longest token lifetime: there are no non-expiring tokens.
pub const TTL_MAX: Duration = Duration::from_hours(365 * 24);
/// Lifetime when `IssueToken` names none.
pub const TTL_DEFAULT: Duration = Duration::from_hours(90 * 24);

/// Minting, hashing or loading the pepper failed. Never carries key material.
#[derive(thiserror::Error, Debug)]
pub enum TokenError {
    /// The OS random generator failed.
    #[error("the OS random generator failed")]
    Rng,
    /// argon2 refused its parameters or input.
    #[error("argon2 failed")]
    Hash,
    /// Reading or creating the pepper file failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
    /// The store failed.
    #[error("store: {0}")]
    Store(StoreError),
}

#[cfg(test)]
pub(crate) mod tests;
