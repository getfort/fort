//! `fort backup create` (design/11 §3.15.4, M15e plan step 1): snapshots `state.db`, then
//! `ledger.db`, then `openshell.db` (read-only `VACUUM INTO`, D2), copies the keys, TLS,
//! `install.json`, `/etc/fort`, `/etc/openshell` and the gateway's KEK, writes `MANIFEST.json`
//! and packs it all with `tar --zstd` (D3). Everything is staged in a root-only 0700 directory
//! that is removed on every path; the archive is 0600 root from the moment it exists.

mod create;
pub mod disk;
pub mod io;
pub mod journal;
mod layout;
pub mod manifest;
mod place;
pub mod restore;
mod revert;
mod units;
pub mod verify;

use std::path::PathBuf;

use fort_config::install_record::INSTALL_RECORD;
use fort_store::StoreError;

pub use self::create::{create, create_with};
use self::manifest::ManifestError;
pub use self::revert::revert_unfinished;
use super::keys::OpsError;
use super::sys::SysError;
use super::up::UpError;

/// Where backups, staging and verify directories live (design/11 §3.3, root 0700).
pub const BACKUP_DIR: &str = "/var/backups/fort";

/// Why a backup, verify or restore stopped. No variant carries file contents or secrets.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// Not run as root.
    #[error("this command must run as root")]
    NotRoot,
    /// No `install.json`.
    #[error("Fort is not installed here (no {INSTALL_RECORD}); run `fort up` first")]
    NotInstalled,
    /// The output already exists.
    #[error("{} already exists; choose another output path", .0.display())]
    Exists(PathBuf),
    /// A file operation failed.
    #[error(transparent)]
    Ops(#[from] OpsError),
    /// A host command failed.
    #[error(transparent)]
    Sys(#[from] SysError),
    /// A service or record step failed.
    #[error(transparent)]
    Up(#[from] UpError),
    /// The manifest or the extracted tree is wrong.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// A database helper failed.
    #[error("{db}: {error}")]
    Store {
        /// The database.
        db: &'static str,
        /// What failed.
        error: StoreError,
    },
    /// Not enough free space; nothing was changed.
    #[error("not enough free space on the filesystem of {}: {need} bytes needed, {free} free", .path.display())]
    Space {
        /// A path on that filesystem.
        path: PathBuf,
        /// Bytes needed.
        need: u64,
        /// Bytes free.
        free: u64,
    },
    /// The archive or the host is refused.
    #[error("{0}")]
    Refused(String),
    /// The operator declined the confirmation.
    #[error("cancelled; nothing was changed")]
    Declined,
    /// A restore failed and its revert put every original file back.
    #[error("restore failed and was reverted: {0}")]
    Reverted(String),
    /// A step failed with the host left as the message says.
    #[error("{0}")]
    Failed(String),
}

impl BackupError {
    /// The process exit code (design/11 §2.1).
    pub fn exit_code(&self) -> u8 {
        1
    }
}
