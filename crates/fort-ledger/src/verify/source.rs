//! Where an export's files come from: a directory, or a ustar archive held in memory (design/04
//! §2.10). The archive's bytes are owned when read from disk and borrowed for
//! [`super::verify_tar_bytes`]; files are byte ranges into them.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::{Path, PathBuf};

use super::{VerifyError, tar};

const MANIFEST: &str = "manifest.json";

/// An export to read files from.
pub(crate) enum Source<'a> {
    /// An export directory.
    Dir(PathBuf),
    /// An export archive.
    Tar {
        data: Cow<'a, [u8]>,
        files: BTreeMap<String, Range<usize>>,
    },
}

impl Source<'static> {
    /// A directory, or a file read whole and parsed as a ustar archive.
    pub(crate) fn open_path(path: &Path) -> Result<Self, VerifyError> {
        let meta = fs::metadata(path).map_err(|e| read_error(path, &e))?;
        if meta.is_dir() {
            return Ok(Self::Dir(path.to_path_buf()));
        }
        let data = fs::read(path).map_err(|e| read_error(path, &e))?;
        Source::from_tar(Cow::Owned(data)).map_err(|reason| VerifyError::Read {
            path: path.to_path_buf(),
            reason,
        })
    }
}

impl<'a> Source<'a> {
    /// An archive. One shared top-level directory (`fort-ledger-<id>-<ts>/`) is stripped when
    /// `manifest.json` is not at the root.
    pub(crate) fn from_tar(data: Cow<'a, [u8]>) -> Result<Self, String> {
        let files = strip_root(tar::parse(&data)?);
        Ok(Self::Tar { data, files })
    }

    /// The bytes of `rel`, or `None` if the export has no such regular file. A directory entry
    /// that is not a regular file (a symlink, a device) counts as absent, so it is never read.
    pub(crate) fn read(&self, rel: &str) -> Result<Option<Cow<'_, [u8]>>, VerifyError> {
        match self {
            Self::Tar { data, files } => Ok(files
                .get(rel)
                .and_then(|r| data.get(r.clone()))
                .map(Cow::Borrowed)),
            Self::Dir(root) => {
                let path = root.join(rel);
                match fs::symlink_metadata(&path) {
                    Ok(m) if m.file_type().is_file() => fs::read(&path)
                        .map(|b| Some(Cow::Owned(b)))
                        .map_err(|e| read_error(&path, &e)),
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(read_error(&path, &e)),
                }
            }
        }
    }

    /// Where `rel` is, for error messages.
    pub(crate) fn describe(&self, rel: &str) -> PathBuf {
        match self {
            Self::Dir(root) => root.join(rel),
            Self::Tar { .. } => PathBuf::from(rel),
        }
    }

    /// `manifest.json`, which every export has.
    pub(crate) fn manifest(&self) -> Result<Cow<'_, [u8]>, VerifyError> {
        self.read(MANIFEST)?.ok_or_else(|| VerifyError::Read {
            path: self.describe(MANIFEST),
            reason: "no manifest.json: not a Fort ledger export".to_owned(),
        })
    }
}

fn strip_root(files: BTreeMap<String, Range<usize>>) -> BTreeMap<String, Range<usize>> {
    if files.contains_key(MANIFEST) {
        return files;
    }
    let root = files
        .keys()
        .next()
        .and_then(|k| k.split_once('/'))
        .map(|(r, _)| format!("{r}/"));
    match root {
        Some(r) if files.keys().all(|k| k.starts_with(&r)) => files
            .into_iter()
            .filter_map(|(k, v)| k.strip_prefix(&r).map(|rest| (rest.to_owned(), v)))
            .collect(),
        _ => files,
    }
}

fn read_error(path: &Path, e: &std::io::Error) -> VerifyError {
    VerifyError::Read {
        path: path.to_path_buf(),
        reason: e.kind().to_string(),
    }
}
