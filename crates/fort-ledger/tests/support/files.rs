//! Archive and directory helpers for the verifier tests: a ustar writer that also reports
//! the bytes no check covers, and a temporary directory.

use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

/// A ustar archive of `files`.
pub fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    tar_of(files.iter().map(|(p, d)| ((*p).to_owned(), *d))).0
}

/// The archive and the byte ranges no check covers: padding, `VERIFY.txt`, each checksum's
/// byte after its NUL, and the second end block.
pub fn tar_of<'a>(files: impl Iterator<Item = (String, &'a [u8])>) -> (Vec<u8>, Vec<Range<usize>>) {
    let mut out = Vec::new();
    let mut unchecked = Vec::new();
    for (path, data) in files {
        unchecked.push(out.len() + 155..out.len() + 156);
        out.extend(header(&path, data.len(), b'0'));
        let start = out.len();
        out.extend(data);
        if path.ends_with("/VERIFY.txt") {
            unchecked.push(start..out.len());
        }
        let end = out.len().next_multiple_of(512);
        unchecked.push(out.len()..end);
        out.resize(end, 0);
    }
    unchecked.push(out.len() + 512..out.len() + 1024);
    out.extend([0u8; 1024]);
    (out, unchecked)
}

/// A ustar header of type `kind`; paths over 100 bytes put their first component in `prefix`.
pub fn header(path: &str, size: usize, kind: u8) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let (prefix, name) = path
        .split_once('/')
        .filter(|_| path.len() > 100)
        .unwrap_or(("", path));
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let fields = [
        (100, "0000644".to_owned()),
        (108, "0000000".into()),
        (116, "0000000".into()),
        (124, format!("{size:011o}")),
        (136, "00000000000".into()),
        (257, "ustar\u{0}00".into()),
    ];
    for (at, v) in fields {
        h[at..at + v.len()].copy_from_slice(v.as_bytes());
    }
    h[156] = kind;
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h
}

/// A fresh directory under the system temp dir, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("fort-verify-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
