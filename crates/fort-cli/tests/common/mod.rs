//! A temporary install root for the key tests (no `tempfile` crate in the workspace).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use fort_cli::ops::keys::{Ids, Layout, Owners};
use fort_cli::ops::pki::PkiInput;
use fort_core::time::TimestampMs;
use x509_parser::certificate::X509Certificate;
use x509_parser::pem::parse_x509_pem;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A root with the parents `fort up` makes before the keys (M15b); removed on drop. The name
/// is short so the admin socket path under it fits `sun_path`.
pub struct Root {
    pub layout: Layout,
}

impl Root {
    pub fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("fk{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for parent in ["var/lib/fort", "etc/fort", "etc/openshell", "run/fort"] {
            fs::create_dir_all(root.join(parent)).unwrap();
        }
        Self {
            layout: Layout::new(root),
        }
    }

    pub fn path(&self, abs: &str) -> PathBuf {
        self.layout.path(abs)
    }

    /// The current user for all three owners, so `chown` works unprivileged.
    pub fn owners(&self) -> Owners {
        let meta = fs::metadata(&self.layout.root).unwrap();
        let me = Ids {
            uid: meta.uid(),
            gid: meta.gid(),
        };
        Owners {
            fort: me,
            openshell: me,
            root: me,
        }
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.layout.root);
    }
}

static CLOCK: AtomicI64 = AtomicI64::new(1_790_000_000_000);

/// The certificate names, at a clock one second later on every call, so each call is its own
/// `fort up` run with its own backup directory.
pub fn input() -> PkiInput {
    PkiInput {
        hostname: "fort-test".to_owned(),
        api_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        api_names: vec!["fort.example.test".to_owned()],
        now: TimestampMs(CLOCK.fetch_add(1000, Ordering::Relaxed)),
    }
}

pub fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Every regular file under `dir`.
pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Runs `f` on the certificate in the PEM file at `path`, if it holds one.
pub fn with_cert<T>(bytes: &[u8], f: impl FnOnce(&X509Certificate<'_>) -> T) -> Option<T> {
    let (_, pem) = parse_x509_pem(bytes).ok()?;
    if pem.label != "CERTIFICATE" {
        return None;
    }
    let cert = pem.parse_x509().ok()?;
    Some(f(&cert))
}

/// The raw subject public key of the certificate in `bytes`.
pub fn cert_key(bytes: &[u8]) -> Vec<u8> {
    with_cert(bytes, |c| c.public_key().subject_public_key.data.to_vec()).unwrap()
}

/// Whether the certificate in `bytes` has `OU=operator`.
pub fn is_operator(bytes: &[u8]) -> bool {
    with_cert(bytes, |c| {
        c.subject()
            .iter_organizational_unit()
            .any(|ou| ou.as_str() == Ok("operator"))
    })
    .unwrap_or(false)
}

/// Whether `ca` signed the certificate in `bytes`.
pub fn verifies(bytes: &[u8], ca: &[u8]) -> bool {
    with_cert(ca, |ca| {
        with_cert(bytes, |c| c.verify_signature(Some(ca.public_key())).is_ok()).unwrap_or(false)
    })
    .unwrap_or(false)
}

/// Operator certificates under `dir` that `ca` signed.
pub fn operator_certs(dir: &Path, ca: &[u8]) -> Vec<PathBuf> {
    files_under(dir)
        .into_iter()
        .filter(|p| {
            let bytes = fs::read(p).unwrap();
            is_operator(&bytes) && verifies(&bytes, ca)
        })
        .collect()
}
