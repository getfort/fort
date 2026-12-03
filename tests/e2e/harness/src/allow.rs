//! A per-test allowlist entry for the egress guard (ARC-006): a test that must reach an
//! address the guard otherwise refuses (M18d's beacon in `198.18.0.0/15`) adds it for the
//! test's duration. The guard removes the entry when it is dropped, whether the test passed or
//! failed.

use std::io;
use std::process::Command;

fn element(verb: &str, cidr: &str) -> io::Result<()> {
    let out = Command::new("nft")
        .args([verb, "element", "inet", "fort_e2e", "allowed_dyn4"])
        .arg(format!("{{ {cidr} }}"))
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }
}

/// An address or range the guard lets through until this value is dropped.
#[derive(Debug)]
pub struct AllowGuard {
    cidr: String,
}

impl AllowGuard {
    /// Allows `cidr` (`192.0.2.7` or `198.18.0.0/15`).
    pub fn new(cidr: &str) -> io::Result<Self> {
        element("add", cidr)?;
        Ok(Self {
            cidr: cidr.to_owned(),
        })
    }

    /// What is allowed.
    pub fn cidr(&self) -> &str {
        &self.cidr
    }
}

impl Drop for AllowGuard {
    fn drop(&mut self) {
        if let Err(e) = element("delete", &self.cidr) {
            eprintln!(
                "fort-e2e: could not remove the allowlist entry {}: {e}",
                self.cidr
            );
        }
    }
}
