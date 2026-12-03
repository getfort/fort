//! The guard follows an allowed name, not one snapshot of its addresses (ARC-006, SPA-643).
//!
//! `allowed4` holds the registries' addresses as resolved once, before the guard goes up. A
//! registry that answers with another address later (GitHub's `ghcr.io` rotates them) would then
//! be refused although its name is allowed. So when the stub forwards an allowed name, the
//! IPv4 addresses of the answer are added to `allowed_dyn4` before the client gets the answer.
//! Only answers to allowed names come through here: a refused name, a search expansion and a
//! fixed answer are never forwarded, so they never widen the set. Nothing here adds a name.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::bounded::{Bound, run_within};

const HEADER: usize = 12;
/// The guard's table and its set for addresses allowed at run time (`xtask/src/e2e/guard.rs`).
const TABLE: &str = "fort_e2e";
const SET: &str = "allowed_dyn4";

fn be16(packet: &[u8], at: usize) -> Option<u16> {
    let bytes: [u8; 2] = packet.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

/// Where the name that starts at `at` ends (labels, or a compression pointer).
fn skip_name(packet: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *packet.get(at)?;
        match len {
            0 => return at.checked_add(1),
            l if l & 0xC0 == 0xC0 => return at.checked_add(2),
            l if l & 0xC0 == 0 => at = at.checked_add(1 + usize::from(l))?,
            _ => return None,
        }
    }
    None
}

/// The IPv4 addresses (type A, class IN) in the answer section of a successful reply. A reply
/// that is not a response, not `NOERROR`, or malformed anywhere gives none.
pub fn answer_addrs(reply: &[u8]) -> Vec<Ipv4Addr> {
    parse(reply).unwrap_or_default()
}

fn parse(reply: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let flags = be16(reply, 2)?;
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return Some(Vec::new());
    }
    let (questions, answers) = (be16(reply, 4)?, be16(reply, 6)?);
    let mut at = HEADER;
    for _ in 0..questions {
        at = skip_name(reply, at)?.checked_add(4)?;
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        at = skip_name(reply, at)?;
        let (kind, class, len) = (be16(reply, at)?, be16(reply, at + 2)?, be16(reply, at + 8)?);
        let start = at.checked_add(10)?;
        let data = reply.get(start..start.checked_add(usize::from(len))?)?;
        if let (1, 1, [a, b, c, d]) = (kind, class, data) {
            out.push(Ipv4Addr::new(*a, *b, *c, *d));
        }
        at = start + usize::from(len);
    }
    Some(out)
}

/// How the stub lets an allowed answer's addresses through the guard.
#[derive(Debug, Clone, Default)]
pub enum Admit {
    /// Not at all.
    #[default]
    Off,
    /// Once per address, through `add` (in a run, `nft add element` through `nsenter`); `done`
    /// remembers the ones already let through.
    Nft {
        /// The addresses already let through.
        done: Arc<Mutex<BTreeSet<Ipv4Addr>>>,
        /// Lets one address through.
        add: fn(Ipv4Addr) -> Result<(), String>,
    },
    /// Into this list (tests).
    Record(Arc<Mutex<Vec<Ipv4Addr>>>),
}

/// The most one `nft` call may take before it is killed; the stub's answers wait for it.
const NFT_LIMIT: Duration = Duration::from_secs(2);

impl Admit {
    /// [`Admit::Nft`] through `nft`, with nothing let through yet.
    pub fn nft() -> Self {
        Self::Nft {
            done: Arc::default(),
            add: nft_add,
        }
    }

    /// Lets `addrs` through. A failure is reported and left: the guard then refuses the
    /// connection and the run reports it, so nothing is let through by mistake.
    pub fn admit(&self, addrs: &[Ipv4Addr]) {
        match self {
            Self::Off => {}
            Self::Record(seen) => {
                if let Ok(mut seen) = seen.lock() {
                    seen.extend_from_slice(addrs);
                }
            }
            Self::Nft { done, add } => {
                // Held across the calls: another answer for the same address waits until it is
                // really in the set (or has failed), so no client gets it early (SPA-643).
                let Ok(mut done) = done.lock() else {
                    eprintln!(
                        "fort-e2e dns-stub: cannot admit {addrs:?}: the admit lock is poisoned"
                    );
                    return;
                };
                // One call per address: an address inside a range already in the set (the nft
                // "interval overlaps" error) must not take the others down with it.
                for addr in addrs {
                    if done.contains(addr) {
                        continue;
                    }
                    match add(*addr) {
                        Ok(()) => {
                            done.insert(*addr);
                        }
                        Err(e) => eprintln!("fort-e2e dns-stub: cannot admit {addr}: {e}"),
                    }
                }
            }
        }
    }
}

fn nft_add(addr: Ipv4Addr) -> Result<(), String> {
    let mut command = Command::new("nsenter");
    command
        .args([
            "--net=/proc/1/ns/net",
            "nft",
            "add",
            "element",
            "inet",
            TABLE,
            SET,
        ])
        .arg(format!("{{ {addr} }}"));
    let bound = Bound {
        limit: NFT_LIMIT,
        grace: Duration::from_secs(1),
    };
    let out = run_within(&mut command, bound, &|_| {}).map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

#[cfg(test)]
#[path = "dns_admit_tests.rs"]
mod tests;
