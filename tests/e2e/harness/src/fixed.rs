//! Fixed answers for the DNS stub (ARC-006): a suite may declare that a name resolves to the
//! address of one of Fort's own test fakes (`tests/e2e/<suite>/fixed-answers.txt`, one
//! `name address` per line), for names such as a provider host that a sandbox's supervisor
//! resolves itself. A fixed answer reaches nothing but its fake: the stub never forwards the
//! query, the address must be a test-fake address (never a public one), and the answer is
//! recorded as `fixed_answer`, apart from allowed lookups. It is never an allow, and every other
//! name is still refused and recorded.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::dns::{Allow, Query};

/// Whether `addr` is an address a fixed answer may name: loopback, or the e2e network's test
/// range `198.18.0.0/15` (RFC 2544), where the harness hosts its fakes. Never a public address.
pub fn is_test_fake(addr: Ipv4Addr) -> bool {
    let [a, b, ..] = addr.octets();
    addr.is_loopback() || (a == 198 && (b == 18 || b == 19))
}

/// The tag of a fixed answer for one of the machine's own names (`hostname`, `hostname -f`):
/// `name 127.0.1.1 own_name` (SPA-681). Only at [`OWN_NAME_ADDR`].
pub const OWN_NAME: &str = "own_name";

/// Where the machine's own names resolve (Ubuntu's `/etc/hosts` convention).
pub const OWN_NAME_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 1);

/// The declared fixed answers: exact names, one IPv4 address each, and whether each is one of
/// the machine's own names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fixed {
    answers: BTreeMap<String, (Ipv4Addr, bool)>,
}

impl Fixed {
    /// Parses `name address` lines, or `name 127.0.1.1 own_name` for one of the machine's own
    /// names (`#` starts a comment). A wildcard name, a malformed line, another tag, an own name
    /// at any other address, a duplicate, an address that is not a test fake, or a name the
    /// allowlist also permits is an error: a fixed answer must never double as an allow.
    pub fn parse(text: &str, allow: &Allow) -> Result<Self, String> {
        let mut answers = BTreeMap::new();
        for line in text
            .lines()
            .map(|l| l.split('#').next().unwrap_or_default().trim())
            .filter(|l| !l.is_empty())
        {
            let mut parts = line.split_whitespace();
            let (Some(name), Some(addr), tag, None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(format!("fixed answers: `{line}` is not `name address`"));
            };
            let own = match tag {
                None => false,
                Some(OWN_NAME) => true,
                Some(other) => return Err(format!("fixed answers: `{other}` is not a tag")),
            };
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() || name.contains('*') {
                return Err(format!("fixed answers: `{name}` must be one exact name"));
            }
            let addr: Ipv4Addr = addr
                .parse()
                .map_err(|_| format!("fixed answers: `{addr}` is not an IPv4 address"))?;
            if own && addr != OWN_NAME_ADDR {
                return Err(format!(
                    "fixed answers: own name {name} must resolve to {OWN_NAME_ADDR}, not {addr}"
                ));
            }
            if !is_test_fake(addr) {
                return Err(format!(
                    "fixed answers: {name} -> {addr} is not a test fake's address"
                ));
            }
            if allow.permits(&name) {
                return Err(format!("fixed answers: {name} is also on the allowlist"));
            }
            if answers.insert(name.clone(), (addr, own)).is_some() {
                return Err(format!("fixed answers: {name} is declared twice"));
            }
        }
        Ok(Self { answers })
    }

    /// The fixed address of `name`, if declared (exact match; a name under it is not covered).
    pub fn get(&self, name: &str) -> Option<Ipv4Addr> {
        self.entry(name).map(|(addr, _)| addr)
    }

    /// Where the fixed answer for `name` comes from: [`OWN_NAME`] for one of the machine's own
    /// names, `declared` for a suite's `fixed-answers.txt`.
    pub fn source(&self, name: &str) -> Option<&'static str> {
        self.entry(name)
            .map(|(_, own)| if own { OWN_NAME } else { "declared" })
    }

    fn entry(&self, name: &str) -> Option<(Ipv4Addr, bool)> {
        self.answers
            .get(name.trim_end_matches('.').to_ascii_lowercase().as_str())
            .copied()
    }

    /// How many answers are declared.
    pub fn len(&self) -> usize {
        self.answers.len()
    }

    /// Whether none are declared.
    pub fn is_empty(&self) -> bool {
        self.answers.is_empty()
    }
}

/// The answer to `query`: the fixed address for type A, an empty `NOERROR` for any other type
/// (so a resolver asking AAAA moves on rather than waiting).
pub fn reply(packet: &[u8], query: &Query, addr: Ipv4Addr) -> Vec<u8> {
    let is_a = query.qtype == 1 && query.qclass == 1;
    let flags = 0x8000 | 0x0400 | 0x0080 | (query.flags & 0x0100);
    let mut out = packet.get(..2).unwrap_or(&[0, 0]).to_vec();
    out.extend(flags.to_be_bytes());
    out.extend([0, 1, 0, u8::from(is_a), 0, 0, 0, 0]);
    out.extend(packet.get(12..query.question_end).unwrap_or_default());
    if is_a {
        // A pointer to the question's name, type A, class IN, TTL 5, four bytes of address.
        out.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
        out.extend(addr.octets());
    }
    out
}

#[cfg(test)]
#[path = "fixed_tests.rs"]
mod tests;
