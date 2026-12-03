//! The sandbox name (design/06 §3.12.1, D19) and the labels the compile step can know. The
//! project label, the annotations, the workspace and `request_id` belong to the adapter's
//! `CreateSandbox` call, which holds the apply (M08c plan decision 1).

use std::collections::BTreeMap;

use fort_core::{AgentId, Generation};
use sha2::{Digest, Sha256};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// `"a"` + base32lower of the first 90 bits of
/// `sha256("fort/sandbox-name/v1" ‖ agent_id ‖ u64be(generation))`: 19 characters.
pub(crate) fn sandbox_name(agent: AgentId, generation: Generation) -> String {
    let mut h = Sha256::new();
    h.update(b"fort/sandbox-name/v1");
    h.update(agent.to_string());
    h.update(u64::from(generation).to_be_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let head = digest
        .first_chunk::<16>()
        .map_or(0, |h| u128::from_be_bytes(*h));
    let mut out = String::with_capacity(19);
    out.push('a');
    for i in 1..=18u32 {
        // Five bits at a time, most significant first; the mask keeps the index below 32.
        let idx = usize::try_from((head >> (128 - 5 * i)) & 31).unwrap_or(0);
        out.extend(ALPHABET.get(idx).copied().map(char::from));
    }
    out
}

/// `fort.io/managed-by`, `fort.io/agent` and `fort.io/generation` (RTM-001).
pub(crate) fn labels(agent: AgentId, generation: Generation) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
        ("fort.io/agent".to_owned(), agent.to_string()),
        (
            "fort.io/generation".to_owned(),
            u64::from(generation).to_string(),
        ),
    ])
}
