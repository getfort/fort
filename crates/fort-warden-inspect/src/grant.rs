//! The grant hash and the call hash over a canonical call (design/02 §5.5, MCP-004; design/04
//! §3.1). Vectors: `xtask/vectors/canonical/grant_v1.json`, run by `cargo xtask vectors`.

use fort_core::ledger::Hash32;
use fort_core::mcp::{CanonicalCall, GrantHash};
use fort_core::{AgentId, Generation};
use sha2::{Digest, Sha256};

/// `SHA-256("fort/grant/v1" ‖ 0x00 ‖ agent_id (26 ASCII, uppercase Crockford) ‖ 0x00 ‖
/// generation (u64 big-endian) ‖ jcs)`.
pub fn grant_hash(agent: &AgentId, generation: Generation, c: &CanonicalCall) -> GrantHash {
    let digest = Sha256::new()
        .chain_update(b"fort/grant/v1\0")
        .chain_update(agent.to_string().as_bytes())
        .chain_update([0])
        .chain_update(generation.get().to_be_bytes())
        .chain_update(c.as_bytes())
        .finalize();
    GrantHash::from_bytes(digest.into())
}

/// `SHA-256("fort/call/v1" ‖ 0x00 ‖ jcs)`: the ledger's per-item `call_hash`.
pub fn call_hash(c: &CanonicalCall) -> Hash32 {
    let digest = Sha256::new()
        .chain_update(b"fort/call/v1\0")
        .chain_update(c.as_bytes())
        .finalize();
    Hash32::from_bytes(digest.into())
}
