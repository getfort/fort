//! The ledger's domain-separated hashes (design/04 §3.1; LED-001, LED-008). The tags are fixed
//! for entry format v1.

use fort_core::ledger::{CheckpointBody, Hash32, LedgerError, LedgerId, Seq, StreamId};
use fort_core::mcp::CanonicalCall;
use sha2::{Digest, Sha256};

use crate::jcs;

/// Entry hashes.
pub const TAG_ENTRY: &[u8] = b"fort/ledger/entry/v1";
/// The value `prev_hash` of a stream's first entry.
pub const TAG_GENESIS: &[u8] = b"fort/ledger/genesis/v1";
/// Checkpoint signatures and digests.
pub const TAG_CHECKPOINT: &[u8] = b"fort/ledger/checkpoint/v1";
/// Export manifests.
pub const TAG_MANIFEST: &[u8] = b"fort/ledger/manifest/v1";
/// Purge entry signatures.
pub const TAG_PURGE: &[u8] = b"fort/ledger/purge/v1";
/// Per-call hashes.
pub const TAG_CALL: &[u8] = b"fort/call/v1";

const NUL: &[u8] = &[0];

fn sha256(parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    Hash32::from_bytes(h.finalize().into())
}

/// `SHA256(TAG_GENESIS ‖ NUL ‖ ledger_id ‖ NUL ‖ u32_be(epoch) ‖ stream_id)`: binds a stream to
/// one installation and epoch (LED-008).
pub fn genesis(ledger_id: &LedgerId, epoch: u32, stream: &StreamId) -> Hash32 {
    sha256(&[
        TAG_GENESIS,
        NUL,
        ledger_id.to_string().as_bytes(),
        NUL,
        &epoch.to_be_bytes(),
        stream.as_str().as_bytes(),
    ])
}

/// `SHA256(TAG_ENTRY ‖ NUL ‖ prev_hash ‖ u64_be(seq) ‖ jcs)`, over the entry core's exact
/// canonical bytes (LED-001).
pub fn entry_hash(prev_hash: &Hash32, seq: Seq, jcs: &[u8]) -> Hash32 {
    sha256(&[
        TAG_ENTRY,
        NUL,
        prev_hash.as_bytes(),
        &seq.get().to_be_bytes(),
        jcs,
    ])
}

/// `SHA256(TAG_CALL ‖ NUL ‖ JCS(call))`. The ledger's own copy, so the offline verifier never
/// links Warden.
pub fn call_hash(call: &CanonicalCall) -> Hash32 {
    sha256(&[TAG_CALL, NUL, call.as_bytes()])
}

/// The bytes a checkpoint signature covers: `TAG_CHECKPOINT ‖ NUL ‖ JCS(body)`.
pub fn checkpoint_message(body: &CheckpointBody) -> Result<Vec<u8>, LedgerError> {
    let mut msg = [TAG_CHECKPOINT, NUL].concat();
    msg.extend(jcs::to_vec(body)?);
    Ok(msg)
}

/// A checkpoint's digest, which the next checkpoint's `prev_checkpoint` names (design/04 §3.4).
pub fn checkpoint_digest(body: &CheckpointBody) -> Result<Hash32, LedgerError> {
    Ok(sha256(&[&checkpoint_message(body)?]))
}
