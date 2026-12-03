//! LED-001 and LED-008: the golden vectors of design/04 §7.1, reproduced byte for byte, and the
//! hash-chain property over random record sequences.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use fort_core::ledger::{
    CheckpointBody, EntryCore, LedgerId, LedgerRecord, SealedEntry, StreamId, StreamRef,
};
use fort_core::mcp::CanonicalCall;
use fort_ledger::keys::{self, LedgerKey};
use fort_ledger::seal::{self, StreamHeads};
use fort_ledger::{hash, jcs};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use serde_json::{Value, json};

/// The committed vectors, read at run time (`gen/led_001.mjs` writes them).
fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/led_001.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The string at a JSON pointer of the vectors.
fn s<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap()
}

fn ledger_id(v: &Value) -> LedgerId {
    LedgerId::parse_upper(s(v, "/ledger_id")).unwrap()
}

/// The record a stored entry was sealed from.
fn record(core: &EntryCore) -> LedgerRecord {
    LedgerRecord::new(
        StreamRef::from(&core.stream_id),
        core.ts,
        core.actor.clone(),
        core.decision.clone(),
        core.body.clone(),
        None,
    )
    .unwrap()
}

fn seed(v: &Value) -> [u8; 32] {
    let hex = s(v, "/key/seed");
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

#[test]
fn led_001_golden_vectors() {
    // contract: LED-001
    let v = vectors();
    let mut heads = StreamHeads::new(ledger_id(&v), 1);
    for name in ["e1", "e2", "e3"] {
        let want_jcs = s(&v, &format!("/{name}/jcs"));
        let core = EntryCore::from_jcs(want_jcs.as_bytes()).unwrap();
        let (sealed, source_ref) = seal::seal(&mut heads, record(&core)).unwrap();
        assert_eq!(String::from_utf8(sealed.jcs).unwrap(), want_jcs);
        assert_eq!(sealed.hash.to_string(), s(&v, &format!("/{name}/hash")));
        assert_eq!(source_ref, None);
    }

    // Tampering with a stored entry changes its hash: the verifier reports `hash_mismatch`.
    let (_, _, rehashed) = seal::rehash(s(&v, "/e2_tampered/jcs").as_bytes()).unwrap();
    assert_eq!(rehashed.to_string(), s(&v, "/e2_tampered/hash"));
    assert_ne!(s(&v, "/e2_tampered/hash"), s(&v, "/e2/hash"));
    // `open` also refuses it: an `allow` with a reason code is not a valid entry. The verifier
    // calls `rehash` first so it can still report `hash_mismatch`.
    assert!(seal::open(s(&v, "/e2_tampered/jcs").as_bytes()).is_err());
}

#[test]
fn led_001_golden_vectors_call_key_checkpoint() {
    // contract: LED-001
    let v = vectors();
    let call = CanonicalCall::from_jcs(s(&v, "/call/jcs").as_bytes().to_vec()).unwrap();
    let len = u64::try_from(call.as_bytes().len()).unwrap();
    assert_eq!(Some(len), v["call"]["bytes"].as_u64());
    assert_eq!(hash::call_hash(&call).to_string(), s(&v, "/call/call_hash"));

    let key = LedgerKey::from_seed(&seed(&v)).unwrap();
    assert_eq!(
        key.public_key_file_text(),
        format!("{}\n", s(&v, "/key/public"))
    );
    assert_eq!(key.key_id().as_str(), s(&v, "/key/key_id"));

    let body: CheckpointBody = serde_json::from_str(s(&v, "/cp1/jcs")).unwrap();
    assert_eq!(jcs::to_vec(&body).unwrap(), s(&v, "/cp1/jcs").as_bytes());
    assert_eq!(
        hash::checkpoint_digest(&body).unwrap().to_string(),
        s(&v, "/cp1/digest")
    );
    let signed = key.sign_checkpoint(body).unwrap();
    assert_eq!(signed.signature.as_str(), s(&v, "/cp1/signature"));
    assert!(keys::verify_checkpoint(&key.verifying_key(), &signed));
}

#[test]
fn led_008_genesis_vectors() {
    // contract: LED-008
    let v = vectors();
    let id = ledger_id(&v);
    let system = StreamId::new("system").unwrap();
    let agent = StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C").unwrap();
    assert_eq!(
        hash::genesis(&id, 1, &system).to_string(),
        s(&v, "/genesis_system")
    );
    assert_eq!(
        hash::genesis(&id, 1, &agent).to_string(),
        s(&v, "/genesis_agent")
    );
    // Bound to the installation and the epoch.
    let other = LedgerId::parse_upper("01JB2K00000000000000000001").unwrap();
    assert_ne!(
        hash::genesis(&other, 1, &system).to_string(),
        s(&v, "/genesis_system")
    );
    assert_ne!(
        hash::genesis(&id, 2, &system).to_string(),
        s(&v, "/genesis_system")
    );
    // The first entry of a new stream links to it.
    let e1 = EntryCore::from_jcs(s(&v, "/e1/jcs").as_bytes()).unwrap();
    let mut heads = StreamHeads::new(id, 1);
    let (sealed, _) = seal::seal(&mut heads, record(&e1)).unwrap();
    assert_eq!(sealed.core.prev_hash.to_string(), s(&v, "/genesis_system"));
}

const STREAMS: [&str; 3] = [
    "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C",
    "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9D",
    "gateway",
];

/// A `loss` record (design/04 §2.5) on one of three streams.
fn loss(stream: usize, dropped: u64, ts_offset: i64) -> LedgerRecord {
    let ts = 1_792_659_605_000_i64 + ts_offset;
    let core = json!({
        "actor": {"kind": "runtime"}, "kind": "loss",
        "payload": {"cause": "openshell_reported", "dropped": dropped, "source": "openshell_otlp"},
        "payload_version": 1, "prev_hash": "00".repeat(32), "seq": 1,
        "stream_id": STREAMS[stream],
        "ts": fort_core::ledger::ts::format(fort_core::ledger::TimestampMs::from_millis(ts)).unwrap(),
        "v": 1,
    });
    record(&serde_json::from_value(core).unwrap())
}

/// Every stream is gapless from 1 and each entry links to the one before (genesis first).
fn check_chains(sealed: &[SealedEntry], id: &LedgerId) -> Result<(), TestCaseError> {
    for name in STREAMS {
        let stream = StreamId::new(name).unwrap();
        let mut prev = hash::genesis(id, 1, &stream);
        let chain = sealed.iter().filter(|e| e.core.stream_id == stream);
        for (n, entry) in (1_u64..).zip(chain) {
            prop_assert_eq!(entry.core.seq.get(), n, "stream {} gapless", name);
            prop_assert_eq!(entry.core.prev_hash, prev);
            prop_assert_eq!(
                hash::entry_hash(&prev, entry.core.seq, &entry.jcs),
                entry.hash
            );
            prop_assert_eq!(&seal::open(&entry.jcs).unwrap(), entry);
            prev = entry.hash;
        }
    }
    Ok(())
}

/// Flipping bits of one byte of a stored entry either makes it unreadable or changes its hash,
/// so the next entry of its stream no longer links to it.
fn check_flip(
    sealed: &[SealedEntry],
    entry: &SealedEntry,
    at: usize,
    mask: u8,
) -> Result<(), TestCaseError> {
    let mut bytes = entry.jcs.clone();
    bytes[at] ^= mask;
    if let Ok(reopened) = seal::open(&bytes) {
        prop_assert_ne!(reopened.hash, entry.hash);
        let next_seq = entry.core.seq.get() + 1;
        let next = sealed
            .iter()
            .find(|e| e.core.stream_id == entry.core.stream_id && e.core.seq.get() == next_seq);
        if let Some(next) = next {
            prop_assert_ne!(next.core.prev_hash, reopened.hash);
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn led_001_chain_property(
        records in prop::collection::vec((0..3_usize, 1..10_000_u64, 0..100_000_i64), 1..40),
        flip in (any::<prop::sample::Index>(), any::<prop::sample::Index>(), 1..=255_u8),
    ) {
        // contract: LED-001
        let id = ledger_id(&vectors());
        let mut heads = StreamHeads::new(id, 1);
        let sealed: Vec<SealedEntry> = records
            .iter()
            .map(|&(s, d, t)| seal::seal(&mut heads, loss(s, d, t)).unwrap().0)
            .collect();
        check_chains(&sealed, &id)?;
        let (entry_at, byte_at, mask) = flip;
        let entry = &sealed[entry_at.index(sealed.len())];
        check_flip(&sealed, entry, byte_at.index(entry.jcs.len()), mask)?;
    }
}
