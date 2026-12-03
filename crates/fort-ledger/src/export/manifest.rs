//! What the exporter writes besides the stream files (design/04 §2.10): `manifest.json`, its
//! signature and `keys.json`, mirroring exactly what the offline verifier reads
//! (`verify::manifest`), and the canonical lines of the stream files.

use std::fmt::Write as _;

use fort_core::ActorRef;
use fort_core::ledger::payload::{Ed25519PublicKey, Ed25519Signature, ExportId, KeyAlg, LedgerId};
use fort_core::ledger::{
    Actor, ENTRY_VERSION, Hash32, KeyId, LedgerError, SealedEntry, Seq, StreamId, TimestampMs, Via,
};
use fort_store::types::{Checkpoint, LedgerKey as KeyRow};
use serde::Serialize;
use serde_json::Value;

use super::ExportRequest;
use crate::keys::LedgerKey;
use crate::{hash, jcs};

/// `keys.json`'s path, which the manifest names.
pub(crate) const KEYS_FILE: &str = "keys.json";

#[derive(Serialize)]
struct Manifest<'a> {
    format: &'static str,
    format_version: u32,
    profile: &'static str,
    ledger_id: LedgerId,
    epoch: u32,
    export_id: ExportId,
    #[serde(with = "fort_core::ledger::ts")]
    created_at: TimestampMs,
    created_by: CreatedBy,
    fort_version: &'a str,
    openshell_version: &'a str,
    entry_version: u16,
    ledger_schema_version: u32,
    canonicalization: &'static str,
    hash_alg: &'static str,
    sig_alg: &'static str,
    keys: FileRef,
    streams: &'a [StreamManifest],
    attachments: [Value; 0],
}

#[derive(Serialize)]
struct CreatedBy {
    actor: ActorRef,
    via: Via,
}

#[derive(Serialize)]
struct FileRef {
    file: &'static str,
    sha256: Hash32,
}

/// A stream file's name, digest and line count.
#[derive(Clone, Serialize)]
pub(crate) struct CountedFile {
    pub(crate) file: String,
    pub(crate) sha256: Hash32,
    pub(crate) count: u64,
}

/// One stream of the manifest.
#[derive(Clone, Serialize)]
pub(crate) struct StreamManifest {
    pub(crate) stream_id: StreamId,
    pub(crate) entries: CountedFile,
    pub(crate) checkpoints: CountedFile,
    pub(crate) from_seq: Seq,
    pub(crate) to_seq: Seq,
    pub(crate) head_hash: Hash32,
    pub(crate) anchor: Anchor,
}

/// What the first exported entry of a stream links to (design/04 §3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Anchor {
    Genesis {},
    Checkpoint { seq: Seq },
    Purge { seq: Seq },
}

#[derive(Serialize)]
struct ManifestSignature<'a> {
    key_id: &'a KeyId,
    signature: Ed25519Signature,
}

#[derive(Serialize)]
struct KeyRecord {
    key_id: KeyId,
    alg: KeyAlg,
    public_key: Ed25519PublicKey,
    introduced: KeyMark,
    #[serde(skip_serializing_if = "Option::is_none")]
    retired: Option<KeyMark>,
}

#[derive(Serialize)]
struct KeyMark {
    stream_id: &'static str,
    seq: Seq,
}

/// The canonical `manifest.json`. Only a principal, a break-glass caller or fortd itself
/// exports (design/04 §2.3 `ledger_exported`).
pub(crate) fn manifest_bytes(
    req: &ExportRequest,
    (ledger_id, epoch): (LedgerId, u32),
    created_at: TimestampMs,
    keys_sha256: Hash32,
    streams: &[StreamManifest],
) -> Result<Vec<u8>, LedgerError> {
    let actor = match &req.created_by.actor {
        Actor::Principal { principal_id, .. } => ActorRef::principal(*principal_id),
        Actor::BreakGlass { uid } => ActorRef::break_glass(*uid),
        Actor::System {} => ActorRef::system(),
        Actor::Agent { .. } | Actor::Runtime {} => {
            return Err(LedgerError::Invalid("this actor cannot export the ledger"));
        }
    };
    let m = Manifest {
        format: "fort-ledger-export",
        format_version: 1,
        profile: "ledger",
        ledger_id,
        epoch,
        export_id: req.export_id,
        created_at,
        created_by: CreatedBy {
            actor,
            via: req.created_by.via,
        },
        fort_version: &req.fort_version,
        openshell_version: &req.openshell_version,
        entry_version: ENTRY_VERSION,
        ledger_schema_version: req.ledger_schema_version,
        canonicalization: "RFC8785",
        hash_alg: "sha256",
        sig_alg: "ed25519",
        keys: FileRef {
            file: KEYS_FILE,
            sha256: keys_sha256,
        },
        streams,
        attachments: [],
    };
    jcs::to_vec(&m)
}

/// `manifest.sig.json`: the key's signature over `TAG_MANIFEST ‖ NUL ‖ manifest`.
pub(crate) fn signature_bytes(key: &LedgerKey, manifest: &[u8]) -> Result<Vec<u8>, LedgerError> {
    let signature = key.sign_tagged(hash::TAG_MANIFEST, manifest)?;
    jcs::to_vec(&ManifestSignature {
        key_id: key.key_id(),
        signature,
    })
}

/// `keys.json`: every `ledger_keys` row, in introduction order.
pub(crate) fn keys_bytes(rows: &[KeyRow]) -> Result<Vec<u8>, LedgerError> {
    let mut rows: Vec<&KeyRow> = rows.iter().collect();
    rows.sort_by(|a, b| (a.introduced_seq, &a.key_id).cmp(&(b.introduced_seq, &b.key_id)));
    let mark = |seq| KeyMark {
        stream_id: "system",
        seq,
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let public: [u8; 32] = r
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| LedgerError::Invalid("stored public key is not 32 bytes"))?;
        out.push(KeyRecord {
            key_id: r.key_id.clone(),
            alg: KeyAlg::Ed25519,
            public_key: Ed25519PublicKey::from_bytes(public),
            introduced: mark(r.introduced_seq),
            retired: r.retired_seq.map(mark),
        });
    }
    jcs::to_vec(&out)
}

/// One entries line: `{"entry":<EntryCore>,"hash":"<hex>"}` and LF. The stored bytes are the
/// entry's canonical form and the keys are in order, so the line is canonical too.
pub(crate) fn entry_line(e: &SealedEntry) -> Vec<u8> {
    let mut line = Vec::with_capacity(e.jcs.len().saturating_add(90));
    line.extend_from_slice(b"{\"entry\":");
    line.extend_from_slice(&e.jcs);
    line.extend_from_slice(format!(",\"hash\":\"{}\"}}\n", e.hash).as_bytes());
    line
}

/// One checkpoints line: `{"checkpoint":<CheckpointBody>,"signature":"<hex>"}` and LF.
pub(crate) fn checkpoint_line(c: &Checkpoint) -> Vec<u8> {
    let sig = hex(&c.signature);
    let mut line = Vec::with_capacity(c.checkpoint_jcs.len().saturating_add(160));
    line.extend_from_slice(b"{\"checkpoint\":");
    line.extend_from_slice(&c.checkpoint_jcs);
    line.extend_from_slice(format!(",\"signature\":\"{sig}\"}}\n").as_bytes());
    line
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut out, b| {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "{b:02x}");
            out
        })
}
