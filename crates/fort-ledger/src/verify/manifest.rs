//! The export manifest, its signature and `keys.json` (design/04 §2.10, which documents every
//! member), and the checks on them. The structs mirror the format exactly and refuse unknown
//! members; they stay private to the verifier until the exporter (M06e) needs them.

use std::borrow::Cow;
use std::collections::BTreeSet;

use ed25519_dalek::{Signature, VerifyingKey};
use fort_core::ledger::payload::{Ed25519PublicKey, Ed25519Signature, ExportId, KeyAlg, LedgerId};
use fort_core::ledger::{Hash32, KeyId, Seq, StreamId, StreamRef, TimestampMs};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::VerifyError;
use super::finding::{Code, Findings};
use super::source::Source;
use crate::{hash, jcs};

const FORMAT: &str = "fort-ledger-export";
const MANIFEST_FILE: &str = "manifest.json";
const SIGNATURE_FILE: &str = "manifest.sig.json";
const KEYS_FILE: &str = "keys.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "read only to refuse a manifest that lacks them")]
pub(crate) struct Manifest {
    format: String,
    format_version: u32,
    profile: String,
    pub(crate) ledger_id: LedgerId,
    pub(crate) epoch: u32,
    export_id: ExportId,
    #[serde(with = "fort_core::ledger::ts")]
    created_at: TimestampMs,
    created_by: CreatedBy,
    fort_version: String,
    openshell_version: String,
    entry_version: u16,
    ledger_schema_version: u32,
    canonicalization: String,
    hash_alg: String,
    sig_alg: String,
    pub(crate) keys: FileRef,
    pub(crate) streams: Vec<StreamManifest>,
    attachments: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "read only to refuse a manifest that lacks them")]
struct CreatedBy {
    actor: String,
    via: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileRef {
    pub(crate) file: String,
    pub(crate) sha256: Hash32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CountedFile {
    pub(crate) file: String,
    pub(crate) sha256: Hash32,
    pub(crate) count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Anchor {
    Genesis {},
    Checkpoint { seq: Seq },
    Purge { seq: Seq },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestSignature {
    key_id: KeyId,
    signature: Ed25519Signature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyRecord {
    pub(crate) key_id: KeyId,
    #[expect(dead_code, reason = "only `ed25519` parses")]
    alg: KeyAlg,
    pub(crate) public_key: Ed25519PublicKey,
    pub(crate) introduced: KeyMark,
    #[serde(default, deserialize_with = "present")]
    pub(crate) retired: Option<KeyMark>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyMark {
    #[expect(dead_code, reason = "only `system` parses")]
    stream_id: SystemStream,
    pub(crate) seq: Seq,
}

/// The only stream a key mark may name.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SystemStream {
    System,
}

/// An optional member that, when present, must not be `null` (design/04 §2.1).
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// The export file name of a stream (design/04 §2.10): `system`, `gateway`, `agent-<ULID>`,
/// `tools-<ULID>`.
pub fn stream_file_name(stream: &StreamId) -> String {
    match StreamRef::from(stream) {
        StreamRef::System => "system".to_owned(),
        StreamRef::Gateway => "gateway".to_owned(),
        StreamRef::Agent(id) => format!("agent-{id}"),
        StreamRef::Tools(id) => format!("tools-{id}"),
    }
}

/// Reads the manifest. A manifest in another format is not ours to judge (`VerifyError`); one
/// that claims format 1 but is not a canonical, schema-valid v1 manifest is a finding, and then
/// `None` (plan decision 2). The `bool` is whether the bytes are canonical.
pub(crate) fn parse(
    bytes: &[u8],
    src: &Source<'_>,
    out: &mut Findings,
) -> Result<Option<(Manifest, bool)>, VerifyError> {
    let value: Option<Value> = serde_json::from_slice(bytes).ok();
    let field = |k: &str| value.as_ref().and_then(|v| v.get(k).cloned());
    if field("format") != Some(Value::from(FORMAT)) || field("format_version") != Some(1.into()) {
        let reason = "not a fort-ledger-export format 1 manifest".to_owned();
        return Err(VerifyError::Read {
            path: src.describe(MANIFEST_FILE),
            reason,
        });
    }
    let canonical = jcs::is_canonical(bytes);
    if !canonical {
        out.top(
            Code::ManifestSignatureInvalid,
            "manifest.json is not canonical JCS",
        );
    }
    let Some(Ok(m)) = value.map(serde_json::from_value::<Manifest>) else {
        out.top(
            Code::ManifestSignatureInvalid,
            "manifest.json fails the v1 schema",
        );
        return Ok(None);
    };
    check_fields(&m, out);
    Ok(Some((m, canonical)))
}

fn check_fields(m: &Manifest, out: &mut Findings) {
    let fixed = [
        ("profile", m.profile.as_str(), "ledger"),
        ("canonicalization", m.canonicalization.as_str(), "RFC8785"),
        ("hash_alg", m.hash_alg.as_str(), "sha256"),
        ("sig_alg", m.sig_alg.as_str(), "ed25519"),
    ];
    for (name, got, want) in fixed.into_iter().filter(|(_, got, want)| got != want) {
        out.top(
            Code::ManifestSignatureInvalid,
            format!("{name} is {got:?}, not {want:?}"),
        );
    }
    if m.entry_version != 1 || !m.attachments.is_empty() {
        out.top(
            Code::ManifestSignatureInvalid,
            "entry_version or attachments not format 1",
        );
    }
    let mut seen = BTreeSet::new();
    for s in &m.streams {
        let mut r = out.on(&s.stream_id);
        if !seen.insert(&s.stream_id) {
            r.add(Code::ManifestSignatureInvalid, None, "stream listed twice");
        }
        if s.from_seq > s.to_seq {
            r.add(Code::HeadMismatchManifest, None, "from_seq is after to_seq");
        }
    }
}

impl FileRef {
    /// Reads `keys.json` (see [`load_file`]).
    pub(crate) fn load<'s>(
        &self,
        src: &'s Source<'_>,
        out: &mut Findings,
    ) -> Result<Cow<'s, [u8]>, VerifyError> {
        load_file(src, (&self.file, &self.sha256), KEYS_FILE, None, out)
    }
}

impl CountedFile {
    /// Reads the stream's `<dir>/<file name>.jsonl` (see [`load_file`]).
    pub(crate) fn load<'s>(
        &self,
        src: &'s Source<'_>,
        dir: &str,
        sm: &StreamManifest,
        out: &mut Findings,
    ) -> Result<Cow<'s, [u8]>, VerifyError> {
        let name = format!("{dir}/{}.jsonl", stream_file_name(&sm.stream_id));
        load_file(
            src,
            (&self.file, &self.sha256),
            &name,
            Some(&sm.stream_id),
            out,
        )
    }
}

/// Reads a file the manifest lists, which must have the name the format gives it. A wrong
/// name, a missing file or a digest mismatch is `file_digest_mismatch`; a wrongly named or
/// missing file then reads as empty, so the checks that follow report what is missing.
fn load_file<'s>(
    src: &'s Source<'_>,
    (file, sha256): (&str, &Hash32),
    name: &str,
    stream: Option<&StreamId>,
    out: &mut Findings,
) -> Result<Cow<'s, [u8]>, VerifyError> {
    let bytes = if file == name { src.read(file)? } else { None };
    let digest = bytes
        .as_ref()
        .map(|b| Hash32::from_bytes(Sha256::digest(b).into()));
    let problem = match digest {
        _ if file != name => format!("manifest names {file:?}, expected {name:?}"),
        None => format!("{file} is missing"),
        Some(d) if d != *sha256 => format!("{file} does not match its digest"),
        Some(_) => return Ok(bytes.unwrap_or_default()),
    };
    out.push(Code::FileDigestMismatch, stream, None, problem);
    Ok(bytes.unwrap_or_default())
}

/// Checks `manifest.sig.json` (design/04 §3.10): the key must be trusted when trusted keys
/// are given (`key_not_trusted`), else the result is only as good as the export's own keys
/// (`unanchored_keys`); the signature must verify over the manifest's canonical bytes (`None`
/// for a manifest already reported as non-canonical: its bytes are not what was signed).
pub(crate) fn check_signature(
    src: &Source<'_>,
    manifest_bytes: Option<&[u8]>,
    trusted: &[VerifyingKey],
    shipped: impl Fn(&KeyId) -> Option<VerifyingKey>,
    out: &mut Findings,
) -> Result<(), VerifyError> {
    let read = src.read(SIGNATURE_FILE)?;
    let Some(sig) = read.and_then(|b| serde_json::from_slice::<ManifestSignature>(&b).ok()) else {
        out.top(
            Code::ManifestSignatureInvalid,
            "manifest.sig.json is missing or malformed",
        );
        return Ok(());
    };
    let id = &sig.key_id;
    let key = if trusted.is_empty() {
        out.top(
            Code::UnanchoredKeys,
            "verified only against keys shipped in the export",
        );
        shipped(id)
    } else if let Some(k) = trusted.iter().find(|k| key_id(k).as_ref() == Some(id)) {
        Some(*k)
    } else {
        out.top(
            Code::KeyNotTrusted,
            format!("manifest signed by {id}, not a trusted key"),
        );
        shipped(id)
    };
    if let Some(bytes) = manifest_bytes {
        let msg = [hash::TAG_MANIFEST, &[0], bytes].concat();
        if !key.is_some_and(|k| signature_ok(&k, &msg, &sig.signature)) {
            out.top(
                Code::ManifestSignatureInvalid,
                format!("signature by {id} does not verify"),
            );
        }
    }
    Ok(())
}

/// The `key_id` of a key, if it has one.
pub(crate) fn key_id(key: &VerifyingKey) -> Option<KeyId> {
    crate::keys::key_id_of(key).ok()
}

/// Strict Ed25519 verification of a hex signature.
pub(crate) fn signature_ok(key: &VerifyingKey, msg: &[u8], sig: &Ed25519Signature) -> bool {
    let bytes = sig.as_str().as_bytes();
    let mut raw = [0u8; 64];
    let decoded = bytes.len() == 128
        && raw.iter_mut().zip(bytes.chunks_exact(2)).all(|(b, pair)| {
            let text = std::str::from_utf8(pair).unwrap_or("");
            u8::from_str_radix(text, 16).map(|v| *b = v).is_ok()
        });
    decoded && key.verify_strict(msg, &Signature::from_bytes(&raw)).is_ok()
}
