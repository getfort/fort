//! Checkpoints files and the key book (design/04 §3.4, §3.10; LED-003): every checkpoint is
//! signed by a key from `keys.json` that was valid when it was signed, names this ledger, epoch
//! and stream, lies within the exported range, matches the entry it covers, and chains to the
//! checkpoint before it.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use fort_core::ledger::payload::{CheckpointBody, Ed25519Signature, LedgerId, PrevCheckpoint};
use fort_core::ledger::{Hash32, KeyId, Seq, SignedCheckpoint, TimestampMs};
use serde::{Deserialize, Serialize};

use super::finding::{Code, Findings};
use super::manifest::{KeyRecord, StreamManifest, key_id};
use super::stream::SystemFact;
use crate::{hash, jcs, keys};

/// One line of a checkpoints file (design/04 §2.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointLine {
    /// The signed statement.
    pub checkpoint: CheckpointBody,
    /// Over `TAG_CHECKPOINT ‖ NUL ‖ JCS(checkpoint)`.
    pub signature: Ed25519Signature,
}

impl CheckpointLine {
    pub(crate) fn signed(&self) -> SignedCheckpoint {
        SignedCheckpoint {
            body: self.checkpoint.clone(),
            signature: self.signature.clone(),
        }
    }
}

/// The keys of `keys.json`, each usable only inside its validity window.
pub(crate) struct KeyBook {
    keys: BTreeMap<KeyId, (VerifyingKey, KeyRecord)>,
    warned: BTreeSet<KeyId>,
}

impl KeyBook {
    /// Parses `keys.json`. An entry that does not parse, is a weak point, does not hash to its
    /// `key_id`, or repeats one is `key_not_trusted` and left out.
    pub(crate) fn load(bytes: &[u8], out: &mut Findings) -> Self {
        let records = serde_json::from_slice::<Vec<KeyRecord>>(bytes);
        if records.is_err() {
            out.top(Code::KeyNotTrusted, "keys.json is not a valid key list");
        }
        let mut keys = BTreeMap::new();
        for r in records.unwrap_or_default() {
            let key = VerifyingKey::from_bytes(r.public_key.as_bytes())
                .ok()
                .filter(|k| !k.is_weak());
            match key {
                Some(k)
                    if key_id(&k).as_ref() == Some(&r.key_id) && !keys.contains_key(&r.key_id) =>
                {
                    keys.insert(r.key_id.clone(), (k, r));
                }
                _ => out.top(
                    Code::KeyNotTrusted,
                    format!("keys.json entry {} is unusable", r.key_id),
                ),
            }
        }
        Self {
            keys,
            warned: BTreeSet::new(),
        }
    }

    /// The shipped key `id`, without its window (for the manifest signature and a baseline).
    pub(crate) fn shipped(&self, id: &KeyId) -> Option<VerifyingKey> {
        self.keys.get(id).map(|(k, _)| *k)
    }

    /// The key `id` if it was valid at `ts` (owner question 4, impl-plan). Every exported
    /// introduction or retirement of the key must be the one `keys.json` names, and bounds
    /// `ts`; a missing introduction is accepted with one `unanchored_keys` warning per key; a
    /// missing retirement fails closed.
    pub(crate) fn at(
        &mut self,
        id: &KeyId,
        ts: TimestampMs,
        system: &BTreeMap<Seq, SystemFact>,
        out: &mut Findings,
    ) -> Result<VerifyingKey, String> {
        let (key, r) = self
            .keys
            .get(id)
            .ok_or_else(|| format!("{id} is not in keys.json"))?;
        let (start, end) = window(id, r, system)?;
        let ms = ts.as_millis();
        match start {
            Some(t) if ms < t.as_millis() => {
                return Err(format!("signed before {id} was introduced"));
            }
            None if self.warned.insert(id.clone()) => {
                out.top(
                    Code::UnanchoredKeys,
                    format!("{id}: its key_introduced is not exported"),
                );
            }
            _ => {}
        }
        if end.is_some_and(|t| ms > t.as_millis()) {
            return Err(format!("signed after {id} was retired"));
        }
        Ok(*key)
    }
}

/// The exported times of the key's introduction and retirement. Any exported
/// `key_introduced`/`key_retired` of the key at another seq than `keys.json` names, or a mark
/// naming an entry of another kind, is an error; so is a retirement that is not exported.
fn window(
    id: &KeyId,
    r: &KeyRecord,
    system: &BTreeMap<Seq, SystemFact>,
) -> Result<(Option<TimestampMs>, Option<TimestampMs>), String> {
    let (mut start, mut end) = (None, None);
    for (&seq, fact) in system {
        match fact {
            SystemFact::KeyIntroduced {
                ts,
                key_id,
                public_key,
            } if key_id == id => {
                if seq != r.introduced.seq || *public_key != r.public_key {
                    return Err(format!("system seq {seq} introduces {id} unlike keys.json"));
                }
                start = Some(*ts);
            }
            SystemFact::KeyRetired { ts, key_id } if key_id == id => {
                if Some(seq) != r.retired.map(|m| m.seq) {
                    return Err(format!("system seq {seq} retires {id} unlike keys.json"));
                }
                end = Some(*ts);
            }
            _ => {}
        }
    }
    if start.is_none() && system.contains_key(&r.introduced.seq) {
        return Err(format!(
            "system seq {} is not {id}'s introduction",
            r.introduced.seq
        ));
    }
    match r.retired {
        Some(m) if end.is_none() && system.contains_key(&m.seq) => {
            Err(format!("system seq {} is not {id}'s retirement", m.seq))
        }
        Some(_) if end.is_none() => Err(format!(
            "{id} is retired and its key_retired is not exported"
        )),
        _ => Ok((start, end)),
    }
}

/// Parses a checkpoints file; a line that is not canonical (or lacks its LF) is
/// `non_canonical_entry`, one that does not parse is `unknown_field` and is left out.
pub(crate) fn parse(sm: &StreamManifest, bytes: &[u8], out: &mut Findings) -> Vec<CheckpointLine> {
    let mut r = out.on(&sm.stream_id);
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if let Some(last) = lines.pop().filter(|l| !l.is_empty()) {
        r.add(
            Code::NonCanonicalEntry,
            None,
            "checkpoints file does not end in LF",
        );
        lines.push(last);
    }
    let mut parsed = Vec::new();
    for raw in lines {
        if !jcs::is_canonical(raw) {
            r.add(
                Code::NonCanonicalEntry,
                None,
                "a checkpoint line is not canonical JCS",
            );
        }
        match serde_json::from_slice::<CheckpointLine>(raw) {
            Ok(cp) => parsed.push(cp),
            Err(_) => r.add(
                Code::UnknownField,
                None,
                "a checkpoint line is not a v1 checkpoint",
            ),
        }
    }
    let count = u64::try_from(parsed.len()).unwrap_or(u64::MAX);
    if count != sm.checkpoints.count {
        let detail = format!(
            "{count} checkpoints; manifest says {}",
            sm.checkpoints.count
        );
        r.add(Code::HeadMismatchManifest, None, detail);
    }
    parsed
}

/// What the checkpoint and purge checks need besides the stream.
pub(crate) struct Scope<'a> {
    pub(crate) ledger_id: LedgerId,
    pub(crate) epoch: u32,
    pub(crate) system: &'a BTreeMap<Seq, SystemFact>,
}

/// Signature, identity, range and chain of every checkpoint. Returns the heads of the ones
/// whose signature and identity hold (anchors may only use those). `last` is the checkpoint
/// line checked before these (an earlier chunk's), and becomes the last of these.
pub(crate) fn check(
    sm: &StreamManifest,
    cps: &[CheckpointLine],
    book: &mut KeyBook,
    scope: &Scope<'_>,
    last: &mut Option<CheckpointBody>,
    out: &mut Findings,
) -> BTreeMap<Seq, Hash32> {
    let mut verified = BTreeMap::new();
    let mut prev: Option<&CheckpointBody> = last.as_ref();
    for cp in cps {
        let b = &cp.checkpoint;
        let signed = match book.at(&b.key_id, b.ts, scope.system, out) {
            Ok(key) if keys::verify_checkpoint(&key, &cp.signed()) => Ok(()),
            Ok(_) => Err("signature does not verify".to_owned()),
            Err(why) => Err(why),
        };
        let mut r = out.on(&sm.stream_id);
        let at = Some(b.seq);
        if let Err(why) = &signed {
            r.add(Code::CheckpointSignatureInvalid, at, why.as_str());
        }
        let ours = (b.v, b.ledger_id, b.epoch) == (1, scope.ledger_id, scope.epoch)
            && b.stream_id == sm.stream_id;
        if !ours {
            r.add(
                Code::CheckpointHeadMismatch,
                at,
                "names another ledger, epoch or stream",
            );
        }
        if b.seq.get().saturating_add(1) < sm.from_seq.get() || b.seq > sm.to_seq {
            r.add(
                Code::CheckpointBeyondEntries,
                at,
                format!("outside {}..={}", sm.from_seq, sm.to_seq),
            );
        }
        // The first one's predecessor is exported too, unless it falls before the export.
        let broken = match (prev, &b.prev_checkpoint) {
            (Some(p), _) => !chains(p, b),
            (None, Some(link)) => link.seq.get().saturating_add(1) >= sm.from_seq.get(),
            (None, None) => false,
        };
        if broken {
            r.add(
                Code::CheckpointChainBroken,
                at,
                "does not chain to the previous checkpoint",
            );
        }
        if signed.is_ok() && ours {
            verified.entry(b.seq).or_insert(b.head_hash);
        }
        prev = Some(b);
    }
    if let Some(cp) = cps.last() {
        *last = Some(cp.checkpoint.clone());
    }
    verified
}

fn chains(prev: &CheckpointBody, next: &CheckpointBody) -> bool {
    let link = hash::checkpoint_digest(prev)
        .ok()
        .map(|digest| PrevCheckpoint {
            seq: prev.seq,
            digest,
        });
    next.seq > prev.seq && link.is_some() && next.prev_checkpoint == link
}

/// Each checkpoint inside the exported entries must cover the entry it names
/// (`checkpoint_head_mismatch`); the stream should end on one (`uncovered_tail`, warn), which
/// only the `terminal` chunk of a range can tell.
pub(crate) fn check_heads(
    sm: &StreamManifest,
    cps: &[CheckpointLine],
    hashes: &BTreeMap<Seq, Hash32>,
    terminal: bool,
    out: &mut Findings,
) {
    let mut r = out.on(&sm.stream_id);
    for b in cps.iter().map(|c| &c.checkpoint) {
        if hashes.get(&b.seq).is_some_and(|h| *h != b.head_hash) {
            r.add(
                Code::CheckpointHeadMismatch,
                Some(b.seq),
                "head_hash is not the entry's hash",
            );
        }
    }
    if terminal && !cps.iter().any(|c| c.checkpoint.seq == sm.to_seq) {
        r.add(
            Code::UncoveredTail,
            Some(sm.to_seq),
            "no checkpoint at the exported head",
        );
    }
}
