//! One stream's entries file (design/04 §3.10): each line's byte form and schema (LED-009), the
//! hash chain from its anchor to the manifest head (LED-001, LED-015), and the per-entry
//! observations the cross-stream checks use.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use fort_core::ids::BundleHash;
use fort_core::ledger::payload::{Ed25519PublicKey, EntryBody, EntryKind};
use fort_core::ledger::{EntryCore, Hash32, KeyId, Seq, StreamId, StreamRef, TimestampMs};
use serde_json::Value;

use super::Carry;
use super::finding::{Code, Findings, On};
use super::manifest::StreamManifest;
use crate::{jcs, seal};

/// How far back an entry's time may go before it is `clock_regression` (design/04 §3.10).
const CLOCK_SLACK_MS: i64 = 5_000;

/// One line of an entries file that yielded a position: its link fields, the hash it claims
/// and the one recomputed from its bytes, and the entry when it passes the v1 schema.
pub(crate) struct Line {
    pub(crate) seq: Seq,
    pub(crate) prev_hash: Hash32,
    pub(crate) stored: Hash32,
    pub(crate) computed: Hash32,
    pub(crate) core: Option<EntryCore>,
}

/// Parses every line. A line that is not canonical is reported and still read (its entry's
/// canonical bytes are hashed), so whitespace alone gives exactly `non_canonical_entry`; a line
/// that yields no `seq`/`prev_hash` is reported and dropped, and the chain check then reports
/// the hole it leaves.
pub(crate) fn parse_lines(stream: &StreamId, bytes: &[u8], out: &mut Findings) -> Vec<Line> {
    let mut r = out.on(stream);
    let mut pieces: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if let Some(last) = pieces.pop().filter(|l| !l.is_empty()) {
        r.add(Code::NonCanonicalEntry, None, "last line has no LF");
        pieces.push(last);
    }
    pieces
        .iter()
        .filter_map(|raw| parse_line(raw, &mut r))
        .collect()
}

/// Details name the seq once it is known, never a line number (online, a line's number would
/// be its place in one chunk).
fn parse_line(raw: &[u8], r: &mut On<'_>) -> Option<Line> {
    if !jcs::is_canonical(raw) {
        r.add(
            Code::NonCanonicalEntry,
            None,
            "an entry line is not canonical JCS",
        );
    }
    let mut envelope = match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(o)) => o,
        Ok(_) => serde_json::Map::new(),
        Err(_) => return None,
    };
    let (entry, hash) = (envelope.remove("entry"), envelope.remove("hash"));
    let stored = hash
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|h| Hash32::from_str(h).ok());
    let (Some(entry), Some(stored), true) = (entry, stored, envelope.is_empty()) else {
        r.add(
            Code::UnknownField,
            None,
            "an entry line is not {entry, hash}",
        );
        return None;
    };
    let bytes = jcs::to_vec(&entry).ok()?;
    let Ok((seq, prev_hash, computed)) = seal::rehash(&bytes) else {
        r.add(
            Code::UnknownField,
            None,
            "an entry line has no valid seq or prev_hash",
        );
        return None;
    };
    let core = schema(seq, &entry, &bytes, r);
    Some(Line {
        seq,
        prev_hash,
        stored,
        computed,
        core,
    })
}

/// The entry, if its kind is in the catalogue (`unknown_kind`), it passes the v1 schema
/// (`unknown_field`: an unknown or reserved member, a `null`, a bad value) and it names this
/// stream (otherwise it does not belong in this chain: `prev_hash_mismatch`).
fn schema(seq: Seq, entry: &Value, bytes: &[u8], r: &mut On<'_>) -> Option<EntryCore> {
    let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
    let stream = entry.get("stream_id").and_then(Value::as_str);
    if EntryKind::from_str(kind).is_err() {
        r.add(
            Code::UnknownKind,
            Some(seq),
            format!("{kind:?} is not a v1 kind"),
        );
        None
    } else if stream != Some(r.stream().as_str()) {
        r.add(
            Code::PrevHashMismatch,
            Some(seq),
            "entry is of another stream",
        );
        None
    } else {
        let core = EntryCore::from_jcs(bytes).ok();
        if core.is_none() {
            r.add(Code::UnknownField, Some(seq), "fails the v1 entry schema");
        }
        core
    }
}

/// What the stream's first entry must link to, and the code for a mismatch; `None` when the
/// anchor could not be resolved (already reported).
pub(crate) type AnchorLink = Option<(Code, Hash32)>;

/// The chain check (design/04 §3.10). Returns the stored hash of each position, first line
/// wins. `prev_hash` is compared only when `seq` follows on, and against the previous line's
/// *stored* hash: a tampered entry is `hash_mismatch` at its own position (§7.1 `e2_tampered`).
/// The chain goes on from the carried link; only the terminal chunk compares the end with the
/// manifest, counting every chunk's lines.
pub(crate) fn check_chain(
    sm: &StreamManifest,
    lines: &[Line],
    c: &mut Carry,
    out: &mut Findings,
) -> BTreeMap<Seq, Hash32> {
    let mut r = out.on(&sm.stream_id);
    let mut hashes = BTreeMap::new();
    let mut prev = c.link;
    for l in lines {
        let advance = match prev {
            None => first(sm, l, c.anchor, &mut r),
            Some((ps, ph)) => link(l, ps, ph, &mut r),
        };
        if l.computed != l.stored {
            r.add(Code::HashMismatch, Some(l.seq), "the entry was altered");
        }
        hashes.entry(l.seq).or_insert(l.stored);
        if advance {
            prev = Some((l.seq, l.stored));
        }
    }
    c.link = prev;
    c.parsed = c
        .parsed
        .saturating_add(u64::try_from(lines.len()).unwrap_or(u64::MAX));
    let count = c.parsed;
    if c.terminal && (prev != Some((sm.to_seq, sm.head_hash)) || count != sm.entries.count) {
        let (to, n) = (sm.to_seq, sm.entries.count);
        let detail = format!("{count} lines; manifest says {n} ending at seq {to}");
        r.add(Code::HeadMismatchManifest, prev.map(|p| p.0), detail);
    }
    hashes
}

fn first(sm: &StreamManifest, l: &Line, anchor: AnchorLink, r: &mut On<'_>) -> bool {
    let at = Some(l.seq);
    if l.seq > sm.from_seq {
        r.add(
            Code::SeqGap,
            at,
            format!("expected {}, got {}", sm.from_seq, l.seq),
        );
    } else if l.seq < sm.from_seq {
        r.add(
            Code::SeqOutOfOrder,
            at,
            format!("before from_seq {}", sm.from_seq),
        );
    } else if let Some((code, want)) = anchor
        && l.prev_hash != want
    {
        r.add(code, at, "first entry does not link to its anchor");
    }
    true
}

/// Checks `l` against the previous accepted line; false when `l` does not move the chain on.
fn link(l: &Line, ps: Seq, ph: Hash32, r: &mut On<'_>) -> bool {
    let at = Some(l.seq);
    if l.seq == ps {
        r.add(Code::SeqDuplicate, at, format!("repeats seq {ps}"));
        false
    } else if l.seq < ps {
        r.add(Code::SeqOutOfOrder, at, format!("after seq {ps}"));
        false
    } else if Some(l.seq) != ps.next() {
        r.add(
            Code::SeqGap,
            at,
            format!("expected {}, got {}", ps.get().saturating_add(1), l.seq),
        );
        true
    } else {
        if l.prev_hash != ph {
            r.add(
                Code::PrevHashMismatch,
                at,
                "does not link to the previous entry",
            );
        }
        true
    }
}

/// A `system` entry the key checks need.
pub(crate) enum SystemFact {
    KeyIntroduced {
        ts: TimestampMs,
        key_id: KeyId,
        public_key: Ed25519PublicKey,
    },
    KeyRetired {
        ts: TimestampMs,
        key_id: KeyId,
    },
    Other,
}

/// Facts gathered from every stream for the cross-stream and key checks.
#[derive(Default)]
pub(crate) struct Observed {
    pub(crate) system: BTreeMap<Seq, SystemFact>,
    system_present: bool,
    ocsf_uids: BTreeSet<String>,
    applied: BTreeSet<BundleHash>,
    decisions: Vec<(StreamId, Seq, BundleHash)>,
    /// Each stream's last entry time, so a chunk goes on from the one before.
    last_ms: BTreeMap<StreamId, i64>,
}

impl Observed {
    /// The per-entry checks (`clock_regression`, `loss_recorded`, `unclean_shutdown`,
    /// `duplicate_ocsf_uid`) and the facts the later checks use. Returns the stream's loss total.
    pub(crate) fn observe(&mut self, stream: &StreamId, lines: &[Line], out: &mut Findings) -> u64 {
        self.last_ms.remove(stream);
        self.observe_more(stream, lines, out)
    }

    /// [`Self::observe`], going on from the stream's lines observed before (the next chunk).
    pub(crate) fn observe_more(
        &mut self,
        stream: &StreamId,
        lines: &[Line],
        out: &mut Findings,
    ) -> u64 {
        let mut r = out.on(stream);
        let is_system = StreamRef::from(stream) == StreamRef::System;
        self.system_present |= is_system;
        let (mut last_ms, mut loss) = (self.last_ms.get(stream).copied(), 0u64);
        for (l, core) in lines.iter().filter_map(|l| l.core.as_ref().map(|c| (l, c))) {
            let ms = core.ts.as_millis();
            if last_ms.is_some_and(|t| ms < t.saturating_sub(CLOCK_SLACK_MS)) {
                r.add(
                    Code::ClockRegression,
                    Some(l.seq),
                    "time goes back more than 5 s",
                );
            }
            last_ms = Some(ms);
            if let Some(d) = core
                .decision
                .as_ref()
                .filter(|d| d.bundle_hash != BundleHash::NONE)
            {
                self.decisions.push((stream.clone(), l.seq, d.bundle_hash));
            }
            self.entry(l.seq, core, &mut r);
            if let EntryBody::Loss(p) = &core.body {
                loss = loss.saturating_add(p.dropped.get());
            }
            if is_system {
                self.system.entry(l.seq).or_insert_with(|| fact(core));
            }
        }
        if let Some(t) = last_ms {
            self.last_ms.insert(stream.clone(), t);
        }
        loss
    }

    fn entry(&mut self, seq: Seq, core: &EntryCore, r: &mut On<'_>) {
        let at = Some(seq);
        match &core.body {
            EntryBody::Loss(p) => {
                r.add(
                    Code::LossRecorded,
                    at,
                    format!("{} records dropped", p.dropped.get()),
                );
            }
            EntryBody::DaemonStart(p) if p.previous_stop.as_ref().is_some_and(|ps| !ps.clean) => {
                r.add(
                    Code::UncleanShutdown,
                    at,
                    "previous run did not stop cleanly",
                );
            }
            EntryBody::Ocsf(p) if !self.ocsf_uids.insert(p.metadata_uid.clone()) => {
                r.add(Code::DuplicateOcsfUid, at, "OCSF metadata.uid seen before");
            }
            EntryBody::BundleApplied(p) => {
                self.applied.insert(*p.bundle_hash());
            }
            EntryBody::ProbeRun(p) => {
                self.applied.insert(p.bundle_hash);
            }
            _ => {}
        }
    }

    /// `bundle_unreferenced` (warn): a decision names a bundle no exported `system`
    /// `bundle_applied` or `probe_run` names. Checked only when `system` is in the export.
    pub(crate) fn cross_stream(&self, out: &mut Findings) {
        let unapplied = self
            .decisions
            .iter()
            .filter(|(_, _, b)| !self.applied.contains(b));
        for (stream, seq, bundle) in unapplied.filter(|_| self.system_present) {
            out.on(stream).add(
                Code::BundleUnreferenced,
                Some(*seq),
                format!("bundle {bundle}"),
            );
        }
    }
}

fn fact(core: &EntryCore) -> SystemFact {
    let ts = core.ts;
    match &core.body {
        EntryBody::KeyIntroduced(p) => SystemFact::KeyIntroduced {
            ts,
            key_id: p.key_id.clone(),
            public_key: p.public_key,
        },
        EntryBody::KeyRetired(p) => SystemFact::KeyRetired {
            ts,
            key_id: p.key_id.clone(),
        },
        _ => SystemFact::Other,
    }
}
