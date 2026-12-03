//! Builds real, signed ledger exports for the verifier tests (design/04 §2.10), and damages them.
//! Entries are hashed with `hash::entry_hash` over their JCS, checkpoints signed with
//! `LedgerKey`, the manifest and purges with the same RFC 8032 test key.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use fort_core::ledger::payload::{CheckpointBody, LedgerId, PrevCheckpoint};
use fort_core::ledger::{EntryCore, Hash32, Seq, SignedCheckpoint, StreamId, TimestampMs, ts};
use fort_ledger::keys::LedgerKey;
use fort_ledger::verify::{CheckpointLine, stream_file_name};
use fort_ledger::{hash, jcs};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::files::tar_of;

pub const SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
pub const AGENT: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const BUNDLE: &str = "aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0";

pub fn sid(s: &str) -> StreamId {
    StreamId::new(s).unwrap()
}

pub fn key() -> LedgerKey {
    LedgerKey::from_seed(&SEED).unwrap()
}

pub fn public_key() -> VerifyingKey {
    key().verifying_key()
}

pub fn genesis() -> Value {
    json!({"kind": "genesis"})
}

fn vector(name: &str) -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/led_001.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    match name {
        "ledger_id" => v[name].clone(),
        _ => serde_json::from_str(v[name]["jcs"].as_str().unwrap()).unwrap(),
    }
}

fn sign(msg: &[u8]) -> String {
    hex(&SigningKey::from_bytes(&SEED).sign(msg).to_bytes())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

pub fn signed(cp: &CheckpointLine) -> SignedCheckpoint {
    SignedCheckpoint {
        body: cp.checkpoint.clone(),
        signature: cp.signature.clone(),
    }
}

/// One stream's sealed entries (seq, core, hash) and checkpoints.
#[derive(Clone, Default)]
pub struct Chain {
    pub entries: Vec<(Seq, Value, Hash32)>,
    pub checkpoints: Vec<CheckpointLine>,
}

/// A ledger being written.
#[derive(Clone)]
pub struct TestLedger {
    pub ledger_id: LedgerId,
    pub epoch: u32,
    pub chains: BTreeMap<StreamId, Chain>,
    pub retired: Option<Seq>,
    pub clock: i64,
}

impl TestLedger {
    /// `system`: `daemon_start`, `key_introduced`, `bundle_applied`, checkpoint. The agent
    /// stream: `tool_call_decided`, `loss`, checkpoint, `tool_call_decided` ×2, checkpoint.
    pub fn standard() -> Self {
        Self::standard_epoch(1)
    }

    pub fn standard_epoch(epoch: u32) -> Self {
        let mut l = Self::earlier(epoch);
        l.agent_decision();
        l.agent_decision();
        l.checkpoint(AGENT);
        l
    }

    /// `standard_epoch(epoch)` before its last two agent entries and checkpoint.
    pub fn earlier(epoch: u32) -> Self {
        let mut l = Self::empty();
        l.epoch = epoch;
        l.system_start();
        l.agent_decision();
        l.agent_loss();
        l.checkpoint(AGENT);
        l
    }

    pub fn empty() -> Self {
        let ledger_id = LedgerId::parse_upper(vector("ledger_id").as_str().unwrap()).unwrap();
        let chains = BTreeMap::new();
        Self {
            ledger_id,
            epoch: 1,
            chains,
            retired: None,
            clock: 1_792_659_600_000,
        }
    }

    pub fn system_start(&mut self) {
        self.system_entries();
        self.checkpoint("system");
    }

    /// `daemon_start`, `key_introduced` (seq 2), `bundle_applied`, no checkpoint.
    pub fn system_entries(&mut self) {
        let e1 = vector("e1");
        self.push(
            "system",
            json!({"actor": e1["actor"], "kind": "daemon_start", "payload": e1["payload"]}),
        );
        let k = key();
        let pk = k.public_key_file_text().trim_end().to_owned();
        let payload = json!({"key_id": k.key_id().as_str(), "alg": "ed25519", "public_key": pk, "purpose": "checkpoint"});
        self.system("key_introduced", &payload);
        let names = ["projects", "agents", "tools"]
            .iter()
            .flat_map(|n| ["added", "changed", "removed"].map(|c| (format!("{n}_{c}"), json!([]))));
        let mut diff: serde_json::Map<String, Value> = names.collect();
        diff.remove("projects_changed");
        let payload = json!({"bundle_hash": BUNDLE, "schema_version": 1, "engine_id": "cedar@4.14.0", "diff": diff});
        self.system("bundle_applied", &payload);
    }

    /// Seals a `system`-actor entry on the `system` stream.
    fn system(&mut self, kind: &str, payload: &Value) {
        self.push(
            "system",
            json!({"actor": {"kind": "system"}, "kind": kind, "payload": payload}),
        );
    }

    /// Retires the key in `system`; `keys.json` then marks it retired at that seq.
    pub fn retire_key(&mut self) {
        let payload = json!({"key_id": key().key_id().as_str()});
        self.system("key_retired", &payload);
        self.retired = Some(self.chains[&sid("system")].entries.last().unwrap().0);
    }

    /// The body (actor, decision, kind, payload) of design/04 §7.1 `e2`, a `tool_call_decided`.
    pub fn decision_body() -> Value {
        let e2 = vector("e2");
        let fields = ["actor", "decision", "kind", "payload"];
        Value::Object(
            fields
                .iter()
                .map(|f| ((*f).to_owned(), e2[*f].clone()))
                .collect(),
        )
    }

    pub fn agent_decision(&mut self) {
        self.push(AGENT, Self::decision_body());
    }

    pub fn agent_loss(&mut self) {
        let payload =
            json!({"cause": "openshell_reported", "dropped": 12, "source": "openshell_otlp"});
        self.push(
            AGENT,
            json!({"actor": {"kind": "runtime"}, "kind": "loss", "payload": payload}),
        );
    }

    /// Seals `body` (actor, decision?, kind, payload) as the next entry; the schema must accept it.
    pub fn push(&mut self, stream: &str, body: Value) {
        self.push_raw(stream, body);
        let (_, v, _) = self.chains[&sid(stream)].entries.last().unwrap();
        EntryCore::from_jcs(&jcs::to_vec(v).unwrap()).unwrap();
    }

    /// Seals `body` without asking the schema (for LED-009 cases).
    pub fn push_raw(&mut self, stream: &str, mut core: Value) {
        let s = sid(stream);
        self.clock += 1_000;
        let chain = self.chains.entry(s.clone()).or_default();
        let (seq, prev) = match chain.entries.last() {
            None => (Seq::FIRST, hash::genesis(&self.ledger_id, self.epoch, &s)),
            Some((seq, _, h)) => (seq.next().unwrap(), *h),
        };
        let at = ts::format(TimestampMs::from_millis(self.clock)).unwrap();
        let link = json!({"v": 1, "payload_version": 1, "stream_id": stream, "seq": seq.get(), "ts": at,
            "prev_hash": prev.to_string()});
        for (k, v) in link.as_object().unwrap() {
            core.as_object_mut()
                .unwrap()
                .entry(k.clone())
                .or_insert(v.clone());
        }
        let h = hash::entry_hash(&prev, seq, &jcs::to_vec(&core).unwrap());
        chain.entries.push((seq, core, h));
    }

    /// Signs a checkpoint at the stream's head, chained to its previous checkpoint.
    pub fn checkpoint(&mut self, stream: &str) {
        self.clock += 1_000;
        let (seq, _, head) = self.chains[&sid(stream)].entries.last().unwrap().clone();
        let line = self.signed_checkpoint(stream, seq, head);
        self.chains
            .get_mut(&sid(stream))
            .unwrap()
            .checkpoints
            .push(line);
    }

    /// A checkpoint at `seq` signed now, chained to the stream's last checkpoint.
    pub fn signed_checkpoint(&self, stream: &str, seq: Seq, head_hash: Hash32) -> CheckpointLine {
        let prev = self.chains[&sid(stream)]
            .checkpoints
            .last()
            .map(|c| &c.checkpoint);
        let body = CheckpointBody {
            v: 1,
            ledger_id: self.ledger_id,
            epoch: self.epoch,
            stream_id: sid(stream),
            seq,
            head_hash,
            ts: TimestampMs::from_millis(self.clock),
            key_id: key().key_id().clone(),
            prev_checkpoint: prev.map(|p| PrevCheckpoint {
                seq: p.seq,
                digest: hash::checkpoint_digest(p).unwrap(),
            }),
        };
        let s = key().sign_checkpoint(body).unwrap();
        CheckpointLine {
            checkpoint: s.body,
            signature: s.signature,
        }
    }

    /// Appends a signed purge of `1..=boundary` to `stream` (design/04 §3.8), with `edit`
    /// applied to the payload before signing and `forge` after. The boundary must carry a checkpoint.
    pub fn purge_with(
        &mut self,
        stream: &str,
        boundary: u64,
        edit: impl FnOnce(&mut Value),
        forge: impl FnOnce(&mut Value),
    ) -> Seq {
        let chain = &self.chains[&sid(stream)];
        let (b_seq, _, b_hash) = chain.entries[usize::try_from(boundary - 1).unwrap()].clone();
        let cp = signed(
            chain
                .checkpoints
                .iter()
                .find(|c| c.checkpoint.seq == b_seq)
                .unwrap(),
        );
        let mut payload = json!({
            "purged": {"from_seq": 1, "to_seq": boundary}, "cumulative_from_seq": 1,
            "boundary": {"seq": boundary, "hash": b_hash.to_string(), "checkpoint": cp},
            "retention": {"max_age_days": 30}, "entries_deleted": boundary, "key_id": key().key_id().as_str(),
        });
        edit(&mut payload);
        payload["signature"] = json!(sign(
            &[hash::TAG_PURGE, &[0], &jcs::to_vec(&payload).unwrap()].concat()
        ));
        forge(&mut payload);
        self.push(
            stream,
            json!({"actor": {"kind": "system"}, "kind": "purge", "payload": payload}),
        );
        self.chains[&sid(stream)].entries.last().unwrap().0
    }

    /// An export of every stream in full, anchored at genesis.
    pub fn export(&self) -> Export {
        let all: Vec<(&str, u64, Value)> = self
            .chains
            .keys()
            .map(|s| (s.as_str(), 1, genesis()))
            .collect();
        self.export_of(&all)
    }

    /// An export of `(stream, from_seq, anchor)`: entries from `from_seq`, checkpoints from
    /// `from_seq − 1`.
    pub fn export_of(&self, specs: &[(&str, u64, Value)]) -> Export {
        let mut files = BTreeMap::new();
        let mut streams = Vec::new();
        for (stream, from, anchor) in specs {
            let chain = &self.chains[&sid(stream)];
            let entries = chain.entries.iter().filter(|(s, _, _)| s.get() >= *from);
            let lines: Vec<Vec<u8>> = entries
                .map(|(_, v, h)| jcs::to_vec(&json!({"entry": v, "hash": h.to_string()})).unwrap())
                .collect();
            let cps = chain
                .checkpoints
                .iter()
                .filter(|c| c.checkpoint.seq.get() + 1 >= *from);
            let cps: Vec<Vec<u8>> = cps.map(|c| jcs::to_vec(c).unwrap()).collect();
            let name = stream_file_name(&sid(stream));
            let (e_file, c_file) = (
                format!("streams/{name}.jsonl"),
                format!("checkpoints/{name}.jsonl"),
            );
            files.insert(e_file.clone(), joined(&lines));
            files.insert(c_file.clone(), joined(&cps));
            let (to, _, head) = chain.entries.last().unwrap();
            streams.push(
                json!({"stream_id": stream, "from_seq": from, "to_seq": to.get(),
                "head_hash": head.to_string(), "anchor": anchor,
                "entries": {"file": e_file, "sha256": "", "count": 0},
                "checkpoints": {"file": c_file, "sha256": "", "count": 0}}),
            );
        }
        let k = key();
        let mut record = json!({"key_id": k.key_id().as_str(), "alg": "ed25519",
            "public_key": k.public_key_file_text().trim_end(), "introduced": {"stream_id": "system", "seq": 2}});
        if let Some(seq) = self.retired {
            record["retired"] = json!({"stream_id": "system", "seq": seq.get()});
        }
        files.insert(
            "keys.json".to_owned(),
            jcs::to_vec(&json!([record])).unwrap(),
        );
        files.insert(
            "VERIFY.txt".to_owned(),
            b"fort ledger verify . --key @ledger.pub\n".to_vec(),
        );
        let created = ts::format(TimestampMs::from_millis(self.clock)).unwrap();
        let manifest = json!({"format": "fort-ledger-export", "format_version": 1, "profile": "ledger",
            "ledger_id": self.ledger_id.to_string(), "epoch": self.epoch, "export_id": "01JB2M00000000000000000000",
            "created_at": created, "created_by": {"actor": "system", "via": "cli"}, "fort_version": "0.1.0",
            "openshell_version": "v0.1.5", "entry_version": 1, "ledger_schema_version": 1,
            "canonicalization": "RFC8785", "hash_alg": "sha256", "sig_alg": "ed25519",
            "keys": {"file": "keys.json", "sha256": ""}, "streams": streams, "attachments": []});
        let mut e = Export { files, manifest };
        e.reseal();
        e
    }
}

fn joined(lines: &[Vec<u8>]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|l| l.iter().copied().chain([b'\n']))
        .collect()
}

/// An export's files and its manifest (written, with its signature, by `reseal`).
#[derive(Clone)]
pub struct Export {
    pub files: BTreeMap<String, Vec<u8>>,
    pub manifest: Value,
}

impl Export {
    /// Recomputes every digest and count and re-signs the manifest, as an exporter would.
    pub fn reseal(&mut self) {
        let files = &self.files;
        let bytes = |f: &Value| files.get(f.as_str().unwrap()).cloned().unwrap_or_default();
        self.manifest["keys"]["sha256"] =
            json!(hex(&Sha256::digest(bytes(&self.manifest["keys"]["file"]))));
        for s in self.manifest["streams"].as_array_mut().unwrap() {
            for part in ["entries", "checkpoints"] {
                let b = bytes(&s[part]["file"]);
                s[part]["sha256"] = json!(hex(&Sha256::digest(&b)));
                s[part]["count"] = json!(b.split(|c| *c == b'\n').count() - 1);
            }
        }
        self.resign();
    }

    /// Re-signs the manifest as it stands.
    pub fn resign(&mut self) {
        let m = jcs::to_vec(&self.manifest).unwrap();
        let sig = sign(&[hash::TAG_MANIFEST, &[0], &m].concat());
        let sig = json!({"key_id": key().key_id().as_str(), "signature": sig});
        self.files.insert("manifest.json".into(), m);
        self.files
            .insert("manifest.sig.json".into(), jcs::to_vec(&sig).unwrap());
    }

    pub fn entries_file(stream: &str) -> String {
        format!("streams/{}.jsonl", stream_file_name(&sid(stream)))
    }

    pub fn checkpoints_file(stream: &str) -> String {
        format!("checkpoints/{}.jsonl", stream_file_name(&sid(stream)))
    }

    /// Edits the lines of `file` in place (without updating the manifest).
    pub fn edit(&mut self, file: &str, f: impl FnOnce(&mut Vec<String>)) {
        let text = String::from_utf8(self.files[file].clone()).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        f(&mut lines);
        let bytes: Vec<Vec<u8>> = lines.into_iter().map(String::into_bytes).collect();
        self.files.insert(file.to_owned(), joined(&bytes));
    }

    /// The ustar archive under a `fort-ledger-…/` root, and the byte ranges no check covers.
    pub fn tar(&self) -> (Vec<u8>, Vec<Range<usize>>) {
        let root = "fort-ledger-01JB2K00000000000000000000-20261022T100000Z";
        tar_of(
            self.files
                .iter()
                .map(|(p, d)| (format!("{root}/{p}"), d.as_slice())),
        )
    }

    pub fn write_dir(&self, dir: &Path) {
        for (path, data) in &self.files {
            let p = dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, data).unwrap();
        }
    }
}
