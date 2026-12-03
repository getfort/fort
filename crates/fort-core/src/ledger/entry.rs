//! The hashed entry object, its actor and decision record, and the outbox draft (design/04
//! §2.2, §2.7; R51, R54, R78).

use serde::{Deserialize, Serialize};

use crate::ids::validated_string;
use crate::ids::{
    AgentId, ApprovalId, BundleHash, EngineId, Generation, GrantId, PrincipalId, SandboxId,
};
use crate::ledger::check::{check_body, check_current, check_sealable};
use crate::ledger::{
    DecisionVerdict, Hash32, LedgerError, LedgerRecord, Seq, SourceRef, StreamId, StreamRef,
};
use crate::ledger_payload::{
    BundleApplied, BundleAppliedBody, BundleAppliedV1, EntryBody, EntryKind,
};
use crate::mcp::GrantHash;
use crate::reason::ReasonCode;
use crate::signal::SignalId;
use crate::time::TimestampMs;

/// The entry format version of v0.
pub const ENTRY_VERSION: u16 = 1;

/// The hashed object, serialised with RFC 8785 JCS; the hash is not part of it. JSON:
/// `{v, payload_version, stream_id, seq, ts, prev_hash, actor, decision?, kind, payload}`.
/// Deserialising rejects unknown members (the reserved `provenance` and `taint` included), any
/// `v` other than 1, a `payload_version` other than the decoded payload's version (design/15
/// §3.3 f: every version a kind has had is read; `bundle_applied`, whose two versions can have the
/// same shape, is decoded by the entry's `payload_version`), and any kind outside the catalogue
/// (LED-009).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "EntryCoreWire")]
pub struct EntryCore {
    /// Entry format version, [`ENTRY_VERSION`].
    pub v: u16,
    /// The kind's payload schema version, always serialised (R51): the payload's own
    /// ([`EntryBody::payload_version`]), 1 unless the catalogue says otherwise.
    pub payload_version: u16,
    /// The stream.
    pub stream_id: StreamId,
    /// Position in the stream.
    pub seq: Seq,
    /// Time of the fact (RFC 3339 ms in JSON).
    #[serde(with = "crate::ledger::ts")]
    pub ts: TimestampMs,
    /// Hash of the previous entry of the stream (the genesis value for `seq` 1).
    pub prev_hash: Hash32,
    /// Who or what caused it.
    pub actor: Actor,
    /// Present exactly on the kinds that record a decision ([`EntryKind::requires_decision`],
    /// LED-006).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionRecord>,
    /// `kind` and `payload`.
    #[serde(flatten)]
    pub body: EntryBody,
}

/// The wire form `EntryCore` deserialises through: serde's `flatten` cannot reject unknown
/// members, so the kind and payload are read as two members and joined here.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryCoreWire {
    v: u16,
    payload_version: u16,
    stream_id: StreamId,
    seq: Seq,
    #[serde(with = "crate::ledger::ts")]
    ts: TimestampMs,
    prev_hash: Hash32,
    actor: Actor,
    #[serde(default, deserialize_with = "crate::ledger_payload::present")]
    decision: Option<DecisionRecord>,
    kind: EntryKind,
    payload: serde_json::Value,
}

impl TryFrom<EntryCoreWire> for EntryCore {
    type Error = String;

    fn try_from(w: EntryCoreWire) -> Result<Self, Self::Error> {
        if w.v != ENTRY_VERSION {
            return Err("unsupported entry version".to_owned());
        }
        let body = decode_body(w.kind, w.payload, w.payload_version)?;
        // The payload's version is the entry's; a body that reports another is refused.
        if w.payload_version != body.payload_version() {
            return Err("payload version does not match the payload".to_owned());
        }
        check_body(
            &StreamRef::from(&w.stream_id),
            &w.actor,
            &body,
            w.decision.as_ref(),
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            v: w.v,
            payload_version: w.payload_version,
            stream_id: w.stream_id,
            seq: w.seq,
            ts: w.ts,
            prev_hash: w.prev_hash,
            actor: w.actor,
            decision: w.decision,
            body,
        })
    }
}

impl EntryCore {
    /// Parses stored or exported entry bytes and accepts them only if they are exactly the
    /// canonical (JCS) form of the parsed entry, so `null`s, arrays-for-objects, duplicate or
    /// unsorted keys and number spellings that the typed parse alone would tolerate are refused.
    pub fn from_jcs(bytes: &[u8]) -> Result<Self, LedgerError> {
        let core: Self = serde_json::from_slice(bytes)
            .map_err(|_| LedgerError::Invalid("entry does not parse"))?;
        let canonical = serde_jcs::to_vec(&core)
            .map_err(|_| LedgerError::Invalid("entry does not serialise"))?;
        if canonical == bytes {
            Ok(core)
        } else {
            Err(LedgerError::Invalid("entry is not in canonical form"))
        }
    }
}

impl EntryKind {
    /// True for the kinds that carry a decision record (design/04 §2.3 "decision: yes"); every
    /// other kind carries none.
    pub const fn requires_decision(self) -> bool {
        matches!(
            self,
            Self::ToolCallDecided | Self::McpDecided | Self::ApprovalOpened | Self::ApprovalDecided
        )
    }
}

/// A sealed entry: the core, the exact canonical bytes that were hashed and stored, and the hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEntry {
    /// The entry.
    pub core: EntryCore,
    /// Its JCS bytes.
    pub jcs: Vec<u8>,
    /// `entry_hash` over them (design/04 §3.1).
    pub hash: Hash32,
}

/// Who or what caused an entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Actor {
    /// fortd itself. (Empty braces, so an unknown member is rejected: serde ignores extra
    /// members of a unit variant of an internally tagged enum.)
    System {},
    /// The OpenShell gateway or a supervisor reported it.
    Runtime {},
    /// An agent generation.
    Agent {
        /// The agent.
        agent_id: AgentId,
        /// Its generation.
        generation: Generation,
        /// Its sandbox.
        sandbox_id: SandboxId,
    },
    /// A human or service account.
    Principal {
        /// The principal.
        principal_id: PrincipalId,
        /// How they reached Fort.
        via: Via,
        /// Informational only.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ledger_payload::present"
        )]
        display: Option<ActorDisplay>,
    },
    /// An admin-socket caller; not a principal (design/05 §2.7).
    BreakGlass {
        /// The caller's Unix uid.
        uid: u32,
    },
}

validated_string!(
    /// A principal's display name in an actor: 1–128 characters, informational only.
    ActorDisplay,
    "must be 1-128 characters",
    |s| (1..=128).contains(&s.chars().count())
);

/// How a principal reached Fort.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// Dedicated browser confirmation with a fresh local password.
    LocalPassword,
    /// The CLI.
    Cli,
    /// The operator MCP server.
    Mcp,
    /// Slack.
    Slack,
    /// An OIDC device flow.
    Oidc,
    /// The API.
    Api,
    /// The admin socket.
    AdminSocket,
}

/// Which layer decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionLayer {
    /// The tool-call gate.
    FortGate,
    /// The approval book.
    FortApprovals,
    /// OpenShell's own policy.
    Openshell,
}

/// LED-006: present on every entry where a policy decision is involved. `bundle_hash` and
/// `engine_id` are required: there is no entry of a decision that does not name what decided it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    /// Which layer decided.
    pub layer: DecisionLayer,
    /// For gate entries, the combined verdict of every item (ENF-012).
    pub verdict: DecisionVerdict,
    /// ENF-010 format; absent on allow.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ledger_payload::present"
    )]
    pub reason_code: Option<ReasonCode>,
    /// Matched rule ids, the union over items, sorted ascending; may be empty.
    pub rule_ids: Vec<String>,
    /// The active bundle evaluated (ENF-023); `BundleHash::NONE` with engine `none` only on a
    /// gate deny taken before a bundle was chosen (design/04 §2.2).
    pub bundle_hash: BundleHash,
    /// The engine, e.g. `cedar@4.14.0`.
    pub engine_id: EngineId,
    /// Only on entries about exactly one call (`approval_*`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ledger_payload::present"
    )]
    pub call_hash: Option<Hash32>,
    /// Same (MCP-004).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ledger_payload::present"
    )]
    pub grant_hash: Option<GrantHash>,
    /// Approvals opened or reused, in item order (ENF-008, ENF-012).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_ids: Vec<ApprovalId>,
    /// Grants consumed, in item order (ENF-007, ENF-017).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_ids: Vec<GrantId>,
    /// Signal outcomes; empty in v0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<SignalOutcomeRecord>,
}

/// What one signal said about a decision (design/15 §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalOutcomeRecord {
    /// The signal.
    pub signal_id: SignalId,
    /// Its outcome.
    pub outcome: SignalVerdict,
}

/// A signal's outcome in the ledger: never `allow` (ENF-004).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalVerdict {
    /// Nothing to add.
    None,
    /// Raised to an approval.
    Ask,
    /// Stopped the agent.
    Stop,
}

/// A ledger fact written inside a `state.db` transaction through `ledger_outbox` (LED-017):
/// the outbox's `record_json`. Named by store traits, so declared here (R78). It carries the
/// typed actor and the decision record, because outbox kinds such as `approval_opened` (actor
/// Agent) and `approval_decided` need them (LED-006). Built only by [`LedgerDraft::new`] or by
/// deserialising, both of which check it, so the outbox never holds a draft the drain cannot seal.
/// JSON: `{stream_id, ts, actor, decision?, kind, payload}`, unknown members refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LedgerDraftWire")]
pub struct LedgerDraft {
    #[serde(rename = "stream_id")]
    stream: StreamId,
    #[serde(with = "crate::ledger::ts")]
    ts: TimestampMs,
    actor: Actor,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<DecisionRecord>,
    #[serde(flatten)]
    body: EntryBody,
}

impl LedgerDraft {
    /// A checked draft: every `ledger::check` rule (stream, actor, decision, items, payload,
    /// stop) and a trial encoding, so the outbox never holds a draft the drain cannot seal; and
    /// its body is at its kind's current payload version, so nothing new is written at an old one.
    pub fn new(
        stream_id: StreamId,
        ts: TimestampMs,
        actor: Actor,
        decision: Option<DecisionRecord>,
        body: EntryBody,
    ) -> Result<Self, LedgerError> {
        check_current(&body)?;
        Self::checked(stream_id, ts, actor, decision, body)
    }

    /// [`Self::new`] without the current-version rule: an outbox draft written before a payload
    /// version change still loads and seals at its own version.
    fn checked(
        stream_id: StreamId,
        ts: TimestampMs,
        actor: Actor,
        decision: Option<DecisionRecord>,
        body: EntryBody,
    ) -> Result<Self, LedgerError> {
        let stream = StreamRef::from(&stream_id);
        check_body(&stream, &actor, &body, decision.as_ref())?;
        check_sealable(ts, &actor, decision.as_ref(), &body)?;
        Ok(Self {
            stream: stream_id,
            ts,
            actor,
            decision,
            body,
        })
    }

    /// The draft's kind.
    pub const fn kind(&self) -> EntryKind {
        self.body.kind()
    }

    /// The stream.
    pub fn stream_id(&self) -> &StreamId {
        &self.stream
    }

    /// Time of the fact.
    pub const fn ts(&self) -> TimestampMs {
        self.ts
    }

    /// Who or what caused it.
    pub fn actor(&self) -> &Actor {
        &self.actor
    }

    /// The decision record, on the kinds that carry one.
    pub fn decision(&self) -> Option<&DecisionRecord> {
        self.decision.as_ref()
    }

    /// Kind and payload.
    pub fn body(&self) -> &EntryBody {
        &self.body
    }

    /// The record the outbox drain hands the writer; infallible, as the draft was checked.
    pub fn into_record(self, source_ref: Option<SourceRef>) -> LedgerRecord {
        LedgerRecord {
            stream: StreamRef::from(&self.stream),
            ts: self.ts,
            actor: self.actor,
            decision: self.decision,
            body: self.body,
            source_ref,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerDraftWire {
    stream_id: StreamId,
    #[serde(with = "crate::ledger::ts")]
    ts: TimestampMs,
    actor: Actor,
    #[serde(default, deserialize_with = "crate::ledger_payload::present")]
    decision: Option<DecisionRecord>,
    kind: EntryKind,
    payload: serde_json::Value,
}

/// The body of `kind` and `payload` at `payload_version`. A kind whose versions have different
/// shapes is decoded by its shape; `bundle_applied`, whose version 2 without `authorised_by` has
/// version 1's shape, is decoded by the version it is stored at: version 1 admits only the old
/// fields, version 2 the new ones, any other version is refused.
fn decode_body(
    kind: EntryKind,
    payload: serde_json::Value,
    payload_version: u16,
) -> Result<EntryBody, String> {
    if kind == EntryKind::BundleApplied {
        let body = match payload_version {
            1 => serde_json::from_value::<BundleAppliedV1>(payload).map(BundleAppliedBody::V1),
            2 => serde_json::from_value::<BundleApplied>(payload).map(BundleAppliedBody::V2),
            _ => return Err("unsupported payload version".to_owned()),
        };
        return body
            .map(EntryBody::BundleApplied)
            .map_err(|e| e.to_string());
    }
    let tagged = serde_json::json!({ "kind": kind, "payload": payload });
    serde_json::from_value(tagged).map_err(|e| e.to_string())
}

impl LedgerDraft {
    /// An outbox draft read back from its stored JSON and the `payload_version` stored beside it,
    /// so a draft written before a payload version change seals at the version it was written at.
    /// A stored version the body does not have is refused.
    pub fn from_stored(record_json: &str, payload_version: u16) -> Result<Self, LedgerError> {
        let w: LedgerDraftWire = serde_json::from_str(record_json)
            .map_err(|_| LedgerError::Invalid("draft does not parse"))?;
        let body = decode_body(w.kind, w.payload, payload_version)
            .map_err(|_| LedgerError::Invalid("draft does not parse"))?;
        if body.payload_version() != payload_version {
            return Err(LedgerError::Invalid(
                "payload version does not match the payload",
            ));
        }
        Self::checked(w.stream_id, w.ts, w.actor, w.decision, body)
    }
}

impl TryFrom<LedgerDraftWire> for LedgerDraft {
    type Error = String;

    fn try_from(w: LedgerDraftWire) -> Result<Self, Self::Error> {
        let tagged = serde_json::json!({ "kind": w.kind, "payload": w.payload });
        let body: EntryBody = serde_json::from_value(tagged).map_err(|e| e.to_string())?;
        Self::checked(w.stream_id, w.ts, w.actor, w.decision, body).map_err(|e| e.to_string())
    }
}

/// A draft on the `system` stream (design/05 §2.15 builders).
pub type SystemRecord = LedgerDraft;
/// A draft on a `tools:<id>` stream (design/10).
pub type ToolsRecord = LedgerDraft;

#[cfg(test)]
#[path = "entry_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "bundle_applied_tests.rs"]
mod bundle_applied_tests;
