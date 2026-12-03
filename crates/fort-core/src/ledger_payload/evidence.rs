//! Evidence and retention payloads: `ocsf` (design/04 §2.4), `loss` (§2.5) and `purge` (§3.8),
//! with the checkpoint statement a purge embeds (§3.4).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::InvalidValue;
use crate::ids::{ulid_id, validated_string};
use crate::ledger::{Hash32, I53, KeyId, Seq, StreamId, U53};
use crate::ledger_payload::{literal_enum, payload};
use crate::time::TimestampMs;

ulid_id!(
    /// This install's ledger (`ledger_meta.ledger_id`), generated once by `fort up`.
    LedgerId
);

validated_string!(
    /// An Ed25519 signature (RFC 8032, pure): 128 lowercase hex characters.
    Ed25519Signature,
    "must be 128 lowercase hex characters",
    |s| s.len() == 128 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
);

/// An OCSF event body exactly as received: the hash covers these bytes, so no float or key-order
/// normalisation can change it. `Debug` shows only its length: bodies can carry request details.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OcsfBody(pub String);

impl fmt::Debug for OcsfBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OcsfBody({} bytes)", self.0.len())
    }
}

payload! {
    /// `ocsf`: one OpenShell OCSF event, its body kept as the exact text received.
    OcsfPayload {
        origin: OcsfOrigin,
        routing: Routing,
        sandbox_id?: String,
        /// OCSF `metadata.uid`.
        metadata_uid: String,
        class_uid: u32,
        activity_id: u8,
        severity_id: u8,
        /// OCSF `time`.
        time_ms: I53,
        /// OTLP `observed_time_unix_nano` / 10^6.
        observed_ms: I53,
        summary: OcsfSummary,
        body: OcsfBody,
        body_sha256: Hash32,
    }
}

literal_enum! {
    /// Which OpenShell component emitted an event.
    OcsfOrigin {
        Supervisor => "supervisor",
        Gateway => "gateway",
    }
}

literal_enum! {
    /// How an event was attributed to a sandbox (design/04 §3.6).
    Routing {
        RecordAttribute => "record_attribute",
        ResourceAttribute => "resource_attribute",
        ContainerUid => "container_uid",
        SandboxName => "sandbox_name",
        UnknownSandbox => "unknown_sandbox",
        NoSandbox => "no_sandbox",
    }
}

payload! {
    /// Fields extracted from an OCSF body (design/04 §3.6); strings at most 512 characters.
    OcsfSummary {
        status_detail?: String,
        action?: String,
        disposition?: String,
        firewall_rule_type?: String,
        dst_host?: String,
        dst_port?: u16,
        http_method?: String,
        url_path?: String,
        finding_title?: String,
        reason_code_ref?: String,
        provider?: String,
    }
}

payload! {
    /// `loss`: records OpenShell dropped or Fort could not ingest.
    LossPayload {
        source: LossSource,
        cause: LossCause,
        origin?: OcsfOrigin,
        sandbox_id?: String,
        gateway_name?: String,
        dropped: U53,
        since_unix_ms?: U53,
        /// SHA-256 of the first rejected record body (`fort_ingest` only).
        sample_sha256?: Hash32,
    }
}

literal_enum! {
    /// Who lost the records.
    LossSource {
        OpenshellOtlp => "openshell_otlp",
        FortIngest => "fort_ingest",
    }
}

literal_enum! {
    /// Why records were lost.
    LossCause {
        OpenshellReported => "openshell_reported",
        Malformed => "malformed",
        Oversized => "oversized",
        UnsupportedScope => "unsupported_scope",
    }
}

payload! {
    /// The signed statement of one checkpoint (design/04 §3.4).
    CheckpointBody {
        /// Format version, 1.
        v: u16,
        ledger_id: LedgerId,
        epoch: u32,
        stream_id: StreamId,
        /// The covered head.
        seq: Seq,
        head_hash: Hash32,
        #[serde(with = "crate::ledger::ts")]
        ts: TimestampMs,
        key_id: KeyId,
        /// Absent for the first checkpoint of a stream.
        prev_checkpoint?: PrevCheckpoint,
    }
}

payload! {
    /// The previous checkpoint a checkpoint chains to.
    PrevCheckpoint {
        seq: Seq,
        /// `SHA256(TAG_CHECKPOINT ‖ NUL ‖ JCS(previous body))`.
        digest: Hash32,
    }
}

payload! {
    /// A checkpoint statement and its signature.
    SignedCheckpoint {
        body: CheckpointBody,
        signature: Ed25519Signature,
    }
}

payload! {
    /// `purge`: an old, checkpoint-aligned prefix was deleted (LED-002, §3.8).
    PurgePayload {
        purged: SeqRange,
        /// Always 1.
        cumulative_from_seq: Seq,
        boundary: PurgeBoundary,
        retention: Retention,
        entries_deleted: U53,
        prior_purge?: PriorPurge,
        /// Over `TAG_PURGE ‖ NUL ‖ JCS(payload without signature)`.
        signature: Ed25519Signature,
        key_id: KeyId,
    }
}

payload! {
    /// An inclusive range of a stream.
    SeqRange {
        from_seq: Seq,
        to_seq: Seq,
    }
}

payload! {
    /// The last purged entry and the checkpoint that anchors it.
    PurgeBoundary {
        seq: Seq,
        hash: Hash32,
        checkpoint: SignedCheckpoint,
    }
}

payload! {
    /// The retention setting that caused a purge.
    Retention {
        max_age_days: u32,
    }
}

payload! {
    /// The previous purge entry of the stream.
    PriorPurge {
        seq: Seq,
    }
}
