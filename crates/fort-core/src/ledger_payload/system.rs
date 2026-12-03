//! `system`-stream payloads for the daemon, policy, keys, the ledger itself, `doctor --probe`,
//! and install and operations (design/04 §2.3; design/11, design/16).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::actor::ActorRef;
use crate::error::InvalidValue;
use crate::ids::{BundleHash, EngineId, digest_newtype, ulid_id};
use crate::ledger::{Hash32, I53, KeyId, Seq, StreamId, U53};
use crate::ledger_payload::{AuthorisedBy, True, literal_enum, payload};
use crate::policy_ir::{CompilerVersion, IrHash};
use crate::time::TimestampMs;

digest_newtype!(
    /// A raw 32-byte Ed25519 public key; text form 64 lowercase hex characters.
    Ed25519PublicKey
);

ulid_id!(
    /// One `fort ledger export`.
    ExportId
);
ulid_id!(
    /// One `doctor --probe` run (also its probe rows' `apply_id`, design/06 §3.5.1).
    ProbeId
);

payload! {
    /// `daemon_start`.
    DaemonStart {
        fort_version: String,
        config_sha256: Hash32,
        ledger_schema_version: u32,
        state_schema_version: u32,
        /// Set on the first start of an install.
        first_start?: True,
        previous_stop?: PreviousStop,
        openshell_version?: String,
    }
}

payload! {
    /// How the previous run ended.
    PreviousStop {
        clean: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::ledger::ts::option"
        )]
        last_ts: Option<TimestampMs>,
        downtime_ms?: U53,
    }
}

payload! {
    /// `daemon_stop`.
    DaemonStop {
        cause: StopCause,
        uptime_ms: U53,
        drained: bool,
    }
}

literal_enum! {
    /// Why fortd stopped.
    StopCause {
        Sigterm => "sigterm",
        Sigint => "sigint",
        Watchdog => "watchdog",
        Fatal => "fatal",
    }
}

payload! {
    /// `bundle_applied` at payload version 2 (actor Principal; no decision record): version 1
    /// plus the optional `authorised_by` (SPA-545).
    BundleApplied {
        bundle_hash: BundleHash,
        previous_bundle_hash?: BundleHash,
        schema_version: u32,
        engine_id: EngineId,
        diff: BundleDiff,
        authorised_by?: AuthorisedBy,
    }
}

payload! {
    /// `bundle_applied` at payload version 1, before `authorised_by`: read, never written.
    BundleAppliedV1 {
        bundle_hash: BundleHash,
        previous_bundle_hash?: BundleHash,
        schema_version: u32,
        engine_id: EngineId,
        diff: BundleDiff,
    }
}

/// A `bundle_applied` payload at either of its two versions. The JSON is exactly the inner
/// payload; which shape an entry has is decided by its `payload_version` (in `ledger::entry`,
/// for a sealed entry and for an outbox draft), because version 2 without `authorised_by` has
/// version 1's shape. The bare `Deserialize` reads version 2, which holds version 1's shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum BundleAppliedBody {
    /// Version 2, what every writer builds.
    V2(BundleApplied),
    /// Version 1, read from entries written before version 2.
    V1(BundleAppliedV1),
}

impl<'de> Deserialize<'de> for BundleAppliedBody {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        BundleApplied::deserialize(d).map(Self::V2)
    }
}

impl From<BundleApplied> for BundleAppliedBody {
    fn from(p: BundleApplied) -> Self {
        Self::V2(p)
    }
}

impl BundleAppliedBody {
    /// The payload version of this shape.
    pub const fn payload_version(&self) -> u16 {
        match self {
            Self::V2(_) => 2,
            Self::V1(_) => 1,
        }
    }

    /// The applied bundle.
    pub const fn bundle_hash(&self) -> &BundleHash {
        match self {
            Self::V2(p) => &p.bundle_hash,
            Self::V1(p) => &p.bundle_hash,
        }
    }

    /// The bundle it replaced.
    pub const fn previous_bundle_hash(&self) -> Option<&BundleHash> {
        match self {
            Self::V2(p) => p.previous_bundle_hash.as_ref(),
            Self::V1(p) => p.previous_bundle_hash.as_ref(),
        }
    }

    /// The policy engine of the applied bundle.
    pub const fn engine_id(&self) -> &EngineId {
        match self {
            Self::V2(p) => &p.engine_id,
            Self::V1(p) => &p.engine_id,
        }
    }

    /// What the apply changed.
    pub const fn diff(&self) -> &BundleDiff {
        match self {
            Self::V2(p) => &p.diff,
            Self::V1(p) => &p.diff,
        }
    }

    /// How a widening apply was authorised (version 2 only).
    pub const fn authorised_by(&self) -> Option<&AuthorisedBy> {
        match self {
            Self::V2(p) => p.authorised_by.as_ref(),
            Self::V1(_) => None,
        }
    }
}

payload! {
    /// What an apply changed; names `<project>/<name>`, sorted.
    BundleDiff {
        projects_added: Vec<String>,
        projects_removed: Vec<String>,
        agents_added: Vec<String>,
        agents_changed: Vec<String>,
        agents_removed: Vec<String>,
        tools_added: Vec<String>,
        tools_changed: Vec<String>,
        tools_removed: Vec<String>,
    }
}

payload! {
    /// `bundle_recompiled`: the start-up recompile changed the IR (design/01 §3.7).
    BundleRecompiled {
        bundle_hash: BundleHash,
        old_ir_hash: IrHash,
        new_ir_hash: IrHash,
        compiler_version: CompilerVersion,
    }
}

payload! {
    /// `key_introduced`.
    KeyIntroduced {
        key_id: KeyId,
        alg: KeyAlg,
        public_key: Ed25519PublicKey,
        purpose: KeyPurpose,
    }
}

literal_enum! {
    /// A ledger key's algorithm.
    KeyAlg {
        Ed25519 => "ed25519",
    }
}

literal_enum! {
    /// What a ledger key signs.
    KeyPurpose {
        Checkpoint => "checkpoint",
    }
}

payload! {
    /// `key_retired` (written by `fort keys rotate`, v0.x).
    KeyRetired {
        key_id: KeyId,
        successor_key_id?: KeyId,
    }
}

payload! {
    /// `ledger_exported` (actor Principal).
    LedgerExported {
        export_id: ExportId,
        manifest_sha256: Hash32,
        streams: Vec<ExportedStream>,
    }
}

payload! {
    /// One stream range of an export.
    ExportedStream {
        stream_id: StreamId,
        from_seq: Seq,
        to_seq: Seq,
    }
}

payload! {
    /// `ledger_recovered`.
    LedgerRecovered {
        previous_epoch: u32,
        reason: RecoveryReason,
        quarantined_file_sha256?: Hash32,
        last_known_heads: Vec<KnownHead>,
    }
}

literal_enum! {
    /// Why `fort ledger recover` ran.
    RecoveryReason {
        Corrupt => "corrupt",
        ChainTailInvalid => "chain_tail_invalid",
    }
}

payload! {
    /// A stream head known before recovery.
    KnownHead {
        stream_id: StreamId,
        seq: Seq,
        hash: Hash32,
    }
}

payload! {
    /// `ledger_heads_accepted`: an operator accepted the current ledger after a suspected
    /// rollback (SEC-007, SPA-474). The entry's actor is the admin-socket session that ran
    /// `fort ledger accept-heads`.
    LedgerHeadsAccepted {
        /// When the rollback was first suspected.
        #[serde(with = "crate::ledger::ts")]
        suspected_since: TimestampMs,
        /// The ledger's epoch.
        epoch: u32,
        /// Each stream's latest checkpoint head at the time: what was accepted.
        heads: Vec<KnownHead>,
    }
}

payload! {
    /// `ledger_rollback_suspected`: `ledger.db` is behind the heads in `state.db` (SEC-007).
    LedgerRollbackSuspected {
        streams: Vec<RollbackStream>,
    }
}

payload! {
    /// One stream behind its recorded head.
    RollbackStream {
        stream_id: StreamId,
        state_db_seq: U53,
        state_db_head: Hash32,
        ledger_db_seq: U53,
    }
}

payload! {
    /// `clock_anomaly` (APR-018).
    ClockAnomaly {
        direction: ClockDirection,
        drift_ms: I53,
        refused_approvals: u32,
        revoked_grants: u32,
    }
}

literal_enum! {
    /// Which way the wall clock jumped.
    ClockDirection {
        Backwards => "backwards",
        Forwards => "forwards",
    }
}

payload! {
    /// `probe_run`: one `doctor --probe` run (TRU-004).
    ProbeRun {
        probe_id: ProbeId,
        /// The generated probe bundle.
        bundle_hash: BundleHash,
        image_digest: String,
        attempts: Vec<ProbeAttempt>,
        blocked: u16,
        succeeded: u16,
        errors: u16,
        exit_code: u8,
        duration_ms: u32,
    }
}

payload! {
    /// One probe attempt.
    ProbeAttempt {
        id: String,
        from: ProbeFrom,
        target: String,
        outcome: ProbeOutcome,
        /// At most 128 characters.
        evidence: String,
    }
}

literal_enum! {
    /// Where a probe attempt ran.
    ProbeFrom {
        Sandbox => "sandbox",
        Host => "host",
    }
}

literal_enum! {
    /// How a probe attempt ended.
    ProbeOutcome {
        Blocked => "blocked",
        Succeeded => "succeeded",
        Error => "error",
    }
}

payload! {
    /// `probe_cleanup_failed`: a start-up probe-leftover cleanup attempt failed (R97).
    ProbeCleanupFailed {
        probe_ids: Vec<ProbeId>,
        /// The `snake_case` `ReconcileError` variant.
        error_kind: String,
        attempt: u32,
    }
}

payload! {
    /// `install_override`: a pre-flight check overridden by root.
    InstallOverride {
        check: String,
        by: ActorRef,
    }
}

payload! {
    /// `schema_migrated`.
    SchemaMigrated {
        db: Database,
        from: u32,
        to: u32,
        backup: String,
    }
}

literal_enum! {
    /// One of fortd's databases.
    Database {
        State => "state",
        Ledger => "ledger",
    }
}

payload! {
    /// `config_drift` (OPS-007).
    ConfigDrift {
        path: String,
        expected: Hash32,
        actual: Hash32,
    }
}

payload! {
    /// `upgraded`.
    Upgraded {
        from: String,
        to: String,
    }
}

payload! {
    /// `rolled_back`.
    RolledBack {
        from: String,
        to: String,
        reason: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::ledger::ts::option"
        )]
        lost_from: Option<TimestampMs>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::ledger::ts::option"
        )]
        lost_to: Option<TimestampMs>,
    }
}

payload! {
    /// `restored_from_backup`.
    RestoredFromBackup {
        archive_sha256: Hash32,
        #[serde(with = "crate::ledger::ts")]
        created_at: TimestampMs,
    }
}

payload! {
    /// `disk_low`: free space crossed below a threshold (OPS-017, LED-019).
    DiskLow {
        path: String,
        free_bytes: U53,
        threshold: DiskThreshold,
    }
}

literal_enum! {
    /// A free-space threshold.
    DiskThreshold {
        Warn => "warn",
        Min => "min",
        Critical => "critical",
    }
}

payload! {
    /// `disk_ok`: back above every threshold.
    DiskOk {
        path: String,
        free_bytes: U53,
    }
}
