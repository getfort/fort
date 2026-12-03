//! `[ledger]`, `[ledger.retention]` and `[ledger.otlp]`, owned by design/04 §5.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::check::Checker;

const MIB: u64 = 1 << 20;
/// What each OTLP record is charged to the ingest byte budget besides its body (mirrors
/// `fort-ledger`'s `ingest/job.rs`; that crate depends on this one, so it cannot be imported).
const RECORD_CHARGE: u64 = 512;

/// `[ledger]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LedgerConfig {
    /// `ledger.db`; must equal `store.ledger_db`.
    pub path: PathBuf,
    /// Checkpoint signing key (Ed25519 seed), 0600 `fort`.
    pub key_path: PathBuf,
    /// Decision queue slots, 256..=1048576 (LED-005).
    pub decision_queue_capacity: u32,
    /// Queued OTLP requests, 8..=4096.
    pub ingest_queue_requests: u32,
    /// Queued OTLP bytes, 8 MiB..=1 GiB, and at least one request: `otlp.max_message_bytes`
    /// + 512 × `otlp.max_records_per_request`.
    pub ingest_queue_max_bytes: u64,
    /// Entries per commit, 1..=10000.
    pub batch_max_entries: u32,
    /// Bytes per commit, 64 KiB..=64 MiB.
    pub batch_max_bytes: u64,
    /// Batch linger, 0..=100 ms.
    pub batch_linger_ms: u32,
    /// The gate waits for its decision to be durable before answering.
    pub gate_wait_durable: bool,
    /// That wait, 1..=500 ms.
    pub gate_durable_timeout_ms: u32,
    /// Checkpoint every N entries, 1..=1000000.
    pub checkpoint_every_entries: u32,
    /// Checkpoint every N seconds, 1..=86400.
    pub checkpoint_every_secs: u32,
    /// Record tool-call arguments.
    pub store_tool_arguments: bool,
    /// Largest recorded canonical call, 0..=1048576.
    pub max_call_bytes: u32,
    /// Largest OCSF body, 4 KiB..=4 MiB.
    pub ocsf_max_body_bytes: u32,
    /// OCSF dedupe window, 600..=2592000 s.
    pub dedupe_ttl_secs: u32,
    /// OCSF dedupe cache entries, 0..=10000000.
    pub dedupe_cache_entries: u32,
    /// Below this, the ledger warns; > `critical_free_bytes`.
    pub min_free_bytes: u64,
    /// Below this, the gate denies (LED-019); ≥ 64 MiB.
    pub critical_free_bytes: u64,
    /// Entries per stream re-verified at start-up, 0..=1000000.
    pub startup_verify_entries: u32,
    /// `[ledger.retention]`.
    pub retention: LedgerRetention,
    /// `[ledger.otlp]`: the OCSF receiver.
    pub otlp: LedgerOtlp,
    /// Reserved: any value is a start-up error ("not yet supported").
    pub transparency: Option<Reserved>,
}

impl Default for LedgerConfig {
    fn default() -> Self {
        Self {
            path: "${data_dir}/ledger.db".into(),
            key_path: "${keys_dir}/ledger.ed25519".into(),
            decision_queue_capacity: 8192,
            ingest_queue_requests: 128,
            ingest_queue_max_bytes: 64 * MIB,
            batch_max_entries: 512,
            batch_max_bytes: 4 * MIB,
            batch_linger_ms: 2,
            gate_wait_durable: false,
            gate_durable_timeout_ms: 15,
            checkpoint_every_entries: 1000,
            checkpoint_every_secs: 60,
            store_tool_arguments: true,
            max_call_bytes: 16_384,
            ocsf_max_body_bytes: 1_048_576,
            dedupe_ttl_secs: 86_400,
            dedupe_cache_entries: 100_000,
            min_free_bytes: 1024 * MIB,
            critical_free_bytes: 256 * MIB,
            startup_verify_entries: 1000,
            retention: LedgerRetention::default(),
            otlp: LedgerOtlp::default(),
            transparency: None,
        }
    }
}

/// `[ledger.retention]` (LED-002, LED-016).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LedgerRetention {
    /// Entries older than this are purged; 0 keeps everything, else 30..=36500.
    pub max_age_days: u32,
    /// Purge cadence, 3600..=604800 s.
    pub run_every_secs: u32,
    /// Entries per purge run, ≥ 1000.
    pub max_delete_per_run: u64,
}

impl Default for LedgerRetention {
    fn default() -> Self {
        Self {
            max_age_days: 0,
            run_every_secs: 86_400,
            max_delete_per_run: 1_000_000,
        }
    }
}

/// `[ledger.otlp]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LedgerOtlp {
    /// Listen address; loopback only (ARC-007).
    pub listen: SocketAddr,
    /// Bearer token file: 32 random bytes, base64url, 0600; written by `fort up`.
    pub token_path: PathBuf,
    /// Largest OTLP message, 1 B..=16 MiB.
    pub max_message_bytes: u32,
    /// Concurrent requests, 1..=1024.
    pub max_concurrent_requests: u32,
    /// Records per request, 1..=100000.
    pub max_records_per_request: u32,
    /// Durable acknowledgement wait, 100..=4500 ms, default 4000: it must stay below the 5000 ms
    /// exporter timeout Fort renders (design/11 §3.8.2, M0 L-H2).
    pub durable_ack_timeout_ms: u32,
}

impl Default for LedgerOtlp {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 7417)),
            token_path: "${keys_dir}/otlp.token".into(),
            max_message_bytes: 8_388_608,
            max_concurrent_requests: 64,
            max_records_per_request: 4096,
            durable_ack_timeout_ms: 4000,
        }
    }
}

impl LedgerConfig {
    /// How long the gate waits for its decision to be durable (LED-005, ENF-011): `None` while
    /// `gate_wait_durable` is off, else `gate_durable_timeout_ms`.
    #[must_use]
    pub fn gate_durable_wait(&self) -> Option<Duration> {
        let wait = Duration::from_millis(u64::from(self.gate_durable_timeout_ms));
        self.gate_wait_durable.then_some(wait)
    }

    pub(crate) fn validate(&self, c: &mut Checker) {
        self.validate_batching(c);
        c.absolute("ledger.path", &self.path);
        c.absolute("ledger.key_path", &self.key_path);
        let queue = "ledger.decision_queue_capacity";
        c.range(queue, self.decision_queue_capacity, 256, 1_048_576);
        c.range(
            "ledger.ingest_queue_requests",
            self.ingest_queue_requests,
            8,
            4096,
        );
        c.range(
            "ledger.ingest_queue_max_bytes",
            self.ingest_queue_max_bytes,
            8 * MIB,
            1024 * MIB,
        );
    }

    fn validate_batching(&self, c: &mut Checker) {
        c.range(
            "ledger.batch_max_entries",
            self.batch_max_entries,
            1,
            10_000,
        );
        c.range(
            "ledger.batch_max_bytes",
            self.batch_max_bytes,
            64 << 10,
            64 * MIB,
        );
        c.at_most("ledger.batch_linger_ms", self.batch_linger_ms, 100);
        c.range(
            "ledger.gate_durable_timeout_ms",
            self.gate_durable_timeout_ms,
            1,
            500,
        );
        let every = "ledger.checkpoint_every_entries";
        c.range(every, self.checkpoint_every_entries, 1, 1_000_000);
        c.range(
            "ledger.checkpoint_every_secs",
            self.checkpoint_every_secs,
            1,
            86_400,
        );
        c.at_most("ledger.max_call_bytes", self.max_call_bytes, 1_048_576);
        self.validate_ingest(c);
    }

    fn validate_ingest(&self, c: &mut Checker) {
        c.range(
            "ledger.ocsf_max_body_bytes",
            self.ocsf_max_body_bytes,
            4096,
            4_194_304,
        );
        c.range(
            "ledger.dedupe_ttl_secs",
            self.dedupe_ttl_secs,
            600,
            2_592_000,
        );
        c.at_most(
            "ledger.dedupe_cache_entries",
            self.dedupe_cache_entries,
            10_000_000,
        );
        c.require(
            self.min_free_bytes > self.critical_free_bytes,
            "ledger.min_free_bytes",
            "must be greater than ledger.critical_free_bytes",
        );
        c.at_least(
            "ledger.critical_free_bytes",
            self.critical_free_bytes,
            64 * MIB,
        );
        c.at_most(
            "ledger.startup_verify_entries",
            self.startup_verify_entries,
            1_000_000,
        );
        self.retention.validate(c);
        self.otlp.validate(c);
        self.validate_budget(c);
        c.require(
            self.transparency.is_none(),
            "ledger.transparency",
            "not yet supported",
        );
    }
}

impl LedgerConfig {
    /// One OTLP request must fit the ingest byte budget: a request's charge is its bodies plus
    /// 512 per record, so one at both limits costs their sum. A budget below it records every
    /// such request as `oversized` loss (design/04 §5, D11).
    fn validate_budget(&self, c: &mut Checker) {
        let o = &self.otlp;
        let need =
            u64::from(o.max_message_bytes) + RECORD_CHARGE * u64::from(o.max_records_per_request);
        c.require(
            self.ingest_queue_max_bytes >= need,
            "ledger.ingest_queue_max_bytes",
            format!(
                "must hold one OTLP request: at least ledger.otlp.max_message_bytes + 512 × \
                 ledger.otlp.max_records_per_request ({need} bytes)"
            ),
        );
    }
}

impl LedgerRetention {
    fn validate(&self, c: &mut Checker) {
        let r = self;
        if r.max_age_days != 0 {
            c.range("ledger.retention.max_age_days", r.max_age_days, 30, 36_500);
        }
        c.range(
            "ledger.retention.run_every_secs",
            r.run_every_secs,
            3600,
            604_800,
        );
        c.at_least(
            "ledger.retention.max_delete_per_run",
            r.max_delete_per_run,
            1000,
        );
    }
}

impl LedgerOtlp {
    fn validate(&self, c: &mut Checker) {
        let o = self;
        c.loopback("ledger.otlp.listen", o.listen);
        c.absolute("ledger.otlp.token_path", &o.token_path);
        c.range(
            "ledger.otlp.max_message_bytes",
            o.max_message_bytes,
            1,
            16 << 20,
        );
        c.range(
            "ledger.otlp.max_concurrent_requests",
            o.max_concurrent_requests,
            1,
            1024,
        );
        c.range(
            "ledger.otlp.max_records_per_request",
            o.max_records_per_request,
            1,
            100_000,
        );
        c.range(
            "ledger.otlp.durable_ack_timeout_ms",
            o.durable_ack_timeout_ms,
            100,
            4500,
        );
    }
}

/// A reserved key: accepts any TOML value so that setting it reports "not yet supported"
/// instead of "unknown key".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserved;

impl<'de> Deserialize<'de> for Reserved {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(d).map(|_| Reserved)
    }
}

impl Serialize for Reserved {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("reserved")
    }
}

impl JsonSchema for Reserved {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Reserved".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "description": "Reserved for a later release; must not be set." })
    }
}
