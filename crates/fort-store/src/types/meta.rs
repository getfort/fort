//! Install facts, labels and the ledger outbox (design/15 `schema_meta`, `labels`, `ledger_outbox`).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use fort_core::InvalidValue;
use fort_core::ledger::LedgerDraft;
use ulid::Ulid;

use super::{TimestampMs, text_enum};

text_enum!(
    /// A `schema_meta` key (install-scoped facts).
    MetaKey {
        /// The install's ULID, written once at first start.
        InstallId => "install_id",
        /// When the install was created (ms, decimal text).
        CreatedAt => "created_at",
        /// The binary version that created the database.
        CreatedByVersion => "created_by_version",
        /// The binary version that last opened it.
        LastOpenedByVersion => "last_opened_by_version",
        /// The ledger this `state.db` belongs to (`ledger_meta.ledger_id`), bound once by
        /// fortd's start-up (M08i2), so an empty or swapped `ledger.db` is refused.
        LedgerId => "ledger_id",
        /// The ledger epoch the saved checkpoint heads belong to (decimal), written with them in
        /// one transaction (SEC-007, SPA-466).
        CheckpointHeadsEpoch => "checkpoint_heads_epoch",
        /// When a ledger rollback was first suspected (ms, decimal). Set once, never cleared here:
        /// it outlives the ledger's own history (SEC-007, SPA-466).
        LedgerRollback => "ledger_rollback",
        /// When `applies.authorised_by` was filled from the applies committed before migration
        /// 0012 (ms, decimal). Written once, in the backfill's own transaction (SPA-626).
        AppliesAuthorisedByBackfilled => "applies_authorised_by_backfilled",
        /// When `agents.widening_apply_id` was filled from the applies committed before migration
        /// 0013 (ms, decimal). Written once, in the backfill's own transaction (SPA-636).
        AgentsWideningApplyBackfilled => "agents_widening_apply_backfilled",
    }
);

/// The saved checkpoint heads and the ledger epoch they were saved under, read together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedHeads {
    /// `None` before any `replace_all` (an install from before SPA-466 has rows but no epoch).
    pub epoch: Option<u32>,
    /// Every saved head, ordered by stream id.
    pub heads: Vec<fort_core::ledger::CheckpointRef>,
}

/// Declares a ULID newtype whose text form is the canonical uppercase ULID.
macro_rules! ulid_newtype {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Ulid);

        impl $name {
            /// Wraps a ULID.
            pub const fn from_ulid(u: Ulid) -> Self {
                Self(u)
            }

            /// The ULID.
            pub const fn ulid(self) -> Ulid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = InvalidValue;

            /// Only the canonical uppercase text (design/15 S4).
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ulid::from_string(s)
                    .ok()
                    .filter(|u| u.to_string() == s)
                    .map(Self)
                    .ok_or(InvalidValue::new(stringify!($name), "must be a 26-character uppercase ULID"))
            }
        }
    };
}

ulid_newtype!(
    /// The install's id (`schema_meta.install_id`).
    InstallId
);
ulid_newtype!(
    /// A `ledger_outbox` row id, from the store's monotonic generator: ids are strictly
    /// increasing even when the clock moves back (`outbox_ids_monotonic`, LED-017). The drain
    /// appends the row with `source_ref = outbox:<id>`.
    OutboxId
);

/// The migration versions applied to each database (`MetaRepo::schema_versions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaVersions {
    /// Highest applied `state.db` migration.
    pub state: i64,
    /// Highest applied `ledger.db` migration.
    pub ledger: i64,
    /// Plugin name and its highest applied migration; empty in v0.
    pub plugins: Vec<(String, i64)>,
}

text_enum!(
    /// What a label is attached to (`labels.entity_kind`).
    EntityKind {
        /// A project.
        Project => "project",
        /// An agent.
        Agent => "agent",
        /// A tool server.
        ToolServer => "tool_server",
        /// A model provider.
        Provider => "provider",
        /// A principal.
        Principal => "principal",
        /// A plugin.
        Plugin => "plugin",
    }
);

/// One label on one entity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    /// `^[a-z0-9][a-z0-9._/-]{0,62}$` (design/01).
    pub key: String,
    /// At most 256 characters.
    pub value: String,
    /// `bundle`, `api`, `probe` (`fort.io/probe` on probe rows) or `plugin:<name>`.
    pub source: String,
    /// Last change.
    pub updated_at: TimestampMs,
}

/// Entities whose labels equal every listed `key = value` (an AND of equalities).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LabelSelector {
    /// Required key/value pairs; an empty selector matches every entity of the kind.
    pub equals: BTreeMap<String, String>,
}

/// One undrained `ledger_outbox` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxItem {
    /// Its id; the drain's `source_ref` is `outbox:<id>`.
    pub id: OutboxId,
    /// The fact to append, exactly as the unit of work wrote it.
    pub draft: LedgerDraft,
    /// When the unit of work committed.
    pub created_at: TimestampMs,
}

/// The size of the undrained outbox (design/05 §3.10 readiness).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboxBacklog {
    /// Rows not yet drained.
    pub count: u64,
    /// `created_at` of the oldest one.
    pub oldest_at: Option<TimestampMs>,
}
