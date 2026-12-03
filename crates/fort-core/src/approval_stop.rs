//! The stop-switch types and seams (design/03 §2.1, §3.13), part of `fort-core::approval`.

use std::collections::HashMap;
use std::fmt;

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::actor::ActorRef;
use crate::error::InvalidValue;
use crate::ids::{AgentId, Generation, StopId};
use crate::reason::{ReasonCode, codes};
use crate::time::TimestampMs;

use std::str::FromStr;

/// What a stop covers, as stored in a stop row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StopScope {
    /// One agent.
    Agent(AgentId),
    /// Every agent.
    All,
}

/// What a stop or release is aimed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StopTarget {
    /// One agent.
    Agent(AgentId),
    /// Every agent.
    All,
}

impl StopTarget {
    /// The stored and ledgered target: the agent id, or `"*"` for a global stop (R57).
    pub fn as_target(&self) -> String {
        match self {
            Self::Agent(id) => id.to_string(),
            Self::All => Self::ALL_TARGET.to_owned(),
        }
    }

    /// The target text of a global stop.
    pub const ALL_TARGET: &'static str = "*";
}

impl StopScope {
    /// The stored `scope` text: `agent` or `all`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agent(_) => "agent",
            Self::All => "all",
        }
    }

    /// The stored `target` text: the agent id, or `"*"` for `all` (R57).
    pub fn target(&self) -> String {
        match self {
            Self::Agent(id) => StopTarget::Agent(*id).as_target(),
            Self::All => StopTarget::All.as_target(),
        }
    }

    /// Rebuilds a scope from its stored `scope` and `target` columns
    /// (`CHECK ((scope = 'all') = (target = '*'))`, design/15).
    pub fn from_parts(scope: &str, target: &str) -> Result<Self, InvalidValue> {
        match (scope, target) {
            ("all", StopTarget::ALL_TARGET) => Ok(Self::All),
            ("agent", id) => id.parse().map(Self::Agent),
            _ => Err(InvalidValue::new(
                "StopScope",
                "must be agent <id> or all *",
            )),
        }
    }
}

impl From<StopTarget> for StopScope {
    fn from(t: StopTarget) -> Self {
        match t {
            StopTarget::Agent(id) => Self::Agent(id),
            StopTarget::All => Self::All,
        }
    }
}

text_enum!(
    /// Where a stop came from.
    StopVia {
        /// `fort agent stop`.
        Cli => "cli",
        /// The operator MCP server.
        Mcp => "mcp",
        /// Slack button or slash command.
        Slack => "slack",
        /// The Fort API.
        Api => "api",
        /// A signal (by `system`, R54).
        Signal => "signal",
        /// The break-glass admin socket.
        AdminSocket => "admin_socket",
    }
);

/// One stop row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopRecord {
    /// Its id.
    pub id: StopId,
    /// What it covers.
    pub scope: StopScope,
    /// Who stopped.
    pub stopped_by: ActorRef,
    /// Through which channel.
    pub via: StopVia,
    /// Why, if given.
    pub reason: Option<StopReason>,
    /// When.
    pub stopped_at: TimestampMs,
    /// Who released it.
    pub released_by: Option<ActorRef>,
    /// When it was released.
    pub released_at: Option<TimestampMs>,
}

/// Why a stop was engaged or released: 1–[`super::MAX_STOP_REASON_CHARS`] characters (R52)
/// with no control, bidirectional-formatting or invisible character, so it shows as written in
/// a terminal or Slack. No reason is `None`, never an empty string.
///
/// A stop is never refused because of its reason: [`StopReason::sanitized`] is the only
/// constructor, and it cleans and truncates rather than failing. There is deliberately no
/// `Deserialize` or `FromStr`: a DTO, CLI parser or stored row takes a string and calls
/// `sanitized`, so nothing can turn a too-long reason into a refused stop.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct StopReason(String);

impl StopReason {
    /// `s` without control, bidirectional-formatting or invisible characters, cut to its first
    /// [`super::MAX_STOP_REASON_CHARS`] characters; `None` if nothing is left. Never fails, so
    /// no stop (a person's, a stored row's, or a signal's `signal <id>: <reason>`, R54) is lost
    /// to its reason.
    pub fn sanitized(s: &str) -> Option<Self> {
        let kept: String = s
            .chars()
            .filter(|c| !is_hidden(*c))
            .take(super::MAX_STOP_REASON_CHARS)
            .collect();
        (!kept.is_empty()).then_some(Self(kept))
    }

    /// The reason text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<StopReason> for String {
    fn from(r: StopReason) -> String {
        r.0
    }
}

/// Characters that change, hide or fake how a line is shown: controls (C0, DEL, C1), the
/// bidirectional formatting characters (`U+202E` reverses the line), line and paragraph
/// separators, invisible format characters (zero-width space, word joiner, invisible operators,
/// soft hyphen, BOM, interlinear annotation, musical formatting), the tag characters and the
/// supplementary variation selectors (both can carry a hidden payload), and the blank-looking
/// fillers (the four Hangul fillers, Braille blank). Joiners (`U+200C`/`U+200D`), the basic
/// variation selectors and the Mongolian free variation selectors stay: Persian, Indic scripts,
/// Mongolian and emoji need them.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{180e}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
        )
}

/// Why the gate refuses a stopped agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StopCode {
    /// Global stop: `arc_stop_all`.
    AllStopped,
    /// The agent is stopped: `arc_stop_agent`.
    AgentStopped,
    /// An ancestor is stopped: `arc_stop_tree` (reserved, design/13).
    TreeStopped,
}

impl StopCode {
    /// The reason code the agent sees.
    pub fn reason_code(self) -> ReasonCode {
        match self {
            Self::AllStopped => codes::STOP_ALL,
            Self::AgentStopped => codes::STOP_AGENT,
            Self::TreeStopped => codes::STOP_TREE,
        }
    }
}

/// The active stops, shared with the gate; orchestrated by `fort-warden-approvals::stop`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StopSet {
    /// The global stop, if engaged.
    pub global: Option<StopId>,
    /// Per-agent stops.
    pub agents: HashMap<AgentId, StopId>,
}

impl StopSet {
    /// `Some(code)` if everything, the agent, or any ancestor (design/13) is stopped; a global
    /// stop wins, then the agent's own stop.
    pub fn covering(&self, agent: &AgentId, ancestors: &[AgentId]) -> Option<StopCode> {
        if self.global.is_some() {
            Some(StopCode::AllStopped)
        } else if self.agents.contains_key(agent) {
            Some(StopCode::AgentStopped)
        } else if ancestors.iter().any(|a| self.agents.contains_key(a)) {
            Some(StopCode::TreeStopped)
        } else {
            None
        }
    }
}

/// The result of an engaged stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopOutcome {
    /// The stop (the existing one if already stopped).
    pub stop_id: StopId,
    /// When it took effect in memory.
    pub effective_at: TimestampMs,
    /// Whether the stop row is committed (STP-007).
    pub persisted: bool,
    /// Pending approvals refused.
    pub approvals_refused: u32,
    /// Grants revoked.
    pub grants_revoked: u32,
}

/// A change broadcast to subscribers (the reconciler, Slack).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopChange {
    /// A stop was engaged.
    Stopped {
        /// Its target.
        target: StopTarget,
        /// The stop.
        stop_id: StopId,
    },
    /// A stop was released.
    Released {
        /// Its target.
        target: StopTarget,
    },
}

/// A stop or release could not complete.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopError {
    /// In effect in memory but not yet persisted; persistence is retried (STP-007).
    #[error("not persisted yet")]
    NotPersisted {
        /// The stop in effect.
        stop_id: StopId,
    },
    /// The agent does not exist.
    #[error("unknown agent")]
    UnknownAgent,
    /// An invariant failed.
    #[error("internal")]
    Internal,
}

/// The stop switch (design/03 §3.13), implemented by `fort-warden-approvals`; called by the API,
/// Slack and the admin socket, read by the reconciler.
#[async_trait]
pub trait StopSwitch: Send + Sync {
    /// Engages a stop; effective for every later gate decision before it returns (STP-001).
    async fn stop(
        &self,
        t: StopTarget,
        by: &ActorRef,
        via: StopVia,
        reason: Option<&StopReason>,
    ) -> Result<StopOutcome, StopError>;

    /// Releases a stop (persisted first: a failed release leaves the agent stopped). Returns the
    /// number of stops released.
    async fn release(
        &self,
        t: StopTarget,
        by: &ActorRef,
        reason: Option<&StopReason>,
    ) -> Result<u32, StopError>;

    /// The stop covering this agent, if any.
    fn is_stopped(&self, a: AgentId) -> Option<StopScope>;

    /// Stop and release events from now on.
    fn subscribe(&self) -> broadcast::Receiver<StopChange>;
}

/// Told by the reconciler's executor when an agent moved to a new generation (design/03 §3.14);
/// implemented by `fort-warden-approvals` over `ApprovalBook::supersede`.
pub trait GenerationListener: Send + Sync {
    /// `agent` left generation `old`.
    fn superseded(&self, agent: AgentId, old: Generation);
}
