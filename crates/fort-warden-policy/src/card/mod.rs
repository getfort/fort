//! The agent card: `agent_card` and `render_text` (design/16 §2.1–§2.2, §3.1; TRU-001,
//! TRU-002).
//!
//! Pure: the card is built from the `PolicyIr` alone, with no clock, no I/O and no engine, so the
//! same IR always gives the same card and the same text. Every prose string a card can contain
//! is in `phrase.rs` (`tru_001_no_tool_specific_literals`). The structs derive no `Serialize`:
//! their one JSON form is the proto3 JSON mapping of `fort-api::convert::card` (R77).

use std::time::Duration;

use fort_core::BundleHash;
use fort_core::policy_ir::{
    AgentKey, BinaryPattern, EgressName, HostPattern, IpNet, IrHash, McpMethod, Outcome,
    PredicateOp, ProviderName, ReasonSlug, RuleId, ServerName, StepUpRequirement, ToolName,
};

mod build;
mod phrase;
mod render;

pub use build::agent_card;
pub use render::render_text;

/// The card format version (design/16 §1.3: each later section adds one).
pub const CARD_VERSION: u32 = 1;

/// What one agent may do, generated from the IR (design/16 §2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCard {
    /// [`CARD_VERSION`].
    pub card_version: u32,
    /// `<project>/<agent>`.
    pub agent: AgentKey,
    /// The agent's description, verbatim (operator text).
    pub description: String,
    /// The bundle the IR came from.
    pub bundle_hash: BundleHash,
    /// The IR's semantic hash.
    pub ir_hash: IrHash,
    /// Always [`Posture::Deny`] in `schema_version` 1 (POL-008).
    pub default_posture: Posture,
    /// `RuntimeIntent.providers`, sorted.
    pub providers: Vec<ProviderName>,
    /// One per `tool_access` entry, sorted by server.
    pub servers: Vec<ServerCard>,
    /// REST egress, sorted by name.
    pub egress: Vec<EgressCard>,
    /// Opaque TCP egress (O9), listed separately, sorted by name.
    pub tcp_egress: Vec<EgressCard>,
    /// Every rule of the agent's `tool_access` entries, sorted and deduplicated.
    pub rule_ids: Vec<RuleId>,
}

impl AgentCard {
    /// Raises every ask to at least `min` approvers, the install's `approvals.required_approvals`
    /// (design/16 §3.1 step 4); the offline card keeps the rule's number.
    pub fn raise_quorum(&mut self, min: u8) {
        let lines = self.servers.iter_mut().flat_map(|s| &mut s.tools);
        for ask in lines
            .flat_map(|t| &mut t.lines)
            .filter_map(|l| l.ask.as_mut())
        {
            ask.required_approvals = ask.required_approvals.max(min);
        }
    }
}

/// What happens to anything the card does not list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posture {
    /// Denied.
    Deny,
}

/// The agent's access to one tool server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerCard {
    /// The server.
    pub server: ServerName,
    /// The tool server's description (operator text).
    pub description: String,
    /// Allowed MCP methods beyond the ENF-006 defaults, sorted.
    pub extra_methods: Vec<McpMethod>,
    /// Every declared tool of the server, sorted by name (TRU-002).
    pub tools: Vec<ToolCard>,
    /// Always [`Outcome::Deny`] (POL-023).
    pub undeclared_tools: Outcome,
}

/// One declared tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCard {
    /// Its name.
    pub tool: ToolName,
    /// From the declaration.
    pub destructive: bool,
    /// The whole tool in one word.
    pub summary: ToolSummary,
    /// POL-008 precedence order: deny lines, then ask lines, then allow lines.
    pub lines: Vec<OutcomeLine>,
    /// `Some(Deny)` unless a condition-free allow or ask line covers every call.
    pub otherwise: Option<Outcome>,
}

/// A tool's outcome in one word (design/16 §3.1 step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolSummary {
    /// A condition-free allow, and no deny or ask line.
    AlwaysAllowed,
    /// A condition-free ask, and no deny or allow line.
    AlwaysNeedsApproval,
    /// A condition-free deny.
    AlwaysDenied,
    /// Anything else.
    Conditional,
    /// No rule names the tool.
    NeverAllowed,
}

/// One rule's line for one tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeLine {
    /// What a match decides.
    pub outcome: Outcome,
    /// The rule.
    pub rule_id: RuleId,
    /// Ask and deny only; the agent sees `arc_deny_<reason>` or `arc_ask_<id>`.
    pub reason: Option<ReasonSlug>,
    /// All must hold; empty means always.
    pub conditions: Vec<Condition>,
    /// Set for ask lines.
    pub ask: Option<AskCard>,
}

/// One predicate in words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// The display path (design/16 §3.1), with the quantifier of a `[*]` path.
    pub path: String,
    /// The §3.1 phrase, with full values.
    pub phrase: String,
    /// The operator and operand, for the text form's cut values.
    pub op: PredicateOp,
}

/// What an ask line lets the approver do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskCard {
    /// How long the approval stays pending.
    pub expiry: Duration,
    /// May the approver allow the rest of the run?
    pub run_grant_allowed: bool,
    /// Which step-up completes the decision (proto: `"ANY"` or `"OIDC"`).
    pub step_up: StepUpRequirement,
    /// The rule's summary, shown quoted.
    pub summary: Option<String>,
    /// Approves needed from different people: the rule's `ask.quorum` (design/03 §3.15), raised
    /// to the install minimum by [`AgentCard::raise_quorum`].
    pub required_approvals: u8,
}

/// One egress destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressCard {
    /// Unique within the agent.
    pub name: EgressName,
    /// Destination host.
    pub host: HostPattern,
    /// Destination ports, ascending.
    pub ports: Vec<u16>,
    /// Private ranges reachable through a wildcard host.
    pub allowed_ips: Vec<IpNet>,
    /// REST only: `read-only`, `read-write`, `full` or `rules`.
    pub access: Option<String>,
    /// REST rules as `METHOD /path/glob`, in source order.
    pub rules: Vec<String>,
    /// The binaries this entry is narrowed to; empty when every binary of the agent may use it.
    pub binaries: Vec<BinaryPattern>,
}

#[cfg(test)]
mod card_tests;
#[cfg(test)]
mod phrase_tests;
#[cfg(test)]
mod props_tests;
