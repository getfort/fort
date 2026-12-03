//! `PolicyIr` and the types it contains (design/01 §2.7). Data only: `fort-warden-policy` builds,
//! hashes and evaluates it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::names::{
    AgentName, CompilerVersion, EnvName, GlobPattern, HostPattern, IpNet, IrHash, LabelKey,
    McpMethod, McpVersion, ProjectName, ReasonSlug, RegexSource, RepoPath, RuleId, RulesetName,
    SecretName, ServerName, ToolName, ToolPattern,
};
use super::runtime::{ImageRef, RuntimeIntent};
use super::{duration_secs, i64_text};
use crate::ids::BundleHash;

/// The IR version this crate reads and writes: 2 since `AskOptions::required_approvals` (M23a).
pub const IR_VERSION: u32 = 2;

/// One compiled bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIr {
    /// [`IR_VERSION`].
    pub ir_version: u32,
    /// `fort.yaml` `schema_version`.
    pub source_schema_version: u32,
    /// `fort-warden-policy@<crate version>`.
    pub compiler_version: CompilerVersion,
    /// SHA-256 of the canonical bundle (POL-001).
    pub bundle_hash: BundleHash,
    /// The semantic identity (see [`IrHash`]).
    pub ir_hash: IrHash,
    /// Projects by name.
    pub projects: BTreeMap<ProjectName, ProjectIr>,
}

/// One project of the bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectIr {
    /// The project name.
    pub name: ProjectName,
    /// Free text, at most 1024 characters.
    pub description: String,
    /// Metadata only.
    pub labels: BTreeMap<LabelKey, String>,
    /// Tool servers by name.
    pub tool_servers: BTreeMap<ServerName, ToolServerIr>,
    /// Agents by name.
    pub agents: BTreeMap<AgentName, AgentIr>,
    /// Where it was declared.
    pub source: SourceRef,
}

/// An agent's IR identity; ids are assigned by the daemon on first apply (design/06).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKey {
    /// The project.
    pub project: ProjectName,
    /// The agent within the project.
    pub agent: AgentName,
}

impl fmt::Display for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.project, self.agent)
    }
}

/// One agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIr {
    /// Its key.
    pub key: AgentKey,
    /// Free text.
    pub description: String,
    /// Metadata only.
    pub labels: BTreeMap<LabelKey, String>,
    /// What the runtime adapter deploys (design/01 §2.8).
    pub runtime: RuntimeIntent,
    /// The tool servers it may call, with their effective rules.
    pub tool_access: BTreeMap<ServerName, ToolAccessIr>,
    /// Where it was declared.
    pub source: SourceRef,
}

/// An agent's access to one tool server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolAccessIr {
    /// The server.
    pub server: ServerName,
    /// Default ∪ extra MCP methods (ENF-006); never contains `tools/call`.
    pub methods: BTreeSet<McpMethod>,
    /// Effective rules, sorted by [`RuleId`], deduplicated.
    pub rules: Vec<RuleIr>,
}

/// One rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleIr {
    /// Its full id.
    pub id: RuleId,
    /// What a match decides.
    pub outcome: Outcome,
    /// Expanded from the patterns against the declared tools.
    pub tools: BTreeSet<ToolName>,
    /// The patterns as written (explain and diff).
    pub tool_patterns: Vec<ToolPattern>,
    /// In source order; index = position.
    pub predicates: Vec<PredicateIr>,
    /// `Some` iff `outcome != Allow`.
    pub reason: Option<ReasonSlug>,
    /// `Some` iff `outcome == Ask`, defaults filled.
    pub ask: Option<AskOptions>,
    /// Free text.
    pub description: String,
    /// Agent file or ruleset.
    pub origin: RuleOrigin,
    /// Where it was declared.
    pub source: SourceRef,
}

/// A rule's outcome; precedence is deny > ask > allow (POL-008).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Allow the call.
    Allow,
    /// Open an approval.
    Ask,
    /// Deny the call.
    Deny,
}

/// Where a rule came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleOrigin {
    /// Inline in the agent's file.
    Agent,
    /// A ruleset of the project.
    Ruleset {
        /// The ruleset.
        name: RulesetName,
        /// `applies_to: all`.
        applies_to_all: bool,
    },
}

/// One predicate over the call's arguments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredicateIr {
    /// Position in the rule.
    pub index: u16,
    /// What it reads.
    pub path: JsonPath,
    /// How it compares.
    pub op: PredicateOp,
    /// `Some` iff the path has a wildcard (default filled).
    pub each: Option<Quantifier>,
    /// Where it was declared.
    pub source: SourceRef,
}

/// How a wildcard path's values combine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quantifier {
    /// At least one element matches.
    Any,
    /// Every element matches.
    All,
}

/// A predicate operator and its operand (design/01 §2.4.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateOp {
    /// `equals`.
    Equals(Scalar),
    /// `not_equals`.
    NotEquals(Scalar),
    /// `in`.
    In(ScalarSet),
    /// `not_in`.
    NotIn(ScalarSet),
    /// `glob` (whole-value).
    Glob(GlobPattern),
    /// `not_glob`.
    NotGlob(GlobPattern),
    /// `regex` (compiled as `^(?:<p>)$`).
    Regex(RegexSource),
    /// `not_regex`.
    NotRegex(RegexSource),
    /// `gt`.
    Gt(Number),
    /// `gte`.
    Gte(Number),
    /// `lt`.
    Lt(Number),
    /// `lte`.
    Lte(Number),
    /// `between`, inclusive at both ends.
    Between(Number, Number),
    /// The path exists (any value, including `null`).
    Present,
    /// The path does not exist.
    Absent,
}

/// A scalar operand.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scalar {
    /// A string (at most 4096 bytes).
    Str(String),
    /// An integer (Cedar `Long`), serialised as decimal text (see [`Decimal4`]).
    Int(#[serde(with = "i64_text")] i64),
    /// A decimal (Cedar `decimal`).
    Dec(Decimal4),
    /// A boolean.
    Bool(bool),
}

/// A numeric operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Number {
    /// An integer, serialised as decimal text.
    Int(#[serde(with = "i64_text")] i64),
    /// A decimal.
    Dec(Decimal4),
}

/// Fixed-point, value × 10 000; matches Cedar `decimal` precision and range.
///
/// Serialised as the decimal text of the scaled `i64`, like every IR integer operand: the IR is
/// stored and hashed as JCS (`ir_hash`, design/15 `bundles.ir_json`), and JCS writes numbers as
/// IEEE doubles, which cannot hold every `i64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Decimal4(#[serde(with = "i64_text")] pub i64);

/// An `in` / `not_in` operand: sorted, deduplicated scalars of one kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScalarSet {
    /// The kind every item has.
    pub kind: ValueKind,
    /// The items.
    pub items: Vec<Scalar>,
}

/// The kind of value a predicate requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// String.
    Str,
    /// Integer.
    Int,
    /// Decimal.
    Dec,
    /// Boolean.
    Bool,
}

/// A JSON path into `params.arguments` (design/01 §2.4.7 grammar).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonPath {
    /// As written.
    pub text: String,
    /// Parsed.
    pub segments: Vec<PathSegment>,
}

/// One step of a [`JsonPath`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathSegment {
    /// An object member.
    Key(String),
    /// An array element (0..=1023).
    Index(u16),
    /// Every array element (`[*]`).
    Wildcard,
}

/// What an `ask` rule lets the approver do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskOptions {
    /// How long the approval stays pending (default 15 min). Serialised as whole seconds.
    #[serde(with = "duration_secs")]
    pub expiry: Duration,
    /// May the approver widen to the rest of the run (default false)?
    pub allow_run_grant: bool,
    /// Shown on the approval card as quoted text.
    pub summary: Option<String>,
    /// Which step-up counts (default `Any`).
    pub step_up: StepUpRequirement,
    /// How many different people must approve (`ask.quorum`, 1..=5, default 1; design/03 §3.15).
    /// Absent in a version-1 IR, which reads as 1.
    #[serde(default = "one_approval")]
    pub required_approvals: u8,
}

const fn one_approval() -> u8 {
    1
}

impl StepUpRequirement {
    /// The stored text (`approvals.step_up`): `any` or `oidc`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Oidc => "oidc",
        }
    }
}

impl std::str::FromStr for StepUpRequirement {
    type Err = crate::error::InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "any" => Ok(Self::Any),
            "oidc" => Ok(Self::Oidc),
            _ => Err(crate::error::InvalidValue::new(
                "StepUpRequirement",
                "must be any or oidc",
            )),
        }
    }
}

/// Which step-up completes a decision (owner decision O3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpRequirement {
    /// A linked Slack press, an OIDC sign-in or a local-password confirmation.
    Any,
    /// Only an OIDC (device-flow) sign-in.
    Oidc,
}

/// One tool server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolServerIr {
    /// Its project.
    pub project: ProjectName,
    /// Its name.
    pub name: ServerName,
    /// Free text.
    pub description: String,
    /// Digest-pinned image (TLH-004).
    pub image: ImageRef,
    /// Registry credentials, a tool secret of kind `registry`.
    pub registry_auth: Option<SecretName>,
    /// Container port.
    pub listen_port: u16,
    /// Container MCP path.
    pub listen_path: String,
    /// Empty = image entrypoint.
    pub command: Vec<String>,
    /// Arguments.
    pub args: Vec<String>,
    /// `uid:gid`.
    pub run_as: Option<(u32, u32)>,
    /// Root allowed (TLH-011).
    pub allow_root: bool,
    /// Non-secret environment.
    pub env: BTreeMap<EnvName, String>,
    /// Secrets injected as environment variables.
    pub credentials: Vec<CredentialRef>,
    /// Governed backends (POL-007).
    pub backends: Vec<BackendIr>,
    /// Container limits.
    pub resources: ToolResources,
    /// Health check.
    pub health: HealthCheck,
    /// MCP options.
    pub mcp: McpOptions,
    /// Upstream response-headers timeout. Serialised as whole seconds.
    #[serde(with = "duration_secs")]
    pub response_headers_timeout: Duration,
    /// Declared tools by name: the only ones an agent can reach (POL-023).
    pub tools: BTreeMap<ToolName, ToolDeclIr>,
    /// Where it was declared.
    pub source: SourceRef,
}

/// A tool secret injected into a tool server's environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRef {
    /// The secret.
    pub secret: SecretName,
    /// The variable it lands in.
    pub env: EnvName,
}

/// A governed backend of a tool server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendIr {
    /// Host or network.
    pub target: BackendTarget,
    /// `None` = all ports.
    pub ports: Option<BTreeSet<u16>>,
}

/// A backend's address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendTarget {
    /// A host name or pattern.
    Host(HostPattern),
    /// A network.
    Cidr(IpNet),
}

/// Tool-server container limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResources {
    /// Thousandths of a CPU.
    pub cpus_milli: u32,
    /// Memory in MiB.
    pub memory_mb: u32,
    /// Process limit.
    pub pids: u32,
}

/// How toolhost checks a tool server's health.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HealthCheck {
    /// HTTP GET on `path`.
    Http {
        /// The path.
        path: String,
    },
    /// TCP connect.
    Tcp,
}

/// A tool server's MCP options.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpOptions {
    /// Revisions it speaks.
    pub versions: BTreeSet<McpVersion>,
    /// Request body limit (≤ 1 MiB, R14).
    pub max_body_bytes: u32,
}

/// A declared tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDeclIr {
    /// Its name.
    pub name: ToolName,
    /// Display only.
    pub description: String,
    /// Lint hint (W0602).
    pub destructive: bool,
}

/// A position in the policy repo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    /// The file.
    pub file: RepoPath,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub column: u32,
}
