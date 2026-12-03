//! `diff` and `DiffReport` (design/01 §3.6, POL-017), and the change builder the walkers share.

use std::fmt;

use std::collections::{BTreeMap, BTreeSet};

use fort_core::BundleHash;
use fort_core::policy_ir::{
    AgentKey, AgentName, IrHash, PolicyIr, ProjectName, RepoPath, RuleId, SourceRef,
};
use serde::Serialize;

/// A change code, the number of `D<nnn>` (design/01 §3.6): `DiffCode(152)` is `D152`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiffCode(pub u16);

impl DiffCode {
    /// `D190`: a change the table does not classify, so not proven harmless: a widening.
    pub const UNCLASSIFIED: Self = Self(190);
    /// `D199`: the list is incomplete; widenings are never truncated.
    pub const TRUNCATED: Self = Self(199);
}

/// The default of `policy.diff_max_changes` (design/01 §5).
pub const DEFAULT_MAX_CHANGES: usize = 1_000;

impl fmt::Display for DiffCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "D{:03}", self.0)
    }
}

/// How a change affects what agents may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChangeClass {
    /// Can allow something previously denied, or ask less. Anything not provably
    /// non-widening is widening.
    Widening,
    /// Strictly less.
    Narrowing,
    /// Neither (listed for review).
    Other,
}

impl ChangeClass {
    /// `widening`, `narrowing` or `other`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Widening => "widening",
            Self::Narrowing => "narrowing",
            Self::Other => "other",
        }
    }
}

/// One side of a diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffSide {
    /// The bundle hash.
    pub bundle_hash: BundleHash,
    /// The semantic hash.
    pub ir_hash: IrHash,
}

/// One classified change.
#[derive(Clone, Debug, PartialEq)]
pub struct DiffChange {
    /// The code.
    pub code: DiffCode,
    /// Its class.
    pub class: ChangeClass,
    /// The project.
    pub project: Option<ProjectName>,
    /// The agent.
    pub agent: Option<AgentName>,
    /// The rule.
    pub rule: Option<RuleId>,
    /// The source file of the `to` side.
    pub file: Option<RepoPath>,
    /// 1-based line; 0 when there is no position.
    pub line: u32,
    /// 1-based column; 0 when there is no position.
    pub column: u32,
    /// One sentence.
    pub message: String,
    /// The old value, when one applies.
    pub before: Option<serde_json::Value>,
    /// The new value, when one applies.
    pub after: Option<serde_json::Value>,
}

/// What `fort policy diff` and `ApplyBundle` (step-up on widening) consume.
#[derive(Clone, Debug, PartialEq)]
pub struct DiffReport {
    /// The old side.
    pub from: DiffSide,
    /// The new side.
    pub to: DiffSide,
    /// False when only the bundle hash differs.
    pub semantic_change: bool,
    /// Every change, capped by `policy.diff_max_changes` (widenings never truncated).
    pub changes: Vec<DiffChange>,
    /// The number of widening changes.
    pub widenings: u32,
}

/// Classifies every change from `from` to `to`, keeping at most [`DEFAULT_MAX_CHANGES`] (every
/// widening is kept regardless).
pub fn diff(from: &PolicyIr, to: &PolicyIr) -> DiffReport {
    diff_with_limit(from, to, DEFAULT_MAX_CHANGES)
}

/// [`diff`] with the `policy.diff_max_changes` cap: every widening is kept, then the other
/// changes up to `max_changes`, then one `D199` entry when anything was dropped.
pub fn diff_with_limit(from: &PolicyIr, to: &PolicyIr, max_changes: usize) -> DiffReport {
    super::report::build(from, to, max_changes)
}

/// `Widening` when `widens`, else `Narrowing`.
pub(super) const fn class(widens: bool) -> ChangeClass {
    if widens {
        ChangeClass::Widening
    } else {
        ChangeClass::Narrowing
    }
}

impl DiffChange {
    /// A change with no scope, position or values yet.
    pub(super) fn new(code: u16, class: ChangeClass, message: impl Into<String>) -> Self {
        Self {
            code: DiffCode(code),
            class,
            project: None,
            agent: None,
            rule: None,
            file: None,
            line: 0,
            column: 0,
            message: message.into(),
            before: None,
            after: None,
        }
    }

    /// Scoped to a project and positioned at a declaration in it.
    pub(super) fn in_project(mut self, p: &ProjectName, s: &SourceRef) -> Self {
        self.project = Some(p.clone());
        self.at(s)
    }

    /// Scoped to an agent (and its project).
    pub(super) fn agent(mut self, k: &AgentKey) -> Self {
        self.project = Some(k.project.clone());
        self.agent = Some(k.agent.clone());
        self
    }

    /// Scoped to a rule.
    pub(super) fn rule(mut self, r: &RuleId) -> Self {
        self.rule = Some(r.clone());
        self
    }

    /// Positioned at a declaration.
    pub(super) fn at(mut self, s: &SourceRef) -> Self {
        self.file = Some(s.file.clone());
        self.line = s.line;
        self.column = s.column;
        self
    }

    /// The old and new values; a value that cannot be serialised is left out.
    pub(super) fn values<B: Serialize, A: Serialize>(
        mut self,
        before: Option<&B>,
        after: Option<&A>,
    ) -> Self {
        self.before = before.and_then(|v| serde_json::to_value(v).ok());
        self.after = after.and_then(|v| serde_json::to_value(v).ok());
        self
    }
}

/// The keys of both maps in order, each with its value on either side.
pub(super) fn pairs<'a, K: Ord, V>(
    a: &'a BTreeMap<K, V>,
    b: &'a BTreeMap<K, V>,
) -> Vec<(&'a K, Option<&'a V>, Option<&'a V>)> {
    let keys: BTreeSet<&K> = a.keys().chain(b.keys()).collect();
    keys.into_iter().map(|k| (k, a.get(k), b.get(k))).collect()
}
