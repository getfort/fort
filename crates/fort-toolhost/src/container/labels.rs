//! The labels on every tool-server container (design/10 §3.2) and their parser, which adoption
//! uses to recognise Fort's containers after a restart (§3.6).

use std::collections::HashMap;

use fort_core::ProjectId;
use fort_core::toolhost::{SpecHash, ToolServerId};

/// `fort.io/managed-by`: set to [`MANAGED_BY_VALUE`] on every container and network Fort owns.
pub const MANAGED_BY: &str = "fort.io/managed-by";
/// The value of [`MANAGED_BY`].
pub const MANAGED_BY_VALUE: &str = "fortd";
/// `fort.io/tool-server`: the [`ToolServerId`].
pub const TOOL_SERVER: &str = "fort.io/tool-server";
/// `fort.io/project`: the [`ProjectId`].
pub const PROJECT: &str = "fort.io/project";
/// `fort.io/rev`: the container's revision, a `u32` per tool server.
pub const REV: &str = "fort.io/rev";
/// `fort.io/spec-hash`: the [`SpecHash`] in hex.
pub const SPEC_HASH: &str = "fort.io/spec-hash";
/// `fort.io/probe`: the probe id, on a `doctor --probe` container only (R101).
pub const PROBE: &str = "fort.io/probe";
/// `fort.io/apply-id`: the probe id again, on a probe container only (R101).
pub const APPLY_ID: &str = "fort.io/apply-id";

/// The Docker label filter that selects every container Fort manages.
pub fn managed_filter() -> String {
    format!("{MANAGED_BY}={MANAGED_BY_VALUE}")
}

/// The labels of one Fort tool-server container, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerLabels {
    /// The tool server.
    pub tool_server: ToolServerId,
    /// Its project.
    pub project: ProjectId,
    /// The container's revision.
    pub rev: u32,
    /// The spec hash it was created for.
    pub spec_hash: SpecHash,
    /// The probe id, for a probe container.
    pub probe: Option<String>,
}

impl ContainerLabels {
    /// Parses a container's labels; `None` unless it is managed by `fortd` and every label is
    /// present and well formed (an unrecognised container is never touched, design/10 §3.6).
    pub fn parse(labels: &HashMap<String, String>) -> Option<Self> {
        if labels.get(MANAGED_BY).map(String::as_str) != Some(MANAGED_BY_VALUE) {
            return None;
        }
        Some(Self {
            tool_server: labels.get(TOOL_SERVER)?.parse().ok()?,
            project: labels.get(PROJECT)?.parse().ok()?,
            rev: labels.get(REV)?.parse().ok()?,
            spec_hash: labels.get(SPEC_HASH)?.parse().ok()?,
            probe: labels.get(PROBE).cloned(),
        })
    }

    /// The labels as Docker stores them.
    pub fn to_map(&self) -> HashMap<String, String> {
        let mut m = HashMap::from([
            (MANAGED_BY.to_owned(), MANAGED_BY_VALUE.to_owned()),
            (TOOL_SERVER.to_owned(), self.tool_server.to_string()),
            (PROJECT.to_owned(), self.project.to_string()),
            (REV.to_owned(), self.rev.to_string()),
            (SPEC_HASH.to_owned(), self.spec_hash.to_string()),
        ]);
        if let Some(probe) = &self.probe {
            m.insert(PROBE.to_owned(), probe.clone());
            m.insert(APPLY_ID.to_owned(), probe.clone());
        }
        m
    }
}
