//! Reserved and forbidden keys (design/01 §2.4.8; POL-011, POL-012, POL-020, R28).
//!
//! Checked at every schema mapping level of every document before unknown-key checking, so a
//! reserved key gets its own code and message instead of E0201. The keys of free-form maps
//! (`env`, `labels`) are data, not schema fields, and are never checked here.

use super::common::DocKind;
use crate::diag::DiagCode;

/// Where a mapping sits, for the keys that are reserved in one place only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// Any schema mapping.
    Mapping,
    /// A rule's `ask:` mapping (`quorum` is valid there only).
    Ask,
    /// A tool server's `credentials[]` entry (`as` is reserved there).
    Credential,
}

/// Why a key is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reserved {
    /// E0701 or E0702.
    pub(crate) code: DiagCode,
    /// The contract that reserves it.
    pub(crate) contract: &'static str,
    /// The diagnostic message.
    message: Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Message {
    /// "not yet supported", with the roadmap item.
    Roadmap(&'static str),
    /// Roles and bindings live in `IdentityService`.
    Identity,
    /// `quorum` outside `ask:` (POL-012 as amended for two-person approvals).
    OnlyInAsk,
}

impl Reserved {
    /// The message for `key`: one sentence, no trailing period.
    pub(crate) fn message(self, key: &str) -> String {
        match self.message {
            Message::Roadmap(item) => {
                format!("`{key}` is not yet supported in schema_version 1 (roadmap: {item})")
            }
            Message::Identity => format!(
                "`{key}`: roles and bindings are managed with `fort role …` (IdentityService), \
                 never in the policy repo"
            ),
            Message::OnlyInAsk => {
                format!("`{key}` is valid only inside `ask:`, e.g. `ask: {{ quorum: 2 }}`")
            }
        }
    }
}

/// POL-012: the v0 reserved keys.
const POL_012: &[(&str, &str)] = &[
    ("limits", "limits, v0.x"),
    ("signals", "signals, v0.x"),
    ("models", "model-name allowlists, v0.x"),
];

/// POL-020 keys reserved everywhere (R28 names the A2A seams `exposes`, `calls`, `parent`).
const POL_020: &[(&str, &str)] = &[
    ("exposes", "agent-to-agent, after v0"),
    ("calls", "agent-to-agent, after v0"),
    ("peer", "agent-to-agent, after v0"),
    ("peers", "agent-to-agent, after v0"),
    ("parent", "agent-to-agent sub-agents, after v0"),
    ("filesystem", "filesystem and command policy, v0.x"),
    ("process", "filesystem and command policy, v0.x"),
    ("commands", "filesystem and command policy, v0.x"),
    ("gpu", "agent resources, later"),
    ("mask", "outbound leak scanning and masking, v0.x"),
    ("masking", "outbound leak scanning and masking, v0.x"),
    ("fingerprint", "tool pinning and scanning, v0.x"),
    ("taint", "taint and provenance, v1"),
    ("budget", "limits and budgets, v0.x"),
];

/// POL-011: roles and bindings are never part of a bundle.
const POL_011: &[&str] = &[
    "roles",
    "role_bindings",
    "bindings",
    "permissions",
    "principals",
    "users",
    "groups",
    "service_accounts",
    "approvers",
];

/// The reservation of `key` in a mapping at `place` of a `kind` document, if any.
pub(crate) fn check(key: &str, kind: DocKind, place: Place) -> Option<Reserved> {
    let roadmap = |contract, item| Reserved {
        code: DiagCode::E0701,
        contract,
        message: Message::Roadmap(item),
    };
    if POL_011.contains(&key) {
        return Some(Reserved {
            code: DiagCode::E0702,
            contract: "POL-011",
            message: Message::Identity,
        });
    }
    if let Some((_, item)) = POL_012.iter().find(|(k, _)| *k == key) {
        return Some(roadmap("POL-012", item));
    }
    if key == "quorum" && place != Place::Ask {
        return Some(Reserved {
            code: DiagCode::E0701,
            contract: "POL-012",
            message: Message::OnlyInAsk,
        });
    }
    if let Some((_, item)) = POL_020.iter().find(|(k, _)| *k == key) {
        return Some(roadmap("POL-020", item));
    }
    // Reserved in one place only: `pids` is valid on tool servers, `egress` on agents, and `as`
    // is a plain unknown key outside a credential.
    match (key, kind, place) {
        ("pids", DocKind::Agent, _) => Some(roadmap("POL-020", "agent resources, later")),
        ("egress", DocKind::ToolServer, _) => {
            Some(roadmap("POL-020", "tool-server egress, design/10"))
        }
        ("as", _, Place::Credential) => Some(roadmap("POL-020", "file credentials, design/10")),
        _ => None,
    }
}
