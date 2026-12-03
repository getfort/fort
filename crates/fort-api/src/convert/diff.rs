//! The compiler's diff and diagnostics as `fort.v1` messages (design/01 §2.11, §3.6; design/06
//! `BundleDiff`). The diff is the capped display report: `DiffBundle` shows it, and nothing that
//! decides permissions or runtime work reads this conversion.

use std::collections::{BTreeMap, BTreeSet};

use fort_proto::v1 as pb;
use fort_warden_policy::diff::{DiffChange, DiffCode};
use fort_warden_policy::{Diagnostic, DiffReport, Severity};

/// A compiler diagnostic as `fort.v1.Diagnostic`; the code is `POL-<code>`, e.g. `POL-E0601`.
pub fn diagnostic(d: &Diagnostic) -> pb::Diagnostic {
    let severity = match d.severity {
        Severity::Error => pb::DiagnosticSeverity::Error,
        Severity::Warning => pb::DiagnosticSeverity::Warning,
    };
    pb::Diagnostic {
        severity: severity.into(),
        code: d.code.to_string(),
        message: d.message.clone(),
        file: d.file.as_ref().map(ToString::to_string).unwrap_or_default(),
        line: d.line,
        column: d.column,
        path: String::new(),
    }
}

/// Every diagnostic, in the compiler's order.
pub fn diagnostics(ds: &[Diagnostic]) -> Vec<pb::Diagnostic> {
    ds.iter().map(diagnostic).collect()
}

/// What one change does to its object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Effect {
    None,
    Update,
    Recreate,
}

impl Effect {
    fn proto(self) -> pb::RuntimeEffect {
        match self {
            Self::None => pb::RuntimeEffect::None,
            Self::Update => pb::RuntimeEffect::UpdateInPlace,
            Self::Recreate => pb::RuntimeEffect::Recreate,
        }
    }
}

/// One object's accumulated changes.
#[derive(Default)]
struct Acc {
    added: bool,
    removed: bool,
    sections: BTreeSet<&'static str>,
    effect: Option<Effect>,
}

impl Acc {
    fn change(&mut self, section: &'static str, effect: Effect) {
        self.sections.insert(section);
        self.effect = self.effect.max(Some(effect));
    }

    fn object(&self, project: &str, name: &str) -> pb::ObjectChange {
        let (kind, effect) = if self.added {
            (pb::ChangeKind::Added, pb::RuntimeEffect::Create)
        } else if self.removed {
            (pb::ChangeKind::Removed, pb::RuntimeEffect::Delete)
        } else {
            let e = self.effect.unwrap_or(Effect::None);
            (pb::ChangeKind::Changed, e.proto())
        };
        pb::ObjectChange {
            kind: kind.into(),
            project: project.to_owned(),
            name: name.to_owned(),
            sections: self.sections.iter().map(|s| (*s).to_owned()).collect(),
            effect: effect.into(),
        }
    }
}

type Objects = BTreeMap<(String, String), Acc>;

/// Each changed agent's runtime effect, by `(project, agent)`, from the compared runtime intents
/// (`static_hash` / `network_hash`), which the change codes alone cannot tell: adding a tool
/// server's access changes the injected `FORT_TOOL_*_URL` env (a recreate), and changing its
/// MCP methods changes the tool endpoints (an update in place).
pub type AgentEffects = BTreeMap<(String, String), pb::RuntimeEffect>;

/// The section and fallback effect of an agent change: static fields recreate the sandbox,
/// network fields update it in place, rules and metadata only reach the gate (design/06
/// §3.13). [`AgentEffects`] overrides the effect whenever it has the agent.
fn agent_section(code: u16) -> (&'static str, Effect) {
    match code {
        103 => ("image", Effect::Recreate),
        104 => ("runtime", Effect::Recreate),
        105 | 106 => ("binaries", Effect::Recreate),
        110 | 111 => ("providers", Effect::Recreate),
        120..=123 => ("egress", Effect::Update),
        140 | 141 => ("tools", Effect::Update),
        142 | 143 => ("tools", Effect::None),
        150..=155 => ("rules", Effect::None),
        156 => ("description", Effect::None),
        // D190 and any code the table adds later: not proven harmless, so the worst effect.
        _ => ("other", Effect::Recreate),
    }
}

/// The section and effect of a tool-server change; toolhost replaces the container whenever
/// the server's spec changes, so only metadata has no effect.
fn server_section(code: u16) -> (&'static str, Effect) {
    match code {
        132 | 133 => ("tools", Effect::Recreate),
        134 => ("backends", Effect::Recreate),
        135 => ("credentials", Effect::Recreate),
        136 => ("runtime", Effect::Recreate),
        156 => ("description", Effect::None),
        _ => ("other", Effect::Recreate),
    }
}

/// The server a change is positioned in: `projects/<p>/tool-servers/<name>.yaml` (the file stem
/// is the server's name, E0206).
fn server_of(c: &DiffChange) -> Option<String> {
    let file = c.file.as_ref()?.to_string();
    match file.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", _, "tool-servers", f] => f.strip_suffix(".yaml").map(str::to_owned),
        _ => None,
    }
}

/// `agents` with each changed one's effect from `effects`, plus every agent `effects` says needs
/// runtime work that the report does not list.
fn with_effects(
    mut agent_list: Vec<pb::ObjectChange>,
    effects: &AgentEffects,
) -> Vec<pb::ObjectChange> {
    for o in &mut agent_list {
        let changed = o.kind == i32::from(pb::ChangeKind::Changed);
        if let Some(e) = effects
            .get(&(o.project.clone(), o.name.clone()))
            .filter(|_| changed)
        {
            o.effect = (*e).into();
        }
    }
    // An agent the report does not list can still need runtime work: a tool server's change
    // (its MCP options, say) moves the endpoints of every agent using it (gate 3 round 5).
    for ((project, name), e) in effects {
        let listed = agent_list
            .iter()
            .any(|o| o.project == *project && o.name == *name);
        if !listed && *e != pb::RuntimeEffect::None {
            agent_list.push(pb::ObjectChange {
                kind: pb::ChangeKind::Changed.into(),
                project: project.clone(),
                name: name.clone(),
                sections: vec!["runtime".to_owned()],
                effect: (*e).into(),
            });
        }
    }
    agent_list.sort_by(|a, b| (&a.project, &a.name).cmp(&(&b.project, &b.name)));
    agent_list
}

/// The capped `DiffReport` as `fort.v1.BundleDiff`: one `ObjectChange` per project, agent and
/// tool server, sorted by project then name. A change with no project (D190 over the whole
/// bundle) sets `global_sections_changed`; the `D199` truncation marker is not an object.
pub fn to_proto(r: &DiffReport, effects: &AgentEffects) -> pb::BundleDiff {
    let (mut projects, mut agents, mut servers) = (Objects::new(), Objects::new(), Objects::new());
    let mut global = false;
    for c in &r.changes {
        let code = c.code.0;
        let Some(project) = c.project.as_ref().map(ToString::to_string) else {
            global |= c.code != DiffCode::TRUNCATED;
            continue;
        };
        if let Some(agent) = &c.agent {
            let acc = agents.entry((project, agent.to_string())).or_default();
            match code {
                101 => acc.added = true,
                102 => acc.removed = true,
                _ => {
                    let (s, e) = agent_section(code);
                    acc.change(s, e);
                }
            }
        } else if let Some(server) = server_of(c) {
            let acc = servers.entry((project, server)).or_default();
            match code {
                130 => acc.added = true,
                131 => acc.removed = true,
                _ => {
                    let (s, e) = server_section(code);
                    acc.change(s, e);
                }
            }
        } else {
            let acc = projects.entry((project, String::new())).or_default();
            match code {
                170 => acc.added = true,
                171 => acc.removed = true,
                156 => acc.change("description", Effect::None),
                _ => acc.change("other", Effect::None),
            }
        }
    }
    let list = |m: &Objects| m.iter().map(|((p, n), a)| a.object(p, n)).collect();
    let agent_list = with_effects(list(&agents), effects);
    pb::BundleDiff {
        projects: list(&projects),
        agents: agent_list,
        tool_servers: list(&servers),
        global_sections_changed: global,
    }
}
