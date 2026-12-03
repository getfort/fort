//! `CedarEngine`: the Cedar implementation of `PolicyEngine` (design/01 §2.10, §3.5; design/05
//! §2.6). Tool decisions here; authorization: M07d.

use std::collections::BTreeMap;
use std::sync::Arc;

use cedar_policy::{Authorizer, Entities, EntityUid, PolicySet, Request, Schema};
use fort_core::EngineId;
use fort_core::policy_ir::{AgentKey, PolicyIr, ProjectName, ToolReach};
use fort_warden_policy::{
    AuthzIr, AuthzRequest, AuthzVerdict, EngineArtifacts, EngineFailure, LoadedAuthz, LoadedPolicy,
    ModelCallContext, PolicyEngine, PolicyError, ReferenceEngine, ToolCallContext, Verdict,
    VerdictOutcome,
};
use serde_json::{Map, Value};

use crate::tools::facts::{Fact, Matchers, facts_for};
use crate::tools::schema_gen::{action_id, agent_id, schema_text, tool_id};
use crate::tools::slots::{ProjectSlots, Slot, project_slots};
use crate::tools::verdict::{RuleTable, fixed_deny, outcome};
use crate::tools::{context, policy_gen};
use crate::validate::{Generated, uid, validate};

/// Warden's Cedar engine; id `cedar@<cedar-policy version>` (POL-010).
#[derive(Clone, Copy, Debug, Default)]
pub struct CedarEngine;

/// What [`CedarEngine::load`] keeps; immutable and shared.
struct Loaded {
    ir: PolicyIr,
    schema: Schema,
    entities: Entities,
    agents: BTreeMap<AgentKey, Partition>,
    artifacts: EngineArtifacts,
}

/// One agent's policies, table and per-tool context recipe (design/01 §3.5).
struct Partition {
    principal: EntityUid,
    policies: PolicySet,
    table: RuleTable,
    /// Server → tool → its action.
    actions: BTreeMap<String, BTreeMap<String, ActionPart>>,
}

struct ActionPart {
    action: EntityUid,
    resource: EntityUid,
    slots: Arc<[Slot]>,
    facts: Vec<Fact>,
}

impl PolicyEngine for CedarEngine {
    fn id(&self) -> EngineId {
        EngineId::new(format!("cedar@{}", cedar_policy::get_sdk_version()))
            .unwrap_or_else(|_| EngineId::none())
    }

    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        // The reference loader's IR checks run first. Cedar also refuses shapes the compiler must
        // never emit (two kinds for one tool and path, E0504; an empty `in` list), which fails
        // closed at apply.
        ReferenceEngine.load(ir)?;
        let (generated, slots) = generate(ir)?;
        let loaded = assemble(ir, &generated, &slots)?;
        Ok(LoadedPolicy::new(
            self.id(),
            ir.bundle_hash,
            ir.ir_hash,
            ir.ir_version,
            Arc::new(loaded),
        ))
    }

    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        let outcome = match p.inner().downcast_ref::<Loaded>() {
            Some(loaded) => decide(loaded, c),
            None => Err(EngineFailure::Internal),
        };
        Verdict::new(
            p,
            outcome.unwrap_or_else(|failure| VerdictOutcome::Error { failure }),
        )
    }

    fn decide_model_call(&self, p: &LoadedPolicy, _c: &ModelCallContext) -> Verdict {
        Verdict::error(p, EngineFailure::Unsupported)
    }

    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        crate::authz::request::load(self.id(), ir)
    }

    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        crate::authz::request::authorize(self.id(), p, r)
    }

    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        p.inner()
            .downcast_ref::<Loaded>()
            .map(|l| l.artifacts.clone())
            .unwrap_or_default()
    }
}

/// Slots, schema and policies of `ir`, before validation.
fn generate(
    ir: &PolicyIr,
) -> Result<(Generated, BTreeMap<ProjectName, ProjectSlots>), PolicyError> {
    let mut slots = BTreeMap::new();
    for (name, project) in &ir.projects {
        slots.insert(name.clone(), project_slots(project)?);
    }
    let generated = Generated {
        schema: schema_text(ir, &slots),
        policies: policy_gen::policies(ir, &slots)?,
    };
    Ok((generated, slots))
}

/// Validates `g` and builds the per-agent partitions.
fn assemble(
    ir: &PolicyIr,
    g: &Generated,
    slots: &BTreeMap<ProjectName, ProjectSlots>,
) -> Result<Loaded, PolicyError> {
    let mut validated = validate(ir, g)?;
    let mut matchers = Matchers::new();
    let mut agents = BTreeMap::new();
    for (pname, project) in &ir.projects {
        let none = ProjectSlots::default();
        let project_slots = slots.get(pname).unwrap_or(&none);
        for agent in project.agents.values() {
            let (policies, table) = validated.agents.remove(&agent.key).unwrap_or_default();
            let mut actions: BTreeMap<String, BTreeMap<String, ActionPart>> = BTreeMap::new();
            for (server, access) in &agent.tool_access {
                let Some(decl) = project.tool_servers.get(server) else {
                    continue;
                };
                for tool in decl.tools.keys() {
                    let mut facts = Vec::new();
                    for rule in access.rules.iter().filter(|r| r.tools.contains(tool)) {
                        facts.extend(facts_for(rule, &mut matchers)?);
                    }
                    let (p, s, t) = (pname.as_str(), server.as_str(), tool.as_str());
                    let part = ActionPart {
                        action: uid("Action", &action_id(p, s, t))?,
                        resource: uid("Tool", &tool_id(p, s, t))?,
                        slots: project_slots.of(s, t),
                        facts,
                    };
                    actions
                        .entry(s.to_string())
                        .or_default()
                        .insert(t.to_string(), part);
                }
            }
            let partition = Partition {
                principal: uid("Agent", &agent_id(&agent.key))?,
                policies,
                table,
                actions,
            };
            agents.insert(agent.key.clone(), partition);
        }
    }
    Ok(Loaded {
        ir: ir.clone(),
        schema: validated.schema,
        entities: validated.entities,
        agents,
        artifacts: artifacts(g),
    })
}

/// `schema.cedarschema` and `policies.cedar` (policies in id order), for `--emit`.
fn artifacts(g: &Generated) -> EngineArtifacts {
    let mut policies: Vec<_> = g.policies.iter().collect();
    policies.sort_by(|a, b| a.id.cmp(&b.id));
    let text: Vec<&str> = policies.iter().map(|p| p.text.as_str()).collect();
    let mut files = BTreeMap::new();
    files.insert("schema.cedarschema".to_string(), g.schema.clone());
    files.insert("policies.cedar".to_string(), text.join("\n\n") + "\n");
    EngineArtifacts { files }
}

/// design/01 §2.9 steps 1–4 on the Cedar path (§3.5).
fn decide(l: &Loaded, c: &ToolCallContext<'_>) -> Result<VerdictOutcome, EngineFailure> {
    let empty = Value::Object(Map::new());
    let args = match c.arguments {
        None => &empty,
        Some(v) if v.is_object() => v,
        Some(_) => return fixed_deny("arguments_not_object"),
    };
    l.ir.agent(c.agent).ok_or(EngineFailure::Internal)?;
    match l.ir.tool_reachable(c.agent, c.server, c.tool) {
        ToolReach::Ok => {}
        ToolReach::ServerNotAllowed => return fixed_deny("tool_server_not_allowed"),
        ToolReach::UnknownTool => return fixed_deny("unknown_tool"),
    }
    let part = l.agents.get(c.agent).ok_or(EngineFailure::Internal)?;
    let action = part
        .actions
        .get(c.server.as_str())
        .and_then(|tools| tools.get(c.tool))
        .ok_or(EngineFailure::Internal)?;
    let context = context::build(&action.slots, &action.facts, args)?;
    let request = Request::new(
        part.principal.clone(),
        action.action.clone(),
        action.resource.clone(),
        context,
        Some(&l.schema),
    )
    .map_err(|_| EngineFailure::Request)?;
    let resp = Authorizer::new().is_authorized(&request, &part.policies, &l.entities);
    outcome(&resp, &part.table)
}

#[cfg(test)]
#[path = "engine_tests.rs"]
pub(crate) mod tests;
