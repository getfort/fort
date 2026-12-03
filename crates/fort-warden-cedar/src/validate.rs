//! Strict validation of the generated schema and policies (design/01 §2.10 "Validation at
//! compile time and load", POL-018): any error or warning rejects the bundle as
//! `PolicyError::Validation`, which the compiler reports as E0901.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Entities, Entity, EntityId, EntityTypeName, EntityUid, Policy, PolicyId, PolicySet,
    RestrictedExpression, Schema, ValidationMode, Validator,
};
use fort_core::policy_ir::{AgentKey, PolicyIr};
use fort_warden_policy::PolicyError;

use crate::tools::policy_gen::{GeneratedPolicy, RuleMeta, outcome_name};
use crate::tools::schema_gen::{NAMESPACE, agent_id, tool_id};
use crate::tools::verdict::RuleTable;

/// The generated artefacts of one IR, before validation.
#[derive(Clone, Debug)]
pub(crate) struct Generated {
    /// `schema.cedarschema`.
    pub(crate) schema: String,
    /// Every policy, in generation order.
    pub(crate) policies: Vec<GeneratedPolicy>,
}

/// What validation produces.
pub(crate) struct Validated {
    pub(crate) schema: Schema,
    pub(crate) entities: Entities,
    /// Each agent's policies and policy-id table (agents without policies are absent).
    pub(crate) agents: BTreeMap<AgentKey, (PolicySet, RuleTable)>,
}

/// Steps 1–4 of design/01 §2.10 "Validation", plus the annotation consistency check.
pub(crate) fn validate(ir: &PolicyIr, g: &Generated) -> Result<Validated, PolicyError> {
    let (schema, warnings) = Schema::from_cedarschema_str(&g.schema).map_err(invalid)?;
    let warnings: Vec<String> = warnings.map(|w| w.to_string()).collect();
    if !warnings.is_empty() {
        return Err(PolicyError::Validation(warnings.join("; ")));
    }
    let mut union = PolicySet::new();
    let mut agents: BTreeMap<AgentKey, (PolicySet, RuleTable)> = BTreeMap::new();
    for gp in &g.policies {
        let policy = Policy::parse(Some(PolicyId::new(&gp.id)), &gp.text).map_err(invalid)?;
        check_annotations(&policy, &gp.rule)
            .map_err(|m| PolicyError::Validation(format!("{}: {m}", gp.id)))?;
        union.add(policy.clone()).map_err(invalid)?;
        let (set, table) = agents.entry(gp.agent.clone()).or_default();
        set.add(policy).map_err(invalid)?;
        table.insert(PolicyId::new(&gp.id), gp.rule.clone());
    }
    let result = Validator::new(schema.clone()).validate(&union, ValidationMode::Strict);
    let problems: Vec<String> = result
        .validation_errors()
        .map(ToString::to_string)
        .chain(result.validation_warnings().map(ToString::to_string))
        .collect();
    if !problems.is_empty() {
        return Err(PolicyError::Validation(problems.join("; ")));
    }
    let entities = Entities::from_entities(static_entities(ir)?, Some(&schema)).map_err(invalid)?;
    Ok(Validated {
        schema,
        entities,
        agents,
    })
}

/// `@fort_rule` and `@fort_outcome` must equal the IR table (E0901 on mismatch).
fn check_annotations(policy: &Policy, rule: &RuleMeta) -> Result<(), &'static str> {
    if policy.annotation("fort_rule") != Some(rule.id.as_str()) {
        return Err("@fort_rule does not match the IR");
    }
    if policy.annotation("fort_outcome") != Some(outcome_name(rule.outcome)) {
        return Err("@fort_outcome does not match the IR");
    }
    Ok(())
}

/// An entity uid in the tool namespace.
pub(crate) fn uid(kind: &str, id: &str) -> Result<EntityUid, PolicyError> {
    let ty = EntityTypeName::from_str(&format!("{NAMESPACE}::{kind}")).map_err(invalid)?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

/// Projects (no attributes, as the schema declares them), agents and tool servers in their
/// project, tools in their server; each but `Project` has its `name`.
fn static_entities(ir: &PolicyIr) -> Result<Vec<Entity>, PolicyError> {
    let named =
        |kind: &str, id: &str, name: &str, parent: &EntityUid| -> Result<Entity, PolicyError> {
            let attrs = HashMap::from([(
                "name".to_string(),
                RestrictedExpression::new_string(name.to_string()),
            )]);
            Entity::new(uid(kind, id)?, attrs, HashSet::from([parent.clone()])).map_err(invalid)
        };
    let mut out = Vec::new();
    for (pname, project) in &ir.projects {
        let p = uid("Project", pname.as_str())?;
        out.push(Entity::new_no_attrs(p.clone(), HashSet::new()));
        for agent in project.agents.values() {
            out.push(named(
                "Agent",
                &agent_id(&agent.key),
                agent.key.agent.as_str(),
                &p,
            )?);
        }
        for (sname, server) in &project.tool_servers {
            let sid = format!("{pname}/{sname}");
            out.push(named("ToolServer", &sid, sname.as_str(), &p)?);
            let s = uid("ToolServer", &sid)?;
            for tool in server.tools.keys() {
                let tid = tool_id(pname.as_str(), sname.as_str(), tool.as_str());
                out.push(named("Tool", &tid, tool.as_str(), &s)?);
            }
        }
    }
    Ok(out)
}

fn invalid(e: impl std::fmt::Display) -> PolicyError {
    PolicyError::Validation(e.to_string())
}

#[cfg(test)]
#[path = "validate_tests.rs"]
mod tests;
