//! `ir_hash` (design/01 §2.7) and `intent_hashes` (design/06 §3.4, the only definition).

use fort_core::policy_ir::{IrHash, PolicyIr, RuntimeIntent};
use fort_core::runtime::{IntentHashes, LandlockCompatibility};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Why a hash could not be computed: a value JCS cannot write (an IR duration over 2^53 − 1 s
/// or with a sub-second part). The caller refuses the bundle; nothing is hashed partially.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
#[error("cannot serialise for hashing: {0}")]
pub struct HashError(String);

/// The semantic identity of an IR: `sha256(JCS(ir))` with `bundle_hash`, `ir_hash` and every
/// `source` field removed, so formatting, comments and file positions never change it
/// (T-POL-001-d). Only the `source` fields of projects, tool servers, agents, rules and
/// predicates are removed, by position; a map key that happens to be `source` (a project, an
/// env variable, a label) stays.
pub fn ir_hash(ir: &PolicyIr) -> Result<IrHash, HashError> {
    let mut v = to_value(ir)?;
    if let Some(top) = v.as_object_mut() {
        top.remove("bundle_hash");
        top.remove("ir_hash");
    }
    for project in members(&mut v, "projects") {
        remove_source(project);
        for server in members(project, "tool_servers") {
            remove_source(server);
        }
        for agent in members(project, "agents") {
            remove_source(agent);
            for access in members(agent, "tool_access") {
                for rule in elements(access, "rules") {
                    remove_source(rule);
                    for predicate in elements(rule, "predicates") {
                        remove_source(predicate);
                    }
                }
            }
        }
    }
    jcs_sha256(&v).map(IrHash::from_bytes)
}

/// The intent hashes of one agent (design/06 §3.4):
///
/// - `static_hash` = sha256(JCS of image, argv, env, resources, restart, providers, binaries
///   and the Landlock mode): a change needs a new sandbox;
/// - `network_hash` = sha256(JCS of egress, tool endpoints and the gate entry's config without
///   `bundle_hash`). The entry's `agent_id` and `generation` are fixed for one sandbox
///   incarnation and are not policy, so only its `kind` (`mcp`) is policy content here;
/// - `intent_hash` = sha256(`static_hash` ‖ `network_hash`).
pub fn intent_hashes(
    intent: &RuntimeIntent,
    landlock: LandlockCompatibility,
) -> Result<IntentHashes, HashError> {
    let static_part = json!({
        "image": to_value(&intent.image)?,
        "argv": to_value(&intent.argv)?,
        "env": to_value(&intent.env)?,
        "resources": to_value(&intent.resources)?,
        "restart": to_value(&intent.restart)?,
        "providers": to_value(&intent.providers)?,
        "binaries": to_value(&intent.binaries)?,
        "landlock_compatibility": to_value(&landlock)?,
    });
    let network_part = json!({
        "egress": to_value(&intent.egress)?,
        "tool_endpoints": to_value(&intent.tool_endpoints)?,
        "middleware": { "kind": "mcp" },
    });
    let static_hash = jcs_sha256(&static_part)?;
    let network_hash = jcs_sha256(&network_part)?;
    let mut both = Sha256::new();
    both.update(static_hash);
    both.update(network_hash);
    Ok(IntentHashes {
        static_hash,
        network_hash,
        intent_hash: both.finalize().into(),
    })
}

fn to_value<T: Serialize + ?Sized>(t: &T) -> Result<Value, HashError> {
    serde_json::to_value(t).map_err(|e| HashError(e.to_string()))
}

fn jcs_sha256(v: &Value) -> Result<[u8; 32], HashError> {
    let bytes = serde_jcs::to_vec(v).map_err(|e| HashError(e.to_string()))?;
    Ok(Sha256::digest(&bytes).into())
}

/// The values of the map field `field` of `v`.
fn members<'a>(v: &'a mut Value, field: &str) -> impl Iterator<Item = &'a mut Value> {
    v.get_mut(field)
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(|m| m.values_mut())
}

/// The elements of the array field `field` of `v`.
fn elements<'a>(v: &'a mut Value, field: &str) -> impl Iterator<Item = &'a mut Value> {
    v.get_mut(field)
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

fn remove_source(v: &mut Value) {
    if let Some(m) = v.as_object_mut() {
        m.remove("source");
    }
}

#[cfg(test)]
#[path = "hash_tests.rs"]
mod tests;
