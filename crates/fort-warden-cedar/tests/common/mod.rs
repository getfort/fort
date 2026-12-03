//! Helpers shared by the integration tests: M02d's committed IR fixtures and decision vectors
//! (read in place from `fort-warden-policy`), and a decide shortcut.

#![allow(dead_code, reason = "each test binary uses a subset")]

use std::path::PathBuf;
use std::str::FromStr;

use fort_core::policy_ir::{AgentKey, PolicyIr, RuleId, ServerName};
use fort_warden_policy::{LoadedPolicy, PolicyEngine, ToolCallContext, Verdict, VerdictOutcome};
use serde_json::Value;

pub fn n<T: FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fort-warden-policy/tests/vectors/decisions")
}

/// `example-a` or `example-b`, as committed by M02d.
pub fn fixture(name: &str) -> PolicyIr {
    let text = std::fs::read_to_string(vectors_dir().join(format!("{name}.ir.json"))).unwrap();
    serde_json::from_str(&text).unwrap()
}

pub fn vectors() -> Vec<Value> {
    let text = std::fs::read_to_string(vectors_dir().join("vectors.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    doc["vectors"].as_array().unwrap().clone()
}

pub fn agent_key(s: &str) -> AgentKey {
    let (project, agent) = s.split_once('/').unwrap();
    AgentKey {
        project: n(project),
        agent: n(agent),
    }
}

/// A vector's `expect` as a `VerdictOutcome`.
pub fn expected(e: &Value) -> VerdictOutcome {
    let rules: Vec<RuleId> = e["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| n(r.as_str().unwrap()))
        .collect();
    let reason = || n(e["reason"].as_str().unwrap());
    match e["outcome"].as_str().unwrap() {
        "allow" => VerdictOutcome::Allow { rules },
        "deny" => VerdictOutcome::Deny {
            rules,
            reason: reason(),
        },
        "ask" => VerdictOutcome::Ask {
            rules,
            reason: reason(),
            options: serde_json::from_value(e["ask"].clone()).unwrap(),
        },
        other => panic!("unknown outcome {other}"),
    }
}

/// Decides one call on an already loaded policy.
pub fn decide(
    engine: &dyn PolicyEngine,
    p: &LoadedPolicy,
    agent: &AgentKey,
    server: &str,
    tool: &str,
    args: Option<&Value>,
) -> Verdict {
    let server: ServerName = n(server);
    engine.decide_tool_call(
        p,
        &ToolCallContext {
            agent,
            server: &server,
            tool,
            arguments: args,
            caller_chain: &[],
        },
    )
}
