//! The bench's policy: example-a (design/01 §7.3) with its one agent copied into `n` agents,
//! `sre/sre-agent-01` … `sre/sre-agent-<n>`, each under its own rule ids.

use fort_core::policy_ir::PolicyIr;
use serde_json::Value;

/// The example-a IR this bench starts from.
const EXAMPLE_A: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fort-warden-policy/tests/vectors/decisions/example-a.ir.json"
);

/// The agent copied.
const ORIGINAL: &str = "sre-agent";

/// The name of agent `i` (1-based): `sre-agent-07`.
pub fn agent_name(i: usize) -> String {
    format!("{ORIGINAL}-{i:02}")
}

/// Example-a with `projects.sre.agents["sre-agent"]` replaced by `n` copies named
/// [`agent_name`], `sre-agent` replaced by the copy's name inside each copy. The bundle hash is
/// example-a's.
pub fn bench_ir(n: usize) -> Result<PolicyIr, String> {
    let text = std::fs::read_to_string(EXAMPLE_A).map_err(|e| format!("{EXAMPLE_A}: {e}"))?;
    let mut ir: Value = serde_json::from_str(&text).map_err(|e| format!("example-a: {e}"))?;
    let agents = ir
        .pointer_mut("/projects/sre/agents")
        .and_then(Value::as_object_mut)
        .ok_or("example-a has no projects.sre.agents")?;
    let original = agents
        .remove(ORIGINAL)
        .ok_or("example-a has no agent sre-agent")?;
    let original = serde_json::to_string(&original).map_err(|e| e.to_string())?;
    for i in 1..=n {
        let name = agent_name(i);
        let copy = original.replace(ORIGINAL, &name);
        let copy: Value = serde_json::from_str(&copy).map_err(|e| e.to_string())?;
        agents.insert(name, copy);
    }
    serde_json::from_value(ir).map_err(|e| format!("bench IR: {e}"))
}
