use std::time::Duration;

use fort_core::policy_ir::{LabelKey, ProjectName};
use fort_core::runtime::LandlockCompatibility;

use super::*;
use crate::eval::examples_tests::example_a;
use crate::eval::fixture_tests::{n, project};

fn rehash(ir: &PolicyIr) -> IrHash {
    ir_hash(ir).unwrap()
}

#[test]
fn pol_001_ir_hash_ignores_sources_and_bundle_hash() {
    // contract: POL-001 (T-POL-001-d: a comment or layout change keeps `ir_hash`)
    let ir = example_a();
    assert_eq!(rehash(&ir), ir.ir_hash);
    let mut moved = ir.clone();
    moved.bundle_hash = fort_core::BundleHash::from_bytes([9; 32]);
    moved.ir_hash = IrHash::from_bytes([9; 32]);
    let project = moved.projects.get_mut("sre").unwrap();
    project.source.line = 40;
    project.tool_servers.get_mut("ops").unwrap().source.line = 41;
    let agent = project.agents.get_mut("sre-agent").unwrap();
    agent.source.column = 7;
    let rule = &mut agent.tool_access.get_mut("ops").unwrap().rules[1];
    rule.source.line = 99;
    rule.predicates[0].source.file = n("elsewhere.yaml");
    assert_eq!(rehash(&moved), ir.ir_hash);
}

#[test]
fn ir_hash_covers_semantics_and_keys_named_source() {
    let ir = example_a();
    let mut widened = ir.clone();
    let rules = &mut widened
        .projects
        .get_mut("sre")
        .unwrap()
        .agents
        .get_mut("sre-agent")
        .unwrap()
        .tool_access
        .get_mut("ops")
        .unwrap()
        .rules;
    rules.retain(|r| !r.id.as_str().ends_with("#never-delete"));
    assert_ne!(rehash(&widened), ir.ir_hash);

    // A project, a label and an env variable called `source` are content, not positions.
    let mut labelled = ir.clone();
    let project = labelled.projects.get_mut("sre").unwrap();
    project.labels.insert(n::<LabelKey>("source"), "x".into());
    assert_ne!(rehash(&labelled), ir.ir_hash);
    let mut extra = ir.clone();
    let name: ProjectName = n("source");
    extra.projects.insert(name, project_named("source"));
    assert_ne!(rehash(&extra), ir.ir_hash);
}

fn project_named(name: &str) -> fort_core::policy_ir::ProjectIr {
    project(name, vec![], vec![])
}

#[test]
fn ir_hash_refuses_durations_jcs_cannot_write() {
    let mut ir = example_a();
    let rule = ir
        .projects
        .get_mut("sre")
        .unwrap()
        .agents
        .get_mut("sre-agent")
        .unwrap()
        .tool_access
        .get_mut("ops")
        .unwrap()
        .rules
        .iter_mut()
        .find(|r| r.ask.is_some())
        .unwrap();
    rule.ask.as_mut().unwrap().expiry = Duration::from_millis(1500);
    assert!(ir_hash(&ir).is_err());
}

fn intent() -> RuntimeIntent {
    let ir = example_a();
    ir.projects["sre"].agents["sre-agent"].runtime.clone()
}

#[test]
fn intent_hashes_split_static_and_network() {
    let base = intent();
    let h = intent_hashes(&base, LandlockCompatibility::HardRequirement).unwrap();
    let mut both = Sha256::new();
    both.update(h.static_hash);
    both.update(h.network_hash);
    assert_eq!(h.intent_hash, <[u8; 32]>::from(both.finalize()));
    assert_eq!(
        h,
        intent_hashes(&base, LandlockCompatibility::HardRequirement).unwrap()
    );

    let best = intent_hashes(&base, LandlockCompatibility::BestEffort).unwrap();
    assert_ne!(best.static_hash, h.static_hash);
    assert_eq!(best.network_hash, h.network_hash);

    let mut argv = base.clone();
    argv.argv.push("--verbose".into());
    let a = intent_hashes(&argv, LandlockCompatibility::HardRequirement).unwrap();
    assert_ne!(a.static_hash, h.static_hash);
    assert_eq!(a.network_hash, h.network_hash);

    let mut net = base.clone();
    net.tool_endpoints[0].prefilter_tools.remove("get_logs");
    let b = intent_hashes(&net, LandlockCompatibility::HardRequirement).unwrap();
    assert_eq!(b.static_hash, h.static_hash);
    assert_ne!(b.network_hash, h.network_hash);
    assert_ne!(b.intent_hash, h.intent_hash);

    let mut egress = base;
    egress.egress[0].ports.insert(8443);
    let c = intent_hashes(&egress, LandlockCompatibility::HardRequirement).unwrap();
    assert_eq!(c.static_hash, h.static_hash);
    assert_ne!(c.network_hash, h.network_hash);
}

fn hex(b: [u8; 32]) -> String {
    IrHash::from_bytes(b).to_string()
}

#[test]
fn intent_hashes_known_answer() {
    // Stored in `agents` and in sandbox annotations: a serialisation change here re-plans every
    // sandbox, so it must be deliberate. Cross-checked with an independent JCS computation over
    // example-a.ir.json's runtime (sorted keys, compact UTF-8, sha256).
    let h = intent_hashes(&intent(), LandlockCompatibility::HardRequirement).unwrap();
    let got = [hex(h.static_hash), hex(h.network_hash), hex(h.intent_hash)];
    assert_eq!(
        got,
        [
            "f509e2fce5a8ee20a767d1a0459ca166e32d1c9b7e369bce93f5c96a5016add6",
            "9da2ea1c491e90f0a615a648df6cc96eb8fe44acc2f5f254854e901e1d17fe35",
            "d9a6fc2504fcb8cc7f8de00c271c1efeb276553ee0ac2a81d468f1f10db56684",
        ]
    );
}
