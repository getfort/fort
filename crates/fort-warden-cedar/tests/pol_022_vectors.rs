//! design/01 §7.3 decision vectors under Cedar (POL-022): the same verdicts the reference
//! evaluator gives, read from M02d's committed fixtures.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{agent_key, decide, expected, fixture, n, vectors};
use fort_warden_cedar::CedarEngine;
use fort_warden_policy::{PolicyEngine, VerdictOutcome};

#[test]
fn pol_022_cedar_vectors() {
    // contract: POL-022 (design/01 §7.3: V-SRE-01…18 and V-SUP-01…08, exact, under Cedar)
    let vectors = vectors();
    assert_eq!(vectors.len(), 26);
    let a = CedarEngine.load(&fixture("example-a")).unwrap();
    let b = CedarEngine.load(&fixture("example-b")).unwrap();
    for v in &vectors {
        let p = if v["fixture"] == "example-a" { &a } else { &b };
        let verdict = decide(
            &CedarEngine,
            p,
            &agent_key(v["agent"].as_str().unwrap()),
            v["server"].as_str().unwrap(),
            v["tool"].as_str().unwrap(),
            v.get("arguments"),
        );
        assert_eq!(verdict.outcome, expected(&v["expect"]), "{}", v["id"]);
    }
}

#[test]
fn pol_022_cedar_absent_arguments_evaluate_as_empty_object() {
    // contract: POL-022 (design/01 §2.9 step 1: `None` is `{}`)
    let p = CedarEngine.load(&fixture("example-a")).unwrap();
    let verdict = decide(
        &CedarEngine,
        &p,
        &agent_key("sre/sre-agent"),
        "ops",
        "get_logs",
        None,
    );
    assert_eq!(
        verdict.outcome,
        VerdictOutcome::Allow {
            rules: vec![n("sre/rulesets/ops-read#allow-default-logs")]
        }
    );
}
