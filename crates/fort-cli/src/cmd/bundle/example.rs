//! The SRE example `fort init --example sre` writes: `examples/sre/policy`, embedded at build
//! time (design/14 §2.1, SPA-361). `crates/fort-cli/tests/sre_init.rs` fails if a file there is
//! missing from this list.

/// The example's files, as (path inside the new policy repository, contents).
pub(super) const SRE: &[(&str, &str)] = &[
    (
        "fort.yaml",
        include_str!("../../../../../examples/sre/policy/fort.yaml"),
    ),
    (
        "projects/sre/project.yaml",
        include_str!("../../../../../examples/sre/policy/projects/sre/project.yaml"),
    ),
    (
        "projects/sre/agents/sre-agent.yaml",
        include_str!("../../../../../examples/sre/policy/projects/sre/agents/sre-agent.yaml"),
    ),
    (
        "projects/sre/tool-servers/ops.yaml",
        include_str!("../../../../../examples/sre/policy/projects/sre/tool-servers/ops.yaml"),
    ),
    (
        "projects/sre/rulesets/ops-guardrails.yaml",
        include_str!(
            "../../../../../examples/sre/policy/projects/sre/rulesets/ops-guardrails.yaml"
        ),
    ),
    (
        "projects/sre/rulesets/ops-read.yaml",
        include_str!("../../../../../examples/sre/policy/projects/sre/rulesets/ops-read.yaml"),
    ),
];
