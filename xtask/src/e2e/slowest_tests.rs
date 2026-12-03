//! SPA-681: ops' own limit, and what a stopped suite prints.

use std::time::Duration;

use super::{OPS_LIMIT, SHOWN, bound_for, slowest};
use crate::e2e::limit::TEST_LIMIT;

#[test]
fn only_ops_gets_the_longer_limit() {
    assert_eq!(bound_for("ops").limit, OPS_LIMIT);
    assert_eq!(OPS_LIMIT, Duration::from_mins(90));
    for suite in [
        "control",
        "enforcement",
        "security",
        "smoke",
        "local_accounts",
    ] {
        assert_eq!(bound_for(suite).limit, TEST_LIMIT, "{suite}");
    }
    // Only the limit changes: the grace and the poll are the default's.
    assert_eq!(bound_for("ops").grace, bound_for("control").grace);
}

#[test]
fn the_slowest_steps_and_installs_come_first_with_the_running_step() {
    let steps = concat!(
        r#"{"name":"ops_006_hash_mismatch","duration_ms":3000}"#,
        "\n",
        r#"{"name":"ops_001_up_twice","duration_ms":400000}"#,
        "\n",
    );
    let timings = concat!(
        r#"{"kind":"step_start","name":"ops_006_hash_mismatch","at_ms":1000}"#,
        "\n",
        r#"{"kind":"step_start","name":"ops_001_up_twice","at_ms":5000}"#,
        "\n",
        r#"{"kind":"fort_up","step":"ops_001_up_twice","ms":250000,"exit":0,"images_loaded":6}"#,
        "\n",
        r#"{"kind":"step_start","name":"ops_005_prereq_block","at_ms":500000}"#,
        "\n",
        "not json\n",
    );
    let shown = slowest(steps, timings, 1_700_000);
    assert_eq!(
        shown,
        [
            "step ops_005_prereq_block (still running): 1200 s",
            "step ops_001_up_twice: 400 s",
            "fort up in ops_001_up_twice (exit 0, 6 image(s) loaded): 250 s",
            "step ops_006_hash_mismatch: 3 s",
        ]
    );
    let many = (0..9)
        .map(|i| format!("{{\"name\":\"s{i}\",\"duration_ms\":{i}000}}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(slowest(&many, "", 0).len(), SHOWN);
    assert!(slowest("", "", 0).is_empty());
}
