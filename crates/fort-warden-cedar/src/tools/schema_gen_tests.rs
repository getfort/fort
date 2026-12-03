use fort_core::policy_ir::{JsonPath, ValueKind};

use super::*;

#[test]
fn slot_types_and_ids() {
    let slot = |kind, set| Slot {
        name: "a_x".into(),
        path: JsonPath {
            text: "$.x".into(),
            segments: vec![],
        },
        kind,
        set,
    };
    assert_eq!(
        slot_type(&slot(Some(ValueKind::Dec), false)).as_deref(),
        Some("decimal")
    );
    assert_eq!(
        slot_type(&slot(Some(ValueKind::Int), true)).as_deref(),
        Some("Set<Long>")
    );
    assert_eq!(
        slot_type(&slot(Some(ValueKind::Bool), false)).as_deref(),
        Some("Bool")
    );
    assert_eq!(slot_type(&slot(None, false)), None);
    assert_eq!(action_id("sre", "ops", "k8s.get"), "call:sre/ops/k8s.get");
    assert_eq!(tool_id("sre", "ops", "k8s.get"), "sre/ops/k8s.get");
}
