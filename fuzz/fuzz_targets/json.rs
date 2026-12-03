//! The strict JSON parser (design/02 §5.2, MCP-005) on arbitrary bytes: never panics, and every
//! value it accepts is within the limits it was parsed under. Tiny limits reach the limit paths.

#![no_main]

use fort_warden_inspect::{JsonValue, ParseLimits, json};
use libfuzzer_sys::fuzz_target;

/// The value's nesting depth (root = 1) and value count.
fn shape(v: &JsonValue) -> (usize, usize) {
    let children: Vec<&JsonValue> = match v {
        JsonValue::Array(items) => items.iter().collect(),
        JsonValue::Object(members) => members.iter().map(|(_, v)| v).collect(),
        _ => return (0, 1),
    };
    children.into_iter().map(shape).fold((1, 1), |(d, n), (cd, cn)| (d.max(cd + 1), n + cn))
}

fn strings_within(v: &JsonValue, max: usize) -> bool {
    match v {
        JsonValue::String(s) => s.len() <= max,
        JsonValue::Array(items) => items.iter().all(|i| strings_within(i, max)),
        JsonValue::Object(members) => {
            members.iter().all(|(k, v)| k.len() <= max && strings_within(v, max))
        }
        _ => true,
    }
}

fuzz_target!(|data: &[u8]| {
    let tiny = ParseLimits {
        max_depth: 3,
        max_members: 8,
        max_string_bytes: 16,
        ..ParseLimits::default()
    };
    for limits in [ParseLimits::default(), tiny] {
        if let Ok(v) = json::parse(data, &limits) {
            let (depth, values) = shape(&v);
            assert!(depth <= usize::from(limits.max_depth));
            assert!(values <= limits.max_members);
            assert!(strings_within(&v, limits.max_string_bytes));
        }
    }
});
