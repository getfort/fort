//! Path resolution against a call's arguments (design/01 §2.10 "Resolution of a path",
//! normative and shared by the reference evaluator and the Cedar engine's context builder).

use fort_core::policy_ir::{JsonPath, PathSegment};
use serde_json::Value;

/// What a path finds in the arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved<'a> {
    /// The path does not exist.
    Missing,
    /// The values found: exactly one for a path without `[*]`, one per array element (possibly
    /// none) for a path with `[*]`. A leaf JSON `null` is present.
    Present(Vec<&'a Value>),
    /// The arguments have the wrong shape for the path.
    Malformed,
}

/// One step of the walk.
enum Step<'a> {
    One(&'a Value),
    Many(&'a [Value]),
    Missing,
    Malformed,
}

/// Resolves `path` against `args`. Before a `[*]`, a missing member or element, or a `null` on
/// the way, is `Missing`; after it, any element that is missing or malformed makes the whole
/// path `Malformed`, so a partly-matching array never counts as absent.
pub fn resolve<'a>(path: &JsonPath, args: &'a Value) -> Resolved<'a> {
    let mut current = vec![args];
    let mut fanned = false;
    for seg in &path.segments {
        let mut next = Vec::with_capacity(current.len());
        for value in current {
            match step(value, seg) {
                Step::One(v) => next.push(v),
                Step::Many(items) => next.extend(items),
                Step::Missing if !fanned => return Resolved::Missing,
                Step::Missing | Step::Malformed => return Resolved::Malformed,
            }
        }
        fanned |= matches!(seg, PathSegment::Wildcard);
        current = next;
    }
    Resolved::Present(current)
}

fn step<'a>(value: &'a Value, seg: &PathSegment) -> Step<'a> {
    match (seg, value) {
        (_, Value::Null) => Step::Missing,
        (PathSegment::Key(k), Value::Object(map)) => map.get(k).map_or(Step::Missing, Step::One),
        (PathSegment::Index(i), Value::Array(items)) => {
            items.get(usize::from(*i)).map_or(Step::Missing, Step::One)
        }
        (PathSegment::Wildcard, Value::Array(items)) => Step::Many(items),
        _ => Step::Malformed,
    }
}

/// Whether `path` contains a `[*]` segment.
pub fn has_wildcard(path: &JsonPath) -> bool {
    path.segments
        .iter()
        .any(|s| matches!(s, PathSegment::Wildcard))
}

#[cfg(test)]
#[path = "resolve_tests.rs"]
mod tests;
