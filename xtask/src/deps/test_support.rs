//! TLH-014: a workspace crate's `test-support` feature (a test-only back door, such as
//! fort-toolhost's way to `FileKek::from_bytes`) never reaches a production build. Only
//! `[dev-dependencies]` may turn it on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::features;
use crate::report::Finding;
use crate::workspace::Workspace;

/// The feature name the rule guards, in every workspace crate.
const FEATURE: &str = "test-support";

/// TLH-014: no production build of a member (every dependency kind but `[dev-dependencies]`,
/// `[target.*]` included) enables another member's `test-support` feature. Each member is
/// resolved with its default features and with all of them except its own `test-support`,
/// so a forwarding feature of that name is allowed until a production dependent turns it on.
pub fn findings(ws: &Workspace) -> Vec<Finding> {
    let mut out = Vec::new();
    for member in &ws.members {
        let root = member.name.as_str();
        let all: Vec<&str> = member
            .features
            .keys()
            .map(String::as_str)
            .filter(|f| *f != FEATURE)
            .collect();
        for build in [
            features::resolve(ws, root, &[], true),
            features::resolve(ws, root, &all, true),
        ] {
            for (owner, enabled) in &build.features {
                if owner != root && enabled.contains(FEATURE) {
                    let path = path(&build.edges, root, owner).join(" -> ");
                    out.push(Finding::new(
                        "TLH-014",
                        format!("{root}'s production build enables {owner}'s `{FEATURE}` feature ({path}); only [dev-dependencies] may (TLH-014)"),
                    ));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The shortest dependency path `root ... owner` over `edges`, found breadth-first with
/// successors in sorted order, so it is deterministic. Every member in a build is reached
/// from `root` through its edges; if none is found the finding still names both crates.
fn path(edges: &BTreeSet<(String, String)>, root: &str, owner: &str) -> Vec<String> {
    let mut parent: BTreeMap<&str, &str> = BTreeMap::new();
    let mut queue = VecDeque::from([root]);
    while let Some(node) = queue.pop_front() {
        if node == owner {
            let mut out = vec![owner.to_owned()];
            let mut at = owner;
            while let Some(prev) = parent.get(at) {
                out.push((*prev).to_owned());
                at = prev;
            }
            out.reverse();
            return out;
        }
        for (_, to) in edges.iter().filter(|(from, _)| from == node) {
            if to != root && !parent.contains_key(to.as_str()) {
                parent.insert(to, node);
                queue.push_back(to);
            }
        }
    }
    vec![root.to_owned(), owner.to_owned()]
}
