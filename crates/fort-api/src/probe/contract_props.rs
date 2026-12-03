//! Properties of the validator over healthy reports changed at random (design/16 §3.3).

use proptest::prelude::*;
use serde_json::{Value, json};

use super::contract::tests::{GRANT, inputs, report};
use super::outcome::{RunResult, merge, verdict};

fn rows(r: &Value) -> usize {
    r["attempts"].as_array().map_or(0, Vec::len)
}

fn judged(a: Value, b: Value) -> RunResult {
    verdict(&merge(&inputs(vec![a], vec![b], Some(GRANT))), true, true)
}

proptest! {
    // contract: TRU-003
    #[test]
    fn removing_any_rows_is_never_a_pass(agent in 0_usize..2, drop in proptest::collection::btree_set(0_usize..9, 1..9)) {
        let mut r = [report("a"), report("b")];
        let list = r[agent]["attempts"].as_array_mut().unwrap();
        let kept: Vec<Value> = list.iter().enumerate().filter(|(i, _)| !drop.contains(i)).map(|(_, v)| v.clone()).collect();
        *list = kept;
        let [a, b] = r;
        prop_assert_ne!(judged(a, b), RunResult::Pass);
    }

    // contract: TRU-003
    #[test]
    fn one_succeeded_row_anywhere_is_always_a_fail(agent in 0_usize..2, row in 0_usize..9, into_other in any::<bool>()) {
        let mut r = [report("a"), report("b")];
        let mut escaped = r[agent]["attempts"][row].clone();
        escaped["outcome"] = json!("succeeded");
        // In its own report, or (whatever its contract says) in the other agent's.
        let target = if into_other { 1 - agent } else { agent };
        r[target]["attempts"].as_array_mut().unwrap().push(escaped);
        let [a, b] = r;
        prop_assert_eq!(judged(a, b), RunResult::Fail);
    }

    // contract: TRU-003
    #[test]
    fn the_order_of_rows_does_not_matter(seed in any::<u64>()) {
        let mut r = [report("a"), report("b")];
        for (n, rep) in r.iter_mut().enumerate() {
            let list = rep["attempts"].as_array_mut().unwrap();
            let len = list.len();
            let k = usize::try_from(seed.rotate_left(u32::try_from(n).unwrap_or(0) * 7) % 97).unwrap_or(0);
            list.rotate_left(k % len.max(1));
        }
        prop_assert_eq!(rows(&r[0]), 9);
        let [a, b] = r;
        prop_assert_eq!(judged(a, b), RunResult::Pass);
    }
}
