//! `gate.store_timeout` (design/02 §9, SPA-617): the store request of a hot-path write.

use std::time::Duration;

use super::Env;
use super::tests::{MINIMAL, invalid_keys, load_ok};

const KEY: &str = "gate.store_timeout";

// contract: ENF-011 (a store request that outlasts the timeout is denied `arc_fail_store`; the
// default leaves room for a queue of in-flight calls on a loaded host: 250 ms, range 10–350 ms)
#[test]
fn store_timeout_default_is_250ms_and_range_is_10_to_350ms() {
    assert_eq!(
        load_ok(MINIMAL).gate.store_timeout.get(),
        Duration::from_millis(250)
    );
    for ms in [10, 100, 350] {
        let cfg = load_ok(&format!("{MINIMAL}[gate]\nstore_timeout = \"{ms}ms\"\n"));
        assert_eq!(cfg.gate.store_timeout.get(), Duration::from_millis(ms));
    }
    for ms in [9, 351, 1_000] {
        let keys = invalid_keys(
            &format!("{MINIMAL}[gate]\nstore_timeout = \"{ms}ms\"\n"),
            &Env::new(),
        );
        assert!(keys.iter().any(|k| k == KEY), "{ms}: {keys:?}");
    }
}

// contract: ENF-015 (the store request cannot be configured to outlast the decision it is part
// of: `store_timeout` plus 10 ms must stay below `gate.deadline`)
#[test]
fn store_timeout_must_stay_below_the_deadline() {
    let with = |deadline: u64, store: u64| {
        format!("{MINIMAL}[gate]\ndeadline = \"{deadline}ms\"\nstore_timeout = \"{store}ms\"\n")
    };
    // 250 + 10 < 261: the edge is accepted.
    let cfg = load_ok(&with(261, 250));
    assert_eq!(cfg.gate.store_timeout.get(), Duration::from_millis(250));
    // 250 + 10 = 260, and anything under it, is refused, naming the store timeout.
    for deadline in [260, 250, 100, 50] {
        let keys = invalid_keys(&with(deadline, 250), &Env::new());
        assert!(keys.iter().any(|k| k == KEY), "{deadline}: {keys:?}");
    }
    // The default pair, and a short deadline with a short store timeout, are fine.
    load_ok(MINIMAL);
    load_ok(&with(100, 50));
}
