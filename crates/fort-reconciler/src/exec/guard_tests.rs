//! The probe guard: the stop, control and governance checks of `check`, without the bundle
//! fence (R79).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fort_core::approval::StopScope;

use super::{Fence, Verdict, check, check_probe};
use crate::model::Governance;
use crate::support::exec::{ExecWorld, FIVE_S};

#[tokio::test]
async fn enf_011_probe_check_refuses_unknown_control_stop_and_ungoverned() {
    // contract: ENF-011
    let x = ExecWorld::new();
    let a = crate::support::agent_ref(41, "fort-probe").id;
    let deps = &x.w.deps;
    assert_eq!(
        check_probe(deps, a, Governance::Governed),
        Verdict::Ungoverned,
        "control is not known yet: nothing permissive"
    );
    deps.control.bootstrap(deps).unwrap();
    tokio::time::timeout(FIVE_S, deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(check_probe(deps, a, Governance::Governed), Verdict::Pass);
    for governance in [Governance::Ungoverned, Governance::Unknown] {
        assert_eq!(check_probe(deps, a, governance), Verdict::Ungoverned);
    }
    x.stop(StopScope::Agent(a), 1);
    assert_eq!(check_probe(deps, a, Governance::Governed), Verdict::Stopped);
    x.release(StopScope::Agent(a));
    assert_eq!(check_probe(deps, a, Governance::Governed), Verdict::Pass);
}

#[tokio::test]
async fn probe_check_has_no_bundle_fence() {
    let x = ExecWorld::new();
    let a = crate::support::agent_ref(41, "fort-probe").id;
    let deps = &x.w.deps;
    deps.control.bootstrap(deps).unwrap();
    tokio::time::timeout(FIVE_S, deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    // No bundle is active: the ordinary check is fenced, the probe's is not.
    assert_eq!(
        check(deps, Fence::default(), a, Governance::Governed).await,
        Verdict::Fenced
    );
    assert_eq!(check_probe(deps, a, Governance::Governed), Verdict::Pass);
}
