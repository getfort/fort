//! The last check before a Start goes out (M26a; design/11 §3.15.2): `permit::dispatchable`
//! refuses a sandbox that is not labelled with the pinned OpenShell, even when every other check
//! passes. The planner never plans that Start and settlement ends a journalled one first, so this
//! check is the only one a resumed in-place restart meets.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use fort_core::runtime::OPENSHELL_VERSION_LABEL;

use super::{Run, permit};
use crate::model::{Loader, ProviderCache};
use crate::support::exec::ExecWorld;

#[tokio::test]
async fn runtime_upgrade_dispatch_refuses_old_sandbox() {
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let deps = &x.w.deps;
    let providers = ProviderCache::new(Duration::from_mins(1));
    let loader = Loader {
        deps,
        providers: &providers,
        toolhost_adopted: true,
    };
    let (d, o) = loader.agent(agents[0].id).await.unwrap().unwrap();
    let sref = Run::sandbox_ref(o.sandbox.as_ref().unwrap());
    // Positive control: the same agent and sandbox on the pinned OpenShell may start.
    assert!(permit::dispatchable(deps, &d, &o, &sref).await);
    for label in [None, Some("0.1.5")] {
        let mut old = o.clone();
        let rt = old.runtime.as_mut().unwrap();
        match label {
            None => drop(rt.labels.remove(OPENSHELL_VERSION_LABEL)),
            Some(v) => drop(
                rt.labels
                    .insert(OPENSHELL_VERSION_LABEL.to_owned(), v.to_owned()),
            ),
        }
        assert!(
            !permit::dispatchable(deps, &d, &old, &sref).await,
            "a sandbox labelled {label:?} must never be started"
        );
    }
    // Not observed: nothing proves the version, so nothing starts (fail closed).
    let unobserved = crate::model::ObservedAgent {
        runtime: None,
        ..o.clone()
    };
    assert!(!permit::dispatchable(deps, &d, &unobserved, &sref).await);
}
