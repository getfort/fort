//! Denial recording: individually up to the rate, then summarised (design/07 §4, vector I34).

use std::time::Duration;

use fort_core::control_plane::{ControlPlaneOp, ForbiddenMethod};
use fort_core::ledger::StreamRef;
use fort_core::ledger_payload::{CallerKind, EntryBody, RuntimeValidateDenied};

use crate::support::{Env, env, operator, user};

fn denials(e: &Env) -> Vec<RuntimeValidateDenied> {
    e.entries()
        .into_iter()
        .filter_map(|(s, b)| match b {
            EntryBody::RuntimeValidateDenied(d) => {
                assert_eq!(s, StreamRef::System);
                Some(d)
            }
            _ => None,
        })
        .collect()
}

fn malformed(method: &str) -> ControlPlaneOp {
    ControlPlaneOp::Malformed {
        method: method.into(),
        detail: "bad json",
    }
}

#[tokio::test]
async fn icp_008_denials_rate_limited() {
    // contract: ICP-008
    // I34: 1,000 denials within one second, from one (rpc, caller kind).
    let e = env();
    let approve = ControlPlaneOp::Forbidden {
        method: ForbiddenMethod::ApproveDraftChunk,
    };
    for _ in 0..1000 {
        let _ = e.check(approve.clone(), user("oidc")).await;
    }
    let first = denials(&e);
    assert_eq!(first.len(), 10);
    for d in &first {
        assert_eq!(
            (d.rpc.as_str(), d.caller_kind),
            ("ApproveDraftChunk", CallerKind::User)
        );
        assert_eq!(d.window_ms, None);
        let one = [("forbidden_approve_draft_chunk".to_owned(), 1)].into();
        assert_eq!(d.counts_by_reason, one);
    }
    assert_eq!(e.guard.denials_total(), 1000);
    // The interval's flush writes one summary of the other 990.
    e.clock.advance(Duration::from_secs(10));
    e.guard.flush();
    let all = denials(&e);
    assert_eq!(all.len(), 11);
    let summary = &all[10];
    assert_eq!(summary.counts_by_reason.values().sum::<u32>(), 990);
    assert_eq!(summary.window_ms, Some(10_000));
    e.guard.flush();
    assert_eq!(denials(&e).len(), 11);

    // Every scheduled flush writes what is pending, however recent: overflow from 1 s is
    // summarised at the 10 s tick, not the 20 s one.
    let e = env();
    e.clock.advance(Duration::from_secs(1));
    for _ in 0..11 {
        let _ = e.check(approve.clone(), user("oidc")).await;
    }
    e.clock.advance(Duration::from_secs(9));
    e.guard.flush();
    let all = denials(&e);
    assert_eq!(all.len(), 11);
    assert_eq!(all[10].window_ms, Some(9_000));

    // Each RPC keeps its own bucket, malformed requests included; an unknown method is
    // `unknown`.
    let e = env();
    for _ in 0..12 {
        let _ = e.check(malformed("CreateSandbox"), operator()).await;
        let _ = e.check(malformed("UpdateConfig"), operator()).await;
        let _ = e
            .check(
                malformed("/openshell.v1.OpenShell/DeleteSandbox"),
                operator(),
            )
            .await;
        let _ = e.check(malformed("Bogus"), operator()).await;
    }
    let mut per_rpc = std::collections::BTreeMap::<String, usize>::new();
    for d in denials(&e) {
        assert_eq!(d.caller_kind, CallerKind::Operator);
        *per_rpc.entry(d.rpc).or_default() += 1;
    }
    let expected: std::collections::BTreeMap<String, usize> = [
        ("CreateSandbox", 10),
        ("DeleteSandbox", 10),
        ("UpdateConfig", 10),
        ("unknown", 10),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(per_rpc, expected);
    // A full ledger keeps a denial for the summary instead of losing it.
    let e = env();
    e.ledger.fail_next_append(1);
    let _ = e.check(approve.clone(), user("oidc")).await;
    assert!(denials(&e).is_empty());
    e.clock.advance(Duration::from_secs(10));
    e.guard.flush();
    assert_eq!(denials(&e).len(), 1);
    assert_eq!(e.guard.denials_total(), 1);
}
