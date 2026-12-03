use fort_core::approval::{Decision, GrantScope};
use fort_core::gate::{GateDecision, ToolCallGate};
use proptest::prelude::*;

use super::support::{World, batch_post, call, decisions, post, restart};

/// One batch item: `None` an allow, `Some(None)` a deny, `Some(Some(granted))` an ask with or
/// without a `once` grant.
type Kind = Option<Option<bool>>;

/// Runs one batch and checks it against the policy: never weaker (the first deny, else ask
/// unless every ask had a grant), and grants consumed all or none (ENF-017).
async fn check(kinds: Vec<Kind>) {
    let w = World::new().await;
    let (mut grants, mut items) = (Vec::new(), Vec::new());
    for (i, k) in kinds.iter().enumerate() {
        let body = match k {
            None => call("list_deployments", "{}"),
            Some(None) => call(
                "delete_pod",
                &format!(r#"{{"name":"p{i}","namespace":"x"}}"#),
            ),
            Some(Some(_)) => restart(&format!("d{i}")),
        };
        if *k == Some(Some(true)) {
            let id = w.ask(post(1, &body)).await;
            w.decide(id, Decision::Approve, GrantScope::Once).await;
            grants.push(id);
        }
        items.push(body);
    }
    let items: Vec<&str> = items.iter().map(String::as_str).collect();
    let before = decisions(&w).len();
    let d = w.gate.evaluate(batch_post(1, &items)).await;
    let asks = kinds.iter().filter(|k| matches!(k, Some(Some(_)))).count();
    let denied = kinds.contains(&Some(None));
    let consumed = !denied && asks == grants.len();
    match d {
        _ if denied => assert_eq!(d.code().unwrap().as_str(), "arc_deny_delete_forbidden"),
        GateDecision::Allow { stamp: Some(_) } => assert!(consumed),
        GateDecision::Ask { .. } => assert!(!consumed),
        d => panic!("{d:?}"),
    }
    for g in &grants {
        let left = w.grant_of(*g).await.remaining_uses;
        assert_eq!(left, u32::from(!consumed), "all or none");
    }
    let records = decisions(&w);
    assert_eq!(records.len(), before + 1);
    let used = &records[before].0.decision().unwrap().grant_ids;
    assert_eq!(used.len(), if consumed { grants.len() } else { 0 });
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    // contract: ENF-017
    #[test]
    fn enf_017_batch_grants_property(
        kinds in proptest::collection::vec(any::<Option<Option<bool>>>(), 1..=8),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(check(kinds));
    }
}
