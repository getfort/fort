use fort_core::approval::{Decision, GrantScope};
use fort_core::gate::ToolCallGate;
use fort_core::ledger::payload::{CallOmitted, EntryKind, McpItemKind, McpTransport};
use fort_core::ledger::{Actor, DecisionLayer, DecisionVerdict, StreamRef};
use fort_core::reason::{ReasonCode, codes};
use fort_warden_policy::{PolicyEngine, ReferenceEngine};

use super::super::FINISH_MARGIN;
use super::support::{World, batch_post, call, decisions, hash, last_decision, post, restart};
use crate::test_support::{agent, generation, sandbox};

// contract: LED-006
// contract: POL-010
#[tokio::test]
async fn led_006_gate_record_fields() {
    let w = World::new().await;
    let list = call("list_deployments", "{}");
    let scale = call(
        "scale_deployment",
        r#"{"name":"a","namespace":"b","replicas":3}"#,
    );
    let first = w
        .ask(batch_post(1, &[&list, &restart("api"), &scale]))
        .await;
    let (rec, m) = last_decision(&w);
    assert_eq!(rec.body().kind(), EntryKind::ToolCallDecided);
    assert_eq!(rec.stream(), &StreamRef::Agent(agent()));
    let (agent_id, sandbox_id) = (agent(), sandbox(1));
    let actor = Actor::Agent {
        agent_id,
        generation: generation(1),
        sandbox_id,
    };
    assert_eq!(rec.actor(), &actor);
    // The envelope: the combined verdict, the snapshot's bundle and engine, the rules' union
    // sorted, the approvals in item order.
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.layer, d.verdict),
        (DecisionLayer::FortGate, DecisionVerdict::Ask)
    );
    assert_eq!(d.reason_code, Some(ReasonCode::ask(first)));
    assert_eq!(
        (d.bundle_hash, &d.engine_id),
        (hash(), &ReferenceEngine.id())
    );
    let mut rules = d.rule_ids.clone();
    rules.sort();
    rules.dedup();
    assert_eq!((d.rule_ids.len(), &d.rule_ids), (3, &rules));
    assert_eq!((d.approval_ids.len(), d.approval_ids[0]), (2, first));
    assert!(d.grant_ids.is_empty());
    // The payload.
    assert_eq!(
        (m.request_id.as_str(), m.http_method.as_str()),
        ("r-1", "POST")
    );
    assert_eq!(m.sandbox_id, sandbox(1).to_string());
    assert_eq!(m.deployment_bundle_hash, Some(hash()));
    assert_eq!(
        (m.server.path.as_str(), m.transport),
        ("/tools/ops/mcp", McpTransport::Post)
    );
    assert_eq!(
        (m.mcp_revision.as_deref(), m.batch),
        (Some("2025-03-26"), true)
    );
    assert_eq!(m.grant_consumed_without_allow, None);
    // Three items: an allow, then two asks that opened approvals.
    let verdicts = [
        DecisionVerdict::Allow,
        DecisionVerdict::Ask,
        DecisionVerdict::Ask,
    ];
    assert_eq!(m.items.len(), 3);
    for (i, item) in m.items.iter().enumerate() {
        assert_eq!((usize::from(item.index), item.kind), (i, McpItemKind::Call));
        assert_eq!(
            (item.method.as_deref(), item.verdict),
            (Some("tools/call"), verdicts[i])
        );
        assert!(item.call_hash.is_some() && item.call_bytes.is_some() && item.call.is_some());
        assert_eq!(
            item.grant_hash.is_some(),
            i > 0,
            "a grant hash on asks only"
        );
        let approval = d.approval_ids.get(i.wrapping_sub(1)).copied();
        assert_eq!(
            (item.approval_id, item.reason_code.clone()),
            (approval, approval.map(ReasonCode::ask))
        );
        assert_eq!(item.rule_ids.len(), 1);
    }
    let call0 = m.items[0].call.as_ref().unwrap();
    assert_eq!(
        (call0.tool.as_str(), m.items[0].tool.as_deref()),
        ("list_deployments", Some("list_deployments"))
    );
    // The call is left out past `ledger.max_call_bytes`, or when arguments are not stored.
    for (max, store, omitted) in [
        (20, true, CallOmitted::TooLarge),
        (16_384, false, CallOmitted::Disabled),
    ] {
        let w = World::build(Vec::new(), |c| {
            (c.max_call_bytes, c.store_tool_arguments) = (max, store);
        })
        .await;
        assert_eq!(w.eval(post(1, &list)).await, "allow");
        let item = &last_decision(&w).1.items[0];
        assert_eq!(
            (item.call.is_none(), item.call_omitted),
            (true, Some(omitted))
        );
    }
}

// contract: ENF-011
#[tokio::test(start_paused = true)]
async fn late_consume_recorded() {
    // The deadline falls between `gate.store_timeout` and twice it.
    let w = World::build(Vec::new(), |c| c.deadline = c.store_timeout * 3 / 2).await;
    let id = w.ask(post(1, &restart("api"))).await;
    let g = w.decide(id, Decision::Approve, GrantScope::Once).await;
    // The consume commits, and answers after 2 × `gate.store_timeout`, past the deadline.
    *w.repos.delay.lock().unwrap() = w.gate.deps().config.store_timeout * 2;
    let timeout = codes::FAIL_TIMEOUT;
    assert_eq!(w.eval(post(1, &restart("api"))).await, timeout.as_str());
    w.gate.drain_late().await;
    let (rec, m) = last_decision(&w);
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.verdict, d.reason_code.as_ref()),
        (DecisionVerdict::Deny, Some(&timeout))
    );
    assert_eq!(d.grant_ids, Vec::from_iter(g));
    assert!(m.grant_consumed_without_allow.is_some());
    assert_eq!(w.grant_of(id).await.remaining_uses, 0);
}

// contract: LED-006 (design/02 §6.3: an answer the gate would give in its last instant before
// the deadline is a timeout, recorded with the grant it spent)
#[tokio::test(start_paused = true)]
async fn finish_margin_denies_near_deadline() {
    let w = World::build(Vec::new(), |c| c.store_timeout = c.deadline * 10).await;
    let id = w.ask(post(1, &restart("api"))).await;
    let g = w.decide(id, Decision::Approve, GrantScope::Once).await;
    // The consume commits and answers half the finish margin before the deadline.
    let deadline = w.gate.deps().config.deadline;
    *w.repos.delay.lock().unwrap() = deadline.checked_sub(FINISH_MARGIN / 2).unwrap();
    let timeout = codes::FAIL_TIMEOUT;
    assert_eq!(w.eval(post(1, &restart("api"))).await, timeout.as_str());
    w.gate.drain_late().await;
    let (rec, m) = last_decision(&w);
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.verdict, d.reason_code.as_ref()),
        (DecisionVerdict::Deny, Some(&timeout))
    );
    assert_eq!(d.grant_ids, Vec::from_iter(g));
    assert!(m.grant_consumed_without_allow.is_some());
    assert_eq!(w.grant_of(id).await.remaining_uses, 0);
}

// contract: ENF-011 (a caller dropped mid-decision loses no record)
#[tokio::test(start_paused = true)]
async fn dropped_evaluation_still_recorded() {
    let w = World::new().await;
    let id = w.ask(post(1, &restart("api"))).await;
    let g = w.decide(id, Decision::Approve, GrantScope::Once).await;
    let before = decisions(&w).len();
    let release = w.repos.stall();
    {
        let eval = w.gate.evaluate(post(1, &restart("api")));
        tokio::pin!(eval);
        tokio::select! {
            _ = &mut eval => panic!("the consume is held"),
            () = w.repos.started.notified() => {}
        }
    }
    // The decision goes on without its caller: past `gate.store_timeout` it denies, and its
    // record waits for the consume.
    tokio::time::sleep(w.gate.deps().config.store_timeout * 2).await;
    assert_eq!(decisions(&w).len(), before);
    release.notify_one();
    w.gate.drain_late().await;
    let records = decisions(&w);
    assert_eq!(records.len(), before + 1, "exactly one record");
    let (rec, m) = records.last().unwrap();
    let d = rec.decision().unwrap();
    assert_eq!(
        (d.grant_ids.clone(), d.reason_code.clone()),
        (Vec::from_iter(g), Some(codes::FAIL_STORE))
    );
    assert!(m.grant_consumed_without_allow.is_some());
}
