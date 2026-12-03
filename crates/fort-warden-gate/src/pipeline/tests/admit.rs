use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::{Actor, LedgerRecord, LedgerUnavailable, StreamRef};
use fort_core::ledger_payload::EntryBody;
use fort_core::reason::codes;
use fort_core::{Clock, SandboxId};

use super::support::{TOOLS_LIST, World, call, post, request};
use crate::test_support::{agent, sandbox};

/// Every `gate_overload` the ledger holds: stream and counts by code (window checked > 0).
fn overloads(w: &World) -> Vec<(StreamRef, BTreeMap<String, u32>)> {
    let summary = |r: &LedgerRecord| match r.body() {
        EntryBody::GateOverload(g) => {
            assert_eq!(r.actor(), &Actor::System {});
            let counts = g.counts_by_code.iter();
            Some((
                *r.stream(),
                counts.map(|(c, n)| (c.as_str().into(), *n)).collect(),
            ))
        }
        _ => None,
    };
    w.ledger.records().iter().filter_map(summary).collect()
}

fn counts(code: &str, n: u32) -> BTreeMap<String, u32> {
    BTreeMap::from([(code.to_owned(), n)])
}

// contract: ENF-022
#[tokio::test]
async fn enf_022_inflight_caps() {
    let w = World::build(Vec::new(), |c| c.max_inflight_total = 40).await;
    let cfg = w.gate.deps().config.clone();
    let adm = &w.gate.admission;
    assert_eq!(cfg.max_inflight_per_sandbox, 32);
    // 32 in flight for sandbox 1: its 33rd call is refused; another sandbox is admitted.
    let held: Vec<_> = (0..32)
        .map(|_| adm.admit(&sandbox(1), &cfg).unwrap())
        .collect();
    let overloaded = codes::FAIL_OVERLOADED;
    let overloaded = overloaded.as_str();
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, overloaded);
    let other = w.eval(post(2, TOOLS_LIST)).await;
    assert_eq!(other, codes::DENY_SANDBOX_UNKNOWN.as_str());
    // The total cap: 8 more in flight on other sandboxes reach 40; any sandbox is refused.
    let more: Vec<_> = (0..8)
        .map(|n| {
            adm.admit(&SandboxId::new(format!("s-{n}")).unwrap(), &cfg)
                .unwrap()
        })
        .collect();
    assert_eq!(w.eval(post(2, TOOLS_LIST)).await, overloaded);
    assert_eq!(adm.total.load(Ordering::SeqCst), 40);
    // Released, every slot comes back and the per-sandbox entries are gone.
    drop((held, more));
    assert_eq!(adm.total.load(Ordering::SeqCst), 0);
    assert!(adm.inflight.lock().unwrap().is_empty());
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, "allow");
    assert_eq!(adm.total.load(Ordering::SeqCst), 0);
    // The admitted decisions are recorded one by one (M04c); the refusals are not, but
    // summarised per agent stream, an unknown sandbox under `system`, each with its window.
    assert!(overloads(&w).is_empty());
    w.clock.advance(Duration::from_secs(3));
    w.gate.flush_overload();
    let got = overloads(&w);
    let want = vec![
        (StreamRef::System, counts(overloaded, 1)),
        (StreamRef::Agent(agent()), counts(overloaded, 1)),
    ];
    assert_eq!(got, want);
    for r in w.ledger.records() {
        if let EntryBody::GateOverload(g) = r.body() {
            assert_eq!(g.window_ms, 3000);
        }
    }
    // Nothing new: nothing written.
    w.gate.flush_overload();
    assert_eq!(overloads(&w).len(), 2);
}

// contract: ENF-022 (past 4,096 sandboxes the counts go to the system bucket)
#[tokio::test]
async fn enf_022_overload_counts_bounded() {
    let w = World::new().await;
    let adm = &w.gate.admission;
    let at = w.clock.monotonic();
    for n in 0..5000 {
        let id = SandboxId::new(format!("x-{n}")).unwrap();
        adm.count(&id, &codes::FAIL_OVERLOADED, at);
    }
    let overload = adm.overload.lock().unwrap();
    assert_eq!(overload.counts.len(), 4096);
    let system = overload.system.get(&codes::FAIL_OVERLOADED);
    assert_eq!(system, Some(&904));
}

// contract: LED-005
#[tokio::test]
async fn led_005_backpressure() {
    let w = World::new().await;
    w.ledger.set_backpressure(true);
    let body = call("list_deployments", "{}");
    let backpressure = codes::FAIL_LEDGER_BACKPRESSURE;
    let backpressure = backpressure.as_str();
    assert_eq!(w.eval(post(1, &body)).await, backpressure);
    assert_eq!(w.engine_calls(), 0, "refused before any step");
    assert_eq!(w.gate.admission.total.load(Ordering::SeqCst), 0);
    // The summary the ledger refuses is kept for the next flush.
    w.gate.flush_overload();
    assert!(overloads(&w).is_empty());
    w.ledger.set_backpressure(false);
    w.gate.flush_overload();
    let want = vec![(StreamRef::Agent(agent()), counts(backpressure, 1))];
    assert_eq!(overloads(&w), want);
    assert_eq!(w.eval(post(1, &body)).await, "allow");
}

// contract: LED-019
#[tokio::test]
async fn led_019_disk_critical_denies() {
    let w = World::new().await;
    w.ledger
        .fail_next_append_with(LedgerUnavailable::DiskCritical, 1);
    let body = call("list_deployments", "{}");
    let disk = codes::FAIL_LEDGER_DISK;
    let disk = disk.as_str();
    assert_eq!(w.eval(post(1, &body)).await, disk);
    assert_eq!(w.engine_calls(), 0);
    // A GET receive stream is refused the same way.
    w.ledger
        .fail_next_append_with(LedgerUnavailable::DiskCritical, 1);
    let get = request(sandbox(1), "", fort_core::gate::HttpMethod::Get);
    assert_eq!(w.eval(get).await, disk);
    assert_eq!(w.eval(post(1, &body)).await, "allow");
    w.gate.flush_overload();
    assert_eq!(
        overloads(&w),
        vec![(StreamRef::Agent(agent()), counts(disk, 2))]
    );
}
