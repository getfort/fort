//! `ExportLedger`: through `router()` (chunks, offline verification, project filter, a slow
//! client), and its blocking tasks directly (a client that goes away while the export waits).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use fort_core::identity::{Permission, Scope};
use fort_core::ledger::payload::ExportId;
use fort_core::ledger::{Actor, Seq, StreamId, Via};
use fort_ledger::export::{ExportDeps, ExportOut, ExportRequest, ExportedBy, export};
use fort_ledger::verify::verify_tar_bytes;
use fort_proto::v1::{ExportLedgerRequest, ExportLedgerResponse};
use fort_store::repos::LedgerRepo;
use serde_json::Value;
use tonic::codegen::tokio_stream::StreamExt as _;

use super::super::ledger_fixture_tests::{
    EXPORT, WAIT, World, billing_agent, gateway, manifest_streams, member, ocsf, sre_agent,
    sre_tools, system, world,
};
use super::{CHUNK, run};
use crate::authz::test_support::{BILLING, SRE, project};

/// The archive `caller`'s export of `req` streams, and its chunk sizes.
async fn exported(
    w: &World,
    caller: u8,
    req: &ExportLedgerRequest,
    pause: Duration,
) -> (Vec<u8>, Vec<usize>) {
    let chunks = w
        .call::<ExportLedgerResponse>(caller, EXPORT, req, pause)
        .await;
    let chunks = chunks.unwrap();
    let sizes = chunks.iter().map(|c| c.data.len()).collect();
    (chunks.into_iter().flat_map(|c| c.data).collect(), sizes)
}

fn request(streams: Vec<StreamId>) -> ExportRequest {
    ExportRequest {
        export_id: ExportId::parse_upper("01JB2M00000000000000000000").unwrap(),
        streams,
        from: None,
        to: None,
        created_by: ExportedBy {
            actor: Actor::System {},
            via: Via::Cli,
        },
        fort_version: "0.1.0".to_owned(),
        openshell_version: "v0.1.5".to_owned(),
        ledger_schema_version: 1,
    }
}

/// The checkpoint seq of the last line of `stream`'s checkpoint file.
fn last_checkpoint(tar: &[u8], stream: &StreamId) -> u64 {
    let name = stream.as_str().replace(':', "-");
    let file = member(tar, &format!("checkpoints/{name}.jsonl"));
    let last = file
        .split(|b| *b == b'\n')
        .rfind(|l| !l.is_empty())
        .unwrap();
    let v: Value = serde_json::from_slice(last).unwrap();
    v["checkpoint"]["seq"].as_u64().unwrap()
}

// contract: LED-014 (the RPC's chunks, each at most 64 KiB, join into an export the offline
// verifier accepts; every stream ends on a signed checkpoint at its exported head; its streams
// are what a direct export of the same ledger lists)
#[tokio::test]
async fn led_014_online_export_matches_offline() {
    let w = world().await;
    w.grant(2, Permission::LedgerExport, Scope::Global);
    let (tar, sizes) = exported(&w, 2, &ExportLedgerRequest::default(), Duration::ZERO).await;
    assert!(sizes.iter().all(|n| (1..=CHUNK).contains(n)), "{sizes:?}");
    let report = verify_tar_bytes(&tar, &[w.key.verifying_key()], None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());
    let online = manifest_streams(&tar);
    let all = [
        billing_agent(),
        sre_agent(),
        gateway(),
        system(),
        sre_tools(),
    ];
    assert_eq!(online.len(), all.len());
    for s in &all {
        let m = &online[s.as_str()];
        assert_eq!(
            last_checkpoint(&tar, s),
            m["to_seq"].as_u64().unwrap(),
            "{s}"
        );
    }
    assert_eq!(w.exported().await, 1);
    // `system` moved on (`ledger_exported`): its exported head is a stored checkpoint.
    let sys = &online["system"];
    let at = Seq::new(sys["to_seq"].as_u64().unwrap()).unwrap();
    let stored = w.store.checkpoints(&system(), at, at).await.unwrap();
    assert_eq!(
        stored[0].head_hash.to_string(),
        sys["head_hash"].as_str().unwrap()
    );
    let mut direct = Vec::new();
    let deps = ExportDeps {
        repo: w.store.as_ref(),
        sink: &w.writer,
        key: &w.key,
        clock: &w.clock,
        timeout: WAIT,
    };
    export(&deps, &request(all.to_vec()), ExportOut::Tar(&mut direct))
        .await
        .unwrap();
    let mut offline = manifest_streams(&direct);
    offline.remove("system");
    let mut online = online;
    online.remove("system");
    assert_eq!(online, offline);
}

// A caller allowed in two projects who asks for one gets only that project's streams, and
// never `system` or `gateway`.
#[tokio::test]
async fn ledger_export_project_filter() {
    let w = world().await;
    for p in [SRE, BILLING] {
        w.grant(1, Permission::LedgerExport, Scope::Project(project(p)));
    }
    let req = ExportLedgerRequest {
        project_id: "sre".into(),
        ..ExportLedgerRequest::default()
    };
    let (tar, _) = exported(&w, 1, &req, Duration::ZERO).await;
    let streams: Vec<String> = manifest_streams(&tar).into_keys().collect();
    assert_eq!(streams, [sre_agent().to_string(), sre_tools().to_string()]);
    let (all, _) = exported(&w, 1, &ExportLedgerRequest::default(), Duration::ZERO).await;
    assert_eq!(
        manifest_streams(&all).len(),
        3,
        "both projects' streams, no global ones"
    );
    assert_eq!(w.exported().await, 2);
}

// A small archive (it fits in the queues) whose stream is dropped while the export's last
// `flush()` waits records nothing, and both blocking tasks end; a completed one records one.
#[tokio::test(flavor = "multi_thread")]
async fn ledger_export_cancel_records_nothing() {
    let w = world().await;
    let api = w.deps.ledger.clone().unwrap();
    let running = run(api.clone(), request(vec![sre_tools()]));
    let flushing = async {
        while !running.chunks.hs.counts.lock().unwrap().flushing {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(WAIT, flushing).await.unwrap();
    drop(running.chunks);
    tokio::time::timeout(WAIT, running.export)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(WAIT, running.bridge)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(w.exported().await, 0);

    let mut done = run(api, request(vec![sre_tools()]));
    let mut items = 0;
    while let Some(item) = done.chunks.next().await {
        assert!(item.is_ok());
        items += 1;
    }
    assert!(items >= 1);
    tokio::time::timeout(WAIT, done.export)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(w.exported().await, 1);
}

// An export of more than the queues hold, read slowly through the router on a current-thread
// runtime: no blocking call panics inside the runtime, and it completes, though the client
// pauses longer than the durable-write timeout (which never bounds delivery).
#[tokio::test]
async fn ledger_export_bridge_no_panic() {
    let mut w = world().await;
    if let Some(api) = w.deps.ledger.as_mut() {
        api.durable_timeout = Duration::from_millis(200);
    }
    let text = "y".repeat(32 * 1024);
    let big = (0..20).map(|i| ocsf(&format!("b{i}"), &text)).collect();
    w.add(&sre_agent(), big).await;
    w.grant(2, Permission::LedgerExport, Scope::Global);
    let req = ExportLedgerRequest {
        stream_ids: vec![sre_agent().to_string()],
        ..ExportLedgerRequest::default()
    };
    let (tar, sizes) = exported(&w, 2, &req, Duration::from_millis(100)).await;
    assert!(sizes.len() > 6, "{sizes:?}");
    let report = verify_tar_bytes(&tar, &[w.key.verifying_key()], None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());
    assert_eq!(w.exported().await, 1);
}
