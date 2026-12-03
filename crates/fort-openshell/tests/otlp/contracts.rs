//! The card's contract tests: LED-004, LED-007, LED-011, LED-012 (LED-013 is in `limits`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::U53;
use fort_core::ledger::payload::{LossCause, LossSource, OcsfOrigin, Routing};
use fort_testkit::otlp::{
    AttrValue, BodySpec, HarnessOpts, OtlpHarness, RecordSpec, RequestSpec, ocsf_body, pb_bodies,
};
use tonic::Code;

use crate::support::*;

#[tokio::test(flavor = "multi_thread")]
async fn led_007_rejects_missing_bearer() {
    // contract: LED-007 (no, wrong or malformed bearer: UNAUTHENTICATED, before decoding)
    let h = harness(|o| o.ledger.otlp.max_message_bytes = 64 * 1024).await;
    let t = h.token.clone();
    let one = records(&["u1"]);
    let big = records(&[&"x".repeat(100_000)]);
    let cases = [
        (vec![], &one),
        (vec!["Bearer wrong".to_owned()], &one),
        (vec![format!("bearer {t}")], &one),
        (vec![format!("Bearer  {t}")], &one),
        (vec![format!("Bearer {t}"), format!("Bearer {t}")], &one),
        (vec![], &big),
    ];
    for (auth, spec) in cases {
        let err = h
            .client_with(&auth, false)
            .await
            .unwrap()
            .send(spec)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated, "{auth:?}");
        assert_eq!(err.message(), "bearer required");
    }
    assert!(h.all_evidence().await.is_empty());
    assert_eq!(h.receiver_counters.auth_failures.load(Ordering::SeqCst), 6);
    let sent = h.client().await.unwrap().send(&one).await.unwrap();
    assert!(!sent.partial_success);
    assert_eq!(ocsf_uids(&h.all_evidence().await), ["u1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn led_004_dedupe_replay() {
    // contract: LED-004 (one `ocsf` entry per metadata.uid: replays, concurrent copies, a
    // restart with an empty cache, and uids evicted from the cache)
    let capture = pb("c4r");
    let want = distinct_uids(&pb_bodies(&capture).unwrap());
    let n = u64::try_from(want.len()).unwrap();
    let h = harness(|_| {}).await;
    let mut c = h.client().await.unwrap();
    for _ in 0..3 {
        assert!(!c.send_pb(&capture).await.unwrap().partial_success);
    }
    let copies = (0..3).map(|_| {
        let (mut c, capture) = (c.clone(), capture.clone());
        tokio::spawn(async move { c.send_pb(&capture).await })
    });
    for copy in copies.collect::<Vec<_>>() {
        copy.await.unwrap().unwrap();
    }
    assert_eq!(ocsf_uids(&h.all_evidence().await), want);
    assert_eq!(h.ingest_counters.duplicates.load(Ordering::SeqCst), 5 * n);
    let store = Arc::clone(&h.store);
    h.stop().await;
    for cache in [100_000, 2] {
        let mut opts = HarnessOpts::default();
        opts.ledger.dedupe_cache_entries = cache;
        let h = OtlpHarness::start_on(Arc::clone(&store), opts)
            .await
            .unwrap();
        let mut c = h.client().await.unwrap();
        c.send_pb(&capture).await.unwrap();
        c.send_pb(&capture).await.unwrap();
        assert_eq!(ocsf_uids(&h.all_evidence().await), want, "cache {cache}");
        assert_eq!(h.ingest_counters.duplicates.load(Ordering::SeqCst), 2 * n);
        h.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn led_004_gap_to_loss() {
    // contract: LED-004 (gap records become `loss` entries with OpenShell's exact count)
    let capture = pb("h2");
    let h2_sandbox = "0a3a2cdd-7e32-4ffb-8bd0-6b50e5c1a551";
    let h = harness(|o| {
        o.index_entries = vec![indexed("sbx-a", "sbxa", 1), indexed(h2_sandbox, "sbxh", 2)];
    })
    .await;
    let mut c = h.client().await.unwrap();
    let gap = RequestSpec::ocsf(
        supervisor("sbx-a"),
        vec![RecordSpec::gap(12, 1_792_699_895_848)],
    );
    c.send(&gap).await.unwrap();
    let on_a = h.entries(&agent_stream(1)).await;
    let l = on_a.iter().filter_map(loss).collect::<Vec<_>>();
    assert_eq!(l.len(), 1);
    assert_eq!(
        (l[0].source, l[0].cause, l[0].origin, l[0].dropped.get()),
        (
            LossSource::OpenshellOtlp,
            LossCause::OpenshellReported,
            Some(OcsfOrigin::Supervisor),
            12
        )
    );
    assert_eq!(l[0].since_unix_ms.map(U53::get), Some(1_792_699_895_848));
    assert_eq!(l[0].sandbox_id.as_deref(), Some("sbx-a"));
    c.send_pb(&capture).await.unwrap();
    let on_b = h.entries(&agent_stream(2)).await;
    let dropped: Vec<_> = on_b
        .iter()
        .filter_map(loss)
        .map(|l| l.dropped.get())
        .collect();
    assert_eq!(dropped, [6512]);
    assert_eq!(on_b.iter().filter_map(ocsf).count(), 100);
    let mut from_gateway = vec![("service.name".to_owned(), s("openshell-gateway"))];
    from_gateway.push(("openshell.sandbox.id".into(), s("sbx-a")));
    c.send(&RequestSpec::ocsf(
        from_gateway,
        vec![RecordSpec::gap(3, 1)],
    ))
    .await
    .unwrap();
    let on_gateway = h.entries(&gateway()).await;
    let gl: Vec<_> = on_gateway
        .iter()
        .filter_map(loss)
        .map(|l| (l.origin, l.dropped.get()))
        .collect();
    assert_eq!(gl, [(Some(OcsfOrigin::Gateway), 3)]);
    assert_eq!(
        h.entries(&agent_stream(1)).await.len(),
        1,
        "nothing more on agent A"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_fixture_from_openshell() {
    // contract: LED-004 (the v0.1.5 captures map to the expected entries)
    let h = harness(|o| {
        o.index_entries = vec![
            indexed("6a9ab074-0866-4798-8e4e-01ce10a79c77", "sbxc4r", 1),
            indexed("22073cf7-5faf-4097-88b8-3e21a74bfa15", "sbxd3", 2),
            indexed("0a3a2cdd-7e32-4ffb-8bd0-6b50e5c1a551", "sbxh2", 3),
        ];
    })
    .await;
    let mut c = h.client().await.unwrap();
    let mut sent_bodies = Vec::new();
    for name in ["c4r", "d3", "h2"] {
        let capture = pb(name);
        sent_bodies.extend(pb_bodies(&capture).unwrap());
        assert!(
            !c.send_pb(&capture).await.unwrap().partial_success,
            "{name}"
        );
    }
    for name in [
        "misc-2004-none-denied-none",
        "misc-3002-none-denied-stale_identity",
        "misc-4002-credential-binding-denied-credential_endpoint_mismatch",
    ] {
        let spec = RequestSpec::from_fixture_json(&json(name));
        sent_bodies.extend(bodies(&spec));
        c.send(&spec).await.unwrap();
    }
    let entries = h.all_evidence().await;
    let hashes: std::collections::BTreeSet<_> =
        sent_bodies.iter().map(|b| sha(b.as_bytes())).collect();
    for p in entries.iter().filter_map(ocsf) {
        assert!(
            hashes.contains(&p.body_sha256),
            "{} kept its exact bytes",
            p.metadata_uid
        );
        assert_eq!(sha(p.body.0.as_bytes()), p.body_sha256);
    }
    let by_uid = |uid: &str| by_uid(&entries, uid);
    let (stream, deny) = by_uid("13249545-727e-4b27-afa5-1567bf335127");
    assert_eq!(stream, agent_stream(1));
    assert_eq!(
        deny.summary.firewall_rule_type.as_deref(),
        Some("middleware")
    );
    assert_eq!(deny.summary.reason_code_ref.as_deref(), Some("arc_deny_x"));
    let mcp = json("d3-4002-l7-mcp-denied-none");
    let (_, mcp) = by_uid(mcp["body"]["metadata"]["uid"].as_str().unwrap());
    assert_eq!(mcp.summary.firewall_rule_type.as_deref(), Some("l7-mcp"));
    assert_eq!(mcp.summary.reason_code_ref, None);
    let (stream, auth) = by_uid("1b3961c7-9665-4a5f-9436-a0732b8425f8");
    assert_eq!((stream, auth.routing), (gateway(), Routing::NoSandbox));
    insta::assert_snapshot!(snapshot(&entries));
}

#[tokio::test(flavor = "multi_thread")]
async fn led_011_ack_after_commit() {
    // contract: LED-011 (OK only after the commit; UNAVAILABLE until then; a retry commits once)
    let h = harness(|_| {}).await;
    let spec = records(&["a1", "a2"]);
    let mut c = h.client().await.unwrap();
    h.store.pause();
    for _ in 0..2 {
        let err = c.send(&spec).await.unwrap_err();
        assert_eq!(
            (err.code(), err.message()),
            (Code::Unavailable, "ledger busy")
        );
        assert!(
            h.all_evidence().await.is_empty(),
            "nothing stored before the commit"
        );
    }
    let dropped = tokio::time::timeout(Duration::from_millis(50), c.send(&spec)).await;
    assert!(dropped.is_err(), "the third request was dropped mid-await");
    h.store.resume();
    h.settled().await;
    assert!(!c.send(&spec).await.unwrap().partial_success);
    assert_eq!(ocsf_uids(&h.all_evidence().await), ["a1", "a2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_malformed_body() {
    // contract: LED-011 (bad records are accepted and committed as `loss`, never a failure or
    // a partial success)
    let h = harness(|o| o.ledger.ocsf_max_body_bytes = 4096).await;
    let mismatched = RecordSpec::ocsf(ocsf_body("m3")).attr("ocsf.class_uid", AttrValue::Int(1));
    let int_body = RecordSpec {
        body: BodySpec::Int(7),
        ..RecordSpec::ocsf("")
    };
    let big = format!("{}{}", ocsf_body("big"), " ".repeat(5000));
    let recs = vec![
        RecordSpec::ocsf(ocsf_body("ok1")),
        RecordSpec::ocsf("not json"),
        RecordSpec::ocsf(r#"{"class_uid":4002,"activity_id":1,"severity_id":1,"time":1}"#),
        mismatched,
        int_body,
        RecordSpec::ocsf(big),
        RecordSpec::ocsf(ocsf_body("ok2")),
    ];
    let sent = h
        .client()
        .await
        .unwrap()
        .send(&RequestSpec::ocsf(vec![], recs))
        .await
        .unwrap();
    assert!(!sent.partial_success);
    let entries = h.all_evidence().await;
    assert_eq!(ocsf_uids(&entries), ["ok1", "ok2"]);
    let losses: Vec<_> = entries
        .iter()
        .filter_map(loss)
        .map(|l| (l.source, l.cause, l.dropped.get(), l.sample_sha256))
        .collect();
    let first_bad = Some(sha(b"not json"));
    assert!(losses.contains(&(LossSource::FortIngest, LossCause::Malformed, 4, first_bad)));
    assert!(
        losses
            .iter()
            .any(|l| l.1 == LossCause::Oversized && l.2 == 1)
    );
    assert_eq!(losses.len(), 2);
    assert_eq!(
        h.receiver_counters.rejected_records.load(Ordering::SeqCst),
        5
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn led_012_unknown_sandbox() {
    // contract: LED-012 (every well-formed record is stored; unknown sandboxes go to `gateway`)
    let h = harness(|o| {
        o.index_entries = vec![indexed("sbx-a", "sbxa", 1), indexed("sbx-n", "named1", 3)];
    })
    .await;
    let mut c = h.client().await.unwrap();
    let rec = |uid: &str, extra: &str| {
        let b = ocsf_body(uid);
        RecordSpec::ocsf(format!("{}{extra}}}", &b[..b.len() - 1]))
    };
    let long = "x".repeat(200);
    let cases = [
        RequestSpec::ocsf(supervisor("sbx-x"), vec![rec("unknown", "")]),
        RequestSpec::ocsf(vec![], vec![rec("none", "")]),
        RequestSpec::ocsf(
            supervisor("sbx-y"),
            vec![rec("named", r#","container":{"name":"named1"}"#)],
        ),
        RequestSpec::ocsf(
            supervisor("sbx-a"),
            vec![rec("long", "").attr("openshell.sandbox.id", AttrValue::Str(long))],
        ),
    ];
    for spec in &cases {
        c.send(spec).await.unwrap();
    }
    let entries = h.all_evidence().await;
    let route = |uid: &str| {
        let (stream, p) = by_uid(&entries, uid);
        (stream, p.routing)
    };
    assert_eq!(route("unknown"), (gateway(), Routing::UnknownSandbox));
    assert_eq!(route("none"), (gateway(), Routing::NoSandbox));
    assert_eq!(route("named"), (agent_stream(3), Routing::SandboxName));
    assert_eq!(route("long"), (agent_stream(1), Routing::ResourceAttribute));
    assert_eq!(h.ingest_counters.unknown_sandbox.load(Ordering::SeqCst), 1);
}
