//! `LedgerService`'s unary RPCs through `router()`: the authz layer, then the handlers over a
//! real writer's ledger on `FakeStore`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::identity::{Permission, Scope};
use fort_core::ledger::StreamId;
use fort_proto::v1::{
    ErrorCode, ExportLedgerRequest, ExportLedgerResponse, GetCheckpointRequest,
    GetCheckpointResponse, ListStreamsRequest, ListStreamsResponse, QueryLedgerRequest,
    QueryLedgerResponse, VerifyRangeRequest, VerifyRangeResponse, VerifyReport,
};
use prost::Message as _;
use tonic::{Code, Status};

use super::super::ledger_fixture_tests::{
    CHECKPOINT, EXPORT, LIST, QUERY, VERIFY, World, billing_agent, gateway, loss, ocsf, sre_agent,
    sre_tools, system, world,
};
use crate::RESPONSE_LIMIT;
use crate::authz::decode::fingerprint;
use crate::authz::test_support::{BILLING, BILLING_AGENT, SRE, UNKNOWN_AGENT, project};
use crate::error::tests::detail_of;
use crate::pagination::PageCursor;

async fn list(
    w: &World,
    caller: u8,
    req: ListStreamsRequest,
) -> Result<ListStreamsResponse, Status> {
    w.unary(caller, LIST, &req).await
}

async fn query(
    w: &World,
    caller: u8,
    req: &QueryLedgerRequest,
) -> Result<QueryLedgerResponse, Status> {
    w.unary(caller, QUERY, req).await
}

async fn verify(w: &World, s: &StreamId, from: u64, to: u64) -> Result<VerifyReport, Status> {
    let req = VerifyRangeRequest {
        stream_id: s.to_string(),
        from_seq: from,
        to_seq: to,
    };
    let resp: VerifyRangeResponse = w.unary(2, VERIFY, &req).await?;
    Ok(resp.report.unwrap())
}

/// How many findings of `report` have `code`.
fn count(report: &VerifyReport, code: &str) -> usize {
    report.findings.iter().filter(|f| f.code == code).count()
}

fn ids(r: &ListStreamsResponse) -> Vec<String> {
    r.streams.iter().map(|s| s.stream_id.clone()).collect()
}

fn ids_of(streams: &[StreamId]) -> Vec<String> {
    streams.iter().map(ToString::to_string).collect()
}

fn on(streams: &[StreamId]) -> QueryLedgerRequest {
    QueryLedgerRequest {
        stream_ids: ids_of(streams),
        ..QueryLedgerRequest::default()
    }
}

fn code_of(st: &Status) -> (Code, ErrorCode) {
    (st.code(), detail_of(st).code())
}

/// Every page of `req` for `caller`, from `token`.
async fn walk(w: &World, caller: u8, mut req: QueryLedgerRequest) -> Vec<(String, u64)> {
    let mut seen = Vec::new();
    loop {
        let page = query(w, caller, &req).await.unwrap();
        seen.extend(page.entries.iter().map(|e| (e.stream_id.clone(), e.seq)));
        if page.next_page_token.is_empty() {
            return seen;
        }
        req.page_token = page.next_page_token;
    }
}

// contract: API-004 (without explicit streams a project-scoped caller sees only its projects'
// agent and tool streams, never system or gateway, filtered before paging; an explicit stream
// it may not read is PERMISSION_DENIED, never dropped)
#[tokio::test]
async fn api_004_ledger_streams_filtered() {
    let w = world().await;
    w.grant(1, Permission::LedgerRead, Scope::Project(project(SRE)));
    let mine = ids_of(&[sre_agent(), sre_tools()]);
    let all = list(&w, 1, ListStreamsRequest::default()).await.unwrap();
    assert_eq!(ids(&all), mine);
    assert_eq!(all.streams[0].loss_records, 3);
    assert_eq!(all.streams[0].last_seq, 3);
    // `agent:<billing>` sorts first: page 1 is still full of readable rows.
    let two = ListStreamsRequest {
        page_size: 2,
        ..ListStreamsRequest::default()
    };
    let page = list(&w, 1, two).await.unwrap();
    assert_eq!(
        (ids(&page), page.next_page_token.as_str()),
        (mine.clone(), "")
    );
    let mut one = ListStreamsRequest {
        page_size: 1,
        ..ListStreamsRequest::default()
    };
    let first = list(&w, 1, one.clone()).await.unwrap();
    one.page_token = first.next_page_token.clone();
    let second = list(&w, 1, one).await.unwrap();
    assert_eq!([ids(&first), ids(&second)].concat(), mine);
    assert!(!first.next_page_token.is_empty() && second.next_page_token.is_empty());

    let entries = walk(&w, 1, QueryLedgerRequest::default()).await;
    let streams: BTreeSet<String> = entries.iter().map(|(s, _)| s.clone()).collect();
    assert_eq!(
        (entries.len(), streams.into_iter().collect::<Vec<_>>()),
        (5, mine.clone())
    );
    for denied in [billing_agent(), system(), gateway()] {
        let st = query(&w, 1, &on(&[sre_agent(), denied.clone()]))
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "{denied}");
        let missing = &detail_of(&st).missing_permissions[0];
        assert_eq!(missing.object, format!("stream {denied}"));
        assert_eq!(missing.permission, "ledger:read");
    }
    let shorthand = QueryLedgerRequest {
        agent_id: BILLING_AGENT.into(),
        ..QueryLedgerRequest::default()
    };
    let st = query(&w, 1, &shorthand).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    // API-010: an unknown agent's stream is NOT_FOUND only for a global reader.
    let unknown = StreamId::new(format!("agent:{UNKNOWN_AGENT}")).unwrap();
    let st = query(&w, 1, &on(std::slice::from_ref(&unknown)))
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    w.grant(2, Permission::LedgerRead, Scope::Global);
    let st = query(&w, 2, &on(&[unknown])).await.unwrap_err();
    assert_eq!(st.code(), Code::NotFound);
    let every = list(&w, 2, ListStreamsRequest::default()).await.unwrap();
    assert_eq!(every.streams.len(), 5);
}

// contract: API-004 (owner decision on #137: an explicit project_id outside the caller's
// scope is refused by the shared layer, on every list RPC of the service)
#[tokio::test]
async fn api_004_ledger_foreign_project_filter() {
    let w = world().await;
    for p in [Permission::LedgerRead, Permission::LedgerExport] {
        w.grant(1, p, Scope::Project(project(SRE)));
    }
    let billing = || "billing".to_owned();
    let lists = ListStreamsRequest {
        project_id: billing(),
        ..ListStreamsRequest::default()
    };
    let st = list(&w, 1, lists).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    let q = QueryLedgerRequest {
        project_id: billing(),
        ..QueryLedgerRequest::default()
    };
    assert_eq!(
        query(&w, 1, &q).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let ex = ExportLedgerRequest {
        project_id: billing(),
        ..ExportLedgerRequest::default()
    };
    let st = w
        .call::<ExportLedgerResponse>(1, EXPORT, &ex, Duration::ZERO)
        .await;
    assert_eq!(st.unwrap_err().code(), Code::PermissionDenied);
    assert_eq!(w.exported().await, 0);
    // Its own project lists that project's streams only.
    let sre = ListStreamsRequest {
        project_id: "sre".into(),
        ..ListStreamsRequest::default()
    };
    let got = list(&w, 1, sre).await.unwrap();
    assert_eq!(ids(&got), ids_of(&[sre_agent(), sre_tools()]));
    // A global reader's explicit stream outside project_id is INVALID_ARGUMENT.
    w.grant(2, Permission::LedgerRead, Scope::Global);
    let outside = QueryLedgerRequest {
        project_id: "sre".into(),
        ..on(&[system()])
    };
    let st = query(&w, 2, &outside).await.unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
}

// design/04 §7.2: a page token is bound to its method and filter; a malformed one is
// INVALID_ARGUMENT; one that parses only pages through streams the caller may read.
#[tokio::test]
async fn query_token_filter_bound() {
    let w = world().await;
    w.grant(1, Permission::LedgerRead, Scope::Project(project(SRE)));
    w.grant(2, Permission::LedgerRead, Scope::Global);
    let req = QueryLedgerRequest {
        page_size: 1,
        ..QueryLedgerRequest::default()
    };
    let token = query(&w, 1, &req).await.unwrap().next_page_token;
    assert!(!token.is_empty());
    let invalid = (Code::InvalidArgument, ErrorCode::PageTokenInvalid);
    let other_filter = QueryLedgerRequest {
        kinds: vec!["loss".into()],
        page_token: token.clone(),
        ..req.clone()
    };
    let st = query(&w, 1, &other_filter).await.unwrap_err();
    assert_eq!(code_of(&st), invalid);
    let other_method = ListStreamsRequest {
        page_token: token,
        ..ListStreamsRequest::default()
    };
    assert_eq!(
        code_of(&list(&w, 1, other_method).await.unwrap_err()),
        invalid
    );
    let fp = fingerprint("fort.v1.QueryLedgerRequest", &req.encode_to_vec()).unwrap();
    let forged = |last_key: &str| PageCursor {
        method: QUERY.to_owned(),
        fingerprint: fp,
        last_key: last_key.to_owned(),
    };
    for bad in ["!!not base64!!".to_owned()]
        .into_iter()
        .chain(["x:1", "s:0", "s:01", "m:", "s:1"].map(|k| forged(k).encode()))
    {
        let r = QueryLedgerRequest {
            page_token: bad.clone(),
            ..req.clone()
        };
        let st = query(&w, 1, &r).await.unwrap_err();
        assert_eq!(code_of(&st), invalid, "{bad}");
    }
    // A global reader's token for the same request parses: it pages only through `sre`.
    let foreign = query(&w, 2, &req).await.unwrap().next_page_token;
    let resumed = QueryLedgerRequest {
        page_token: foreign,
        ..req.clone()
    };
    let seen = walk(&w, 1, resumed).await;
    let mine = ids_of(&[sre_agent(), sre_tools()]);
    assert!(
        !seen.is_empty() && seen.iter().all(|(s, _)| mine.contains(s)),
        "{seen:?}"
    );
}

/// The page order comes from the request, not from how many streams the caller can see: one
/// visible stream without a named one still pages in `(ts, stream, seq)` order, so its token
/// survives a second stream appearing; a named stream pages by seq.
#[tokio::test]
async fn query_mode_from_request() {
    let w = world().await;
    w.grant(1, Permission::LedgerRead, Scope::Project(project(BILLING)));
    let last_key = |req: &QueryLedgerRequest, token: &str| {
        let fp = fingerprint("fort.v1.QueryLedgerRequest", &req.encode_to_vec()).unwrap();
        PageCursor::decode(token, QUERY, fp).unwrap().unwrap()
    };
    let unnamed = QueryLedgerRequest {
        page_size: 1,
        ..QueryLedgerRequest::default()
    };
    let page = query(&w, 1, &unnamed).await.unwrap();
    assert_eq!(
        ids(&list(&w, 1, ListStreamsRequest::default()).await.unwrap()).len(),
        1
    );
    assert!(last_key(&unnamed, &page.next_page_token).starts_with("m:"));
    let named = QueryLedgerRequest {
        page_size: 1,
        ..on(&[billing_agent()])
    };
    let page = query(&w, 1, &named).await.unwrap();
    assert!(last_key(&named, &page.next_page_token).starts_with("s:"));
}

// ENF-011: a store that fails answers an error, never an empty page or report; without a
// ledger every RPC is LEDGER_UNAVAILABLE; no message holds entry content.
#[tokio::test]
async fn ledger_store_errors_fail_closed() {
    let w = world().await;
    w.add(&sre_agent(), vec![ocsf("u-secret", "SECRET-BODY")])
        .await;
    w.grant(2, Permission::LedgerRead, Scope::Global);
    w.grant(2, Permission::LedgerExport, Scope::Global);
    w.repo.fail.store(true, Ordering::SeqCst);
    let cp = GetCheckpointRequest {
        stream_id: sre_agent().to_string(),
        seq: 0,
    };
    let fails = [
        query(&w, 2, &on(&[sre_agent()])).await.unwrap_err(),
        query(&w, 2, &QueryLedgerRequest::default())
            .await
            .unwrap_err(),
        list(&w, 2, ListStreamsRequest::default())
            .await
            .unwrap_err(),
        w.unary::<GetCheckpointResponse>(2, CHECKPOINT, &cp)
            .await
            .unwrap_err(),
        verify(&w, &sre_agent(), 0, 0).await.unwrap_err(),
        w.call::<ExportLedgerResponse>(2, EXPORT, &ExportLedgerRequest::default(), Duration::ZERO)
            .await
            .unwrap_err(),
    ];
    for st in &fails {
        assert_eq!(code_of(st), (Code::Internal, ErrorCode::Internal));
        let d = detail_of(st);
        assert!(!st.message().contains("SECRET") && !format!("{d:?}").contains("SECRET"));
    }
    assert_eq!(w.exported().await, 0);
    w.repo.fail.store(false, Ordering::SeqCst);
    let mut unwired = w.deps.clone();
    unwired.ledger = None;
    let w = World { deps: unwired, ..w };
    let unavailable = (Code::Unavailable, ErrorCode::LedgerUnavailable);
    let st = query(&w, 2, &QueryLedgerRequest::default())
        .await
        .unwrap_err();
    assert_eq!(code_of(&st), unavailable);
    assert_eq!(
        code_of(&verify(&w, &sre_agent(), 0, 0).await.unwrap_err()),
        unavailable
    );
}

// design/06 §2.1: a page with bodies stops under the 4 MiB response limit with a token, and the
// next page continues without loss or repeat (one stream, and several).
#[tokio::test(flavor = "multi_thread")]
async fn ledger_query_page_under_response_limit() {
    let w = world().await;
    let text = "x".repeat(96 * 1024);
    let big = (0..60).map(|i| ocsf(&format!("u{i}"), &text)).collect();
    w.add(&sre_agent(), big).await;
    w.grant(2, Permission::LedgerRead, Scope::Global);
    for streams in [vec![sre_agent()], vec![sre_agent(), sre_tools()]] {
        let mut req = QueryLedgerRequest {
            include_body: true,
            page_size: 1000,
            ..on(&streams)
        };
        let first = query(&w, 2, &req).await.unwrap();
        assert!(first.encoded_len() <= RESPONSE_LIMIT);
        assert!(!first.next_page_token.is_empty() && first.entries.len() < 63);
        assert!(first.entries.iter().all(|e| !e.body_elided));
        req.page_token = first.next_page_token.clone();
        let mut seen: Vec<_> = first
            .entries
            .iter()
            .map(|e| (e.stream_id.clone(), e.seq))
            .collect();
        seen.extend(walk(&w, 2, req).await);
        let unique: BTreeSet<_> = seen.iter().cloned().collect();
        let total = 63 + if streams.len() == 2 { 2 } else { 0 };
        assert_eq!((seen.len(), unique.len()), (total, total));
    }
    // Elided, one page holds them all.
    let elided = query(&w, 2, &on(&[sre_agent()])).await.unwrap();
    assert_eq!(elided.entries.len(), 63);
    assert!(elided.entries[3].body_elided && elided.entries[3].entry_json.contains(r#""body":"""#));
}

// design/04 §3.12: 0 is the first seq and the head; bad bounds are INVALID_ARGUMENT; a report
// over the finding limit is RESOURCE_EXHAUSTED with a fixed message, never cut short.
#[tokio::test(flavor = "multi_thread")]
async fn ledger_verify_range_bounds_and_size() {
    let w = world().await;
    w.grant(2, Permission::LedgerRead, Scope::Global);
    let whole = verify(&w, &sre_agent(), 0, 0).await.unwrap();
    assert_eq!(whole, verify(&w, &sre_agent(), 1, 3).await.unwrap());
    assert!(whole.valid && whole.entries_checked == 3);
    assert_eq!(count(&whole, "loss_recorded"), 3);
    for (from, to, field) in [(3, 2, "from_seq"), (1, 4, "to_seq")] {
        let st = verify(&w, &sre_agent(), from, to).await.unwrap_err();
        assert_eq!(st.code(), Code::InvalidArgument);
        assert_eq!(detail_of(&st).field_violations[0].field, field);
    }
    for _ in 0..6 {
        w.add(&billing_agent(), (0..500).map(|_| loss()).collect())
            .await;
    }
    let st = verify(&w, &billing_agent(), 0, 0).await.unwrap_err();
    let d = detail_of(&st);
    assert_eq!(
        (st.code(), d.code(), d.reason.as_str()),
        (
            Code::ResourceExhausted,
            ErrorCode::PayloadTooLarge,
            "too_many_findings"
        )
    );
    let said: usize = st.message()["the range has ".len()..]
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(said >= 3003, "{}", st.message());
    assert!(st.message().contains("(valid: true)") && st.message() == d.message);
    let narrow = verify(&w, &billing_agent(), 1, 100).await.unwrap();
    assert_eq!(
        (narrow.entries_checked, count(&narrow, "loss_recorded")),
        (100, 100)
    );
}
