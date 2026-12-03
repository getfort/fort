use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{SealedEntry, StreamId};
use fort_store::repos::LedgerRepo;
use fort_store::types::{AppendBatch, EntryQuery, PageToken};
use serde_json::Value;

use super::fixture::{Fx, agent, loss, ocsf, other, seq, system};
use super::*;

fn unlimited() -> SizeBudget<'static> {
    SizeBudget {
        max: usize::MAX,
        size: &|_| Ok(1),
    }
}

fn filter(streams: &[StreamId], descending: bool) -> QueryFilter {
    QueryFilter {
        streams: streams.to_vec(),
        one_stream: streams.len() == 1,
        descending,
        ..QueryFilter::default()
    }
}

/// Every page to the end, each cursor sent through its wire form; and how many pages.
async fn all_pages(
    q: &LedgerQuery<'_>,
    f: &QueryFilter,
    limit: u32,
    budget: &SizeBudget<'_>,
) -> (Vec<SealedEntry>, u32) {
    let (mut out, mut after, mut pages) = (Vec::new(), None, 0);
    loop {
        let (page, next) = q.entries(f, after.as_ref(), limit, budget).await.unwrap();
        out.extend(page);
        pages += 1;
        match next {
            Some(c) => after = Some(Cursor::parse(&c.encode()).unwrap()),
            None => return (out, pages),
        }
    }
}

fn seqs(v: &[SealedEntry]) -> Vec<u64> {
    v.iter().map(|e| e.core.seq.get()).collect()
}

fn keys(v: &[SealedEntry]) -> Vec<(StreamId, u64)> {
    v.iter()
        .map(|e| (e.core.stream_id.clone(), e.core.seq.get()))
        .collect()
}

#[tokio::test]
async fn query_single_stream_seq_order() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 9);
    fx.step(-60_000);
    // Seqs 10..=20 are timestamped before 1..=9: seq order is not time order.
    fx.add(&agent(), 11);
    fx.add(&other(), 3);
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let (up, _) = all_pages(&q, &filter(&[agent()], false), 7, &unlimited()).await;
    assert_eq!(seqs(&up), (1..=20).collect::<Vec<_>>());
    let (down, _) = all_pages(&q, &filter(&[agent()], true), 7, &unlimited()).await;
    assert_eq!(seqs(&down), (1..=20).rev().collect::<Vec<_>>());
    let mut f = filter(&[agent()], false);
    f.from_seq = Some(seq(15));
    assert_eq!(
        seqs(&all_pages(&q, &f, 4, &unlimited()).await.0),
        vec![15, 16, 17, 18, 19, 20]
    );
    // The same data read through several streams lists by time (design/04 §4): the repository's
    // own order, in which the agent's later entries (seqs 10..) come before its earlier ones.
    let (mixed, _) = all_pages(&q, &filter(&[agent(), other()], false), 7, &unlimited()).await;
    let both = EntryQuery {
        streams: Some(vec![agent(), other()]),
        limit: 1_000,
        ..EntryQuery::default()
    };
    let want = fx.repo.store.query(&both).await.unwrap().entries;
    assert_eq!(keys(&mixed), keys(&want));
    let agent_seqs: Vec<u64> = keys(&mixed)
        .into_iter()
        .filter_map(|(s, n)| (s == agent()).then_some(n))
        .collect();
    assert_eq!(agent_seqs.first(), Some(&10), "later entries list first");
    assert_ne!(agent_seqs, (1..=20).collect::<Vec<_>>());

    // The budget ends a page before the entry that does not fit; the next starts after it.
    let small = SizeBudget {
        max: 3,
        size: &|_| Ok(1),
    };
    let page = q
        .entries(&filter(&[agent()], false), None, 10, &small)
        .await;
    let (page, next) = page.unwrap();
    assert_eq!(
        (seqs(&page), next),
        (vec![1, 2, 3], Some(Cursor::Seq { seq: seq(3) }))
    );
    let none = SizeBudget {
        max: 0,
        size: &|_| Ok(1),
    };
    let alone = q.entries(&filter(&[agent()], false), None, 10, &none).await;
    assert!(matches!(alone, Err(QueryError::TooLarge)));
    let mixed = Cursor::Mixed {
        token: PageToken::from_wire("x"),
    };
    let wrong = q
        .entries(&filter(&[agent()], false), Some(&mixed), 10, &unlimited())
        .await;
    assert!(matches!(wrong, Err(QueryError::BadCursor)));
    sparse_filter().await;
}

async fn sparse_filter() {
    // A sparse filter scans at most SCAN_CAP seqs a page, and still returns a cursor.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 12_000);
    fx.push(&agent(), loss(1));
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let mut f = filter(&[agent()], false);
    f.kinds = vec![EntryKind::Loss];
    let (page, next) = q.entries(&f, None, 100, &unlimited()).await.unwrap();
    assert!(page.is_empty());
    assert_eq!(next, Some(Cursor::Seq { seq: seq(SCAN_CAP) }));
    let (page, next) = q
        .entries(&f, next.as_ref(), 100, &unlimited())
        .await
        .unwrap();
    assert_eq!((seqs(&page), next), (vec![12_001], None));
    f.descending = true;
    let (page, next) = q.entries(&f, None, 100, &unlimited()).await.unwrap();
    assert_eq!(
        (seqs(&page), next),
        (vec![12_001], Some(Cursor::Seq { seq: seq(2_002) }))
    );
}

#[tokio::test]
async fn query_body_elided() {
    let mut fx = Fx::new().await;
    let at = fx.push(&agent(), ocsf("u-1"));
    let plain = fx.push(&agent(), loss(2));
    fx.commit().await;
    let e = fx.entry(&agent(), at).await;
    let (text, elided) = elide_body(&e).unwrap();
    assert!(elided);
    assert!(jcs::is_canonical(text.as_bytes()));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["payload"]["body"], "");
    assert_eq!(v["payload"]["metadata_uid"], "u-1");
    let whole: Value = serde_json::from_slice(&e.jcs).unwrap();
    assert_eq!(whole["payload"]["body"], "{\"class_uid\":4001,\"x\":1.5}");
    // Without a body nothing changes.
    let l = fx.entry(&agent(), plain).await;
    let (text, elided) = elide_body(&l).unwrap();
    assert!(!elided);
    assert_eq!(text.as_bytes(), l.jcs.as_slice());
    let mut bad = l;
    bad.jcs = b"{".to_vec();
    assert!(matches!(elide_body(&bad), Err(QueryError::Corrupt)));
}

/// The SQLite half of this test cannot run in `fort-ledger`: only `fort-store` may depend on
/// `sqlx` (ARC-009), and `fort_store::sqlite::migrate`, the one public way to create a
/// `ledger.db` schema, lands in M08i. The cursor never reads the token, so `FakeStore` covers
/// this code.
#[tokio::test]
async fn query_mixed_stream_pages() {
    for descending in [false, true] {
        let mut fx = Fx::new().await;
        for _ in 0..20 {
            fx.add(&agent(), 1);
            fx.add(&other(), 1);
        }
        fx.commit().await;
        // Appended right after the first read, timestamped in the middle of the range.
        fx.step(-20);
        let late = fx.seal(&other(), ocsf("late"));
        let batch = AppendBatch {
            entries: vec![(late.clone(), None)],
            ..AppendBatch::default()
        };
        *fx.repo.t.on_query.lock().unwrap() = Some(batch);
        let q = LedgerQuery::new(&fx.repo);
        // Every read of 5 is trimmed to 3 and read again.
        let budget = SizeBudget {
            max: 3,
            size: &|_| Ok(1),
        };
        let f = filter(&[agent(), other()], descending);
        let (got, pages) = all_pages(&q, &f, 5, &budget).await;
        let all = EntryQuery {
            streams: Some(vec![agent(), other()]),
            descending,
            limit: 1_000,
            ..EntryQuery::default()
        };
        let want = fx.repo.store.query(&all).await.unwrap().entries;
        assert_eq!(keys(&got), keys(&want), "descending {descending}");
        assert!(keys(&got).contains(&(other(), late.core.seq.get())));
        assert!(
            *fx.repo.t.queries.lock().unwrap() > pages,
            "pages were read again"
        );

        let altered = Cursor::Mixed {
            token: PageToken::from_wire("not-the-store's"),
        };
        let refused = q.entries(&f, Some(&altered), 5, &unlimited()).await;
        assert!(matches!(refused, Err(QueryError::BadCursor)));
        let by_seq = Cursor::Seq { seq: seq(3) };
        let refused = q.entries(&f, Some(&by_seq), 5, &unlimited()).await;
        assert!(matches!(refused, Err(QueryError::BadCursor)));
        let mut from = f.clone();
        from.from_seq = Some(seq(2));
        let refused = q.entries(&from, None, 5, &unlimited()).await;
        assert!(matches!(refused, Err(QueryError::BadFilter("from_seq"))));
        let none = SizeBudget {
            max: 0,
            size: &|_| Ok(1),
        };
        let alone = q.entries(&f, None, 5, &none).await;
        assert!(matches!(alone, Err(QueryError::TooLarge)));
    }
}

/// Without one named stream the order and cursor don't depend on how many streams are listed:
/// a cursor from one listed stream continues once a second appears, and the reverse.
#[tokio::test]
async fn query_mode_stable_as_streams_change() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 4);
    fx.commit().await;
    let unnamed = |streams: &[StreamId]| QueryFilter {
        one_stream: false,
        ..filter(streams, false)
    };
    let (one, both) = (unnamed(&[agent()]), unnamed(&[agent(), other()]));
    let (first, next) = {
        let q = LedgerQuery::new(&fx.repo);
        q.entries(&one, None, 2, &unlimited()).await.unwrap()
    };
    let next = next.unwrap();
    assert!(matches!(next, Cursor::Mixed { .. }), "{next:?}");
    fx.add(&other(), 3);
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let (rest, _) = q
        .entries(&both, Some(&next), 1_000, &unlimited())
        .await
        .unwrap();
    assert_eq!(seqs(&first), [1, 2]);
    assert_eq!(keys(&rest).len(), 5, "{:?}", keys(&rest));
    let (two, back) = q.entries(&both, None, 3, &unlimited()).await.unwrap();
    let (tail, _) = q
        .entries(&one, back.as_ref(), 1_000, &unlimited())
        .await
        .unwrap();
    let mine = two.iter().filter(|e| e.core.stream_id == agent());
    let agent_seqs: Vec<u64> = mine.chain(&tail).map(|e| e.core.seq.get()).collect();
    assert_eq!(agent_seqs, [1, 2, 3, 4], "no repeat or loss");
    let named = QueryFilter {
        one_stream: true,
        ..both.clone()
    };
    let refused = q.entries(&named, None, 5, &unlimited()).await;
    assert!(matches!(refused, Err(QueryError::BadFilter("one_stream"))));
}

#[test]
fn query_cursor_round_trip() {
    let token = PageToken::from_wire("1792659600002.4.agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C");
    for c in [Cursor::Seq { seq: seq(42) }, Cursor::Mixed { token }] {
        assert_eq!(Cursor::parse(&c.encode()).unwrap(), c);
    }
    for bad in [
        "",
        "s:",
        "s:0",
        "s:01",
        "s:+1",
        "s:9007199254740992",
        "m:",
        "x:1",
        "1",
    ] {
        assert!(
            matches!(Cursor::parse(bad), Err(QueryError::BadCursor)),
            "{bad}"
        );
    }
}

fn is_send<T: Send>(t: T) -> T {
    t
}

#[tokio::test]
async fn query_streams_and_checkpoint() {
    let mut fx = Fx::new().await;
    fx.push(&agent(), loss(3));
    fx.add(&agent(), 2);
    fx.push(&agent(), loss(1));
    let first = fx.checkpoint(&agent());
    fx.add(&agent(), 1);
    let last = fx.checkpoint(&agent());
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let rows = is_send(q.streams()).await.unwrap();
    let count = |s: StreamId| {
        rows.iter()
            .find(|r| r.summary.stream_id == s)
            .unwrap()
            .loss_records
    };
    assert_eq!((count(agent()), count(system())), (2, 0));
    assert_eq!(q.checkpoint(&agent(), 0).await.unwrap().seq, last);
    assert_eq!(
        q.checkpoint(&agent(), first.get()).await.unwrap().seq,
        first
    );
    assert!(matches!(
        q.checkpoint(&agent(), 2).await,
        Err(QueryError::NotFound)
    ));
    assert!(matches!(
        q.checkpoint(&other(), 0).await,
        Err(QueryError::NotFound)
    ));
    // The API runs these on a multi-threaded runtime.
    let f = filter(&[agent()], false);
    let b = unlimited();
    assert!(is_send(q.entries(&f, None, 10, &b)).await.is_ok());
    assert!(is_send(q.verify_range(&agent(), 0, 0)).await.is_ok());
}
