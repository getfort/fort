//! The session store's own rules; sign-in, refresh and the guard are tested end to end in
//! `tests/`.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::time::Duration;

use super::*;
use crate::tests::harness::{Opts, world};

#[tokio::test]
async fn capacity_evicts_the_least_recently_seen() {
    // contract: CON-008
    let w = world(Opts {
        max_sessions: 2,
        ..Opts::default()
    })
    .await;
    let a = w.sign_in().await;
    w.advance(Duration::from_secs(5));
    let b = w.sign_in().await;
    w.advance(Duration::from_secs(5));
    assert_eq!(
        w.call(
            &a,
            crate::tests::flow::WHOAMI,
            &crate::tests::flow::whoami()
        )
        .await
        .status,
        tonic::codegen::http::StatusCode::OK
    );
    let _c = w.sign_in().await;
    let store = &w.console.guard.sessions;
    assert_eq!(store.len(), 2);
    let gone = |cookie: &str| {
        store
            .lookup(&crate::rand::sha256(cookie.as_bytes()))
            .is_none()
    };
    assert!(gone(&b.cookie), "b was seen least recently");
    assert!(!gone(&a.cookie));
}

#[tokio::test]
async fn end_is_once_and_cancels() {
    // contract: CON-008
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    let store = &w.console.guard.sessions;
    let e = store
        .lookup(&crate::rand::sha256(s.cookie.as_bytes()))
        .unwrap();
    assert!(store.live(&e));
    assert!(store.end(&e, EndReason::Logout));
    assert!(!store.end(&e, EndReason::Logout), "already ended");
    assert!(e.token.is_cancelled());
    assert!(!store.live(&e));
    let info_sessions = w.metrics.render();
    assert!(info_sessions.contains("fort_console_sessions 0"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_inserts_never_exceed_capacity() {
    // contract: CON-008
    use fort_core::identity::PrincipalId;
    use fort_core::time::TimestampMs;
    use zeroize::Zeroizing;

    let w = world(Opts {
        max_sessions: 3,
        ..Opts::default()
    })
    .await;
    let store = w.console.guard.sessions.clone();
    let mut tasks = Vec::new();
    for i in 0..32 {
        let (store, clock) = (store.clone(), w.clock.clone());
        tasks.push(tokio::spawn(async move {
            let v = crate::tokens::Verified {
                principal: PrincipalId::from_ulid(ulid::Ulid::generate()),
                sub: format!("s{i}"),
                display: "d".into(),
                bearer: Zeroizing::new("b".into()),
                id_token: None,
                refresh_token: None,
                bearer_expires_at: TimestampMs::from_millis(i64::MAX / 2),
            };
            let id = crate::rand::sha256(format!("id{i}").as_bytes());
            let e = Arc::new(Entry::new(
                id,
                Zeroizing::new([0; 32]),
                UiGeneration::for_test([u8::try_from(i).unwrap(); 32]),
                v,
                clock.as_ref(),
            ));
            store.insert(e);
            assert!(store.len() <= 3);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(store.len(), 3);
}

/// An entry for `principal`, stored under the id hash of `n`.
fn entry_of(w: &crate::tests::harness::World, principal: PrincipalId, n: u32) -> Arc<Entry> {
    use fort_core::time::TimestampMs;
    use zeroize::Zeroizing;

    let v = crate::tokens::Verified {
        principal,
        sub: format!("s{n}"),
        display: "d".into(),
        bearer: Zeroizing::new("b".into()),
        id_token: None,
        refresh_token: None,
        bearer_expires_at: TimestampMs::from_millis(i64::MAX / 2),
    };
    let id = crate::rand::sha256(format!("id{n}").as_bytes());
    Arc::new(Entry::new(
        id,
        Zeroizing::new([0; 32]),
        test_generation(n),
        v,
        w.clock.as_ref(),
    ))
}

fn alive(store: &SessionStore, e: &Arc<Entry>) -> bool {
    store
        .lookup(&e.id_sha256)
        .is_some_and(|s| Arc::ptr_eq(&s, e))
        && !e.token.is_cancelled()
}

// SPA-414
#[tokio::test]
async fn a_principal_over_the_cap_loses_only_their_own_oldest() {
    let w = world(Opts {
        per_principal: Some(3),
        ..Opts::default()
    })
    .await;
    let store = w.console.guard.sessions.clone();
    let (a, b) = (
        PrincipalId::from_ulid(ulid::Ulid::generate()),
        PrincipalId::from_ulid(ulid::Ulid::generate()),
    );
    let mut mine = Vec::new();
    for n in 0..3 {
        let e = entry_of(&w, a, n);
        store.insert(e.clone());
        mine.push(e);
        w.clock.advance(Duration::from_secs(1));
    }
    let theirs: Vec<_> = (10..13).map(|n| entry_of(&w, b, n)).collect();
    for e in &theirs {
        store.insert(e.clone());
        w.clock.advance(Duration::from_secs(1));
    }
    // The first of a's three is the one seen least recently; seeing the second makes the
    // first the oldest, and the third the newest.
    let fourth = entry_of(&w, a, 3);
    store.insert(fourth.clone());
    assert!(!alive(&store, &mine[0]), "a's oldest ended");
    assert!(mine[0].token.is_cancelled());
    assert!(alive(&store, &mine[1]) && alive(&store, &mine[2]) && alive(&store, &fourth));
    assert!(theirs.iter().all(|e| alive(&store, e)), "b is untouched");
    assert_eq!(store.len(), 6);
}

// SPA-414
// contract: CON-008
#[tokio::test]
async fn scripted_sign_ins_never_end_another_principals_sessions() {
    let w = world(Opts {
        max_sessions: 50,
        per_principal: Some(5),
        ..Opts::default()
    })
    .await;
    let store = w.console.guard.sessions.clone();
    let admin = PrincipalId::from_ulid(ulid::Ulid::generate());
    let others: Vec<_> = (0..3).map(|n| entry_of(&w, admin, 5_000 + n)).collect();
    for e in &others {
        store.insert(e.clone());
    }
    let script = PrincipalId::from_ulid(ulid::Ulid::generate());
    for n in 0..1_200 {
        store.insert(entry_of(&w, script, n));
        w.clock.advance(Duration::from_millis(10));
        assert!(others.iter().all(|e| alive(&store, e)), "after sign-in {n}");
    }
    // The scripted principal holds only their cap; every ended session of theirs is gone for
    // good (an ended session is never accepted again).
    assert_eq!(store.len(), 3 + 5);
}

// SPA-414
#[tokio::test]
async fn expired_sessions_do_not_count_toward_the_cap() {
    let w = world(Opts {
        idle: "5m",
        per_principal: Some(2),
        ..Opts::default()
    })
    .await;
    let store = w.console.guard.sessions.clone();
    let a = PrincipalId::from_ulid(ulid::Ulid::generate());
    let old: Vec<_> = (0..2).map(|n| entry_of(&w, a, n)).collect();
    for e in &old {
        store.insert(e.clone());
    }
    w.clock.advance(Duration::from_mins(6));
    let fresh = entry_of(&w, a, 9);
    store.insert(fresh.clone());
    assert!(alive(&store, &fresh));
    assert_eq!(store.len(), 1, "the idle ones were swept, not counted");
}

// SPA-414
#[tokio::test]
async fn a_cap_of_zero_counts_as_one() {
    let w = world(Opts {
        per_principal: Some(0),
        ..Opts::default()
    })
    .await;
    let store = w.console.guard.sessions.clone();
    let a = PrincipalId::from_ulid(ulid::Ulid::generate());
    let first = entry_of(&w, a, 1);
    store.insert(first.clone());
    w.clock.advance(Duration::from_secs(1));
    let second = entry_of(&w, a, 2);
    store.insert(second.clone());
    assert!(!alive(&store, &first));
    assert!(alive(&store, &second));
}

// SPA-414
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sign_ins_respect_both_limits() {
    let w = world(Opts {
        max_sessions: 20,
        per_principal: Some(5),
        ..Opts::default()
    })
    .await;
    let store = w.console.guard.sessions.clone();
    let a = PrincipalId::from_ulid(ulid::Ulid::generate());
    let mut tasks = Vec::new();
    for n in 0..50 {
        let (store, e) = (store.clone(), entry_of(&w, a, n));
        tasks.push(tokio::spawn(async move {
            store.insert(e);
            assert!(store.len() <= 5, "never more than the cap");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(store.len(), 5);
}

fn test_generation(n: u32) -> UiGeneration {
    let mut bytes = [0x51; 32];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    UiGeneration::for_test(bytes)
}
