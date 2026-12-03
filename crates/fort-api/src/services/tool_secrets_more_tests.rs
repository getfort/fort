//! `PutToolSecret`'s `request_id`, `DeleteToolSecret`'s in-use refusal, and the ledger records.

use super::*;

// A repeat answers the first put without writing again, also while that put still runs; a
// reuse for another value is ALREADY_EXISTS; a put refused before writing frees its id, and one
// that may have written keeps it, so a retry never writes a second version.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "each way an id is kept or freed, in order"
)]
async fn tool_secret_request_id_idempotent() {
    let (w, flaky) = secrets(None).await;
    let first = put(&w, "db", VALUE, RID).await.unwrap();
    assert_eq!(put(&w, "db", VALUE, RID).await.unwrap(), first);
    assert_eq!(
        list(&w).await.secrets[0].version,
        1,
        "the repeat wrote nothing"
    );
    let other = put(&w, "db", OTHER, RID).await.unwrap_err();
    assert_eq!(other.code(), Code::AlreadyExists);
    // A concurrent repeat waits for the first call.
    let hold = Arc::new(tokio::sync::Notify::new());
    *flaky.hold.lock().unwrap() = Some(hold.clone());
    let deps = w.deps.clone();
    let a = tokio::spawn(async move {
        put_frames(
            &deps,
            &[header("api", ToolSecretKind::Opaque, &rid(5)), chunk(VALUE)],
        )
        .await
    });
    while flaky.puts.load(Ordering::SeqCst) < 2 {
        tokio::task::yield_now().await;
    }
    let deps = w.deps.clone();
    let b = tokio::spawn(async move {
        put_frames(
            &deps,
            &[header("api", ToolSecretKind::Opaque, &rid(5)), chunk(VALUE)],
        )
        .await
    });
    tokio::task::yield_now().await;
    *flaky.hold.lock().unwrap() = None;
    hold.notify_one();
    let (a, b) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());
    assert_eq!(a, b);
    assert_eq!(
        flaky.puts.load(Ordering::SeqCst),
        2,
        "one put for the two calls"
    );
    // Refused by the store before writing (a bad registry shape): the id is free again, so the
    // corrected value under the same id writes instead of mismatching.
    let shape = [
        header("reg", ToolSecretKind::Registry, &rid(6)),
        chunk(VALUE),
    ];
    assert_eq!(
        put_frames(&w.deps, &shape).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let good = br#"{"server":"ghcr.io","username":"bot","password":"pw"}"#;
    let fixed = [
        header("reg", ToolSecretKind::Registry, &rid(6)),
        chunk(good),
    ];
    assert_eq!(
        put_frames(&w.deps, &fixed)
            .await
            .unwrap()
            .secret
            .unwrap()
            .version,
        1
    );
    // Written, then the read-back failed: the error frees the id, and the repeat answers the
    // record that committed with the write instead of writing again.
    *flaky.fail_after_write.lock().unwrap() = true;
    let puts = flaky.puts.load(Ordering::SeqCst);
    let failed = put(&w, "late", VALUE, &rid(7)).await.unwrap_err();
    assert_eq!(failed.code(), Code::Unavailable);
    *flaky.fail_after_write.lock().unwrap() = false;
    let again = put(&w, "late", VALUE, &rid(7))
        .await
        .unwrap()
        .secret
        .unwrap();
    assert_eq!(again.version, 1);
    assert_eq!(
        flaky.puts.load(Ordering::SeqCst),
        puts + 1,
        "no second write"
    );
    // Failed before anything committed: the retry under the same id writes, once.
    *flaky.fail_before_write.lock().unwrap() = true;
    let failed = put(&w, "early", VALUE, &rid(8)).await.unwrap_err();
    assert_eq!(failed.code(), Code::Unavailable);
    *flaky.fail_before_write.lock().unwrap() = false;
    let retried = put(&w, "early", VALUE, &rid(8))
        .await
        .unwrap()
        .secret
        .unwrap();
    assert_eq!(retried.version, 1);
    let versions: Vec<_> = list(&w)
        .await
        .secrets
        .into_iter()
        .filter(|s| s.name == "late" || s.name == "early")
        .map(|s| s.version)
        .collect();
    assert_eq!(versions, [1, 1]);
}

// Delete is refused while a tool server of the active bundle uses the secret, as a credential
// or as `registry_auth`; otherwise it deletes, and a second delete is NOT_FOUND.
#[tokio::test]
async fn tool_secret_delete_in_use() {
    let (w, _) = secrets(Some(ir(Some("reg-auth")))).await;
    for (n, name) in ["prod-kube-token", "reg-auth", "free"]
        .into_iter()
        .enumerate()
    {
        put(&w, name, VALUE, &rid(u64::try_from(n).unwrap()))
            .await
            .unwrap();
    }
    for name in ["prod-kube-token", "reg-auth"] {
        let st = delete(&w, name).await.unwrap_err();
        assert_eq!(
            (st.code(), detail_of(&st).reason.as_str()),
            (Code::FailedPrecondition, "secret_in_use")
        );
    }
    assert_eq!(list(&w).await.secrets.len(), 3, "nothing deleted");
    delete(&w, "free").await.unwrap();
    assert_eq!(delete(&w, "free").await.unwrap_err().code(), Code::NotFound);
    let (w, _) = secrets(None).await;
    put(&w, "prod-kube-token", VALUE, RID).await.unwrap();
    delete(&w, "prod-kube-token").await.unwrap();
}

// A principal's put and delete are ledgered on `system` as `tool_secret_set` and
// `tool_secret_deleted`, actor `Principal { via: Api }`; the admin socket and fortd map to
// their own actors, and anything else writes nothing.
#[tokio::test]
async fn tool_secret_ledger_records() {
    let (w, _) = secrets(None).await;
    put(&w, "db", VALUE, RID).await.unwrap();
    delete(&w, "db").await.unwrap();
    let drafts: Vec<LedgerDraft> = w
        .store
        .pending(100)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.draft)
        .collect();
    let secret_kinds: Vec<_> = drafts
        .iter()
        .filter(|d| {
            matches!(
                d.body(),
                EntryBody::ToolSecretSet(_) | EntryBody::ToolSecretDeleted(_)
            )
        })
        .collect();
    assert_eq!(secret_kinds.len(), 2);
    for d in secret_kinds {
        assert_eq!(d.stream_id().as_str(), "system");
        assert!(matches!(d.actor(), Actor::Principal { via: Via::Api, .. }));
    }
    let ledger = SecretLedger::new(Arc::new(SystemClock));
    let (p, n) = (w.project("alpha").await, SecretName::new("db").unwrap());
    let glass = ledger.set(&p, &n, 1, &ActorRef::break_glass(0)).unwrap();
    assert!(matches!(glass.actor(), Actor::BreakGlass { uid: 0 }));
    let fortd = ledger.deleted(&p, &n, &ActorRef::system()).unwrap();
    assert!(matches!(fortd.actor(), Actor::System {}));
    let plugin = ActorRef::plugin("acme").unwrap();
    assert!(ledger.set(&p, &n, 1, &plugin).is_err());
}

// A put and a delete in project `alpha` are recorded at payload version 2, naming `alpha`: on
// `system` the stream doesn't say whose secret it is (SPA-311).
#[tokio::test]
async fn tool_secret_records_name_their_project() {
    // contract: LED-009 (the records `SecretLedger` writes are version 2 and carry the project)
    use fort_core::ledger::payload::{ToolSecretDeletedBody, ToolSecretSetBody};
    let (w, _) = secrets(None).await;
    put(&w, "db", VALUE, RID).await.unwrap();
    delete(&w, "db").await.unwrap();
    let alpha = w.project("alpha").await;
    let named: Vec<_> = w
        .store
        .pending(100)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|i| match i.draft.body() {
            EntryBody::ToolSecretSet(ToolSecretSetBody::V2(p)) => Some(("set", p.project_id)),
            EntryBody::ToolSecretDeleted(ToolSecretDeletedBody::V2(p)) => {
                Some(("deleted", p.project_id))
            }
            _ => None,
        })
        .collect();
    assert_eq!(named, [("set", alpha), ("deleted", alpha)]);
}

/// A body of these data frames, one per poll.
struct Frames(std::collections::VecDeque<hyper::body::Bytes>);

impl hyper::body::Body for Frames {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(hyper::body::Frame::data(b))))
    }
}

async fn put_polls(w: &World, polls: Vec<Vec<u8>>) -> Result<PutToolSecretResponse, Status> {
    let mut req = raw(PUT, Vec::new(), Some("Bearer 1"));
    let frames = polls.into_iter().map(hyper::body::Bytes::from).collect();
    *req.body_mut() = Body::new(Frames(frames));
    let resp = router(&w.deps).oneshot(req).await.unwrap();
    messages::<PutToolSecretResponse>(resp)
        .await
        .map(|mut m| m.remove(0))
}

// A message with no part is refused, not taken for the end of the stream; a later frame
// announcing more than the request limit stays RESOURCE_EXHAUSTED (API-009), arriving in its
// own body poll. Neither writes.
#[tokio::test]
async fn tool_secret_put_stream_frames() {
    let (w, flaky) = secrets(None).await;
    let empty = PutToolSecretRequest { part: None };
    let polls = vec![
        frame(&header("db", ToolSecretKind::Opaque, RID)),
        frame(&chunk(b"first-part-")),
        frame(&empty),
        frame(&chunk(b"second-part")),
    ];
    let st = put_polls(&w, polls).await.unwrap_err();
    assert_eq!(
        (st.code(), detail_of(&st).field_violations[0].field.as_str()),
        (Code::InvalidArgument, "part")
    );
    let mut huge = vec![0u8];
    huge.extend_from_slice(&(8u32 * 1024 * 1024).to_be_bytes());
    huge.extend_from_slice(b"partial");
    let polls = vec![
        frame(&header("db", ToolSecretKind::Opaque, &rid(1))),
        frame(&chunk(VALUE)),
        huge,
    ];
    assert_eq!(
        put_polls(&w, polls).await.unwrap_err().code(),
        Code::ResourceExhausted
    );
    assert_eq!(flaky.puts.load(Ordering::SeqCst), 0);
}

// The record survives a restart: an API built afresh over the same store (no request in memory)
// answers a retry from `api_requests` without writing, even after another operator rotated the
// secret; a retry of that id with another value is ALREADY_EXISTS.
#[tokio::test]
async fn tool_secret_request_id_survives_restart() {
    let (mut w, flaky) = secrets(None).await;
    let first = put(&w, "db", VALUE, RID).await.unwrap();
    put(&w, "db", OTHER, &rid(1)).await.unwrap(); // a rotation, by another id
    assert_eq!(flaky.puts.load(Ordering::SeqCst), 2);
    // fortd restarted: new deps, empty in-memory record, same store and KEK.
    let (fresh, restarted) = secrets_over(&w, None);
    w.deps.tool_secrets = Some(fresh);
    assert_eq!(
        put(&w, "db", VALUE, RID).await.unwrap(),
        first,
        "answered, not written"
    );
    assert_eq!(list(&w).await.secrets[0].version, 2, "the rotation stands");
    assert_eq!(restarted.puts.load(Ordering::SeqCst), 0);
    let other = put(&w, "db", b"a-third-value-xxxxxxxxxxxxx", RID)
        .await
        .unwrap_err();
    assert_eq!(other.code(), Code::AlreadyExists);
}

/// Request records whose lookup waits for a release.
struct SlowRecords {
    inner: Arc<FakeStore>,
    hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

#[async_trait]
impl fort_store::repos::ApiRequestRepo for SlowRecords {
    async fn get(
        &self,
        id: &fort_core::runtime::OpId,
        since: TimestampMs,
    ) -> Result<Option<fort_store::types::ApiRequest>, fort_store::StoreError> {
        let hold = self.hold.lock().unwrap().take();
        if let Some(h) = hold {
            h.notified().await;
        }
        fort_store::repos::ApiRequestRepo::get(&*self.inner, id, since).await
    }

    async fn purge_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, fort_store::StoreError> {
        self.inner.purge_before(before, limit).await
    }

    async fn reserve(
        &self,
        key: &fort_store::types::RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<fort_store::types::Reserve, fort_store::StoreError> {
        fort_store::repos::ApiRequestRepo::reserve(&*self.inner, key, at, since).await
    }

    async fn finish(
        &self,
        key: &fort_store::types::RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), fort_store::StoreError> {
        fort_store::repos::ApiRequestRepo::finish(&*self.inner, key, result_json, at, since).await
    }

    async fn abandon(
        &self,
        key: &fort_store::types::RequestKey,
    ) -> Result<(), fort_store::StoreError> {
        fort_store::repos::ApiRequestRepo::abandon(&*self.inner, key).await
    }
}

// A client that goes away while its id's record is being looked up leaves nothing stuck: the
// put goes on and settles, and the identical retry is answered with it, written once.
#[tokio::test]
async fn tool_secret_put_survives_cancelled_lookup() {
    let (mut w, _) = secrets(None).await;
    let hold = Arc::new(tokio::sync::Notify::new());
    let slow = Arc::new(SlowRecords {
        inner: w.store.clone(),
        hold: Mutex::new(Some(hold.clone())),
    });
    let (api, flaky) = secrets_with(&w, None, slow, 7);
    w.deps.tool_secrets = Some(api);
    let gone = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        put(&w, "db", VALUE, RID),
    )
    .await;
    assert!(gone.is_err(), "the client gave up mid-lookup");
    hold.notify_one();
    let retry = put(&w, "db", VALUE, RID).await.unwrap();
    assert_eq!(retry.secret.unwrap().version, 1);
    assert_eq!(flaky.puts.load(Ordering::SeqCst), 1, "written once");
}

// After a KEK rotation a recorded fingerprint can no longer be checked: the retry of its id is
// refused as unverifiable (FAILED_PRECONDITION), never written and never called a mismatch.
#[tokio::test]
async fn tool_secret_retry_across_kek_rotation() {
    let (mut w, _) = secrets(None).await;
    put(&w, "db", VALUE, RID).await.unwrap();
    let (api, rotated) = secrets_with(&w, None, w.store.clone(), 8);
    w.deps.tool_secrets = Some(api);
    let st = put(&w, "db", VALUE, RID).await.unwrap_err();
    assert_eq!(
        (st.code(), detail_of(&st).reason.as_str()),
        (Code::FailedPrecondition, "request_unverifiable")
    );
    assert_eq!(rotated.puts.load(Ordering::SeqCst), 0, "nothing written");
}

#[tokio::test]
async fn delete_refused_once_draining() {
    // Gate 3 round 2: `DeleteToolSecret` is a mutation like any other, so once shutdown's
    // drain has started it is refused and deletes nothing.
    let (w, _) = secrets(None).await;
    put(&w, "db", b"value-0123456789", &rid(1)).await.unwrap();
    assert_eq!(
        w.deps.drain.drain(std::time::Duration::from_secs(1)).await,
        0
    );
    let r = delete(&w, "db").await;
    assert_eq!(r.unwrap_err().code(), Code::Unavailable);
    assert_eq!(list(&w).await.secrets.len(), 1, "the secret was deleted");
}
