use super::*;

#[test]
fn backoff_doubles_to_a_minute_and_resets_only_when_stable() {
    let mut delay = BACKOFF_MIN;
    let mut waits = Vec::new();
    for _ in 0..8 {
        // Accepted, said hello, then dropped at once: no reset.
        let (wait, next) = backoff(delay, Some(Duration::from_millis(10)));
        waits.push(wait.as_secs());
        delay = next;
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(backoff(Duration::from_mins(1), Some(STABLE)).0, BACKOFF_MIN);
    assert_eq!(
        backoff(Duration::from_secs(8), None).0,
        Duration::from_secs(8)
    );
    for _ in 0..50 {
        let j = jittered(Duration::from_secs(10)).as_millis();
        assert!((8_000..=12_000).contains(&j), "{j}");
    }
}

#[test]
fn envelopes_are_checked_by_type() {
    let ids = Ids {
        app_id: "A1".into(),
        team_id: "T1".into(),
        response_prefix: "https://hooks.slack.com/".into(),
    };
    let ok = serde_json::json!({"type": "slash_commands", "envelope_id": "e",
        "payload": {"api_app_id": "A1", "team_id": "T1", "command": "/fort", "text": "link X",
            "user_id": "U1", "channel_id": "D1", "response_url": "https://hooks.slack.com/commands/1"}});
    assert!(matches!(check(&ok, &ids), Some(Inbound::Link(_))));
    for (path, v) in [
        ("command", "/other"),
        ("team_id", "T2"),
        ("api_app_id", "A2"),
        ("response_url", "https://evil.example/hook"),
    ] {
        let mut bad = ok.clone();
        bad["payload"][path] = v.into();
        assert_eq!(check(&bad, &ids), None, "{path}");
    }
    let mut no_app = ok.clone();
    no_app["payload"]
        .as_object_mut()
        .unwrap()
        .remove("api_app_id");
    assert_eq!(check(&no_app, &ids), None);
    let other = serde_json::json!({"type": "something_new", "payload": {}});
    assert_eq!(check(&other, &ids), None);
}

/// A connect step that counts its first poll and then never finishes.
fn counting(polls: &std::sync::atomic::AtomicUsize) -> impl Future<Output = End> + '_ {
    let mut first = true;
    std::future::poll_fn(move |_| {
        if std::mem::take(&mut first) {
            polls.fetch_add(1, Ordering::SeqCst);
        }
        std::task::Poll::Pending
    })
}

#[tokio::test]
async fn cancelled_run_never_polls_connect() {
    // A shutdown already cancelled before the loop starts begins no connection work: the
    // connect step (`open_socket` first) is never polled, so no request and no DNS lookup.
    let polls = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..50 {
        let (health, shutdown) = (Health::default(), CancellationToken::new());
        shutdown.cancel();
        let ran = run_loop(|| counting(&polls), &health, &shutdown);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), ran)
                .await
                .is_ok()
        );
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "connect polled after shutdown"
    );
}
