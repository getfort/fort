//! A stop cuts the agent's open calls and streams (SPA-358): `Cuts` over the relay's request path.
//! The stop watcher is started per test (`World::watch`), so one test can leave it off.

use fort_core::ledger_payload::{EntryBody, ToolCallResult};
use tokio_util::sync::CancellationToken;

use super::*;

const PEER: &str = "127.0.0.1:40000";

fn results(w: &World) -> Vec<ToolCallResult> {
    w.ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

fn aid() -> AgentId {
    AID.parse().unwrap()
}

/// An open SSE call: the response, whose body the test reads at its own pace.
async fn open_stream(w: &World, did: u128) -> Response<crate::relay::body::RelayBody> {
    let h = w.allow(did, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let r = w
        .relay
        .handle(
            post("/tools/ops/mcp", Some(&h), BODY.as_bytes()),
            PEER.parse().unwrap(),
        )
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    r
}

async fn data(body: &mut crate::relay::body::RelayBody) -> Bytes {
    tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .expect("a frame in time")
        .expect("not ended")
        .expect("not cut")
        .into_data()
        .unwrap()
}

/// The next read is an error (the stream was cut), and soon.
async fn cut_within(body: &mut crate::relay::body::RelayBody, limit: Duration) {
    let next = tokio::time::timeout(limit, body.frame())
        .await
        .expect("cut in time");
    assert!(
        matches!(next, Some(Err(_))),
        "a cut stream ends in an error"
    );
}

// contract: STP-001 (a stop takes effect for a call already in flight: an open SSE stream is
// cut), STP-006 (the relay no longer waits for the sandbox to be stopped)
#[tokio::test]
async fn stop_cuts_an_open_sse_stream() {
    let w = World::new().await;
    let _done = w.watch();
    w.tool.set(Reply::Sse(vec![(0, "data: 1\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    w.stop.engage(StopScope::Agent(aid()));
    cut_within(&mut body, Duration::from_secs(1)).await;
    drop(body);
    let got = results(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].status, 599);
}

// contract: STP-001, STP-006 (a POST the tool server has not answered is cut: the client gets
// the relay's agent-stopped answer and the ledger records 599)
#[tokio::test]
async fn stop_cuts_an_in_flight_post() {
    let w = World::new().await;
    let _done = w.watch();
    w.tool.set(Reply::Hang);
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let call = w.relay.handle(
        post("/tools/ops/mcp", Some(&h), BODY.as_bytes()),
        PEER.parse().unwrap(),
    );
    let stop = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(w.tool.hits(), 1, "the call had reached the tool server");
        w.stop.engage(StopScope::Agent(aid()));
        std::time::Instant::now()
    };
    let (resp, stopped_at) =
        tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(call, stop) })
            .await
            .expect("the call ended with the stop, not at its own timeout");
    assert!(stopped_at.elapsed() < Duration::from_secs(1));
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from(RelayError::AgentStopped.body()));
    assert_eq!(results(&w)[0].status, 599);
}

// contract: STP-001, STP-006 (a client that stopped reading cannot keep the call: the pump is
// blocked handing it a frame, and the stop still ends the call, records 599 and frees the
// permits before the client reads again)
#[tokio::test]
async fn stop_cuts_a_stream_while_the_pump_hands_a_frame_to_a_slow_client() {
    let w = World::with(Opts {
        relay: RelayConfig {
            max_in_flight_per_agent: 1,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    let _done = w.watch();
    w.tool.set(Reply::Sse(vec![
        (0, "data: 1\n\n"),
        (0, "data: 2\n\n"),
        (0, "data: 3\n\n"),
    ]));
    let held = open_stream(&w, 1).await;
    // One frame sits in the pump's channel and the pump waits to hand over the next.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let agent_permits = || {
        let agents = w.relay.checks.agents.lock().unwrap();
        agents.get(&aid()).unwrap().available_permits()
    };
    assert_eq!(agent_permits(), 0, "the call holds its permit");
    w.stop.engage(StopScope::Agent(aid()));
    for _ in 0..50 {
        if !results(&w).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let got = results(&w);
    assert_eq!(
        got.len(),
        1,
        "recorded while the client still holds the body unread"
    );
    assert_eq!(got[0].status, 599);
    assert_eq!(agent_permits(), 1, "the agent's permit is free");
    assert_eq!(
        w.relay.checks.total.available_permits(),
        256,
        "so is the global one"
    );
    // Only now does the client read: the buffered frame, then an error, never a clean end.
    let ended = held.into_body().collect().await;
    assert!(ended.is_err());
}

// contract: STP-001 (a global stop cuts every agent's calls)
#[tokio::test]
async fn stopped_all_cuts_the_agents_calls() {
    let w = World::new().await;
    let _done = w.watch();
    w.tool.set(Reply::Sse(vec![(0, "data: 1\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    w.stop.engage(StopScope::All);
    cut_within(&mut body, Duration::from_secs(1)).await;
}

// contract: STP-001 (a stop of another agent changes nothing here)
#[tokio::test]
async fn stopped_for_another_agent_leaves_a_call_alone() {
    let w = World::new().await;
    let _done = w.watch();
    w.tool
        .set(Reply::Sse(vec![(0, "data: 1\n\n"), (400, "data: 2\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    w.stop
        .engage(StopScope::Agent(AgentId::from_ulid(ulid::Ulid(9))));
    assert_eq!(data(&mut body).await, "data: 2\n\n");
}

// contract: STP-001 (a stop still queued when its release lands cannot cut a call admitted
// after the release: no watcher runs across stop, release and the new admission)
#[tokio::test]
async fn a_queued_stop_cannot_cut_a_call_admitted_after_its_release() {
    let w = World::new().await;
    w.stop.engage(StopScope::Agent(aid()));
    w.stop.release();
    w.tool
        .set(Reply::Sse(vec![(0, "data: 1\n\n"), (400, "data: 2\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    // The watcher starts only now, with the old stop already behind the new call.
    let _done = w.watch();
    assert_eq!(
        data(&mut body).await,
        "data: 2\n\n",
        "the new call is alive"
    );
    // A real stop afterwards still cuts it.
    w.stop.engage(StopScope::Agent(aid()));
    cut_within(&mut body, Duration::from_secs(1)).await;
}

// contract: STP-001 (the switch puts a stop in effect and announces it later: a release and a
// new call in between are not cut by the late announcement)
#[tokio::test]
async fn a_late_announcement_cannot_cut_a_call_admitted_after_the_release() {
    let w = World::new().await;
    let _done = w.watch();
    let scope = StopScope::Agent(aid());
    w.stop.engage_unannounced(scope);
    w.stop.release();
    w.tool
        .set(Reply::Sse(vec![(0, "data: 1\n\n"), (600, "data: 2\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    // The first stop's announcement arrives only now.
    w.stop.announce(scope);
    assert_eq!(
        data(&mut body).await,
        "data: 2\n\n",
        "the new call is alive"
    );
    // A stop in effect now cuts it.
    w.stop.engage(scope);
    cut_within(&mut body, Duration::from_secs(1)).await;
}

// contract: STP-001 (after a release the agent's new calls are not cut by the old stop, and a
// later stop cuts them)
#[tokio::test]
async fn a_call_after_release_is_not_cut() {
    let w = World::new().await;
    let _done = w.watch();
    w.stop.engage(StopScope::Agent(aid()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.stop.release();
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.tool
        .set(Reply::Sse(vec![(0, "data: 1\n\n"), (400, "data: 2\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    assert_eq!(data(&mut body).await, "data: 2\n\n");
    w.stop.engage(StopScope::Agent(aid()));
    cut_within(&mut body, Duration::from_secs(1)).await;
}

// contract: ENF-011 (a stop switch that goes away cuts every open call, and the relay then
// refuses admissions: it can no longer cut)
#[tokio::test]
async fn a_closed_stop_channel_cuts_every_call() {
    let w = World::new().await;
    let _done = w.watch();
    w.tool.set(Reply::Sse(vec![(0, "data: 1\n\n")]));
    let mut body = open_stream(&w, 1).await.into_body();
    assert_eq!(data(&mut body).await, "data: 1\n\n");
    w.stop.close();
    cut_within(&mut body, Duration::from_secs(1)).await;
    let hits = w.tool.hits();
    let (status, _, body) = w.call(2).await;
    assert_eq!((status, body), err(RelayError::Busy));
    assert_eq!(w.tool.hits(), hits, "nothing was forwarded");
}

// contract: ENF-011 (once the watcher has ended nothing would cut a new call, so none is admitted)
#[tokio::test]
async fn an_ended_watcher_refuses_admissions() {
    let w = World::new().await;
    let done: CancellationToken = w.watch();
    done.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, _, body) = w.call(1).await;
    assert_eq!((status, body), err(RelayError::Busy));
    assert_eq!(w.tool.hits(), 0);
}
