//! `fort agent …` (design/06 §2.11, §3.14): request ids on every mutation (API-007), the stop
//! permission exit code (STP-004), name resolution, and what `restart --wait` counts as done.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::collections::BTreeSet;

use fort_proto::v1::{Agent, AgentState, Heartbeat, WatchAgentsResponse, watch_agents_response};
use support::control::{agent, removed, snapshot_end, upsert};
use support::{Fake, config_dir, example, run};
use tonic::Code;

use AgentState::{Creating, Deleting, Pending, Running, Stopping};

const ID: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGA";

fn is_uuid_v4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    lens == [8, 4, 4, 4, 12]
        && s.chars()
            .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && parts.get(2).is_some_and(|p| p.starts_with('4'))
        && parts
            .get(3)
            .is_some_and(|p| p.starts_with(['8', '9', 'a', 'b']))
}

#[tokio::test]
async fn cli_generates_request_id_per_mutation() {
    // contract: API-007
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.agents = vec![agent(ID, "x", Running, 1)]);
    let a = example("a").display().to_string();
    let lines = [
        format!("apply {a} --yes"),
        format!("agent restart {ID}"),
        format!("agent stop {ID}"),
        "agent stop --all --yes".to_owned(),
        format!("agent release {ID}"),
        "agent release --all".to_owned(),
    ];
    for _ in 0..2 {
        for line in &lines {
            let r = run(&cfg, line, "", None).await;
            assert_eq!(r.code, 0, "{line}: {}", r.err);
        }
    }
    let ids = fake.ctl(|c| c.request_ids.clone());
    assert_eq!(ids.len(), 12, "one id per mutation: {ids:?}");
    assert!(ids.iter().all(|i| is_uuid_v4(i)), "{ids:?}");
    let unique: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "never repeated: {ids:?}");
}

#[tokio::test]
async fn cli_stop_permission_exit_code() {
    // contract: STP-004
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.agents = vec![agent(ID, "x", Running, 1)];
        c.fail.insert("StopAgent", Code::PermissionDenied);
        c.fail.insert("StopAll", Code::PermissionDenied);
    });
    let r = run(&cfg, &format!("agent stop {ID}"), "", None).await;
    assert_eq!(r.code, 4, "{}", r.err);
    let r = run(&cfg, "agent stop --all --yes", "", None).await;
    assert_eq!(r.code, 4, "{}", r.err);
    let r = run(&cfg, "agent stop p/x", "", None).await;
    assert_eq!(r.code, 4, "{}", r.err);
}

#[tokio::test]
async fn agent_resolves_project_name() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.agents = vec![agent(ID, "x", Running, 1)]);
    let r = run(&cfg, "agent get p/x -o json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains(ID), "{}", r.out);
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, d)| n == "ListAgents" && d.contains("project: \"p\""))
    );
    assert!(seen.iter().any(|(n, d)| n == "GetAgent" && d.contains(ID)));
    assert_eq!(run(&cfg, "agent get p/nope", "", None).await.code, 5);
}

#[tokio::test]
async fn agent_list_and_watch() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.agents = vec![agent(ID, "x", Running, 1)]);
    let r = run(&cfg, "agent list -o json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains(ID), "{}", r.out);
    assert_eq!(
        run(&cfg, "agent list --state bogus", "", None).await.code,
        2
    );
    assert_eq!(
        run(&cfg, "agent list --state running", "", None).await.code,
        0
    );
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, d)| n == "ListAgents" && d.contains("states: [Running]")),
        "{seen:?}"
    );

    // One NDJSON line per event, heartbeats skipped; a watch the server ends is exit 7.
    let beat = WatchAgentsResponse {
        resume_token: String::new(),
        event: Some(watch_agents_response::Event::Heartbeat(Heartbeat::default())),
    };
    fake.ctl(|c| {
        let mut first = upsert(&c.agents[0]);
        first.resume_token = "boot1.7".into();
        c.watch = vec![vec![first, beat, snapshot_end()]];
    });
    let r = run(&cfg, "agent watch -o json", "", None).await;
    assert_eq!(r.code, 7, "{}", r.err);
    assert_eq!(r.out.lines().count(), 2, "{}", r.out);
    assert!(r.out.contains("\"resumeToken\":\"boot1.7\""), "{}", r.out);
    assert!(
        r.out
            .lines()
            .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
    );
}

fn ts(seconds: i64) -> prost_types::Timestamp {
    prost_types::Timestamp { seconds, nanos: 0 }
}

fn at(state: AgentState, generation: u64, time: i64) -> Agent {
    Agent {
        state_time: Some(ts(time)),
        ..agent(ID, "x", state, generation)
    }
}

/// `fort agent restart x --wait [--in-place]`: the response carries `now`; the watch has
/// `snap`, then `deltas`, then ends.
async fn restart(in_place: bool, now: Agent, snap: Agent, deltas: &[Agent]) -> support::Run {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let mut batch = vec![upsert(&snap), snapshot_end()];
    batch.extend(deltas.iter().map(upsert));
    fake.ctl(|c| {
        c.agents = vec![now];
        c.watch = vec![batch];
    });
    let mode = if in_place { " --in-place" } else { "" };
    run(&cfg, &format!("agent restart {ID} --wait{mode}"), "", None).await
}

#[tokio::test]
async fn agent_restart_wait_needs_restart_evidence() {
    // RECREATE: the in-flight create reaching RUNNING at its generation is not the restart.
    let now = at(Creating, 2, 10);
    let r = restart(false, now.clone(), now.clone(), &[at(Running, 2, 11)]).await;
    assert_eq!(r.code, 7, "{}", r.err);
    // The restart deletes the sandbox, then a new generation runs (rows 13, 25, 3).
    let recreate = [
        at(Running, 2, 11),
        at(Deleting, 2, 12),
        at(Pending, 2, 13),
        at(Creating, 3, 14),
        at(Running, 3, 15),
    ];
    let r = restart(false, now.clone(), now, &recreate).await;
    assert_eq!(r.code, 0, "{}", r.err);

    // A recovery under way before the request (PENDING at 1, then a create at 2) is not the
    // restart, even though its generation is higher than the snapshot's.
    let pending = at(Pending, 1, 10);
    let recovery = [at(Creating, 2, 11), at(Running, 2, 12)];
    let r = restart(false, at(Creating, 2, 11), pending.clone(), &recovery).await;
    assert_eq!(r.code, 7, "{}", r.err);
    let mut then = recovery.to_vec();
    then.extend([at(Deleting, 2, 13), at(Creating, 3, 14), at(Running, 3, 15)]);
    let r = restart(false, at(Creating, 2, 11), pending, &then).await;
    assert_eq!(r.code, 0, "{}", r.err);

    // From CRASHED there is no sandbox to delete: a new generation running is the restart.
    let crashed = at(AgentState::Crashed, 2, 10);
    let r = restart(false, crashed.clone(), crashed, &[at(Running, 3, 11)]).await;
    assert_eq!(r.code, 0, "{}", r.err);

    // IN_PLACE: a STOPPING already in the snapshot began before the request.
    let now = at(Running, 2, 10);
    let r = restart(true, now.clone(), at(Stopping, 2, 9), &[at(Running, 2, 10)]).await;
    assert_eq!(r.code, 7, "{}", r.err);
    // RUNNING again with no STOPPING is not a restart.
    let r = restart(true, now.clone(), now.clone(), &[at(Running, 2, 11)]).await;
    assert_eq!(r.code, 7, "{}", r.err);
    // STOPPING then RUNNING settles, also when STOPPING has exactly the response's time.
    let deltas = [at(Stopping, 2, 10), at(Running, 2, 11)];
    let r = restart(true, now.clone(), now, &deltas).await;
    assert_eq!(r.code, 0, "{}", r.err);
}

#[tokio::test]
async fn agent_stop_wait_ends() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let running = agent(ID, "x", Running, 1);
    let stopped = agent(ID, "x", AgentState::Stopped, 1);
    fake.ctl(|c| {
        c.agents = vec![running.clone()];
        c.stop_pending = true;
        c.watch = vec![
            vec![upsert(&running), snapshot_end(), upsert(&stopped)],
            // It leaves the watch (read permission lost, or deleted): exit 1, never a hang.
            vec![upsert(&running), snapshot_end(), removed(ID)],
            // DELETING is a recreate's step: the wait goes on; DELETED ends it.
            vec![
                upsert(&running),
                snapshot_end(),
                upsert(&agent(ID, "x", AgentState::Deleting, 1)),
                upsert(&agent(ID, "x", AgentState::Deleted, 1)),
            ],
            // A recreate that the stop overlaps: DELETING, PENDING, then STOPPED.
            vec![
                upsert(&running),
                snapshot_end(),
                upsert(&agent(ID, "x", AgentState::Deleting, 1)),
                upsert(&agent(ID, "x", AgentState::Pending, 1)),
                upsert(&stopped),
            ],
            // An agent that crashes has no sandbox left to stop.
            vec![
                upsert(&running),
                snapshot_end(),
                upsert(&agent(ID, "x", AgentState::Crashed, 1)),
            ],
        ];
        c.watch_hold = true;
    });
    let line = format!("agent stop {ID} --wait");
    assert_eq!(run(&cfg, &line, "", None).await.code, 0);
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("left the watch"), "{}", r.err);
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("deleted"), "{}", r.err);
    assert_eq!(
        run(&cfg, &line, "", None).await.code,
        0,
        "a recreate's DELETING"
    );
    assert_eq!(
        run(&cfg, &line, "", None).await.code,
        0,
        "crashed: nothing left to stop"
    );
    // The stop already took effect (no sandbox to stop): no watch at all.
    fake.ctl(|c| c.stop_pending = false);
    let watches = || fake.calls().iter().filter(|c| *c == "WatchAgents").count();
    let before = watches();
    assert_eq!(run(&cfg, &line, "", None).await.code, 0);
    assert_eq!(watches(), before);
}

#[tokio::test]
async fn agent_restart_wait_dead_ends() {
    use fort_proto::v1::StopScope;
    // The stop switch during the wait, or a deletion: exit 1, never a hang.
    let now = at(Running, 2, 10);
    let mut stopped = at(AgentState::Stopped, 2, 11);
    stopped.stop_scope = StopScope::All.into();
    let r = restart(false, now.clone(), now.clone(), &[stopped]).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("was stopped"), "{}", r.err);
    let deleted = [at(Deleting, 2, 11), at(AgentState::Deleted, 2, 12)];
    let r = restart(false, now.clone(), now.clone(), &deleted).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("was deleted"), "{}", r.err);
    // The planner moved first: the response already shows generation 3. The DELETING came
    // after the snapshot, so RUNNING at 3 settles.
    let moved = [at(Deleting, 2, 11), at(Creating, 3, 12), at(Running, 3, 13)];
    let r = restart(false, at(Creating, 3, 12), now, &moved).await;
    assert_eq!(r.code, 0, "{}", r.err);
}

#[tokio::test]
async fn agent_refuses_empty_project_or_name() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.agents = vec![agent(ID, "x", Running, 1)]);
    assert_eq!(run(&cfg, "agent stop /x", "", None).await.code, 2);
    assert_eq!(run(&cfg, "agent get p/", "", None).await.code, 2);
    assert!(fake.calls().iter().all(|c| c != "StopAgent"));
    // Control characters from the server are shown, not sent to the terminal.
    fake.ctl(|c| c.agents = vec![agent(ID, "x\u{1b}]52;c;aGk=\u{7}", Running, 1)]);
    let r = run(&cfg, "agent list -o table", "", None).await;
    assert!(
        !r.out.contains('\u{1b}') && r.out.contains("\\u{1b}"),
        "{}",
        r.out
    );
}

#[tokio::test]
async fn agent_stop_wait_failed_needs_no_sandbox() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let line = format!("agent stop {ID} --wait");
    let stopped = agent(ID, "x", AgentState::Stopped, 1);
    fake.ctl(|c| {
        c.agents = vec![agent(ID, "x", Running, 1)];
        c.stop_pending = true;
        c.watch_hold = true;
    });
    // FAILED with its sandbox still running (a failed update keeps it, row 12) is not stopped;
    // STOPPED after it is. FAILED with no sandbox is.
    let mut failed_live = agent(ID, "x", AgentState::Failed, 1);
    failed_live.sandbox_id = "sb-1".into();
    let failed_gone = agent(ID, "x", AgentState::Failed, 1);
    fake.ctl(|c| {
        c.watch = vec![
            vec![upsert(&failed_live), snapshot_end(), upsert(&stopped)],
            vec![upsert(&failed_live), snapshot_end()],
            vec![upsert(&failed_gone), snapshot_end()],
        ];
    });
    assert_eq!(run(&cfg, &line, "", None).await.code, 0);
    // The stream stays open: still waiting after 2 s.
    let waiting = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        run(&cfg, &line, "", None),
    );
    assert!(
        waiting.await.is_err(),
        "FAILED with a live sandbox must keep waiting"
    );
    assert_eq!(run(&cfg, &line, "", None).await.code, 0);
}

#[tokio::test]
async fn bad_input_is_usage_without_a_server() {
    // No sign-in and no server: a bad value is still exit 2, never 3 or 7.
    let cfg = config_dir();
    for line in [
        "agent list --state bogus",
        "agent stop /x",
        "agent get p/",
        "tool logs p/ops --since soon",
        "tool get /ops",
        "tool secret rm nodash",
    ] {
        let r = run(&cfg, line, "", None).await;
        assert_eq!(r.code, 2, "{line}: {}", r.err);
    }
}
