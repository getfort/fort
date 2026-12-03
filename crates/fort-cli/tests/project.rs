//! `fort project …` (design/06 §2.11).

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{Project, ProjectState};
use support::{Fake, config_dir, run};

#[tokio::test]
async fn project_get_hides_deleted() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let project = |name: &str, state: ProjectState| Project {
        id: format!("id-{name}"),
        name: name.into(),
        state: state.into(),
        ..Project::default()
    };
    fake.ctl(|c| {
        c.projects = vec![
            project("sre", ProjectState::Ready),
            project("old", ProjectState::Deleted),
        ];
    });
    let r = run(&cfg, "project list -o json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("sre"), "{}", r.out);
    assert_eq!(run(&cfg, "project get sre", "", None).await.code, 0);
    let r = run(&cfg, "project get old", "", None).await;
    assert_eq!(r.code, 5, "{}", r.err);
    assert!(r.err.contains("--include-deleted"), "{}", r.err);
    assert_eq!(
        run(&cfg, "project get old --include-deleted", "", None)
            .await
            .code,
        0
    );
}

fn created(c: &mut support::control::Ctl) -> Vec<String> {
    c.created.iter().map(|r| r.name.clone()).collect()
}

// contract: API-011
#[tokio::test]
async fn cli_project_create_wait() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;

    // Without --wait it returns at once with the project pending, under a fresh request id.
    let r = run(&cfg, "project create sre -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains("sre") && r.out.contains("pending"),
        "{}",
        r.out
    );
    fake.ctl(|c| {
        assert_eq!(created(c), ["sre"]);
        assert_eq!(c.request_ids.len(), 1);
        assert!(!c.request_ids[0].is_empty());
        assert!(
            c.seen.iter().all(|(rpc, _)| rpc != "GetProject"),
            "no polling"
        );
    });
    let r = run(&cfg, "project create sre2 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    fake.ctl(|c| assert_ne!(c.request_ids[0], c.request_ids[1], "a fresh id per call"));

    // With --wait the poll goes through PENDING to READY and prints the ready project.
    fake.ctl(|c| {
        c.get_states = vec![
            ProjectState::Pending,
            ProjectState::Pending,
            ProjectState::Ready,
        ];
    });
    let r = run(&cfg, "project create app --wait -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains("app") && r.out.contains("ready"),
        "{}",
        r.out
    );
    fake.ctl(|c| {
        let polls = c.seen.iter().filter(|(rpc, _)| rpc == "GetProject").count();
        assert_eq!(polls, 3, "one poll per state");
    });
}

// contract: API-011
#[tokio::test]
async fn cli_project_create_wait_failures() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;

    // A project that never becomes ready ends with exit 7 at --wait-timeout.
    fake.ctl(|c| c.get_states = vec![ProjectState::Pending]);
    let r = run(
        &cfg,
        "project create slow --wait --wait-timeout 1s",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 7, "{}", r.err);

    // A slow answer cannot stretch the wait: READY that arrives after the deadline is exit 7.
    fake.ctl(|c| {
        c.get_states = vec![ProjectState::Ready];
        c.get_delay = Some(std::time::Duration::from_millis(2_500));
    });
    let start = std::time::Instant::now();
    let r = run(
        &cfg,
        "project create late --wait --wait-timeout 1s",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 7, "{}", r.err);
    assert!(
        start.elapsed() < std::time::Duration::from_millis(2_300),
        "{:?}",
        start.elapsed()
    );
    fake.ctl(|c| c.get_delay = None);

    // One that starts to be deleted is an error at once, not a wait.
    fake.ctl(|c| c.get_states = vec![ProjectState::Deleting]);
    let r = run(&cfg, "project create gone --wait", "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("being deleted"), "{}", r.err);

    // A bad --wait-timeout is a usage error before anything is sent.
    let before = fake.ctl(|c| c.created.len());
    let r = run(
        &cfg,
        "project create odd --wait --wait-timeout soon",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(fake.ctl(|c| c.created.len()), before);
}
