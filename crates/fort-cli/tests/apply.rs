//! `fort apply` (design/06 §2.11, §3.13): the local compile, the active-hash check and what
//! `--wait` counts as done (impl-plan `wait_settled`).

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{
    Agent, AgentState, ApplyBundleResponse, BundleDiff, ChangeKind, GetActiveBundleResponse,
    ObjectChange, RuntimeEffect, StopScope, WatchAgentsResponse,
};
use support::control::{Ctl, agent, removed, snapshot_end, upsert};
use support::{Fake, Run, config_dir, example, run, run_broken_stdout};
use tonic::Code;

use AgentState::{Creating, Deleted, Deleting, Failed, Pending, Running, Stopped};

fn change(name: &str, kind: ChangeKind, effect: RuntimeEffect) -> ObjectChange {
    ObjectChange {
        kind: kind.into(),
        project: "p".into(),
        name: name.into(),
        sections: Vec::new(),
        effect: effect.into(),
    }
}

fn recreate(name: &str) -> ObjectChange {
    change(name, ChangeKind::Changed, RuntimeEffect::Recreate)
}

/// Bundle `B` applied over `A`, with these agent changes.
fn applied(agents: Vec<ObjectChange>) -> ApplyBundleResponse {
    ApplyBundleResponse {
        apply_id: "ap1".into(),
        bundle_hash: "B".into(),
        previous_bundle_hash: "A".into(),
        diff: Some(BundleDiff {
            agents,
            ..BundleDiff::default()
        }),
        ..ApplyBundleResponse::default()
    }
}

/// Agent `p/name` (`id`) in `state` at `generation`, with its intent and bundle hashes. Its
/// live sandbox runs that intent unless [`still`] says otherwise.
fn at(
    id: &str,
    name: &str,
    state: AgentState,
    generation: u64,
    intent: &str,
    bundle: &str,
) -> Agent {
    Agent {
        intent_hash: intent.into(),
        deployed_intent_hash: intent.into(),
        bundle_hash: bundle.into(),
        ..agent(id, name, state, generation)
    }
}

/// `a` with its live sandbox still built from the `old` intent.
fn still(a: Agent, old: &str) -> Agent {
    Agent {
        deployed_intent_hash: old.into(),
        ..a
    }
}

/// `fort apply a --wait` against a fake whose watch has `snapshot`, then `deltas`.
async fn wait(
    changes: Vec<ObjectChange>,
    snapshot: &[Agent],
    deltas: Vec<WatchAgentsResponse>,
    edit: impl FnOnce(&mut Ctl),
) -> Run {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let mut batch: Vec<_> = snapshot.iter().map(upsert).collect();
    batch.push(snapshot_end());
    batch.extend(deltas);
    fake.ctl(|c| {
        c.apply = applied(changes);
        c.watch = vec![batch];
        edit(c);
    });
    run(
        &cfg,
        &format!("apply {} --wait", example("a").display()),
        "",
        None,
    )
    .await
}

fn ups(agents: &[Agent]) -> Vec<WatchAgentsResponse> {
    agents.iter().map(upsert).collect()
}

/// The watch ended before the change settled: exit 7, never success.
fn still_open(r: &Run) {
    assert_eq!(r.code, 7, "{}{}", r.out, r.err);
    assert!(r.err.contains("watch ended"), "{}", r.err);
}

#[tokio::test]
async fn apply_dry_run_and_expected_hash() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: "aaaa".into(),
            ..GetActiveBundleResponse::default()
        });
        c.apply = applied(Vec::new());
    });
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --expected-hash bbbb"), "", None).await;
    assert_eq!(r.code, 6, "{}", r.err);
    assert!(r.err.contains("aaaa"), "{}", r.err);
    assert!(!fake.calls().contains(&"ApplyBundle".to_owned()));

    let r = run(
        &cfg,
        &format!("apply {a} --expected-hash sha256:aaaa --dry-run"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let sent = fake.ctl(|c| c.applies.clone());
    assert_eq!(sent.len(), 1);
    assert!(sent[0].dry_run);
    assert_eq!(sent[0].expected_active_bundle_hash, "aaaa");
}

#[tokio::test]
async fn apply_sends_active_hash() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = example("a").display().to_string();
    fake.ctl(|c| c.apply = applied(Vec::new()));
    // Nothing applied yet: "".
    assert_eq!(run(&cfg, &format!("apply {a}"), "", None).await.code, 0);
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: "aaaa".into(),
            ..GetActiveBundleResponse::default()
        });
    });
    assert_eq!(run(&cfg, &format!("apply {a}"), "", None).await.code, 0);
    assert_eq!(
        run(&cfg, &format!("apply {a} --dry-run"), "", None)
            .await
            .code,
        0
    );
    let sent = fake.ctl(|c| c.applies.clone());
    let got: Vec<(&str, bool)> = sent
        .iter()
        .map(|r| (r.expected_active_bundle_hash.as_str(), r.dry_run))
        .collect();
    assert_eq!(got, [("", false), ("aaaa", false), ("aaaa", true)]);
    assert!(
        sent.iter()
            .all(|r| r.bundle.as_ref().is_some_and(|b| !b.archive.is_empty()))
    );
}

#[tokio::test]
async fn apply_refuses_invalid_bundle_locally() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let dir = config_dir().with_file_name("bad");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("fort.yaml"), "kind: Bundle\nschema_version: 99\n").unwrap();
    let r = run(&cfg, &format!("apply {}", dir.display()), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    assert!(r.err.contains("error[POL-"), "{}", r.err);
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
}

#[tokio::test]
async fn apply_wait_reports_failed_agents() {
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let deltas = ups(&[
        at("X", "x", Deleting, 1, "i1", "B"),
        at("X", "x", Failed, 2, "i1", "B"),
    ]);
    let r = wait(vec![recreate("x")], &snap, deltas, |_| {}).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.err.contains("failed: p/x"), "{}", r.err);

    let deltas = ups(&[at("X", "x", Running, 2, "i1", "B")]);
    let r = wait(vec![recreate("x")], &snap, deltas, |_| {}).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);

    // Nothing settles within --wait-timeout: exit 1.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.apply = applied(vec![recreate("x")]);
        c.watch = vec![vec![upsert(&snap[0]), snapshot_end()]];
        c.watch_hold = true;
    });
    let line = format!("apply {} --wait --wait-timeout 1s", example("a").display());
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("timed out"), "{}", r.err);
}

#[tokio::test]
async fn apply_wait_ignores_stale_snapshot() {
    // The new bundle hash on the old RUNNING sandbox.
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let r = wait(
        vec![recreate("x")],
        &snap,
        ups(&[still(at("X", "x", Running, 1, "i1", "B"), "i0")]),
        |_| {},
    )
    .await;
    still_open(&r);
    // An old FAILED state.
    let snap = [at("X", "x", Failed, 1, "i0", "A")];
    let r = wait(
        vec![recreate("x")],
        &snap,
        ups(&[at("X", "x", Failed, 1, "i1", "B")]),
        |_| {},
    )
    .await;
    still_open(&r);
    // A create in flight reaches RUNNING at its own generation.
    let snap = [at("X", "x", Creating, 2, "i0", "A")];
    let mid = still(at("X", "x", Running, 2, "i1", "B"), "i0");
    let r = wait(
        vec![recreate("x")],
        &snap,
        ups(std::slice::from_ref(&mid)),
        |_| {},
    )
    .await;
    still_open(&r);
    let done = ups(&[mid, at("X", "x", Running, 3, "i1", "B")]);
    assert_eq!(wait(vec![recreate("x")], &snap, done, |_| {}).await.code, 0);

    // An in-place update needs the sandbox to run the new intent.
    let update = || {
        vec![change(
            "x",
            ChangeKind::Changed,
            RuntimeEffect::UpdateInPlace,
        )]
    };
    let mut old = at("X", "x", Running, 1, "i0", "A");
    old.policy_version = 1;
    let mut same = still(at("X", "x", Running, 1, "i1", "B"), "i0");
    same.policy_version = 1;
    let r = wait(update(), &[old.clone()], ups(&[same.clone()]), |_| {}).await;
    still_open(&r);
    let mut moved = same.clone();
    moved.policy_version = 2;
    moved.deployed_intent_hash = "i1".into();
    assert_eq!(
        wait(update(), &[old], ups(&[same, moved]), |_| {})
            .await
            .code,
        0
    );
}

#[tokio::test]
async fn apply_wait_new_agent_under_stop() {
    let create = vec![change("n", ChangeKind::Added, RuntimeEffect::Create)];
    let mut stopped = at("N", "n", Stopped, 0, "i1", "B");
    stopped.stop_scope = StopScope::All.into();
    let deltas = ups(&[at("N", "n", Pending, 0, "i1", "B"), stopped]);
    let r = wait(create, &[], deltas, |_| {}).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
}

#[tokio::test]
async fn apply_wait_removed_agent() {
    let delete = || vec![change("x", ChangeKind::Removed, RuntimeEffect::Delete)];
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let r = wait(
        delete(),
        &snap,
        ups(&[at("X", "x", Deleting, 1, "i0", "A")]),
        |_| {},
    )
    .await;
    still_open(&r);
    let r = wait(
        delete(),
        &snap,
        ups(&[at("X", "x", Deleted, 1, "i0", "A")]),
        |_| {},
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    // Removed from the watch: GetAgent decides. NOT_FOUND settles; PERMISSION_DENIED exits 4.
    let r = wait(delete(), &snap, vec![removed("X")], |_| {}).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let r = wait(delete(), &snap, vec![removed("X")], |c| {
        c.fail.insert("GetAgent", Code::PermissionDenied);
    })
    .await;
    assert_eq!(r.code, 4, "{}", r.err);

    // Removed and re-added: the new id settles the CREATE only, the old id the DELETE only.
    let both = || {
        vec![
            change("x", ChangeKind::Removed, RuntimeEffect::Delete),
            change("x", ChangeKind::Added, RuntimeEffect::Create),
        ]
    };
    let fresh = at("Y", "x", Running, 1, "i1", "B");
    let r = wait(both(), &snap, ups(std::slice::from_ref(&fresh)), |_| {}).await;
    still_open(&r);
    let deltas = ups(&[fresh, at("X", "x", Deleted, 1, "i0", "A")]);
    assert_eq!(wait(both(), &snap, deltas, |_| {}).await.code, 0);
}

#[tokio::test]
async fn apply_wait_recreate_full_sequence() {
    let snap = [at("X", "x", Running, 1, "i0", "A")];
    let deltas = ups(&[
        at("X", "x", Deleting, 1, "i1", "B"),
        at("X", "x", Pending, 1, "i1", "B"),
        at("X", "x", Creating, 2, "i1", "B"),
        at("X", "x", Running, 2, "i1", "B"),
    ]);
    let r = wait(vec![recreate("x")], &snap, deltas, |_| {}).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
}

#[tokio::test]
async fn apply_wait_superseded_by_later_apply() {
    let changes = vec![
        recreate("x"),
        change("n", ChangeKind::Added, RuntimeEffect::Create),
        change("y", ChangeKind::Changed, RuntimeEffect::UpdateInPlace),
    ];
    let mut y0 = at("Y", "y", Running, 1, "j0", "A");
    y0.policy_version = 1;
    let snap = [at("X", "x", Running, 1, "i0", "A"), y0];
    let mut y1 = at("Y", "y", Running, 1, "j1", "B");
    y1.policy_version = 2;
    let deltas = ups(&[
        // Bundle C took x over before B deployed it.
        at("X", "x", Running, 2, "i2", "C"),
        // C removed n, which B created.
        at("N", "n", Pending, 0, "k1", "B"),
        at("N", "n", Deleted, 0, "k1", "B"),
        // C left y alone: it settles on B's evidence.
        y1,
    ]);
    let r = wait(changes, &snap, deltas, |_| {}).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.err.contains("superseded by a later apply"), "{}", r.err);
    assert!(r.err.contains("p/x") && r.err.contains("p/n"), "{}", r.err);
    assert!(!r.err.contains("p/y"), "{}", r.err);
}

#[tokio::test]
async fn apply_prints_server_warnings_and_honours_quiet() {
    use fort_proto::v1::{Diagnostic, DiagnosticSeverity};
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.apply = ApplyBundleResponse {
            diagnostics: vec![Diagnostic {
                severity: DiagnosticSeverity::Warning.into(),
                code: "POL-W0603".into(),
                message: "egress host resolved into a backend range".into(),
                ..Diagnostic::default()
            }],
            ..applied(Vec::new())
        };
    });
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} -o table"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.err.contains("warning[POL-W0603]"), "{}", r.err);
    // -q: nothing on either stream for a successful apply.
    let r = run(&cfg, &format!("-q apply {a} -o table"), "", None).await;
    assert_eq!((r.code, r.out.as_str(), r.err.as_str()), (0, "", ""));
}

#[tokio::test]
async fn apply_fails_when_its_result_cannot_be_written() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| c.apply = applied(Vec::new()));
    let line = format!("apply {} --dry-run -o table", example("a").display());
    let r = run_broken_stdout(&cfg, &line).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("cannot write output"), "{}", r.err);
}

#[tokio::test]
async fn apply_wait_sees_a_crash_after_settling() {
    // x settles, then crashes while y still deploys: the wait fails naming x (design/06 §4).
    let snap = [
        at("X", "x", Running, 1, "i0", "A"),
        at("Y", "y", Running, 1, "j0", "A"),
    ];
    let deltas = ups(&[
        at("X", "x", Running, 2, "i1", "B"),
        at("X", "x", AgentState::Crashed, 2, "i1", "B"),
        at("Y", "y", Running, 2, "j1", "B"),
    ]);
    let r = wait(vec![recreate("x"), recreate("y")], &snap, deltas, |_| {}).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.err.contains("failed: p/x"), "{}", r.err);
    assert!(!r.err.contains("p/y"), "{}", r.err);
}

#[tokio::test]
async fn apply_wait_timeout_names_failed_agents() {
    // x fails, y never settles: the timeout message names both (design/06 §4).
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let snap = [
        at("X", "x", Running, 1, "i0", "A"),
        at("Y", "y", Running, 1, "j0", "A"),
    ];
    let mut batch: Vec<_> = snap.iter().map(upsert).collect();
    batch.push(snapshot_end());
    batch.push(upsert(&at("X", "x", Failed, 2, "i1", "B")));
    fake.ctl(|c| {
        c.apply = applied(vec![recreate("x"), recreate("y")]);
        c.watch = vec![batch];
        c.watch_hold = true;
    });
    let line = format!("apply {} --wait --wait-timeout 1s", example("a").display());
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("timed out waiting for p/y"), "{}", r.err);
    assert!(r.err.contains("failed: p/x"), "{}", r.err);
}

// contract: API-012
#[tokio::test]
async fn cli_apply_removal_needs_flag() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.apply = applied(Vec::new());
        c.removals = vec![("projects/b".to_owned(), "removes 2 agents".to_owned())];
    });
    let a = example("a").display().to_string();
    // Refused: exit 6, the project, its agent count and the flag to add.
    let r = run(&cfg, &format!("apply {a}"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    assert!(r.err.contains("b: removes 2 agents"), "{}", r.err);
    assert!(r.err.contains("--allow-removals"), "{}", r.err);
    // `--yes` alone never confirms a removal.
    let r = run(&cfg, &format!("apply {a} --yes"), "", None).await;
    assert_eq!(r.code, 6, "{}{}", r.out, r.err);
    // A dry run still shows the apply.
    assert_eq!(
        run(&cfg, &format!("apply {a} --dry-run"), "", None)
            .await
            .code,
        0
    );
    // With the flag it applies, and only that request carries it.
    let r = run(&cfg, &format!("apply {a} --allow-removals"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let sent: Vec<bool> = fake.ctl(|c| c.applies.iter().map(|q| q.allow_removals).collect());
    assert_eq!(sent, [false, false, false, true]);
}
