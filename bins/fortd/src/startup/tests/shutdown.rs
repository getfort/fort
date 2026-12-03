//! Shutdown's guarantees about records (SPA-464; design/06 §3.3 steps 4–6): the records of work
//! in flight reach the ledger before `daemon_stop`, and a producer that outlives the budget
//! never makes a stop look clean.

use std::time::{Duration, Instant};

use fort_core::ActorRef;
use fort_core::ledger::payload::{EntryBody, EntryKind, InstallOverride};
use fort_ledger::writer::WriterTuning;
use fort_testkit::idp::FakeIdp;
use fort_testkit::openshell_server::HoldMode;
use fort_testkit::supervisor::MockSupervisor;
use toml::Value;

use super::approved::Human;
use super::support::{Install, logs, now, stop};
use super::{api, calls, engine_hold, ledger_read, ledger_record, lifecycle, seed, tools};

/// The log line of a system record that was not committed.
const REFUSED: &str = "system record not committed";

fn timeout(install: &mut Install, secs: i64) {
    let daemon = install
        .table
        .get_mut("daemon")
        .unwrap()
        .as_table_mut()
        .unwrap();
    daemon.insert("shutdown_timeout".into(), Value::String(format!("{secs}s")));
}

/// The `system` stream's `daemon_start` and `daemon_stop` entries, in commit (seq) order, with
/// every other entry named by its kind.
async fn system_seq(install: &Install) -> Vec<(u64, EntryBody)> {
    let all = ledger_read::entries(install, vec![]).await;
    let mut system: Vec<_> = all
        .into_iter()
        .filter(|e| e.core.stream_id.as_str() == "system")
        .map(|e| (e.core.seq.get(), e.core.body))
        .collect();
    system.sort_by_key(|e| e.0);
    system
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario in order: start, overrun, stop, restart"
)]
async fn overdue_producer_after_deadline() {
    // A producer on the background group ignores cancellation and writes a `system` entry after
    // the shutdown budget is spent. Nothing is lost silently: the entry lands (and the next
    // start then finds the system stream not ending in `daemon_stop`, `previous_stop.clean =
    // false`), or it is refused after the writer closed and that is logged.
    let mut install = Install::new().await;
    timeout(&mut install, 5);
    let running = install.start().await.unwrap();
    let (writer, tracker) = (
        running.writer.clone(),
        running.groups.background.tracker.clone(),
    );
    let late = EntryBody::InstallOverride(InstallOverride {
        check: "late_producer".to_owned(),
        by: ActorRef::break_glass(0),
    });
    let produced = std::sync::Arc::new(std::sync::Mutex::new(None));
    let slot = produced.clone();
    running.groups.background.tracker.spawn(async move {
        tokio::time::sleep(Duration::from_secs(7)).await;
        let result = crate::wiring::ledger::record_system(&writer, late, now()).await;
        *slot.lock().unwrap() = Some(result);
    });
    stop(running).await;
    // What shutdown itself logged, before the producer's write is due.
    let refusals = || logs().matches(REFUSED).count();
    let at_stop = refusals();
    // The producer is still running when `stop` returns; wait for it to give up or land.
    tracker.close();
    tokio::time::timeout(Duration::from_secs(10), tracker.wait())
        .await
        .unwrap();
    let first = system_seq(&install).await;
    let stop_at = first
        .iter()
        .position(|e| matches!(e.1, EntryBody::DaemonStop(_)));
    if let Some(i) = stop_at {
        let EntryBody::DaemonStop(d) = &first[i].1 else {
            unreachable!()
        };
        assert!(!d.drained, "an overdue group is never reported drained");
    }
    let landed = first
        .iter()
        .position(|e| matches!(&e.1, EntryBody::InstallOverride(o) if o.check == "late_producer"));
    // The producer's own result, not any record failure in the process: the entry landed, or
    // its write was refused, and the ledger agrees with which.
    let produced = produced
        .lock()
        .unwrap()
        .take()
        .expect("the producer finished");
    assert_eq!(
        produced.is_ok(),
        landed.is_some(),
        "the producer's result and the ledger disagree: lost silently"
    );
    // Observable either way: shutdown named the group that outlived its bound, and a refused
    // late write is logged by the write itself, after shutdown had finished logging.
    assert!(
        logs().contains("tasks outlived their shutdown bound"),
        "no warning for the overdue group"
    );
    if produced.is_err() {
        assert!(
            refusals() > at_stop,
            "the refusal of the late write is not logged"
        );
    }
    // The next start: not clean whenever the stop is not the stream's last entry.
    while install.notified(Duration::from_millis(50)).is_some() {}
    stop(install.start().await.unwrap()).await;
    let after = system_seq(&install).await;
    let starts: Vec<_> = after
        .iter()
        .filter_map(|e| match &e.1 {
            EntryBody::DaemonStart(d) => Some(d),
            _ => None,
        })
        .collect();
    let prev = starts[1]
        .previous_stop
        .as_ref()
        .expect("names its previous stop");
    let stop_last = stop_at.is_some() && landed.is_none_or(|l| stop_at.is_some_and(|s| l < s));
    assert_eq!(
        prev.clean, stop_last,
        "clean only when daemon_stop is the last entry"
    );
}

/// Starts `install` with `opts` and waits for READY.
async fn start_with(
    install: &Install,
    opts: crate::startup::StartOptions,
) -> crate::startup::Running {
    let running = crate::startup::start(install.config(), opts).await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    running
}

/// Shuts `running` down on its own task.
fn stopping(running: crate::startup::Running) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        crate::shutdown::run(running, fort_core::ledger::payload::StopCause::Sigterm).await;
    })
}

/// The `request_id` of every `tool_call_decided` in the ledger.
async fn decided(install: &Install) -> Vec<String> {
    let all = ledger_read::entries(install, vec![EntryKind::ToolCallDecided]).await;
    all.into_iter()
        .filter_map(|e| match e.core.body {
            EntryBody::ToolCallDecided(d) => Some(d.request_id),
            _ => None,
        })
        .collect()
}

/// The position of the first entry of `system` matching `f`.
fn at(system: &[(u64, EntryBody)], f: impl Fn(&EntryBody) -> bool) -> Option<u64> {
    system.iter().find(|e| f(&e.1)).map(|e| e.0)
}

/// Case A: the shutdown barrier. The writer polls its outbox once an hour in this test, and
/// fortd's only `wake_outbox` call is shutdown's own, so the apply's `bundle_applied` waits in
/// `state.db`'s outbox: pending by construction. After the stop it is in the ledger, ahead of
/// `daemon_stop`, and so is the gate call's decision.
#[allow(
    clippy::cognitive_complexity,
    reason = "one scenario: its assertions are the proof"
)]
async fn barrier_drains_the_outbox() {
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    tools::fast_resync(&mut install);
    tools::with_image(&install);
    lifecycle::govern(&install);
    let mut opts = install.options();
    opts.writer_tuning = Some(WriterTuning {
        outbox_every: Duration::from_hours(1),
    });
    let running = start_with(&install, opts).await;
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    calls::within(
        "ApplyBundle",
        human.apply(&ch, tools::source("", false).0, ""),
    )
    .await
    .unwrap();
    let bot = lifecycle::bot_up(&install, &ch).await;
    let mut sup = calls::within(
        "the gate connection",
        MockSupervisor::connect(running.cfg.gate.listen, &install.gate_pki, install.minter()),
    )
    .await
    .unwrap();
    let port = running.cfg.openshell.relay_port;
    lifecycle::decide(&mut sup, &bot.sandbox_id, &bot, "delete_pod", port).await;
    // Pending: in the outbox, not in the ledger.
    assert!(
        ledger_read::outbox_pending(&install).await >= 1,
        "the fact waits in the outbox"
    );
    let before = ledger_read::entries(&install, vec![EntryKind::BundleApplied]).await;
    assert!(before.is_empty(), "bundle_applied is not in the ledger yet");
    stop(running).await;
    let system = system_seq(&install).await;
    let applied = at(&system, |b| matches!(b, EntryBody::BundleApplied(_)));
    let stopped = at(&system, |b| matches!(b, EntryBody::DaemonStop(_)));
    let (applied, stopped) = (
        applied.expect("bundle_applied in the ledger"),
        stopped.expect("daemon_stop"),
    );
    assert!(
        applied < stopped,
        "bundle_applied (seq {applied}) precedes daemon_stop (seq {stopped})"
    );
    assert!(
        decided(&install)
            .await
            .contains(&"req-delete_pod".to_owned()),
        "the gate call's decision"
    );
}

/// Case B: an evaluation still running when shutdown reaches enforcement. `gate.deadline`
/// cannot be raised (50..=450 ms), so the middleware refuses the call at its deadline while the
/// held engine is still evaluating; shutdown then waits in `drain_late` for it. The held call's
/// decision is recorded, and `daemon_stop` is not written while it is held.
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "one scenario in order: its assertions are the proof"
)]
async fn drain_waits_for_a_late_evaluation() {
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    tools::fast_resync(&mut install);
    tools::with_image(&install);
    lifecycle::govern(&install);
    let gate = install
        .table
        .get_mut("gate")
        .unwrap()
        .as_table_mut()
        .unwrap();
    gate.insert("drain_timeout".into(), Value::String("1s".into()));
    let hold = engine_hold::Hold::default();
    let _release = engine_hold::ReleaseOnDrop(hold.clone());
    let mut opts = install.options();
    opts.engine_wrap = Some(hold.wrap());
    let recorder = ledger_record::Recorder::default();
    opts.seams.ledger = Some(recorder.wrap());
    let running = start_with(&install, opts).await;
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    calls::within(
        "ApplyBundle",
        human.apply(&ch, tools::source("", false).0, ""),
    )
    .await
    .unwrap();
    let bot = lifecycle::bot_up(&install, &ch).await;
    let mut sup = calls::within(
        "the gate connection",
        MockSupervisor::connect(running.cfg.gate.listen, &install.gate_pki, install.minter()),
    )
    .await
    .unwrap();
    let port = running.cfg.openshell.relay_port;
    let sandbox = bot.sandbox_id.clone();
    hold.arm();
    let call = tokio::spawn(async move {
        lifecycle::decide(&mut sup, &sandbox, &bot, "delete_pod", port).await
    });
    tokio::time::timeout(Duration::from_secs(5), hold.until_entered())
        .await
        .expect("the evaluation started");
    // The middleware's deadline: the caller is refused, never allowed, while the engine is held.
    let (allow, reason) = tokio::time::timeout(Duration::from_secs(5), call)
        .await
        .unwrap()
        .unwrap();
    assert!(!allow, "refused, never allowed ({reason})");
    let enforcement = running.groups.enforcement.token.clone();
    let task = stopping(running);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !enforcement.is_cancelled() {
        assert!(
            Instant::now() < deadline,
            "shutdown never reached enforcement"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Past the gate's own 1 s drain bound, shutdown is still waiting for the evaluation: the
    // seal has not been reached, so there is no `daemon_stop` and the stop is not finished.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        !task.is_finished(),
        "the stop finished while the engine was held"
    );
    let early = ledger_read::entries(&install, vec![EntryKind::DaemonStop]).await;
    assert!(
        early.is_empty(),
        "daemon_stop was written while an evaluation was in flight"
    );
    let released_at = now();
    hold.release();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the stop ends once released")
        .unwrap();
    // Commit order across streams, from the store's append order: the held call's decision was
    // appended before `daemon_stop`. (It is stamped when the gate records it, which is after the
    // evaluation ended, i.e. after the release.)
    let order = (
        recorder.position(EntryKind::ToolCallDecided, Some("req-delete_pod")),
        recorder.position(EntryKind::DaemonStop, None),
    );
    let (Some(decision), Some(stopped)) = order else {
        panic!("both records are appended: {:?}", recorder.appended());
    };
    assert!(
        decision < stopped,
        "the held call's decision is appended before daemon_stop"
    );
    let all = ledger_read::entries(&install, vec![EntryKind::ToolCallDecided]).await;
    let decided = all.iter().find(|e| matches!(&e.core.body, EntryBody::ToolCallDecided(d) if d.request_id == "req-delete_pod"));
    assert!(
        decided.expect("the decision is in the ledger").core.ts >= released_at,
        "recorded after the release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_waits_for_inflight_records() {
    barrier_drains_the_outbox().await;
    drain_waits_for_a_late_evaluation().await;
}

/// One interrupted create, with the gateway call held at `mode`: shutdown leaves the op open
/// with its intent in the ledger, and after a restart the reconciler settles it once. Counts
/// effects, not RPCs: a recent create may legitimately be replayed with its own request id
/// (RTM-006: two RPCs, one effect).
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "one scenario in order: its assertions are the proof"
)]
/// The restarted daemon settles the interrupted create once, then stops.
async fn settled_once_after_restart(install: &Install, mode: HoldMode) {
    // After the restart the reconciler settles it once: one sandbox, one `deployed`. A create
    // applied before the stop is replayed under its id (its claim has a stored success). One
    // that was not is answered `REQUEST_OUTCOME_UNCERTAIN`, as OpenShell v0.1.5 answers an id it
    // admitted and never confirmed, so it is given up after the uncertain window (2 s here) and
    // redeployed under a new op (SPA-620).
    while install.notified(Duration::from_millis(50)).is_some() {}
    let running = start_with_short_uncertain_window(install).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        lifecycle::step_ready(install);
        let deployed = ledger_read::entries(install, vec![EntryKind::Deployed]).await;
        if !deployed.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{mode:?}: the op was never settled"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        install.gateway.sandboxes().len(),
        1,
        "{mode:?}: one sandbox, one effect"
    );
    let deployed = ledger_read::entries(install, vec![EntryKind::Deployed]).await;
    assert_eq!(deployed.len(), 1, "{mode:?}: one deployed entry");
    assert_eq!(
        ledger_read::open_ops(install).await,
        0,
        "{mode:?}: the op is closed"
    );
    let creates: Vec<_> = install
        .gateway
        .requests()
        .into_iter()
        .filter(|r| r.rpc == "CreateSandbox")
        .collect();
    if mode == HoldMode::AfterApply {
        // The gateway applied the first create: nothing after it created a second sandbox.
        assert!(
            creates.iter().skip(1).all(|r| r.replayed),
            "{mode:?}: {creates:?}"
        );
    }
    stop(running).await;
}

/// What the stop left: the sandbox only if it was applied, the op open, its intents journaled,
/// one `daemon_stop`.
async fn left_by_the_stop(install: &Install, mode: HoldMode) {
    let sandboxes_after_stop = install.gateway.sandboxes().len();
    assert_eq!(
        sandboxes_after_stop,
        usize::from(mode == HoldMode::AfterApply),
        "{mode:?}"
    );
    // The interrupted create left its op open, and its intent is in the ledger.
    assert_eq!(
        ledger_read::open_ops(install).await,
        1,
        "{mode:?}: one open op"
    );
    intents_journaled(install, mode).await;
    assert_eq!(
        ledger_read::entries(install, vec![EntryKind::DaemonStop])
            .await
            .len(),
        1
    );
}

/// The interrupted create's intents in the ledger.
async fn intents_journaled(install: &Install, mode: HoldMode) {
    // Journaled before it was sent: the create's `deploy_requested`, once. Each settle pass that
    // resends the held create while it waits journals a `runtime_write_requested {resume}` of the
    // same op, so under load there can be several besides the project's ensure (GitHub CI on #407
    // saw 3); none is another create's.
    let requested = ledger_read::entries(install, vec![EntryKind::DeployRequested]).await;
    let deploys: Vec<_> = requested
        .iter()
        .map(|e| match &e.core.body {
            EntryBody::DeployRequested(d) => d.op_id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(deploys.len(), 1, "{mode:?}: the create's intent entry");
    let intents = ledger_read::entries(install, vec![EntryKind::RuntimeWriteRequested]).await;
    let other: Vec<_> = intents
        .iter()
        .filter_map(|e| match &e.core.body {
            EntryBody::RuntimeWriteRequested(r) => Some((r.op_id, r.write)),
            _ => None,
        })
        .filter(|(op, write)| {
            let create = *write == fort_core::ledger::payload::RuntimeWrite::Create;
            let ensure = *write == fort_core::ledger::payload::RuntimeWrite::EnsureProject;
            !(ensure || (create && deploys.contains(op)))
        })
        .collect();
    assert!(
        other.is_empty(),
        "{mode:?}: only the ensure and the create's resumes: {other:?}"
    );
}

/// A start whose uncertain window is 2 s instead of 60 s. It is internal, never read from
/// `fortd.toml`, so only code sets it (SPA-620).
async fn start_with_short_uncertain_window(install: &Install) -> crate::startup::Running {
    let mut cfg = (*install.config()).clone();
    cfg.reconciler.uncertain_settle_window = fort_config::ConfigDuration::from_secs(2);
    crate::startup::start(std::sync::Arc::new(cfg), install.options())
        .await
        .unwrap()
}

async fn interrupted_create(mode: HoldMode) {
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    tools::fast_resync(&mut install);
    lifecycle::govern(&install);
    let openshell = install
        .table
        .get_mut("openshell")
        .unwrap()
        .as_table_mut()
        .unwrap();
    openshell.insert("rpc_timeout".into(), Value::String("2s".into()));
    let hold = install.gateway.hold_next("CreateSandbox", mode).unwrap();
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    human.apply(&ch, seed::source_tar(""), "").await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), hold.arrived())
        .await
        .expect("the reconciler's create reached the gateway");
    stop(running).await;
    drop(hold);
    left_by_the_stop(&install, mode).await;
    settled_once_after_restart(&install, mode).await;
}

// contract: RTM-011
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_interrupts_reconcile_journaled() {
    // contract: RTM-011 (an in-flight runtime write is journaled before it is sent, so a stop
    // that interrupts it leaves an op the next start settles exactly once)
    interrupted_create(HoldMode::BeforeApply).await;
    interrupted_create(HoldMode::AfterApply).await;
}
