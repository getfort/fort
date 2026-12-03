//! The maintenance schedule and jobs on a test clock (design/15 §3.2, LED-016).

use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_core::Clock;
use fort_core::runtime::OpId;
use fort_store::repos::ApiRequestRepo;
use fort_store::types::{ApiRequest, RequestKey, Reserve, TimestampMs};
use fort_store::{Maintenance, PageCounts, StoreError};
use fort_testkit::{FakeStore, TestClock};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::{DAY, HOUR, Job, MINUTE, MaintenanceDeps, RetentionRun, Schedule, run, work};

const T0: i64 = 1_700_000_000_000;
const DAY_MIN: u64 = 1440;

/// Both databases: `free` of 100 pages are free, and nothing ever shrinks.
#[derive(Default)]
struct Pages {
    free: AtomicU64,
    rounds: AtomicU32,
}

#[async_trait]
impl Maintenance for Pages {
    async fn optimize(&self) -> Result<(), StoreError> {
        Ok(())
    }
    async fn incremental_vacuum(&self, _: u32) -> Result<(), StoreError> {
        self.rounds.fetch_add(1, SeqCst);
        Ok(())
    }
    async fn backup_into(&self, _: &Path) -> Result<(), StoreError> {
        Ok(())
    }
    async fn integrity_check(&self) -> Result<(), StoreError> {
        Ok(())
    }
    async fn wal_truncate(&self) -> Result<(), StoreError> {
        Ok(())
    }
    async fn page_counts(&self) -> Result<PageCounts, StoreError> {
        let free = self.free.load(SeqCst);
        Ok(PageCounts { free, total: 100 })
    }
}

#[derive(Default)]
struct Retention(AtomicU32);

#[async_trait]
impl RetentionRun for Retention {
    async fn run_once(&self, _: TimestampMs) -> Result<(), StoreError> {
        self.0.fetch_add(1, SeqCst);
        Ok(())
    }
}

fn deps() -> (MaintenanceDeps, TestClock, Arc<Pages>, Arc<Retention>) {
    let clock = TestClock::new(TimestampMs::from_millis(T0));
    let (store, pages) = (Arc::new(FakeStore::new()), Arc::new(Pages::default()));
    let retention = Arc::new(Retention::default());
    let deps = MaintenanceDeps {
        state: pages.clone(),
        ledger: pages.clone(),
        ledger_repo: store.clone(),
        ops: store.clone(),
        approvals: store.clone(),
        api_requests: store.clone(),
        challenges: store.clone(),
        apply_step_ups: store,
        retention: retention.clone(),
        clock: Arc::new(clock.clone()),
        cancel: CancellationToken::new(),
    };
    (deps, clock, pages, retention)
}

/// The minutes after start at which `job` fired.
fn minutes(seen: &[(u64, Job)], job: Job) -> Vec<u64> {
    seen.iter().filter(|s| s.1 == job).map(|s| s.0).collect()
}

#[test]
fn maintenance_jobs_clock_driven() {
    // contract: maintenance_jobs_clock_driven (design/15 §3.2)
    let mut cfg = DaemonConfig::default();
    for approvals_days in [0, 30] {
        cfg.store.retention.approvals_days = approvals_days;
        let clock = TestClock::new(TimestampMs::from_millis(T0));
        let mut s = Schedule::new(&cfg, clock.now());
        let mut seen = vec![];
        for minute in 1..=2 * DAY_MIN {
            clock.advance(MINUTE);
            seen.extend(s.due(clock.now()).into_iter().map(|j| (minute, j)));
        }
        let every = |n: u64, step: u64| (1..=n).map(|i| i * step).collect::<Vec<_>>();
        assert_eq!(minutes(&seen, Job::Optimize), every(8, 360));
        assert_eq!(
            minutes(&seen, Job::Vacuum { more: false }),
            [15, 15 + DAY_MIN]
        );
        assert_eq!(minutes(&seen, Job::OcsfPrune), every(48, 60));
        assert_eq!(minutes(&seen, Job::ApiRequests), every(48, 60));
        for daily in [Job::RuntimeOps, Job::Challenges, Job::Wal] {
            assert_eq!(minutes(&seen, daily), [30, 30 + DAY_MIN], "{daily:?}");
        }
        let approvals = if approvals_days > 0 {
            vec![30, 30 + DAY_MIN]
        } else {
            vec![]
        };
        assert_eq!(minutes(&seen, Job::Approvals), approvals);
        assert_eq!(minutes(&seen, Job::Retention), [0; 0]);

        clock_back_and_continuation(&mut s, &clock);
    }
}

/// After a wall clock step back nothing runs twice; a capped vacuum continues once.
fn clock_back_and_continuation(s: &mut Schedule, clock: &TestClock) {
    // The wall clock steps back two hours: nothing runs again on the way forward.
    clock.set_wall(clock.now().saturating_sub(2 * HOUR));
    for _ in 0..120 {
        clock.advance(MINUTE);
        assert_eq!(s.due(clock.now()), []);
    }
    // A capped vacuum continues a minute later, once.
    s.unfinished(clock.now());
    assert_eq!(s.due(clock.now()), []);
    clock.advance(MINUTE);
    assert_eq!(s.due(clock.now()), [Job::Vacuum { more: true }]);
    clock.advance(MINUTE);
    assert_eq!(s.due(clock.now()), []);
}

#[tokio::test]
async fn led_016_retention_scheduled_only_when_configured() {
    // contract: LED-016 (maintenance invokes retention only when max_age_days > 0)
    let mut cfg = DaemonConfig::default();
    for days in [0, 30] {
        cfg.ledger.retention.max_age_days = days;
        let (deps, clock, _, retention) = deps();
        let mut s = Schedule::new(&cfg, clock.now());
        let mut calls = vec![];
        for minute in 1..=30 * DAY_MIN {
            clock.advance(MINUTE);
            for job in s.due(clock.now()) {
                assert_eq!(run(&deps, &cfg, job).await, Ok(false), "{job:?}");
                if job == Job::Retention {
                    calls.push((minute, retention.0.load(SeqCst)));
                }
            }
        }
        let want: Vec<_> = (0..u32::from(days > 0) * 30)
            .map(|d| (10 + u64::from(d) * DAY_MIN, d + 1))
            .collect();
        assert_eq!(calls, want);
        // Even a stray retention job does nothing when retention is off.
        let before = retention.0.load(SeqCst);
        assert_eq!(run(&deps, &cfg, Job::Retention).await, Ok(false));
        assert_eq!(retention.0.load(SeqCst), before + u32::from(days > 0));
    }
}

#[tokio::test(start_paused = true)]
async fn vacuum_runs_to_two_percent_in_capped_slices() {
    let (deps, _, pages, _) = deps();
    let cfg = DaemonConfig::default();
    let vacuum = |more| run(&deps, &cfg, Job::Vacuum { more });
    // 5 % free is under the 10 % trigger, but a continuation goes on to 2 %.
    pages.free.store(5, SeqCst);
    assert_eq!(vacuum(false).await, Ok(false));
    assert_eq!(pages.rounds.load(SeqCst), 0);
    assert_eq!(vacuum(true).await, Ok(true));
    // 100 rounds per database, then the run reports itself unfinished.
    assert_eq!(pages.rounds.load(SeqCst), 200);
    pages.free.store(1, SeqCst);
    assert_eq!(vacuum(true).await, Ok(false));
    assert_eq!(pages.rounds.load(SeqCst), 200);
}

/// A retention run that never finishes, after saying it started.
#[derive(Default)]
struct Hang(Notify);

#[async_trait]
impl RetentionRun for Hang {
    async fn run_once(&self, _: TimestampMs) -> Result<(), StoreError> {
        self.0.notify_one();
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_a_job_in_flight() {
    let (mut deps, clock, _, _) = deps();
    let hang = Arc::new(Hang::default());
    deps.retention = hang.clone();
    let mut cfg = DaemonConfig::default();
    cfg.ledger.retention.max_age_days = 30;
    let schedule = Schedule::new(&cfg, clock.now());
    clock.advance(10 * MINUTE);
    let cancel = deps.cancel.clone();
    let task = tokio::spawn(work(deps, Arc::new(cfg), schedule));
    hang.0.notified().await;
    cancel.cancel();
    let done = tokio::time::timeout(Duration::from_secs(1), task).await;
    assert!(matches!(done, Ok(Ok(()))), "the task must end at shutdown");
}

/// `FakeStore`'s request records, recording each `purge_before` and able to fail the next one.
struct RecordingRequests {
    inner: Arc<FakeStore>,
    purges: Mutex<Vec<(TimestampMs, u32)>>,
    fail_next: AtomicBool,
}

impl RecordingRequests {
    fn new(inner: Arc<FakeStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            purges: Mutex::new(vec![]),
            fail_next: AtomicBool::new(false),
        })
    }

    fn purges(&self) -> Vec<(TimestampMs, u32)> {
        self.purges.lock().unwrap().clone()
    }
}

#[async_trait]
impl ApiRequestRepo for RecordingRequests {
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError> {
        self.inner.get(id, since).await
    }
    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.purges.lock().unwrap().push((before, limit));
        if self.fail_next.swap(false, SeqCst) {
            return Err(StoreError::Io);
        }
        self.inner.purge_before(before, limit).await
    }
    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError> {
        self.inner.reserve(key, at, since).await
    }
    async fn finish(
        &self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.finish(key, result_json, at, since).await
    }
    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError> {
        self.inner.abandon(key).await
    }
}

/// `deps()` over a recording request repo, on the same `FakeStore`.
fn request_deps() -> (
    MaintenanceDeps,
    TestClock,
    Arc<RecordingRequests>,
    Arc<FakeStore>,
) {
    let (mut d, clock, _, _) = deps();
    let store = Arc::new(FakeStore::new());
    let repo = RecordingRequests::new(store.clone());
    d.api_requests = repo.clone();
    (d, clock, repo, store)
}

/// Request `n` of one RPC (the id is unique per `n`).
fn key(n: u32) -> RequestKey {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    RequestKey {
        request_id: OpId::from_random(id),
        method: "fort.v1.AgentService/StopAgent",
        fingerprint: [7; 32],
        key_id: "k".to_owned(),
    }
}

const NONE: TimestampMs = TimestampMs::from_millis(0);

/// A record of `k` committed at `at`: finished with `answer`, or left pending.
async fn record(repo: &dyn ApiRequestRepo, k: &RequestKey, at: TimestampMs, answer: Option<&str>) {
    assert_eq!(repo.reserve(k, at, NONE).await.unwrap(), Reserve::Reserved);
    if let Some(a) = answer {
        repo.finish(k, a, at, NONE).await.unwrap();
    }
}

/// Whether the record of `k` is physically there (an unfiltered read, `since = 0`).
async fn there(repo: &dyn ApiRequestRepo, k: &RequestKey) -> bool {
    repo.get(&k.request_id, NONE).await.unwrap().is_some()
}

// contract: API-007
#[tokio::test]
async fn api_007_maintenance_purge_issues_the_window_cutoff() {
    // contract: API-007 (the maintenance half of the retry proof: the purge cuts at the replay
    // window and keeps what a retry inside it still needs)
    let (d, clock, repo, _) = request_deps();
    let cfg = DaemonConfig::default();
    let (now, hours) = (clock.now(), |h: u64| Duration::from_hours(h));
    let (inside, outside) = (key(1), key(2));
    let answer = r#"{"state":"done","n":1}"#;
    record(&*repo, &inside, now.saturating_sub(hours(23)), Some(answer)).await;
    record(&*repo, &outside, now.saturating_sub(hours(25)), Some("{}")).await;
    assert_eq!(run(&d, &cfg, Job::ApiRequests).await, Ok(false));
    let cutoff = now.saturating_sub(DAY);
    assert_eq!(repo.purges(), [(cutoff, 10_000)], "the window, one batch");
    assert!(!there(&*repo, &outside).await, "the expired record is gone");
    // The call a retry makes: it finds the saved answer and would not run the request again.
    match repo.reserve(&inside, now, cutoff).await.unwrap() {
        Reserve::Existing(r) => assert_eq!(r.result_json, answer),
        Reserve::Reserved => panic!("the retry's record was purged"),
    }
}

// contract: API-007
#[tokio::test]
async fn api_requests_purge_keeps_the_boundary_and_removes_expired_pending() {
    // contract: API-007 (the purge is strictly before the cutoff, like the lookup's window)
    let (d, clock, repo, _) = request_deps();
    let cfg = DaemonConfig::default();
    let (now, hours) = (clock.now(), |h: u64| Duration::from_hours(h));
    let cutoff = now.saturating_sub(DAY);
    let rows = [
        (key(1), cutoff, Some("{}"), true),
        (
            key(2),
            TimestampMs::from_millis(cutoff.as_millis() - 1),
            Some("{}"),
            false,
        ),
        (key(3), now.saturating_sub(hours(25)), None, false),
        (key(4), now.saturating_sub(hours(23)), None, true),
        (key(5), now.saturating_sub(hours(23)), Some("{}"), true),
    ];
    for (k, at, answer, _) in &rows {
        record(&*repo, k, *at, *answer).await;
    }
    assert_eq!(run(&d, &cfg, Job::ApiRequests).await, Ok(false));
    for (i, (k, _, _, kept)) in rows.iter().enumerate() {
        assert_eq!(there(&*repo, k).await, *kept, "row {}", i + 1);
    }
}

#[tokio::test]
async fn api_requests_purge_runs_batches_until_short() {
    let (d, clock, repo, store) = request_deps();
    let cfg = DaemonConfig::default();
    let now = clock.now();
    let old = now.saturating_sub(Duration::from_hours(25));
    let fresh = now.saturating_sub(Duration::from_hours(1));
    for n in 0..10_002 {
        record(&*repo, &key(n), old, Some("{}")).await;
    }
    for n in 10_002..10_005 {
        record(&*repo, &key(n), fresh, Some("{}")).await;
    }
    assert_eq!(run(&d, &cfg, Job::ApiRequests).await, Ok(false));
    let cutoff = now.saturating_sub(DAY);
    assert_eq!(repo.purges(), [(cutoff, 10_000), (cutoff, 10_000)]);
    assert!(!there(&*store, &key(0)).await && !there(&*store, &key(10_001)).await);
    for n in 10_002..10_005 {
        assert!(there(&*store, &key(n)).await, "fresh row {n} kept");
    }
    // Nothing left to purge: one call, which finds nothing.
    assert_eq!(run(&d, &cfg, Job::ApiRequests).await, Ok(false));
    assert_eq!(repo.purges().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn api_requests_purge_failure_is_not_fatal() {
    let (d, clock, repo, _) = request_deps();
    let cfg = DaemonConfig::default();
    let old = clock.now().saturating_sub(Duration::from_hours(25));
    let k = key(1);
    record(&*repo, &k, old, Some("{}")).await;
    // `run` returns the store's error and deletes nothing; the next run purges.
    repo.fail_next.store(true, SeqCst);
    assert_eq!(run(&d, &cfg, Job::ApiRequests).await, Err(StoreError::Io));
    assert!(there(&*repo, &k).await, "a failed purge deletes nothing");
    assert_eq!(run(&d, &cfg, Job::ApiRequests).await, Ok(false));
    assert!(!there(&*repo, &k).await);

    // The task survives a failure and purges at the next hourly run.
    let k2 = key(2);
    record(&*repo, &k2, old, Some("{}")).await;
    repo.fail_next.store(true, SeqCst);
    let before = repo.purges().len();
    let schedule = Schedule::new(&cfg, clock.now());
    let task = tokio::spawn(work(d, Arc::new(cfg), schedule));
    for hour in 1..=2 {
        clock.advance(HOUR);
        tokio::time::advance(MINUTE).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
            if repo.purges().len() > before + hour - 1 {
                break;
            }
        }
        assert_eq!(repo.purges().len(), before + hour, "run {hour}");
    }
    assert!(!task.is_finished(), "the failure did not stop the task");
    assert!(!there(&*repo, &k2).await, "purged at the next run");
    task.abort();
}

/// The daily `Challenges` job also purges finished apply step-up rows (AUTH-019), and leaves a
/// waiting one.
#[tokio::test]
async fn auth_019_challenges_job_purges_finished_apply_step_ups() {
    use fort_core::ActorRef;
    use fort_core::approval::StepUpFailure;
    use fort_core::stepup::ApplyPurpose;
    use fort_store::conformance::apply_step_up::{principal, row};
    use fort_store::repos::ApplyStepUpRepo;

    let clock = TestClock::new(TimestampMs::from_millis(T0));
    let store = Arc::new(FakeStore::new());
    let (mut deps, ..) = deps();
    deps.apply_step_ups = store.clone();
    deps.challenges = store.clone();
    let p = principal(&*store, 0, "purge").await.unwrap();
    let who = ActorRef::principal(p);
    let failed = row(1, p, ApplyPurpose::Apply, &who, T0 + 60_000, "purge").unwrap();
    let waiting = row(2, p, ApplyPurpose::Apply, &who, T0 + 60_000, "purge").unwrap();
    store.create(&failed, 5).await.unwrap();
    store.create(&waiting, 5).await.unwrap();
    store
        .fail(
            failed.id,
            StepUpFailure::AccessDenied,
            TimestampMs::from_millis(T0 + 1),
        )
        .await
        .unwrap();
    // 40 days on, past the 30-day `challenges_days`: the failed row goes, the waiting one stays.
    clock.set_wall(TimestampMs::from_millis(T0).saturating_add(40 * DAY));
    deps.clock = Arc::new(clock);
    let cfg = DaemonConfig::default();
    run(&deps, &cfg, Job::Challenges).await.unwrap();
    assert!(
        ApplyStepUpRepo::get(&*store, failed.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        ApplyStepUpRepo::get(&*store, waiting.id)
            .await
            .unwrap()
            .is_some()
    );
}
