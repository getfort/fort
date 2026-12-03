//! A provider deleted between an apply's compile and its commit, and the lint task that opens
//! provider writes once the gateway answers.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::provider::{
    ProfileCatalogSource as _, ProviderName, ProviderStatus, RenderedProfile,
};
use fort_store::repos::{BundleRepo, ProviderRepo};
use tokio::sync::watch;

use super::super::super::apply_tests::{active_hash, req, spawn_call};
use super::super::super::provider_lint::{LintLoop, ProfileLinter, ProfileVerdict};
use super::super::super::test_world::with_agent;
use super::*;

/// The commit re-checks every declared provider under the apply mutex: one set `deleting`
/// after the compile refuses the commit, and the active bundle stays as it was.
#[tokio::test]
async fn prv_delete_between_compile_and_commit() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let files = with_agent(
        projects(&["sre", "fort"]),
        "sre",
        "a1",
        "providers: [anthropic]\n",
    );
    let before = active_hash(&f.w).await;
    let mutex = services(&f.w).apply.clone().lock_owned().await;
    let call = spawn_call(&f.w.deps, 1, req(&files, &before, ""));
    // The apply compiles against a ready provider, then waits on the mutex.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let row =
        f.w.store
            .get_by_name(&p.id, &ProviderName::new("anthropic").unwrap())
            .await;
    let id = row.unwrap().unwrap().record.id;
    f.w.store
        .set_status(&id, ProviderStatus::Deleting {}, None)
        .await
        .unwrap();
    drop(mutex);
    let err = call.await.unwrap().unwrap_err();
    assert_eq!(
        (err.code(), reason(&err).as_str()),
        (Code::FailedPrecondition, "provider_unavailable")
    );
    assert_eq!(active_hash(&f.w).await, before, "nothing committed");
    let staged = f.w.store.staged_applies().await.unwrap();
    assert!(staged.is_empty(), "nothing left staged");
}

/// A gateway that does not answer `fails` times, then answers `verdict`.
struct Scripted {
    fails: AtomicUsize,
    verdict: ProfileVerdict,
    calls: AtomicUsize,
}

#[async_trait]
impl ProfileLinter for Scripted {
    async fn lint(&self, profiles: &[RenderedProfile]) -> Option<ProfileVerdict> {
        assert!(profiles.iter().any(|p| p.id == "arc-fort-probe-sentinel"));
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fails.load(Ordering::SeqCst) > 0 {
            self.fails.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(self.verdict.clone())
    }
}

/// C5: no answer leaves writes `UNAVAILABLE`; the first answer opens them; a rejected profile
/// refuses them; a new revision is linted again.
#[tokio::test(start_paused = true)]
async fn prv_lint_loop_publishes_the_verdict() {
    let f = fx().await;
    let (tx, mut rx) = watch::channel(LintState::Unknown);
    let linter = Arc::new(Scripted {
        fails: AtomicUsize::new(2),
        verdict: ProfileVerdict {
            stable_placeholder: true,
            rejected: Vec::new(),
        },
        calls: AtomicUsize::new(0),
    });
    let task = LintLoop::new(f.catalog.clone(), linter.clone(), Arc::new(tx));
    let cancel = tokio_util::sync::CancellationToken::new();
    let run = tokio::spawn(task.run(cancel.clone()));
    rx.changed().await.unwrap();
    assert_eq!(
        *rx.borrow(),
        LintState::Ready {
            stable_placeholder: true
        }
    );
    assert_eq!(
        linter.calls.load(Ordering::SeqCst),
        3,
        "two misses, then the answer"
    );
    // A new revision is linted again; an unchanged one is not.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(linter.calls.load(Ordering::SeqCst), 3);
    f.catalog.without("arc-none");
    let mut extra = f.catalog.snapshot().profiles[0].clone();
    "arc-sre-extra".clone_into(&mut extra.id);
    f.catalog.with(extra).unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(linter.calls.load(Ordering::SeqCst), 4);
    cancel.cancel();
    run.await.unwrap();
    let (tx, rx) = watch::channel(LintState::Unknown);
    let rejecting = Arc::new(Scripted {
        fails: AtomicUsize::new(0),
        verdict: ProfileVerdict {
            stable_placeholder: true,
            rejected: vec!["arc-sre-extra".into()],
        },
        calls: AtomicUsize::new(0),
    });
    LintLoop::new(f.catalog.clone(), rejecting, Arc::new(tx))
        .once()
        .await
        .unwrap();
    assert!(matches!(&*rx.borrow(), LintState::Rejected { ids } if ids == &["arc-sre-extra"]));
}
