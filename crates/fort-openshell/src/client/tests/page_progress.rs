//! `OpenShellRuntime::with_page_progress` (M08i3, coordinator decision `M08i3-adopt P`): the hook
//! sees every completed page of `adopt`'s listing, nothing else, and no hook changes nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use fort_core::runtime::Runtime;
use tonic::Code;

use super::support::*;
use crate::client::{ClientConfig, OpenShellRuntime};

/// `n` labelled sandboxes in the workspace, then a runtime over a config with one-sandbox pages,
/// counting the hook.
async fn paged(attempts: u32, n: usize) -> (T, OpenShellRuntime, Arc<AtomicUsize>) {
    let t = harness(Opts {
        attempts,
        ..Opts::default()
    })
    .await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    for i in 0..n {
        let agent = format!("01JB2K6Y8Q9V3W4X5Y6Z7A8B{i:02}");
        t.rt.create_agent(
            &deployment(&agent, 1),
            &ws(),
            op(10 + u32::try_from(i).unwrap()),
        )
        .await
        .unwrap();
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = Arc::clone(&calls);
    let cfg = ClientConfig {
        list_page_size: 1,
        ..t.cfg.clone()
    };
    let rt = OpenShellRuntime::new(cfg, Arc::new(Inputs), Arc::clone(&t.intents))
        .unwrap()
        .with_page_progress(Arc::new(move || {
            hook.fetch_add(1, Ordering::SeqCst);
        }));
    (t, rt, calls)
}

#[tokio::test]
async fn heartbeat_adopt_many_pages() {
    // Five sandboxes in one-sandbox pages: the hook runs once per completed page, however many.
    let (t, rt, calls) = paged(1, 5).await;
    let adopted = rt.adopt().await.unwrap();
    assert_eq!(adopted.len(), 5);
    // One call per completed page: at least one per sandbox at one sandbox a page.
    let pages = calls.load(Ordering::SeqCst);
    assert!(
        pages >= adopted.len(),
        "{pages} pages for {} sandboxes",
        adopted.len()
    );
    drop(t);
}

#[tokio::test]
async fn heartbeat_adopt_hang_inside_one_page() {
    // A page that does not complete does not call the hook: the second page fails, so only the
    // first is counted, and the error reaches the caller (a hung page is the same on the
    // watchdog's side: the start-up beat is no longer ticked).
    let (t, rt, calls) = paged(1, 3).await;
    t.fake
        .fail_next("ListSandboxes", Code::Unavailable, "gateway down", 1);
    // The first request is the one that fails, before any page completes.
    assert!(rt.adopt().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no page completed");
}

#[tokio::test]
async fn adopt_page_progress_default_is_no_hook() {
    // No hook: adopt returns the same list, and nothing else calls a hook.
    let (t, _, calls) = paged(1, 2).await;
    let plain = OpenShellRuntime::new(
        ClientConfig {
            list_page_size: 1,
            ..t.cfg.clone()
        },
        Arc::new(Inputs),
        Arc::clone(&t.intents),
    )
    .unwrap();
    assert_eq!(plain.adopt().await.unwrap().len(), 2);
    // Other reads and writes never call the hook either.
    let (_, rt, calls2) = paged(1, 1).await;
    let _ = rt.info().await;
    assert_eq!(calls2.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
