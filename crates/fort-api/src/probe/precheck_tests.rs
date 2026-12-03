use fort_core::TimestampMs;
use fort_core::runtime::ApplyId;
use ulid::Ulid;

use super::*;
use crate::probe::rows::build;
use crate::probe::template::{self, TemplateInputs};
use crate::services::state::RuntimeStatus;
use crate::services::test_world::{World, world};

const IMAGE: &str = "ghcr.io/getfort/fort-probe@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn image() -> ImageRef {
    IMAGE.parse().unwrap()
}

fn up(w: &World) {
    *w.status.0.lock().unwrap() = RuntimeStatus {
        connected: true,
        ..RuntimeStatus::default()
    };
}

async fn check(w: &World, image: Option<&ImageRef>) -> Result<ImageRef, ApiError> {
    preconditions(
        w.store.as_ref(),
        w.status.as_ref(),
        w.runtime.as_ref(),
        w.store.as_ref(),
        image,
    )
    .await
}

fn reason(e: &ApiError) -> &'static str {
    match e {
        ApiError::Precondition { reason, .. } | ApiError::Unavailable { reason, .. } => reason,
        _ => "other",
    }
}

#[tokio::test]
async fn a_ready_install_with_a_pinned_image_may_run() {
    let w = world();
    up(&w);
    assert_eq!(check(&w, Some(&image())).await.unwrap(), image());
}

#[tokio::test]
async fn an_unreachable_runtime_is_unavailable() {
    let w = world();
    assert_eq!(
        check(&w, Some(&image())).await.unwrap_err(),
        ApiError::RuntimeUnavailable
    );
}

#[tokio::test]
async fn a_global_policy_on_the_gateway_is_stop_all() {
    let w = world();
    *w.status.0.lock().unwrap() = RuntimeStatus {
        connected: true,
        global_policy_active: true,
        ..RuntimeStatus::default()
    };
    assert_eq!(
        reason(&check(&w, Some(&image())).await.unwrap_err()),
        "stop_all_active"
    );
}

#[tokio::test]
async fn no_pinned_image_is_probe_image_unavailable_and_creates_nothing() {
    let w = world();
    up(&w);
    assert_eq!(
        reason(&check(&w, None).await.unwrap_err()),
        "probe_image_unavailable"
    );
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_cleanup_pending() {
    // An earlier run's rows are still live: the precondition refuses, before anything is created.
    let w = world();
    up(&w);
    let s = w.deps.services_handle().unwrap().0;
    let id = ApplyId::from_ulid(Ulid::generate());
    let files = template::files(&TemplateInputs {
        image: IMAGE,
        probe_id: &id.to_string(),
        plan_a: "QQ==",
        plan_b: "Qg==",
        escape: None,
    });
    let built = build(&s, files, id).await.unwrap();
    w.store.put_bundle(&built.stored).await.unwrap();
    w.store
        .create_rows(&built.rows, TimestampMs::from_millis(1))
        .await
        .unwrap();
    assert_eq!(
        reason(&check(&w, Some(&image())).await.unwrap_err()),
        "probe_cleanup_pending"
    );
}

// contract: TRU-003
#[tokio::test]
async fn an_ungoverned_runtime_is_refused_before_anything_is_created() {
    let w = world();
    up(&w);
    w.runtime.set_info(fort_core::runtime::RuntimeInfo {
        governed: false,
        missing: vec!["supervisor_middleware".to_owned()],
        ..w.runtime.info().await.unwrap()
    });
    assert_eq!(
        check(&w, Some(&image())).await.unwrap_err(),
        ApiError::RuntimeNotGoverned
    );
}

#[tokio::test]
async fn a_runtime_whose_info_cannot_be_read_is_unavailable() {
    let w = world();
    up(&w);
    w.runtime.fail_next(
        fort_testkit::runtime::RuntimeMethod::Info,
        fort_core::runtime::RuntimeError::Unavailable {
            retry_after: std::time::Duration::from_secs(1),
        },
        1,
    );
    assert_eq!(
        check(&w, Some(&image())).await.unwrap_err(),
        ApiError::RuntimeUnavailable
    );
}
