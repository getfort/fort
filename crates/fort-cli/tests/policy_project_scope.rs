//! `fort apply` and `fort policy validate --server` for a caller bound on projects only
//! (SPA-621): they read the policy at the caller's projects; a global reader reads with no
//! project, as before.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{ApplyBundleResponse, EffectivePermission, GetActiveBundleResponse};
use support::{Fake, config_dir, example, run};

fn read_at(scope: &str) -> EffectivePermission {
    EffectivePermission {
        permission: "policy:read".into(),
        scope: scope.into(),
    }
}

/// The `Debug` text of each request named `rpc` the fake saw.
fn seen(fake: &Fake, rpc: &str) -> Vec<String> {
    fake.ctl(|c| {
        c.seen
            .iter()
            .filter(|(n, _)| n == rpc)
            .map(|(_, d)| d.clone())
            .collect()
    })
}

async fn scripted(perms: Vec<EffectivePermission>) -> (std::path::PathBuf, Fake) {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.api.0.lock().unwrap().whoami_permissions = perms;
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: "aaaa".into(),
            ..GetActiveBundleResponse::default()
        });
        c.apply = ApplyBundleResponse::default();
    });
    (cfg, fake)
}

#[tokio::test]
async fn spa621_apply_reads_the_active_hash_at_the_callers_project() {
    let (cfg, fake) = scripted(vec![read_at("project:01JA2M3N4P5Q6R7S8T9V0W1X2B")]).await;
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("apply {a} --dry-run"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let reads = seen(&fake, "GetActiveBundle");
    assert_eq!(reads.len(), 1);
    assert!(
        reads[0].contains("project: \"01JA2M3N4P5Q6R7S8T9V0W1X2B\""),
        "{reads:?}"
    );
    let sent = fake.ctl(|c| c.applies.clone());
    assert_eq!(sent[0].expected_active_bundle_hash, "aaaa");
}

#[tokio::test]
async fn spa621_a_global_reader_reads_with_no_project() {
    let (cfg, fake) = scripted(vec![
        read_at("project:01JA2M3N4P5Q6R7S8T9V0W1X2B"),
        read_at("global"),
    ])
    .await;
    let a = example("a").display().to_string();
    assert_eq!(
        run(&cfg, &format!("apply {a} --dry-run"), "", None)
            .await
            .code,
        0
    );
    let reads = seen(&fake, "GetActiveBundle");
    assert!(reads[0].contains("project: \"\""), "{reads:?}");
}

#[tokio::test]
async fn spa621_validate_server_asks_at_each_project() {
    let (cfg, fake) = scripted(vec![
        read_at("project:01JA2M3N4P5Q6R7S8T9V0W1X2B"),
        read_at("project:01JA2M3N4P5Q6R7S8T9V0W1X2C"),
    ])
    .await;
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("policy validate {a} --server"), "", None).await;
    let asks = seen(&fake, "ValidateBundle");
    assert_eq!(asks.len(), 2, "{}{}", r.out, r.err);
    assert!(asks[0].contains("01JA2M3N4P5Q6R7S8T9V0W1X2B"), "{asks:?}");
    assert!(asks[1].contains("01JA2M3N4P5Q6R7S8T9V0W1X2C"), "{asks:?}");
}
