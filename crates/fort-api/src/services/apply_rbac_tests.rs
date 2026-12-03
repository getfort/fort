//! `ApplyBundle`'s per-diff authorisation through `router()` (RBAC-005, decision C): what a
//! change in each project requires, no-change applies, and the diagnostics a caller may see.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use fort_core::identity::{Permission, Scope};
use fort_core::policy_ir::ProjectName;
use fort_core::provider::ProviderProfiles as _;
use fort_proto::v1::{ApplyBundleRequest, ApplyBundleResponse, ErrorCode};
use fort_warden_policy::{BundleSource, CompileEnv, ReferenceEngine, compile, diff};
use tonic::{Code, Status};

use super::apply_tests::{APPLY, active_hash, admin, apply, req};
use super::project_tests::project_id;
use super::test_world::{FakeProfiles, Files, World, projects, tar, with_agent};
use crate::error::tests::detail_of;

/// `billing` {b1} and `sre` {s1}, each agent with `extra` YAML.
fn two(b1: &str, s1: &str) -> Files {
    let f = with_agent(projects(&["billing", "sre"]), "billing", "b1", b1);
    with_agent(f, "sre", "s1", s1)
}

/// `two("", "")` applied by caller 1, who holds everything.
async fn applied() -> World {
    let w = admin();
    apply(&w, &two("", ""), "").await.unwrap();
    w
}

/// Grants caller 2 each of `perms` on project `p`.
async fn grant(w: &World, p: &str, perms: &[Permission]) {
    let id = project_id(&w.store, p).await;
    for perm in perms {
        w.authz.grant(2, *perm, Scope::Project(id));
    }
}

/// `files` applied over the active bundle as caller 2.
async fn as_two(w: &World, files: &Files, dry_run: bool) -> Result<ApplyBundleResponse, Status> {
    let r = ApplyBundleRequest {
        dry_run,
        ..req(files, &active_hash(w).await, "")
    };
    w.call_as::<ApplyBundleResponse>(2, APPLY, &r)
        .await
        .map(|mut v| v.remove(0))
}

/// The `(permission, scope)` pairs a `PERMISSION_DENIED` lists.
fn missing(st: &Status) -> Vec<(String, String)> {
    assert_eq!(st.code(), Code::PermissionDenied);
    detail_of(st)
        .missing_permissions
        .into_iter()
        .map(|m| (m.permission, m.scope))
        .collect()
}

const SRE: &[Permission] = &[
    Permission::PolicyApply,
    Permission::AgentsCreate,
    Permission::AgentsDelete,
];

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_cross_project_apply_denied() {
    let w = applied().await;
    grant(&w, "sre", SRE).await;
    let before = active_hash(&w).await;
    let changed = two("description: moved\n", "description: moved\n");
    let billing = project_id(&w.store, "billing").await;
    for dry_run in [false, true] {
        let st = as_two(&w, &changed, dry_run).await.unwrap_err();
        let m = missing(&st);
        assert!(
            m.iter()
                .any(|(p, s)| p == "policy:apply" && s.contains(&billing.to_string())),
            "{m:?}"
        );
    }
    assert_eq!(active_hash(&w).await, before);
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1);
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_unchanged_foreign_project_allowed() {
    let w = applied().await;
    grant(&w, "sre", SRE).await;
    let r = as_two(&w, &two("", "description: moved\n"), false)
        .await
        .unwrap();
    assert_eq!(active_hash(&w).await, r.bundle_hash);
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_noop_needs_policy_apply_somewhere() {
    let w = applied().await;
    grant(&w, "sre", &[Permission::AgentsRead]).await;
    let st = as_two(&w, &two("", ""), false).await.unwrap_err();
    let m = missing(&st);
    assert!(m.iter().any(|(p, _)| p == "policy:apply"), "{m:?}");
    grant(&w, "sre", &[Permission::PolicyApply]).await;
    assert!(as_two(&w, &two("", ""), false).await.unwrap().noop);
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_invalid_bundle_diagnostics_per_permitted_project() {
    let w = applied().await;
    grant(&w, "sre", &[Permission::PolicyApply]).await;
    let broken = two("bogus: 1\n", "bogus: 1\n");
    let st = as_two(&w, &broken, false).await.unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
    let d = detail_of(&st);
    assert_eq!(d.code(), ErrorCode::BundleInvalid);
    assert!(!d.diagnostics.is_empty());
    assert!(
        d.diagnostics
            .iter()
            .all(|x| x.file.starts_with("projects/sre/")),
        "{:?}",
        d.diagnostics
    );
    assert!(
        d.message
            .contains("diagnostics in projects you cannot apply are hidden")
    );
    // A global holder sees them all.
    let all = apply(&w, &broken, "").await.unwrap_err();
    let files: Vec<String> = detail_of(&all)
        .diagnostics
        .into_iter()
        .map(|x| x.file)
        .collect();
    assert!(files.iter().any(|f| f.starts_with("projects/billing/")));
    assert!(!detail_of(&all).message.contains("hidden"));
}

/// The caller's projects `p00`..`p10`, 92 agents each with `extra` (a project holds at most 100
/// agent files), and the foreign `zz` {z1} with `z1`, which sorts last.
fn many(extra: &str, z1: &str) -> Files {
    many_n(extra, z1, 92)
}

/// [`many`] with `per` agents in each caller project.
fn many_n(extra: &str, z1: &str, per: usize) -> Files {
    let names: Vec<String> = (0..11).map(|i| format!("p{i:02}")).collect();
    let mut all: Vec<&str> = names.iter().map(String::as_str).collect();
    all.push("zz");
    let mut f = with_agent(projects(&all), "zz", "z1", z1);
    for p in &names {
        for i in 0..per {
            f = with_agent(f, p, &format!("a{i:02}"), extra);
        }
    }
    f
}

fn ir_of(files: &Files) -> fort_core::policy_ir::PolicyIr {
    let env = CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: FakeProfiles.shipped_hosts(),
        provider_env_names: FakeProfiles.shipped_env_names(),
        server: None,
        allow_reserved_projects: false,
    };
    compile(&BundleSource::Tar(tar(files)), &env).unwrap().ir
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_foreign_change_past_diff_cap_denied() {
    let w = admin();
    let before = many("", "");
    // Each apply of new agents widens, and the confirmation snapshot of a widening apply is at
    // most 64 KiB, so the 1,012 agents go in four applies, each with a proof (API-013).
    for per in [25, 50, 75, 92] {
        apply(&w, &many_n("", "", per), "").await.unwrap();
    }
    for i in 0..11 {
        grant(&w, &format!("p{i:02}"), SRE).await;
    }
    // 1,012 non-widening changes in the caller's projects and one in `zz`.
    let changed = many("description: moved\n", "description: moved\n");
    let report = diff(&ir_of(&before), &ir_of(&changed));
    let zz = ProjectName::new("zz").unwrap();
    assert!(
        report
            .changes
            .iter()
            .all(|c| c.project.as_ref() != Some(&zz)),
        "the capped report drops the foreign change"
    );
    let st = as_two(&w, &changed, false).await.unwrap_err();
    let foreign = project_id(&w.store, "zz").await.to_string();
    let m = missing(&st);
    assert!(
        m.iter()
            .any(|(p, s)| p == "policy:apply" && s.contains(&foreign)),
        "{m:?}"
    );
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_recreate_needs_agents_create() {
    let w = applied().await;
    grant(&w, "sre", &[Permission::PolicyApply]).await;
    // A static change: a new sandbox (RECREATE).
    let recreate = two("", "env:\n  MODE: fast\n");
    let st = as_two(&w, &recreate, false).await.unwrap_err();
    let sre = project_id(&w.store, "sre").await.to_string();
    assert_eq!(
        missing(&st)
            .into_iter()
            .filter(|(_, s)| s.contains(&sre))
            .map(|(p, _)| p)
            .collect::<Vec<_>>(),
        ["agents:create"]
    );
    grant(&w, "sre", &[Permission::AgentsCreate]).await;
    as_two(&w, &recreate, false).await.unwrap();
}

// contract: API-007
#[tokio::test]
async fn api_007_replay_not_rechecked_against_a_later_apply() {
    // A finished request answers its stored result: it is not authorised again as a revert of
    // a later apply (gate 3 round 1).
    let w = applied().await;
    grant(&w, "sre", SRE).await;
    let id = super::apply_tests::key();
    let a = two("", "description: by sre\n");
    let r = req(&a, &active_hash(&w).await, &id);
    let first: ApplyBundleResponse = w.call_as(2, APPLY, &r).await.unwrap().remove(0);
    apply(
        &w,
        &two("description: by admin\n", "description: by sre\n"),
        "",
    )
    .await
    .unwrap();
    let again: ApplyBundleResponse = w.call_as(2, APPLY, &r).await.unwrap().remove(0);
    assert_eq!(again, first);
}
